use super::{InviteArgs, Outbound, https};
use crate::home::book::{
    self, Book, Control, Enroll, Hints, HomeAddr, Inbound, Invite, LeaveRequest, Policy, RemovalProbe, Revocation,
    Server, SignedBook, Snapshot, clock,
};
use crate::home::net::{self, error};
use crate::paths::{Paths, write_secret};
use crate::platform;
use iroh::{EndpointId, SecretKey};
use iroh_relay::server::{Access, AccessControl, ClientRequest, ConnectionId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::Duration;

pub(super) const HINT_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const HINT_MIN_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const EXPIRED_TOMBSTONE_GRACE: u64 = 86_400;
const MAX_RECENT_JOINS: usize = 20;
pub(super) const MAX_RELAY_CONNS_PER_MEMBER: usize = 3;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct RecentJoin {
    pub(super) name: String,
    pub(super) key: EndpointId,
    pub(super) kind: String,
    pub(super) joined_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct State {
    pub(super) addr: HomeAddr,
    pub(super) key: [u8; 32],
    pub(super) cert: Vec<u8>,
    pub(super) ca: Vec<u8>,
    pub(super) leaf_key: Vec<u8>,
    pub(super) ca_key: Vec<u8>,
    pub(super) leaf_expires_at: u64,
    pub(super) book: Book,
    pub(super) invites: BTreeMap<String, Redemption>,
    #[serde(default)]
    pub(super) revoked: BTreeSet<EndpointId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) expired_revoked: BTreeMap<EndpointId, u64>,
    #[serde(default)]
    pub(super) designated: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) recent_joins: Vec<RecentJoin>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Redemption {
    pub(super) deadline: u64,
    pub(super) used_by: Option<EndpointId>,
    #[serde(default)]
    pub(super) inbound: Inbound,
    #[serde(default)]
    pub(super) outbound_off: bool,
    #[serde(default)]
    pub(super) ttl: Option<u64>,
}

/// Immutable read snapshot published after every durable state update so async
/// admission, control streams, hint checks, and status/ls never stall behind fsync.
pub(super) struct ReadSnapshot {
    pub(super) addr: HomeAddr,
    pub(super) book: Book,
    pub(super) signed_book: SignedBook,
    pub(super) signed_book_wire_len: usize,
    pub(super) revoked: BTreeSet<EndpointId>,
    pub(super) key: [u8; 32],
    pub(super) recent_joins: Vec<RecentJoin>,
}

impl ReadSnapshot {
    fn from_state(state: &State, signed_book: SignedBook) -> Self {
        let signed_book_wire_len =
            serde_json::to_vec(&Control::Book(Snapshot { book: signed_book.clone(), hints: Hints::new() }))
                .map_or(book::MAX_BOOK, |v| v.len());
        Self {
            addr: state.addr.clone(),
            book: state.book.clone(),
            signed_book,
            signed_book_wire_len,
            revoked: state.revoked.clone(),
            key: state.key,
            recent_joins: state.recent_joins.clone(),
        }
    }

    pub(super) fn removal_receipt(&self, key: EndpointId) -> Revocation {
        Revocation::new(&SecretKey::from_bytes(&self.key), key, self.book.revision)
    }
}

type RelayConns = BTreeMap<EndpointId, VecDeque<(ConnectionId, Option<IpAddr>)>>;

pub(super) struct Shared {
    pub(super) path: PathBuf,
    pub(super) home_key: EndpointId,
    pub(super) state: Mutex<State>,
    pub(super) read: RwLock<Arc<ReadSnapshot>>,
    pub(super) hints: Mutex<Hints>,
    pub(super) pending_hints: Mutex<Hints>,
    pub(super) hint_published_at: Mutex<BTreeMap<EndpointId, tokio::time::Instant>>,
    pub(super) online: Mutex<BTreeMap<EndpointId, usize>>,
    pub(super) control_conns: Mutex<BTreeMap<EndpointId, (u64, iroh::endpoint::Connection)>>,
    pub(super) relay_conns: Mutex<RelayConns>,
    pub(super) next_control_id: AtomicU64,
    pub(super) waiting: Mutex<Option<String>>,
    pub(super) relay: OnceLock<iroh_relay::server::http_server::RelayService>,
    pub(super) updates: tokio::sync::watch::Sender<()>,
    pub(super) join_limit: Arc<tokio::sync::Semaphore>,
    pub(super) relay_off: bool,
}

impl Shared {
    pub(super) fn new(path: PathBuf, state: State) -> Self {
        let relay_off = state.addr.relay_off;
        let home_key = state.addr.key;
        let signed = SignedBook::new(&state.book, &SecretKey::from_bytes(&state.key)).expect("book serializes");
        let read = Arc::new(ReadSnapshot::from_state(&state, signed));
        Self {
            path,
            home_key,
            state: Mutex::new(state),
            read: RwLock::new(read),
            hints: Default::default(),
            pending_hints: Default::default(),
            hint_published_at: Default::default(),
            online: Default::default(),
            control_conns: Default::default(),
            relay_conns: Default::default(),
            next_control_id: AtomicU64::new(1),
            waiting: Mutex::new(None),
            relay: OnceLock::new(),
            updates: tokio::sync::watch::channel(()).0,
            join_limit: Arc::new(tokio::sync::Semaphore::new(https::MAX_JOIN_INFLIGHT)),
            relay_off,
        }
    }

    pub(super) fn read_snapshot(&self) -> Arc<ReadSnapshot> {
        self.read.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

struct ControlSlot<'a> {
    conns: &'a Mutex<BTreeMap<EndpointId, (u64, iroh::endpoint::Connection)>>,
    id: EndpointId,
    slot_id: u64,
}

impl<'a> ControlSlot<'a> {
    fn register(
        conns: &'a Mutex<BTreeMap<EndpointId, (u64, iroh::endpoint::Connection)>>,
        next_id: &AtomicU64,
        id: EndpointId,
        conn: &iroh::endpoint::Connection,
    ) -> Self {
        let slot_id = next_id.fetch_add(1, Ordering::Relaxed);
        let prev = conns.lock().unwrap_or_else(|p| p.into_inner()).insert(id, (slot_id, conn.clone()));
        if let Some((_, old)) = prev {
            old.close(0u32.into(), b"replaced by newer control connection");
        }
        Self { conns, id, slot_id }
    }
}

impl Drop for ControlSlot<'_> {
    fn drop(&mut self) {
        let mut map = self.conns.lock().unwrap_or_else(|p| p.into_inner());
        if map.get(&self.id).is_some_and(|(sid, _)| *sid == self.slot_id) {
            map.remove(&self.id);
        }
    }
}

struct OnlineGuard<'a> {
    online: &'a Mutex<BTreeMap<EndpointId, usize>>,
    id: EndpointId,
}

impl<'a> OnlineGuard<'a> {
    fn enter(online: &'a Mutex<BTreeMap<EndpointId, usize>>, id: EndpointId) -> Self {
        *online.lock().unwrap_or_else(|p| p.into_inner()).entry(id).or_insert(0) += 1;
        Self { online, id }
    }
}

impl Drop for OnlineGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.online.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = map.get_mut(&self.id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.id);
            }
        }
    }
}

pub(super) fn inbound_names(book: &Book, policy: &Policy) -> Option<Vec<String>> {
    match &policy.inbound {
        Inbound::Selected(keys) => Some(
            keys.iter()
                .map(|key| book.members.get(key).map_or_else(|| key.to_string(), |member| member.name.clone()))
                .collect(),
        ),
        _ => None,
    }
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Home").field("path", &self.path).finish()
    }
}

impl AccessControl for Shared {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let id = request.endpoint_id();
        let snap = self.read_snapshot();
        if id == snap.addr.key || snap.book.members.get(&id).is_some_and(|m| m.policy.live(clock())) {
            let peer_ip = request
                .headers()
                .get(https::PEER_IP_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical());
            // Reserve a slot before allowing and release ONLY in on_disconnect so concurrent
            // handshakes before Clients::register can never bypass MAX_RELAY_CONNS_PER_MEMBER.
            let at_limit = {
                let mut conns = self.relay_conns.lock().unwrap_or_else(|p| p.into_inner());
                let queue = conns.entry(id).or_default();
                if queue.len() >= MAX_RELAY_CONNS_PER_MEMBER {
                    Some(queue.front().map(|(cid, _)| *cid))
                } else {
                    queue.push_back((request.connection_id(), peer_ip));
                    None
                }
            };
            if let Some(oldest) = at_limit {
                if let Some(old) = oldest
                    && let Some(relay) = self.relay.get()
                {
                    relay.clients().disconnect(id, Some(old));
                }
                return Access::Deny { reason: Some("too many relay connections".into()) };
            }
            Access::Allow
        } else {
            let reason = snap.revoked.contains(&id).then(|| "Home membership removed".into());
            Access::Deny { reason }
        }
    }

    fn on_disconnect(&self, endpoint_id: EndpointId, connection_id: ConnectionId) {
        let mut conns = self.relay_conns.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(queue) = conns.get_mut(&endpoint_id) {
            queue.retain(|(cid, _)| *cid != connection_id);
            if queue.is_empty() {
                conns.remove(&endpoint_id);
            }
        }
    }
}

fn token_hash(token: &str) -> String {
    book::hash(token).iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Shared {
    pub(super) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    pub(super) fn filtered_hints(&self, book: &Book, recipient: EndpointId, now: u64) -> Hints {
        self.filtered_hints_capped(book, recipient, now, book::MAX_SNAPSHOT_HINTS)
    }

    fn filtered_hints_capped(&self, book: &Book, recipient: EndpointId, now: u64, max_bytes: usize) -> Hints {
        let cap = max_bytes.min(book::MAX_SNAPSHOT_HINTS);
        let raw = self.hints.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = Hints::new();
        let mut budget = 2usize; // `{}`
        for (&peer, addrs) in raw.iter() {
            if !book.allows(recipient, peer, now) {
                continue;
            }
            let est = 80 + addrs.len() * 56;
            if budget + est > cap {
                let room = cap.saturating_sub(budget + 80) / 56;
                if room == 0 {
                    break;
                }
                let trimmed = addrs.iter().take(room).copied().collect::<Vec<_>>();
                budget += 80 + trimmed.len() * 56;
                out.insert(peer, trimmed);
                continue;
            }
            budget += est;
            out.insert(peer, addrs.clone());
        }
        out
    }

    fn snapshot_from_read(&self, snap: &ReadSnapshot, recipient: EndpointId) -> Snapshot {
        let hint_budget = book::MAX_BOOK.saturating_sub(snap.signed_book_wire_len.saturating_add(64));
        Snapshot {
            book: snap.signed_book.clone(),
            hints: self.filtered_hints_capped(&snap.book, recipient, clock(), hint_budget),
        }
    }

    fn snapshot(&self, recipient: EndpointId) -> Snapshot {
        self.snapshot_from_read(&self.read_snapshot(), recipient)
    }

    pub(super) fn invite(&self, args: InviteArgs) -> io::Result<Value> {
        if args.list {
            return Ok(self.list_invites());
        }
        if let Some(prefix) = args.cancel.as_deref() {
            return self.cancel_invites(prefix);
        }
        if args.temp != args.ttl.is_some() || args.ttl == Some(0) {
            return Err(error("give --temp and --ttl together"));
        }
        if args.temp && matches!(args.outbound, Some(Outbound::On)) {
            return Err(error("sandboxes cannot open terminals on other machines"));
        }
        let outbound_off = args.ttl.is_some() || matches!(args.outbound, Some(Outbound::Off));
        let token = format!("{}{}", platform::random_hex(), platform::random_hex());
        let hash = token_hash(&token);
        let mut state = self.lock();
        let now = clock();
        let mut next = state.clone();
        next.invites.retain(|_, value| value.deadline > now);
        next.prune_expired_tombstones(now, EXPIRED_TOMBSTONE_GRACE);
        let inbound = inbound(&state.book, &args.inbound)?.unwrap_or_default();
        next.invites.insert(
            hash.clone(),
            Redemption { deadline: now + 600, used_by: None, ttl: args.ttl, inbound, outbound_off },
        );
        self.persist(&mut state, next)?;
        let payload = Invite { home: state.addr.clone(), token }.encode()?;
        Ok(json!({
            "token": payload,
            "id": &hash[..hash.len().min(16)],
            "expires_in_secs": 600,
            "outbound_off": outbound_off,
        }))
    }

    pub(super) fn list_invites(&self) -> Value {
        let state = self.lock();
        let now = clock();
        let invites: Vec<Value> = state
            .invites
            .iter()
            .filter(|(_, r)| r.used_by.is_none() && r.deadline > now)
            .map(|(hash, r)| {
                let mut entry = json!({
                    "id": &hash[..hash.len().min(8)],
                    "expires_in_secs": r.deadline.saturating_sub(now),
                    "temp": r.ttl.is_some(),
                    "outbound_off": r.outbound_off || r.ttl.is_some(),
                    "inbound": r.inbound,
                });
                if let Some(ttl) = r.ttl {
                    entry["ttl"] = ttl.into();
                }
                if let Some(names) =
                    inbound_names(&state.book, &Policy { inbound: r.inbound.clone(), ..Policy::default() })
                {
                    entry["inbound_names"] = json!(names);
                }
                entry
            })
            .collect();
        json!({"invites": invites})
    }

    pub(super) fn cancel_invites(&self, prefix: &str) -> io::Result<Value> {
        let mut state = self.lock();
        let now = clock();
        let mut next = state.clone();
        let prefix = prefix.trim();
        let targets: Vec<String> = next
            .invites
            .iter()
            .filter(|(hash, r)| {
                r.used_by.is_none() && r.deadline > now && (prefix.is_empty() || hash.starts_with(prefix))
            })
            .map(|(hash, _)| hash.clone())
            .collect();
        if !prefix.is_empty() {
            if targets.is_empty() {
                return Err(error(format!("no pending invitation matches {prefix:?}")));
            }
            if targets.len() > 1 {
                return Err(error(format!("invitation id {prefix:?} is ambiguous; give more characters")));
            }
        }
        let cancelled = targets.len();
        for hash in targets {
            next.invites.remove(&hash);
        }
        next.invites.retain(|_, r| r.deadline > now);
        if cancelled > 0 || next.invites.len() != state.invites.len() {
            self.persist(&mut state, next)?;
        }
        Ok(json!({"cancelled": cancelled}))
    }

    /// Reports whether an invitation identified by hash prefix was redeemed and which
    /// member record was admitted (used by `hc home add` to verify enrollment on Home).
    pub(super) fn invite_status(&self, prefix: &str) -> io::Result<Value> {
        let prefix = prefix.trim();
        if prefix.is_empty() {
            return Err(error("missing invitation id"));
        }
        let state = self.lock();
        let matches: Vec<(&String, &Redemption)> =
            state.invites.iter().filter(|(hash, _)| hash.starts_with(prefix)).collect();
        if matches.len() > 1 {
            return Err(error(format!("invitation id {prefix:?} is ambiguous")));
        }
        let Some((_, redemption)) = matches.first() else {
            return Ok(json!({"used": false, "missing": true}));
        };
        if let Some(key) = redemption.used_by {
            let member = state.book.members.get(&key);
            Ok(json!({
                "used": true,
                "key": key,
                "member": member,
                "expected_inbound": &redemption.inbound,
                "expected_outbound_off": redemption.outbound_off,
                "expected_temp": redemption.ttl.is_some(),
            }))
        } else {
            Ok(json!({"used": false, "expired": redemption.deadline <= clock()}))
        }
    }

    pub(super) fn enroll(&self, enroll: Enroll) -> io::Result<Snapshot> {
        let mut state = self.lock();
        let token = token_hash(&enroll.token);
        let redemption = state
            .invites
            .get(&token)
            .filter(|invite| invite.deadline > clock())
            .ok_or_else(|| error("invitation is invalid or expired"))?;
        let mut member = enroll.verify(state.addr.key)?;
        if state.revoked.contains(&member.key) {
            return Err(crate::home::removed_error());
        }
        if let Some(key) = redemption.used_by {
            return if key == member.key && state.book.members.get(&key).is_some_and(|m| m.policy.live(clock())) {
                Ok(self.snapshot(member.key))
            } else {
                Err(error("invitation has already been used"))
            };
        }
        crate::addr::check_name(&member.name).map_err(|e| error(e.message))?;
        if member.key == state.addr.key {
            return Err(error("the Home key cannot join as a member"));
        }
        if let Some(existing) = state.book.members.get(&member.key) {
            if existing.core.as_ref().map(|core| &core.id) != member.core.as_ref().map(|core| &core.id)
                || !existing.policy.live(clock())
            {
                return Err(error("this key already belongs to the Home"));
            }
            if redemption.ttl.is_some() || redemption.outbound_off || redemption.inbound != Inbound::Everyone {
                return Err(error(
                    "this key already belongs to the Home; remove it first (`hc home rm`) or enroll a fresh device for a restricted invitation",
                ));
            }
            let mut next = state.clone();
            next.invites.get_mut(&token).unwrap().used_by = Some(member.key);
            self.persist(&mut state, next)?;
            return Ok(self.snapshot(member.key));
        }
        if let Some(core) = &member.core {
            crate::addr::check_name(&core.name).map_err(|e| error(e.message))?;
            if core.id.len() != 32 || !core.id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(error("invalid core id"));
            }
        }
        if let Some(existing) = state.book.members.values().find(|m| {
            m.name == member.name
                || (member.core.is_some()
                    && m.core.as_ref().map(|core| &core.id) == member.core.as_ref().map(|core| &core.id))
        }) {
            return Err(error(format!(
                "a Home member already uses that name or core id ({}); remove the old entry with `hc home rm {}` on a device that manages the Home, then join again",
                existing.name, existing.name
            )));
        }
        if state.book.members.len() >= 128 {
            return Err(error("Home has reached its member limit"));
        }
        if redemption.ttl.is_some() && member.core.is_none() {
            return Err(error("a sandbox invitation requires a core"));
        }
        let now = clock();
        member.policy = Policy {
            expires_at: redemption.ttl.map(|ttl| now.saturating_add(ttl)),
            outbound_off: redemption.ttl.is_some() || redemption.outbound_off,
            inbound: redemption.inbound.clone(),
        };
        let member_key = member.key;
        let member_name = member.name.clone();
        let kind = if redemption.ttl.is_some() {
            "sandbox"
        } else if member.core.is_some() {
            "core"
        } else {
            "client"
        };
        let mut next = state.clone();
        next.prune_expired_tombstones(now, EXPIRED_TOMBSTONE_GRACE);
        next.invites.get_mut(&token).unwrap().used_by = Some(member_key);
        next.book.members.insert(member_key, member);
        next.book.revision += 1;
        next.recent_joins.push(RecentJoin {
            name: member_name.clone(),
            key: member_key,
            kind: kind.into(),
            joined_at: now,
        });
        if next.recent_joins.len() > MAX_RECENT_JOINS {
            let excess = next.recent_joins.len() - MAX_RECENT_JOINS;
            next.recent_joins.drain(..excess);
        }
        next.check_book_size()?;
        self.persist(&mut state, next)?;
        let short_key = member_key.to_string();
        eprintln!("Home: enrolled {member_name} ({kind}, key {})", &short_key[..short_key.len().min(8)]);
        Ok(self.snapshot(member_key))
    }

    pub(super) fn remove(&self, member: &str) -> io::Result<EndpointId> {
        let mut state = self.lock();
        let key = state.book.key(member).ok_or_else(|| error("no such Home member"))?;
        self.revoke(&mut state, &[key])?;
        Ok(key)
    }

    pub(super) fn leave(&self, request: LeaveRequest) -> io::Result<Option<EndpointId>> {
        if !request.proves_key(self.home_key) {
            return Err(error("invalid leave signature"));
        }
        let mut state = self.lock();
        if state.book.members.contains_key(&request.key) {
            self.revoke(&mut state, &[request.key])?;
            return Ok(Some(request.key));
        }
        Ok(None)
    }

    pub(super) fn removed(&self, probe: RemovalProbe) -> Option<Revocation> {
        let snap = self.read_snapshot();
        if !snap.revoked.contains(&probe.key) || !probe.proves_key(snap.addr.key) {
            return None;
        }
        Some(snap.removal_receipt(probe.key))
    }

    fn expire(&self) -> io::Result<Vec<EndpointId>> {
        let mut state = self.lock();
        let now = clock();
        let expired: Vec<_> = state.book.members.values().filter(|m| !m.policy.live(now)).map(|m| m.key).collect();
        if !expired.is_empty() {
            self.revoke(&mut state, &expired)?;
        }
        Ok(expired)
    }

    pub(super) async fn expire_members(self: &Arc<Self>, relay: &iroh_relay::server::http_server::RelayService) -> ! {
        let mut changes = self.updates.subscribe();
        loop {
            changes.borrow_and_update();
            let now = clock();
            let deadline = {
                let snap = self.read_snapshot();
                snap.book.members.values().filter_map(|member| member.policy.expires_at).min()
            };
            tokio::select! {
                _ = changes.changed() => {},
                _ = book::until_expiry(deadline, now) => {
                    let shared = self.clone();
                    match tokio::task::spawn_blocking(move || shared.expire()).await {
                        Ok(Ok(keys)) => keys.into_iter().for_each(|key| kick_removed(relay, key)),
                        Ok(Err(e)) => {
                            eprintln!("Home: cannot remove expired memberships: {e}");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                        Err(e) => {
                            eprintln!("Home: expiry task failed: {e}");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            }
        }
    }

    pub(super) fn revoke(&self, state: &mut State, keys: &[EndpointId]) -> io::Result<()> {
        let now = clock();
        let mut next = state.clone();
        for key in keys {
            if let Some(member) = next.book.members.get(key) {
                if member.core.as_ref().map(|core| &core.id) == next.designated.as_ref() {
                    next.designated = None;
                }
                if let Some(exp) = member.policy.expires_at {
                    next.expired_revoked.insert(*key, now.max(exp));
                }
            }
            if next.book.host == Some(*key) {
                next.book.host = None;
            }
            next.revoked.insert(*key);
        }
        next.book.members.retain(|key, _| !keys.contains(key));
        next.prune_expired_tombstones(now, EXPIRED_TOMBSTONE_GRACE);
        next.book.revision += 1;
        self.persist(state, next)?;
        self.hints.lock().unwrap_or_else(|p| p.into_inner()).retain(|key, _| !keys.contains(key));
        self.pending_hints.lock().unwrap_or_else(|p| p.into_inner()).retain(|key, _| !keys.contains(key));
        self.hint_published_at.lock().unwrap_or_else(|p| p.into_inner()).retain(|key, _| !keys.contains(key));
        Ok(())
    }

    pub(super) fn access(&self, member: &str, selectors: &[String], outbound: Option<Outbound>) -> io::Result<Value> {
        let mut state = self.lock();
        let key = state.book.key(member).ok_or_else(|| error("no such Home member"))?;
        let inbound = inbound(&state.book, selectors)?;
        let mut next = state.clone();
        let policy = &mut next.book.members.get_mut(&key).unwrap().policy;
        if let Some(inbound) = inbound {
            policy.inbound = inbound;
        }
        if let Some(outbound) = outbound {
            if policy.expires_at.is_some() && matches!(outbound, Outbound::On) {
                return Err(error("sandboxes cannot open terminals on other machines"));
            }
            policy.outbound_off = matches!(outbound, Outbound::Off);
        }
        let mut warning = None;
        if state.book.members[&key].policy != *policy {
            let restriction = policy_narrows(&state.book.members[&key].policy, policy);
            next.book.revision += 1;
            warning = next.check_book_growth(Some(&state), restriction)?;
            self.persist(&mut state, next)?;
        }
        let member = &state.book.members[&key];
        let mut out = json!({"member": member, "policy": member.policy});
        if let Some(names) = inbound_names(&state.book, &member.policy) {
            out["inbound_names"] = json!(names);
        }
        if let Some(warn) = warning {
            eprintln!("Home: {warn}");
            out["warning"] = warn.into();
        }
        Ok(out)
    }

    pub(super) fn persist(&self, state: &mut State, next: State) -> io::Result<()> {
        let updated = next.book.revision != state.book.revision;
        // Sign into a local value and publish to ReadSnapshot ONLY after durable save succeeds.
        let signed = if updated {
            SignedBook::new(&next.book, &SecretKey::from_bytes(&next.key))?
        } else {
            self.read_snapshot().signed_book.clone()
        };
        save(&self.path, &next)?;
        let snapshot = Arc::new(ReadSnapshot::from_state(&next, signed));
        *self.read.write().unwrap_or_else(|p| p.into_inner()) = snapshot;
        *state = next;
        if updated {
            self.updates.send_replace(());
        }
        Ok(())
    }

    pub(super) async fn refresh_leaf(self: &Arc<Self>, leaf: &Arc<https::Leaf>) -> io::Result<()> {
        let (primary, relay_off) = {
            let snap = self.read_snapshot();
            (snap.addr.server.clone(), snap.addr.relay_off)
        };
        let known = net::known_servers(&primary, relay_off).await;
        let shared = self.clone();
        let leaf = leaf.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = shared.lock();
            let mut next = state.clone();
            let pruned = next.prune_expired_tombstones(clock(), EXPIRED_TOMBSTONE_GRACE);
            let known_changed = next.set_known(known);
            let public_home = !next.addr.relay_off && !next.addr.loopback();
            let renew = (known_changed && !public_home) || next.renewal_due() || https::leaf_needs_migration(&next);
            if renew {
                https::issue_leaf(&mut next)?;
            }
            if known_changed || renew || pruned {
                shared.persist(&mut state, next)?;
                if renew {
                    leaf.reload(&state)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(error)?
    }

    pub(super) fn flush_hints(&self) {
        self.flush_hints_at(tokio::time::Instant::now());
    }

    pub(super) fn flush_hints_at(&self, now: tokio::time::Instant) {
        let mut pending = self.pending_hints.lock().unwrap_or_else(|p| p.into_inner());
        if pending.is_empty() {
            return;
        }
        let mut published_at = self.hint_published_at.lock().unwrap_or_else(|p| p.into_inner());
        let mut hints = self.hints.lock().unwrap_or_else(|p| p.into_inner());
        let ready: Vec<EndpointId> = pending
            .keys()
            .copied()
            .filter(|id| {
                published_at.get(id).is_none_or(|last| now.saturating_duration_since(*last) >= HINT_MIN_INTERVAL)
            })
            .collect();
        let mut changed = false;
        for id in ready {
            if let Some(addresses) = pending.remove(&id)
                && hints.get(&id) != Some(&addresses)
            {
                hints.insert(id, addresses);
                published_at.insert(id, now);
                changed = true;
            }
        }
        drop(hints);
        drop(published_at);
        drop(pending);
        if changed {
            self.updates.send_replace(());
        }
    }

    fn observed_ips(&self, id: EndpointId, control_ips: &[IpAddr]) -> BTreeSet<IpAddr> {
        let mut ips: BTreeSet<IpAddr> = control_ips.iter().map(|ip| ip.to_canonical()).collect();
        let conns = self.relay_conns.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(queue) = conns.get(&id) {
            for (_, ip) in queue {
                if let Some(ip) = ip {
                    ips.insert(ip.to_canonical());
                }
            }
        }
        ips
    }

    pub(super) async fn announce_hints(
        &self,
        id: EndpointId,
        is_core: bool,
        conn: Option<&iroh::endpoint::Connection>,
        rx: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> io::Result<()> {
        loop {
            let mut addresses = book::read::<Vec<SocketAddr>>(rx, book::MAX_JOIN).await?;
            let snap = self.read_snapshot();
            if !is_core || !snap.book.members.contains_key(&id) {
                continue;
            }
            let require_observed = !snap.addr.loopback();
            let observed = if require_observed {
                let mut direct = Vec::new();
                if let Some(conn) = conn {
                    for path in conn.paths().iter() {
                        if let iroh::TransportAddr::Ip(sa) = path.remote_addr() {
                            direct.push(sa.ip().to_canonical());
                        }
                    }
                }
                self.observed_ips(id, &direct)
            } else {
                BTreeSet::new()
            };
            addresses = addresses
                .into_iter()
                .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()))
                .filter(|addr| snap.addr.valid_hint(*addr) && (!require_observed || observed.contains(&addr.ip())))
                .take(32)
                .collect();
            addresses.sort_unstable();
            addresses.dedup();
            self.pending_hints.lock().unwrap_or_else(|p| p.into_inner()).insert(id, addresses);
        }
    }

    pub(super) async fn control(&self, conn: &iroh::endpoint::Connection) -> io::Result<()> {
        let id = conn.remote_id();
        let is_core = {
            let snap = self.read_snapshot();
            if !snap.revoked.contains(&id) && !snap.book.members.contains_key(&id) {
                return Err(error("unknown member"));
            }
            snap.book.members.get(&id).is_some_and(|member| member.core.is_some())
        };
        let _slot = ControlSlot::register(&self.control_conns, &self.next_control_id, id, conn);
        let (mut tx, mut rx) =
            tokio::time::timeout(Duration::from_secs(5), conn.accept_bi()).await.map_err(error)?.map_err(error)?;
        let _online = OnlineGuard::enter(&self.online, id);
        let announce = self.announce_hints(id, is_core, Some(conn), &mut rx);
        let push = async {
            let mut updates = self.updates.subscribe();
            let mut last_sent: Option<(u64, Hints)> = None;
            loop {
                let (message, revision) = {
                    let snap = self.read_snapshot();
                    if snap.revoked.contains(&id) {
                        (Control::Revoked { revoked: snap.removal_receipt(id) }, None)
                    } else {
                        (Control::Book(self.snapshot_from_read(&snap, id)), Some(snap.book.revision))
                    }
                };
                match &message {
                    Control::Book(snapshot)
                        if revision.is_some()
                            && last_sent.as_ref() == Some(&(revision.unwrap(), snapshot.hints.clone())) => {}
                    Control::Book(snapshot) => {
                        book::write(&mut tx, &message).await?;
                        last_sent = revision.map(|rev| (rev, snapshot.hints.clone()));
                    }
                    Control::Revoked { .. } => {
                        book::write(&mut tx, &message).await?;
                        let _ = tx.finish();
                        let _ = tokio::time::timeout(Duration::from_millis(400), tx.stopped()).await;
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Home membership removed"));
                    }
                }
                updates.changed().await.map_err(error)?;
            }
        };
        tokio::select! { result = announce => result, result = push => result }
    }
}

pub(super) fn kick_removed(relay: &iroh_relay::server::http_server::RelayService, key: EndpointId) {
    let relay = relay.clone();
    tokio::spawn(async move {
        // Give the already-authenticated control stream a chance to deliver
        // the signed receipt. New relay handshakes are denied immediately.
        tokio::time::sleep(Duration::from_millis(500)).await;
        relay.clients().disconnect(key, None);
    });
}

fn policy_narrows(prev: &Policy, next: &Policy) -> bool {
    let outbound_ok = next.outbound_off || !prev.outbound_off;
    let inbound_ok = match (&prev.inbound, &next.inbound) {
        (_, Inbound::Nobody) | (Inbound::Everyone, _) => true,
        (Inbound::Selected(before), Inbound::Selected(after)) => after.is_subset(before),
        (Inbound::Selected(_), Inbound::Everyone) => false,
        (Inbound::Nobody, Inbound::Selected(_) | Inbound::Everyone) => false,
    };
    outbound_ok && inbound_ok
}

fn inbound(book: &Book, selectors: &[String]) -> io::Result<Option<Inbound>> {
    Ok(match selectors {
        [] => None,
        [one] if one == "everyone" => Some(Inbound::Everyone),
        [one] if one == "nobody" => Some(Inbound::Nobody),
        select => Some(Inbound::Selected(
            select
                .iter()
                .map(|name| book.key(name).ok_or_else(|| error(format!("no Home member named {name}"))))
                .collect::<io::Result<_>>()?,
        )),
    })
}

pub(super) fn save(path: &Path, state: &State) -> io::Result<()> {
    write_secret(path, &serde_json::to_vec(state)?)
}

impl State {
    pub(super) fn new(server: Server, qad: Option<u16>, relay_off: bool) -> io::Result<Self> {
        let (ca, ca_key) = https::authority()?;
        let key = SecretKey::generate();
        let addr =
            HomeAddr { server, qad, ca_sha256: book::hash(&ca), key: key.public(), known: Vec::new(), relay_off };
        let mut state = Self {
            addr,
            key: key.to_bytes(),
            cert: Vec::new(),
            ca,
            leaf_key: Vec::new(),
            ca_key,
            leaf_expires_at: 0,
            book: Book::default(),
            invites: BTreeMap::new(),
            revoked: BTreeSet::new(),
            expired_revoked: BTreeMap::new(),
            designated: None,
            recent_joins: Vec::new(),
        };
        https::issue_leaf(&mut state)?;
        Ok(state)
    }

    pub(super) fn prune_expired_tombstones(&mut self, now: u64, grace: u64) -> bool {
        let mut pruned = false;
        self.expired_revoked.retain(|key, &mut expired_at| {
            let keep = now.saturating_sub(expired_at) < grace;
            if !keep {
                self.revoked.remove(key);
                pruned = true;
            }
            keep
        });
        pruned
    }

    pub(super) fn renewal_due(&self) -> bool {
        self.leaf_expires_at <= clock() + 7 * 86_400
    }

    pub(super) fn check_book_size(&self) -> io::Result<()> {
        self.check_book_growth(None, false).map(|_| ())
    }

    pub(super) fn check_book_growth(&self, previous: Option<&Self>, restriction: bool) -> io::Result<Option<String>> {
        let key = SecretKey::from_bytes(&self.key);
        let signed = SignedBook::new(&self.book, &key)?;
        let next_len = serde_json::to_vec(&signed)?.len();
        let frame_len = serde_json::to_vec(&Control::Book(Snapshot { book: signed, hints: Hints::new() }))?.len();
        // Permission withdrawals/narrowings are permitted all the way up to the 512 KiB wire limit;
        // growth (enrollments & widening edits) stays under MAX_SIGNED_BOOK to preserve headroom.
        if (restriction && frame_len <= book::MAX_BOOK)
            || (next_len <= book::MAX_SIGNED_BOOK && frame_len <= book::MAX_BOOK)
        {
            return Ok(None);
        }
        if let Some(prev) = previous {
            let prev_len = serde_json::to_vec(&SignedBook::new(&prev.book, &key)?)?.len();
            if next_len < prev_len {
                let warning = (frame_len > book::MAX_BOOK).then(|| {
                    "Home member list was reduced but still exceeds the 512 KiB wire limit; remove more members or shorten selected access lists before members can receive updates".into()
                });
                return Ok(warning);
            }
        }
        if restriction {
            return Err(error(
                "Home member list would exceed the 512 KiB wire limit with this selected list; use `--inbound nobody` or `hc home rm <member>` instead",
            ));
        }
        Err(error(
            "Home member list has reached its size limit; shorten selected access lists or remove unused members",
        ))
    }

    pub(super) fn set_known(&mut self, known: Vec<Server>) -> bool {
        self.addr.known = known;
        if self.book.home.as_ref() == Some(&self.addr) {
            return false;
        }
        self.book.home = Some(self.addr.clone());
        self.book.revision += 1;
        true
    }

    pub(super) fn sync_host(&mut self) -> bool {
        let want = self.designated.as_ref().and_then(|id| {
            self.book
                .members
                .values()
                .find(|member| member.core.as_ref().is_some_and(|core| &core.id == id))
                .map(|member| member.key)
        });
        if self.book.host == want {
            return false;
        }
        self.book.host = want;
        self.book.revision += 1;
        true
    }

    pub(super) fn include_owner(&mut self, path: &Path, paths: &Paths, fresh: bool) -> io::Result<()> {
        let info = if let Some(id) = &self.designated {
            match crate::paths::read_state::<Option<crate::api::CoreInfo>>(&paths.state.join("core.json"))? {
                Some(info) if &info.id == id => info,
                _ => {
                    self.sync_host();
                    return save(path, self);
                }
            }
        } else if fresh {
            crate::home::member::core_info(paths)?
        } else {
            self.sync_host();
            return save(path, self);
        };
        let existing = self
            .book
            .members
            .values()
            .find(|member| member.core.as_ref().is_some_and(|core| core.id == info.id))
            .map(|member| member.key);
        if self.designated.is_some() {
            let Some(existing_key) = existing else {
                self.designated = None;
                self.sync_host();
                return save(path, self);
            };
            if !crate::home::member::has_key(paths, &self.addr, existing_key)? {
                self.designated = None;
                self.sync_host();
                return save(path, self);
            }
        }
        let addr = self.addr.clone();
        crate::home::member::designate(paths, &addr, info, |member| {
            if let Some(existing) = existing {
                if existing != member.key {
                    return Err(error("the designated core's Home key is missing"));
                }
                self.sync_host();
            } else {
                if self.book.key(&member.name).is_some() {
                    return Err(error("the designated core's name is already used"));
                }
                self.designated = member.core.as_ref().map(|info| info.id.clone());
                self.book.host = Some(member.key);
                self.book.members.insert(member.key, member);
                self.book.revision += 1;
            }
            save(path, self)?;
            let book = SignedBook::new(&self.book, &SecretKey::from_bytes(&self.key))?;
            Ok(Snapshot { book, hints: Hints::default() })
        })
    }
}
