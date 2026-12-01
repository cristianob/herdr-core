use super::book::{
    self, Book, Control, Enroll, Hints, HomeAddr, Inbound, Invite, Policy, RemovalProbe, Revocation, Server,
    SignedBook, Snapshot, clock,
};
use super::net::{self, HOME_ALPN, error};
use crate::paths::{Paths, write_secret};
use crate::platform::{self, AsyncListener};
use clap::{Args, Subcommand, ValueEnum};
use iroh::{EndpointId, SecretKey};
use iroh_relay::server::{Access, AccessControl, ClientRequest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

mod https;
#[cfg(test)]
mod tests;

const START_ERROR: &str = "HC_HOME_START_ERROR";
const START_SOCKET: &str = "HC_HOME_START_SOCKET";
const HINT_MIN_INTERVAL: Duration = Duration::from_secs(3);
const EXPIRED_TOMBSTONE_GRACE: u64 = 86_400;

#[derive(Subcommand)]
pub enum HomeCmd {
    /// Create and start a Home on this machine.
    #[command(
        after_help = "Anyone with a shell as the OS user running Home can manage it. Run untrusted sandboxes under a separate OS account."
    )]
    Init {
        /// IPv4 or IPv6 address clients will use.
        #[arg(long, conflicts_with = "host")]
        ip: Option<IpAddr>,
        /// DNS name clients will use.
        #[arg(long)]
        host: Option<String>,
        /// HTTPS and relay port (default: 443 when creating a new Home).
        #[arg(long)]
        port: Option<u16>,
        /// Optional UDP port for QUIC address discovery.
        #[arg(long)]
        qad_port: Option<u16>,
        /// Use a Tailscale network without running a relay.
        #[arg(long, conflicts_with = "qad_port")]
        relay_off: bool,
        /// Re-enable the relay when readdressing a relay-off Home.
        #[arg(long, conflicts_with = "relay_off")]
        relay_on: bool,
        /// Change the saved Home's address, port, or relay mode (requires the Home to be stopped).
        #[arg(long)]
        readdress: bool,
    },
    /// Run this Home in the foreground.
    Serve,
    /// Print a one-use invitation that expires in ten minutes.
    Invite(InviteArgs),
    /// List enrolled devices.
    Ls,
    /// Remove a device and close its relay connections.
    Rm {
        /// Member name or key.
        member: String,
    },
    /// See or change a member's terminal access.
    Access {
        /// Member name or key.
        member: String,
        /// Who can open terminals here: everyone, nobody, or comma-separated members.
        #[arg(long, value_delimiter = ',')]
        inbound: Vec<String>,
        /// Whether this member can open terminals on other machines.
        #[arg(long)]
        outbound: Option<Outbound>,
    },
    /// Block a member on this core even when the Home is offline.
    Block(crate::api::HomeBlockParams),
    /// Show this core's Home enrollment, control connection state, and local blocks.
    Status,
    /// Forget this core's Home enrollment (local terminals keep running).
    Leave,
    /// Stop this Home process.
    Stop,
}

#[derive(Args, Default, Serialize, Deserialize)]
pub struct InviteArgs {
    /// Enroll a sandbox that cannot open terminals on other machines.
    #[arg(long, requires = "ttl")]
    temp: bool,
    /// Sandbox lifetime from joining, e.g. 30m or 4h.
    #[arg(long, requires = "temp", value_parser = ttl)]
    ttl: Option<u64>,
    /// Who can open terminals here: everyone, nobody, or comma-separated members.
    #[arg(long, value_delimiter = ',')]
    inbound: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outbound {
    On,
    Off,
}

fn ttl(input: &str) -> Result<u64, String> {
    let digits = input.trim_end_matches(['s', 'm', 'h', 'd']);
    let factor = match &input[digits.len()..] {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => 0,
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|qty| qty.checked_mul(factor))
        .filter(|&secs| secs > 0 && secs <= u64::MAX - clock())
        .ok_or_else(|| "use a positive duration in seconds, minutes, hours or days".into())
}

#[derive(Args)]
pub struct Join {
    /// Name other members will see.
    #[arg(long)]
    pub(super) name: Option<String>,
    /// Enroll a client that can connect to cores and has no core id.
    #[arg(long)]
    pub(super) client: bool,
}

struct Location {
    session: String,
    state: PathBuf,
    socket: PathBuf,
}

impl Location {
    fn new() -> io::Result<Self> {
        let session = crate::paths::session_name().map_err(|e| error(e.message))?;
        let root = std::env::var_os("XDG_STATE_HOME")
            .filter(|value| !value.is_empty())
            .map_or_else(|| platform::data_dirs().0, PathBuf::from);
        let state = root.join("herdr-home").join(&session);
        let socket = std::env::var_os(START_SOCKET)
            .filter(|value| !value.is_empty())
            .map_or_else(|| platform::home_endpoint(&state, &session), PathBuf::from);
        if socket.as_os_str().len() > platform::MAX_SOCKET_PATH {
            return Err(error(format!(
                "the Home socket path for session {session:?} is too long here ({} bytes; this system allows {})",
                socket.as_os_str().len(),
                platform::MAX_SOCKET_PATH,
            )));
        }
        Ok(Self { session, state, socket })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct State {
    addr: HomeAddr,
    key: [u8; 32],
    cert: Vec<u8>,
    ca: Vec<u8>,
    leaf_key: Vec<u8>,
    ca_key: Vec<u8>,
    leaf_expires_at: u64,
    book: Book,
    invites: BTreeMap<String, Redemption>,
    #[serde(default)]
    revoked: BTreeSet<EndpointId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    expired_revoked: BTreeMap<EndpointId, u64>,
    #[serde(default)]
    designated: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Redemption {
    deadline: u64,
    used_by: Option<EndpointId>,
    #[serde(default)]
    inbound: Inbound,
    #[serde(default)]
    ttl: Option<u64>,
}

struct Shared {
    path: PathBuf,
    state: Mutex<State>,
    signed_book: Mutex<Option<(u64, SignedBook)>>,
    hints: Mutex<Hints>,
    hint_times: Mutex<BTreeMap<EndpointId, std::time::Instant>>,
    online: Mutex<BTreeMap<EndpointId, usize>>,
    updates: tokio::sync::watch::Sender<()>,
    join_limit: https::JoinLimit,
    relay_off: bool,
}

impl Shared {
    fn new(path: PathBuf, state: State) -> Self {
        let relay_off = state.addr.relay_off;
        Self {
            path,
            state: Mutex::new(state),
            signed_book: Mutex::new(None),
            hints: Default::default(),
            hint_times: Default::default(),
            online: Default::default(),
            updates: tokio::sync::watch::channel(()).0,
            join_limit: Default::default(),
            relay_off,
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

fn inbound_names(book: &Book, policy: &Policy) -> Option<Vec<String>> {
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
        let state = self.lock();
        if id == state.addr.key || state.book.members.get(&id).is_some_and(|m| m.policy.live(clock())) {
            Access::Allow
        } else {
            let reason = state.revoked.contains(&id).then(|| "Home membership removed".into());
            Access::Deny { reason }
        }
    }
}

fn token_hash(token: &str) -> String {
    book::hash(token).iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn signed_book(&self, state: &State) -> io::Result<SignedBook> {
        let mut cache = self.signed_book.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((revision, book)) = cache.as_ref()
            && *revision == state.book.revision
        {
            return Ok(book.clone());
        }
        let signed = SignedBook::new(&state.book, &SecretKey::from_bytes(&state.key))?;
        *cache = Some((state.book.revision, signed.clone()));
        Ok(signed)
    }

    fn filtered_hints(&self, book: &Book, recipient: EndpointId, now: u64) -> Hints {
        self.hints
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|&(&peer, _)| book.allows(recipient, peer, now) || book.allows(peer, recipient, now))
            .map(|(peer, addrs)| (*peer, addrs.clone()))
            .collect()
    }

    fn snapshot(&self, state: &State, recipient: EndpointId) -> io::Result<Snapshot> {
        Ok(Snapshot { book: self.signed_book(state)?, hints: self.filtered_hints(&state.book, recipient, clock()) })
    }

    fn hint_wait(&self, id: EndpointId, interval: Duration) -> Option<Duration> {
        let times = self.hint_times.lock().unwrap_or_else(|p| p.into_inner());
        let last = times.get(&id)?;
        interval.checked_sub(last.elapsed()).filter(|d| !d.is_zero())
    }

    fn invite(&self, args: InviteArgs) -> io::Result<Value> {
        if args.temp != args.ttl.is_some() || args.ttl == Some(0) {
            return Err(error("give --temp and --ttl together"));
        }
        let token = format!("{}{}", platform::random_hex(), platform::random_hex());
        let mut state = self.lock();
        let now = clock();
        let mut next = state.clone();
        next.invites.retain(|_, value| value.deadline > now);
        next.prune_expired_tombstones(now, EXPIRED_TOMBSTONE_GRACE);
        let inbound = inbound(&state.book, &args.inbound)?.unwrap_or_default();
        next.invites
            .insert(token_hash(&token), Redemption { deadline: now + 600, used_by: None, ttl: args.ttl, inbound });
        self.persist(&mut state, next)?;
        let payload = Invite { home: state.addr.clone(), token }.encode()?;
        Ok(json!({"token": payload, "expires_in_secs": 600}))
    }

    fn enroll(&self, enroll: Enroll) -> io::Result<(Snapshot, Option<EndpointId>)> {
        let mut state = self.lock();
        let token = token_hash(&enroll.token);
        let redemption = state
            .invites
            .get(&token)
            .filter(|invite| invite.deadline > clock())
            .ok_or_else(|| error("invitation is invalid or expired"))?;
        enroll.verify(state.addr.key)?;
        let mut member = enroll.member;
        if state.revoked.contains(&member.key) {
            return Err(super::removed_error());
        }
        if let Some(key) = redemption.used_by {
            return if key == member.key && state.book.members.get(&key).is_some_and(|m| m.policy.live(clock())) {
                Ok((self.snapshot(&state, member.key)?, None))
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
            let mut next = state.clone();
            next.invites.get_mut(&token).unwrap().used_by = Some(member.key);
            self.persist(&mut state, next)?;
            return Ok((self.snapshot(&state, member.key)?, None));
        }
        if let Some(core) = &member.core {
            crate::addr::check_name(&core.name).map_err(|e| error(e.message))?;
            if core.id.len() != 32 || !core.id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(error("invalid core id"));
            }
        }
        let replaced = member.core.as_ref().and_then(|core| {
            state
                .book
                .members
                .values()
                .find(|m| m.core.as_ref().is_some_and(|existing| existing.id == core.id))
                .map(|m| m.key)
        });
        if state.book.members.values().any(|m| Some(m.key) != replaced && m.name == member.name) {
            return Err(error("a Home member already uses that name"));
        }
        if state.book.members.len() - usize::from(replaced.is_some()) >= 128 {
            return Err(error("Home has reached its member limit"));
        }
        if redemption.ttl.is_some() && member.core.is_none() {
            return Err(error("a sandbox invitation requires a core"));
        }
        let now = clock();
        member.policy = Policy {
            expires_at: redemption.ttl.map(|ttl| now.saturating_add(ttl)),
            outbound_off: redemption.ttl.is_some(),
            inbound: redemption.inbound.clone(),
        };
        let member_key = member.key;
        let mut next = state.clone();
        if let Some(old_key) = replaced {
            if let Some(exp) = next.book.members.get(&old_key).and_then(|m| m.policy.expires_at) {
                next.expired_revoked.insert(old_key, now.max(exp));
            }
            next.revoked.insert(old_key);
            next.book.members.remove(&old_key);
        }
        next.prune_expired_tombstones(now, EXPIRED_TOMBSTONE_GRACE);
        next.invites.get_mut(&token).unwrap().used_by = Some(member_key);
        next.book.members.insert(member_key, member);
        next.book.revision += 1;
        self.persist(&mut state, next)?;
        if let Some(old_key) = replaced {
            self.hints.lock().unwrap().remove(&old_key);
            self.hint_times.lock().unwrap_or_else(|p| p.into_inner()).remove(&old_key);
        }
        Ok((self.snapshot(&state, member_key)?, replaced))
    }

    fn remove(&self, member: &str) -> io::Result<EndpointId> {
        let mut state = self.lock();
        let key = state.book.key(member).ok_or_else(|| error("no such Home member"))?;
        self.revoke(&mut state, &[key])?;
        Ok(key)
    }

    fn removed(&self, probe: RemovalProbe) -> Option<Revocation> {
        let state = self.lock();
        if !state.revoked.contains(&probe.key) || !probe.proves_key(state.addr.key) {
            return None;
        }
        Some(state.removal_receipt(probe.key))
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

    async fn expire_members(&self, relay: &iroh_relay::server::http_server::RelayService) -> ! {
        let mut changes = self.updates.subscribe();
        loop {
            changes.borrow_and_update();
            let now = clock();
            let deadline = {
                let state = self.lock();
                state.book.members.values().filter_map(|member| member.policy.expires_at).min()
            };
            tokio::select! {
                _ = changes.changed() => {},
                _ = book::until_expiry(deadline, now) => match self.expire() {
                    Ok(keys) => keys.into_iter().for_each(|key| kick_removed(relay, key)),
                    Err(e) => {
                        eprintln!("Home: cannot remove expired memberships: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                },
            }
        }
    }

    fn revoke(&self, state: &mut State, keys: &[EndpointId]) -> io::Result<()> {
        let now = clock();
        let mut next = state.clone();
        for key in keys {
            if let Some(exp) = next.book.members.get(key).and_then(|member| member.policy.expires_at) {
                next.expired_revoked.insert(*key, now.max(exp));
            }
            next.revoked.insert(*key);
        }
        next.book.members.retain(|key, _| !keys.contains(key));
        next.prune_expired_tombstones(now, EXPIRED_TOMBSTONE_GRACE);
        next.book.revision += 1;
        self.persist(state, next)?;
        self.hints.lock().unwrap().retain(|key, _| !keys.contains(key));
        self.hint_times.lock().unwrap_or_else(|p| p.into_inner()).retain(|key, _| !keys.contains(key));
        Ok(())
    }

    fn access(&self, member: &str, selectors: &[String], outbound: Option<Outbound>) -> io::Result<Value> {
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
        if state.book.members[&key].policy != *policy {
            next.book.revision += 1;
            self.persist(&mut state, next)?;
        }
        let member = &state.book.members[&key];
        let mut out = json!({"member": member, "policy": member.policy});
        if let Some(names) = inbound_names(&state.book, &member.policy) {
            out["inbound_names"] = json!(names);
        }
        Ok(out)
    }

    fn persist(&self, state: &mut State, next: State) -> io::Result<()> {
        save(&self.path, &next)?;
        let updated = next.book.revision != state.book.revision;
        *state = next;
        if updated {
            self.updates.send_replace(());
        }
        Ok(())
    }

    async fn refresh_leaf(&self, leaf: &https::Leaf) -> io::Result<()> {
        let (primary, relay_off) = {
            let state = self.lock();
            (state.addr.server.clone(), state.addr.relay_off)
        };
        let known = net::known_servers(&primary, relay_off).await;
        let mut state = self.lock();
        let mut next = state.clone();
        let pruned = next.prune_expired_tombstones(clock(), EXPIRED_TOMBSTONE_GRACE);
        let renew = next.set_known(known) || next.renewal_due();
        if renew {
            https::issue_leaf(&mut next)?;
        }
        if renew || pruned {
            self.persist(&mut state, next)?;
            if renew {
                leaf.reload(&state)?;
            }
        }
        Ok(())
    }

    fn publish_hints(&self, id: EndpointId, addresses: Vec<SocketAddr>) {
        let previous = self.hints.lock().unwrap().insert(id, addresses.clone());
        if previous.as_ref() != Some(&addresses) {
            self.hint_times.lock().unwrap_or_else(|p| p.into_inner()).insert(id, std::time::Instant::now());
            self.updates.send_replace(());
        }
    }

    async fn announce_hints(
        &self,
        id: EndpointId,
        is_core: bool,
        rx: &mut (impl tokio::io::AsyncRead + Unpin),
        interval: Duration,
    ) -> io::Result<()> {
        let mut pending: Option<Vec<SocketAddr>> = None;
        let mut flush: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            tokio::select! {
                read = book::read::<Vec<SocketAddr>>(rx, book::MAX_JOIN) => {
                    let mut addresses = read?;
                    addresses.truncate(32);
                    addresses.sort_unstable();
                    addresses.dedup();
                    if !is_core || !self.lock().book.members.contains_key(&id) {
                        continue;
                    }
                    if self.hints.lock().unwrap().get(&id) == Some(&addresses) {
                        pending = None;
                        flush = None;
                        continue;
                    }
                    if let Some(wait) = self.hint_wait(id, interval) {
                        pending = Some(addresses);
                        if flush.is_none() {
                            flush = Some(Box::pin(tokio::time::sleep(wait)));
                        }
                    } else {
                        pending = None;
                        flush = None;
                        self.publish_hints(id, addresses);
                    }
                }
                _ = async { flush.as_mut().unwrap().await }, if flush.is_some() => {
                    flush = None;
                    if let Some(addresses) = pending.take()
                        && is_core
                        && self.lock().book.members.contains_key(&id)
                    {
                        self.publish_hints(id, addresses);
                    }
                }
            }
        }
    }

    async fn control(&self, conn: &iroh::endpoint::Connection) -> io::Result<()> {
        let id = conn.remote_id();
        let is_core = {
            let state = self.lock();
            if !state.revoked.contains(&id) && !state.book.members.contains_key(&id) {
                return Err(error("unknown member"));
            }
            state.book.members.get(&id).is_some_and(|member| member.core.is_some())
        };
        let (mut tx, mut rx) =
            tokio::time::timeout(Duration::from_secs(5), conn.accept_bi()).await.map_err(error)?.map_err(error)?;
        let _online = OnlineGuard::enter(&self.online, id);
        let announce = self.announce_hints(id, is_core, &mut rx, HINT_MIN_INTERVAL);
        let push = async {
            let mut updates = self.updates.subscribe();
            let mut last_sent: Option<(u64, Hints)> = None;
            loop {
                let (message, revision) = {
                    let state = self.lock();
                    if state.revoked.contains(&id) {
                        (Control::Revoked { revoked: state.removal_receipt(id) }, None)
                    } else {
                        (Control::Book(self.snapshot(&state, id)?), Some(state.book.revision))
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

fn kick_removed(relay: &iroh_relay::server::http_server::RelayService, key: EndpointId) {
    let relay = relay.clone();
    tokio::spawn(async move {
        // Give the already-authenticated control stream a chance to deliver
        // the signed receipt. New relay handshakes are denied immediately.
        tokio::time::sleep(Duration::from_millis(500)).await;
        relay.clients().disconnect(key, None);
    });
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

fn save(path: &Path, state: &State) -> io::Result<()> {
    write_secret(path, &serde_json::to_vec(state)?)
}

impl State {
    fn new(server: Server, qad: Option<u16>, relay_off: bool) -> io::Result<Self> {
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
        };
        https::issue_leaf(&mut state)?;
        Ok(state)
    }

    fn prune_expired_tombstones(&mut self, now: u64, grace: u64) -> bool {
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

    fn renewal_due(&self) -> bool {
        self.leaf_expires_at <= clock() + 7 * 86_400
    }

    fn removal_receipt(&self, key: EndpointId) -> Revocation {
        Revocation::new(&SecretKey::from_bytes(&self.key), key, self.book.revision)
    }

    fn set_known(&mut self, known: Vec<Server>) -> bool {
        self.addr.known = known;
        if self.book.home.as_ref() == Some(&self.addr) {
            return false;
        }
        self.book.home = Some(self.addr.clone());
        self.book.revision += 1;
        true
    }

    fn include_owner(&mut self, path: &Path, paths: &Paths, fresh: bool) -> io::Result<()> {
        let info = if let Some(id) = &self.designated {
            match crate::paths::read_state::<Option<crate::api::CoreInfo>>(&paths.state.join("core.json"))? {
                Some(info) if &info.id == id => info,
                _ => return save(path, self),
            }
        } else if fresh {
            super::member::core_info(paths)?
        } else {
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
                return save(path, self);
            };
            if !super::member::has_key(paths, &self.addr, existing_key)? {
                self.designated = None;
                return save(path, self);
            }
        }
        let addr = self.addr.clone();
        super::member::designate(paths, &addr, info, |member| {
            if let Some(existing) = existing {
                if existing != member.key {
                    return Err(error("the designated core's Home key is missing"));
                }
            } else {
                if self.book.key(&member.name).is_some() {
                    return Err(error("the designated core's name is already used"));
                }
                self.designated = member.core.as_ref().map(|info| info.id.clone());
                self.book.members.insert(member.key, member);
                self.book.revision += 1;
            }
            save(path, self)?;
            let book = SignedBook::new(&self.book, &SecretKey::from_bytes(&self.key))?;
            Ok(Snapshot { book, hints: Hints::default() })
        })
    }
}

fn describe_addr(addr: &HomeAddr) -> String {
    let mut extras = Vec::new();
    if addr.relay_off {
        extras.push("relay-off".to_string());
    }
    if let Some(qad) = addr.qad {
        extras.push(format!("qad-port {qad}"));
    }
    if extras.is_empty() { addr.server.to_string() } else { format!("{} ({})", addr.server, extras.join(", ")) }
}

pub fn run(cmd: HomeCmd) -> io::Result<Value> {
    let location = Location::new()?;
    let file = location.state.join("home.json");
    match cmd {
        HomeCmd::Serve => {
            let startup_failure =
                std::env::var_os(START_ERROR).map(PathBuf::from).unwrap_or_else(|| location.state.join("start-error"));
            let result = runtime().and_then(|runtime| runtime.block_on(serve(location)));
            if let Err(reason) = &result {
                let _ = write_secret(&startup_failure, reason.to_string().as_bytes());
            }
            result.map(|()| Value::Null)
        }
        HomeCmd::Init { ip, host, port, qad_port, relay_off, relay_on, readdress } => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            if qad_port == Some(0) {
                return Err(error("the UDP port must be nonzero"));
            }
            let any_flag =
                ip.is_some() || host.is_some() || port.is_some() || qad_port.is_some() || relay_off || relay_on;
            platform::private_dir(&location.state)?;
            platform::private_dir(location.socket.parent().expect("socket has a parent"))?;
            let _init = lock_file(location.state.join("init.lock"))?;
            let (mut state, server, qad_port, relay_off, fresh) = match std::fs::read(&file) {
                Ok(bytes) => {
                    let saved = serde_json::from_slice::<State>(&bytes)?;
                    if !any_flag {
                        let addr = saved.addr.clone();
                        (saved, addr.server, addr.qad, addr.relay_off, false)
                    } else if readdress {
                        let req_host = host
                            .or_else(|| ip.map(|ip| ip.to_string()))
                            .unwrap_or_else(|| saved.addr.server.host.clone());
                        let req_port = port.unwrap_or(saved.addr.server.port);
                        let req_server = Server::new(req_host, req_port)?;
                        let req_relay_off = if relay_off {
                            true
                        } else if relay_on || qad_port.is_some() {
                            false
                        } else {
                            saved.addr.relay_off
                        };
                        let req_qad = if req_relay_off { None } else { qad_port.or(saved.addr.qad) };
                        (saved, req_server, req_qad, req_relay_off, false)
                    } else {
                        let req_host = host
                            .or_else(|| ip.map(|ip| ip.to_string()))
                            .unwrap_or_else(|| saved.addr.server.host.clone());
                        let req_port = port.unwrap_or(443);
                        let req_server = Server::new(req_host, req_port)?;
                        let mut diffs = Vec::new();
                        if saved.addr.server != req_server {
                            diffs.push("address");
                        }
                        if saved.addr.qad != qad_port {
                            diffs.push("qad-port");
                        }
                        if saved.addr.relay_off != relay_off {
                            diffs.push("relay mode");
                        }
                        if !diffs.is_empty() {
                            return Err(error(format!(
                                "Home already uses {} ({} differs); run `hc home init` with no address flags to start it unchanged, or pass --readdress to change it",
                                describe_addr(&saved.addr),
                                diffs.join(" and ")
                            )));
                        }
                        (saved, req_server, qad_port, relay_off, false)
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let host =
                        host.or_else(|| ip.map(|ip| ip.to_string())).ok_or_else(|| error("give --host or --ip"))?;
                    let server = Server::new(host, port.unwrap_or(443))?;
                    let fresh = State::new(server.clone(), qad_port, relay_off)?;
                    (fresh, server, qad_port, relay_off, true)
                }
                Err(e) => return Err(e),
            };
            let rt = runtime()?;
            if platform::connect(&location.socket).is_ok() {
                if state.addr.server != server || state.addr.qad != qad_port || state.addr.relay_off != relay_off {
                    return Err(error("stop the Home before changing its address or relay mode"));
                }
            } else {
                let _running = lock_file(location.state.join("home.lock"))?;
                let mut candidate = state.addr.clone();
                candidate.server = server.clone();
                candidate.qad = qad_port;
                candidate.relay_off = relay_off;
                let binds = rt.block_on(net::binds(&candidate, server.port, server.port))?;
                https::check_binds(&binds, &candidate)?;
                let known = rt.block_on(net::known_servers(&server, relay_off));
                let readdressed = state.addr.server != server;
                state.addr.server = server.clone();
                state.addr.qad = qad_port;
                state.addr.relay_off = relay_off;
                let changed = state.set_known(known);
                if readdressed || changed || state.renewal_due() {
                    https::issue_leaf(&mut state)?;
                }
                state.include_owner(&file, &paths, fresh)?;
                drop(_running);
                let startup_failure = location.state.join("start-error");
                match std::fs::remove_file(&startup_failure) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
                let exe = std::env::current_exe()?;
                let log = location.state.join("home.log");
                if !platform::install_home_service(&exe, &location.session, &log)? {
                    let mut cmd = std::process::Command::new(exe);
                    cmd.args(["home", "serve"]).env(START_SOCKET, &location.socket).env(START_ERROR, &startup_failure);
                    crate::client::spawn_service(cmd, &log, false)?;
                }
                crate::client::wait_for_startup(&location.socket, "Home", || {
                    std::fs::read_to_string(&startup_failure).ok()
                })
                .map_err(error)?;
            }
            let (keeps_running_after_logout, logout_linger_user) = rt.block_on(platform::home_logout_linger());
            let mut out = json!({
                "listening": server,
                "qad_port": qad_port,
                "relay_off": relay_off,
                "designated_core": state.designated,
            });
            if let Some(keeps) = keeps_running_after_logout {
                out["keeps_running_after_logout"] = keeps.into();
            }
            if let Some(user) = logout_linger_user {
                out["logout_linger_user"] = user.into();
            }
            Ok(out)
        }
        HomeCmd::Ls => manage(&location, json!({"method": "ls"})),
        HomeCmd::Invite(args) => manage(&location, json!({"method": "invite", "args": args})),
        HomeCmd::Rm { member } => manage(&location, json!({"method": "rm", "member": member})),
        HomeCmd::Access { member, inbound, outbound } => {
            manage(&location, json!({"method": "access", "member": member, "inbound": inbound, "outbound": outbound}))
        }
        HomeCmd::Block(params) => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            let stream = crate::client::connect_or_start(&paths).map_err(|e| error(e.message))?;
            crate::client::call(&stream, "home.block", serde_json::to_value(params)?).map_err(|e| error(e.message))
        }
        HomeCmd::Status => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            let stream = crate::client::connect_or_start(&paths).map_err(|e| error(e.message))?;
            crate::client::call(&stream, "home.status", json!({})).map_err(|e| error(e.message))
        }
        HomeCmd::Leave => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            if let Some(stream) = crate::client::connect_existing(&paths) {
                crate::client::call(&stream, "home.leave", json!({})).map_err(|e| error(e.message))
            } else {
                let left = super::member::leave_offline(&paths)?;
                Ok(json!({"left": left}))
            }
        }
        HomeCmd::Stop => {
            let result = stop_process(&location);
            platform::disable_home_service(&location.session);
            result
        }
    }
}

fn stop_process(location: &Location) -> io::Result<Value> {
    if !location.state.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no Home runs here; start one with hc home init"));
    }
    let _init = lock_file(location.state.join("init.lock"))?;
    let result = manage(location, json!({"method": "stop"}))?;
    let running = open_lock(location.state.join("home.lock"))?;
    let start = std::time::Instant::now();
    while !platform::try_lock(&running) {
        if start.elapsed() >= Duration::from_secs(5) {
            return Err(error("Home did not stop within 5 seconds"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(result)
}

pub(super) fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()
}

fn lock_file(path: PathBuf) -> io::Result<std::fs::File> {
    let lock = open_lock(path)?;
    if !platform::try_lock(&lock) {
        return Err(error("another Home operation is running"));
    }
    Ok(lock)
}

fn open_lock(path: PathBuf) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path)
}

fn manage(location: &Location, request: Value) -> io::Result<Value> {
    let mut stream = platform::connect(&location.socket).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            io::Error::new(e.kind(), "no Home runs here; start one with hc home init")
        }
        _ => error(format!("cannot connect to Home: {e}")),
    })?;
    let bytes = serde_json::to_vec(&request)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > book::MAX_BOOK {
        return Err(error("Home response too large"));
    }
    let mut response = vec![0; len];
    stream.read_exact(&mut response)?;
    let response: Value = serde_json::from_slice(&response)?;
    match response["error"].as_str() {
        Some(reason) => Err(error(reason)),
        None => Ok(response["result"].clone()),
    }
}

async fn serve(location: Location) -> io::Result<()> {
    let interactive_init = std::env::var_os(START_ERROR).is_some();
    platform::private_dir(&location.state)?;
    platform::private_dir(location.socket.parent().expect("socket has a parent"))?;
    let _running = lock_file(location.state.join("home.lock"))?;
    if platform::connect(&location.socket).is_ok() {
        return Err(error("another Home is already listening on this socket"));
    }
    let path = location.state.join("home.json");
    let state: State = serde_json::from_slice(&std::fs::read(&path)?)?;
    let addr = state.addr.clone();
    let key = SecretKey::from_bytes(&state.key);
    let (tls, leaf) = https::server_tls(&state)?;
    let shared = Arc::new(Shared::new(path, state));
    let term = platform::termination();
    tokio::pin!(term);
    let stop = Arc::new(tokio::sync::Notify::new());
    let waiting: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut tasks = tokio::task::JoinSet::new();
    // Interactive `home init` treats the socket opening as "ready"; boot/service starts bind
    // the control socket up front so `hc home ls` and `hc home stop` work while retrying binds.
    let mut local = if !interactive_init {
        Some(AsyncListener::serve(AsyncListener::bind(&location.socket)?)?)
    } else {
        None
    };
    let local_relay = addr.relay_loopback();
    let (http, relay, _qad, endpoint) = {
        let mut backoff = Duration::from_secs(1);
        loop {
            let attempt = async {
                let binds = net::binds(&addr, addr.server.port, addr.server.port).await?;
                let (http, relay, qad) = https::listen(shared.clone(), &tls, &binds, &addr).await?;
                let endpoint = if addr.relay_off {
                    net::endpoint(key.clone(), &[HOME_ALPN], Some(&addr), &binds).await?
                } else {
                    net::endpoint(key.clone(), &[HOME_ALPN], Some(&local_relay), &[]).await?
                };
                Ok::<_, io::Error>((http, relay, qad, endpoint))
            }
            .await;
            match attempt {
                Ok(bound) => {
                    *waiting.lock().unwrap_or_else(|p| p.into_inner()) = None;
                    break bound;
                }
                Err(err) if !interactive_init && net::is_transient_bind_error(&err) => {
                    let message = format!("waiting for {}: {err}", addr.server);
                    *waiting.lock().unwrap_or_else(|p| p.into_inner()) = Some(message);
                    eprintln!("Home: startup bind failed (retrying in {}s): {err}", backoff.as_secs());
                    let sleep = tokio::time::sleep(backoff);
                    tokio::pin!(sleep);
                    let net_change = net::wait_network_change();
                    tokio::pin!(net_change);
                    loop {
                        tokio::select! {
                            socket = local.as_mut().expect("control socket bound").accept() => match socket {
                                Ok((rx, tx)) => {
                                    tasks.spawn(local_request(
                                        shared.clone(),
                                        None,
                                        waiting.clone(),
                                        stop.clone(),
                                        rx,
                                        tx,
                                    ));
                                }
                                Err(e) => {
                                    eprintln!("Home: local accept error: {e}");
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            },
                            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                            _ = stop.notified() => {
                                platform::remove_endpoint(&location.socket);
                                return Ok(());
                            }
                            _ = &mut term => {
                                platform::remove_endpoint(&location.socket);
                                return Ok(());
                            }
                            _ = &mut sleep => {
                                backoff = (backoff * 2).min(Duration::from_secs(30));
                                break;
                            }
                            _ = &mut net_change => {
                                tokio::time::sleep(Duration::from_millis(250)).await;
                                backoff = Duration::from_secs(1);
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    if local.is_some() {
                        platform::remove_endpoint(&location.socket);
                    }
                    return Err(err);
                }
            }
        }
    };
    let mut local = match local {
        Some(local) => local,
        None => AsyncListener::serve(AsyncListener::bind(&location.socket)?)?,
    };
    let _ = std::fs::remove_file(location.state.join("start-error"));
    let mut https_tasks = tokio::task::JoinSet::new();
    let conn_limit = Arc::new(https::ConnLimit::default());
    let mut accept_delay: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    let expiry = shared.expire_members(&relay);
    tokio::pin!(expiry);
    let mut certificates = tokio::time::interval(Duration::from_secs(60));
    let result = loop {
        tokio::select! {
            socket = local.accept() => {
                match socket {
                    Ok((rx, tx)) => {
                        tasks.spawn(local_request(
                            shared.clone(),
                            Some(relay.clone()),
                            waiting.clone(),
                            stop.clone(),
                            rx,
                            tx,
                        ));
                    }
                    Err(e) => {
                        eprintln!("Home: local accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            connection = endpoint.accept() => {
                let Some(connection) = connection else { break Err(error("Home endpoint closed")); };
                let shared = shared.clone();
                tasks.spawn(async move {
                    if let Ok(conn) = connection.await {
                        let removed = shared.control(&conn).await.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
                        if removed {
                            conn.close(2u32.into(), b"Home membership removed");
                        } else {
                            conn.close(0u32.into(), b"Home control closed");
                        }
                    }
                });
            }
            _ = async { accept_delay.as_mut().unwrap().await }, if accept_delay.is_some() => {
                accept_delay = None;
            }
            result = https::accept(&http), if accept_delay.is_none() && https_tasks.len() < 256 => match result {
                Ok((stream, peer_ip)) => {
                    if let Some(guard) = conn_limit.try_acquire(peer_ip) {
                        https_tasks.spawn(https::connection(
                            stream,
                            peer_ip,
                            guard,
                            shared.clone(),
                            relay.clone(),
                            https::acceptor(&tls),
                        ));
                    }
                }
                Err(e) => {
                    eprintln!("Home: HTTPS accept error: {e}");
                    accept_delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(50))));
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            Some(_) = https_tasks.join_next(), if !https_tasks.is_empty() => {},
            _ = &mut expiry => unreachable!(),
            _ = certificates.tick() => {
                if let Err(e) = shared.refresh_leaf(&leaf).await { eprintln!("Home: cannot renew its certificate: {e}"); }
            },
            _ = stop.notified() => break Ok(()),
            _ = &mut term => break Ok(()),
        }
    };
    platform::remove_endpoint(&location.socket);
    result
}

async fn local_request(
    shared: Arc<Shared>,
    relay: Option<iroh_relay::server::http_server::RelayService>,
    waiting: Arc<Mutex<Option<String>>>,
    stop: Arc<tokio::sync::Notify>,
    mut rx: platform::AsyncRead,
    mut tx: platform::AsyncWrite,
) {
    let Ok(Ok(request)) =
        tokio::time::timeout(Duration::from_secs(5), book::read::<Value>(&mut rx, book::MAX_JOIN)).await
    else {
        return;
    };
    let wait_msg = waiting.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let result = match request["method"].as_str() {
        Some("invite") => {
            serde_json::from_value(request["args"].clone()).map_err(error).and_then(|args| shared.invite(args))
        }
        Some("status") => {
            let mut out = json!({"version": env!("CARGO_PKG_VERSION"), "listening": shared.lock().addr.server});
            if let Some(reason) = wait_msg {
                out["waiting"] = reason.into();
            }
            Ok(out)
        }
        Some("ls") => {
            let state = shared.lock();
            let online = shared.online.lock().unwrap_or_else(|p| p.into_inner());
            let members: Vec<Value> = state
                .book
                .members
                .values()
                .map(|member| {
                    let mut entry = serde_json::to_value(member).unwrap_or_default();
                    entry["online"] = online.get(&member.key).is_some_and(|&n| n > 0).into();
                    if let Some(names) = inbound_names(&state.book, &member.policy) {
                        entry["inbound_names"] = json!(names);
                    }
                    entry
                })
                .collect();
            let mut out = json!({"members": members});
            if let Some(reason) = wait_msg {
                out["waiting"] = reason.into();
            }
            Ok(out)
        }
        Some("rm") => shared.remove(request["member"].as_str().unwrap_or_default()).map(|key| {
            if let Some(relay) = &relay {
                kick_removed(relay, key);
            }
            json!({"removed": key})
        }),
        Some("stop") => Ok(json!({"stopped": true})),
        Some("access") => {
            let selectors: Vec<String> = serde_json::from_value(request["inbound"].clone()).unwrap_or_default();
            let outbound: Option<Outbound> = serde_json::from_value(request["outbound"].clone()).unwrap_or_default();
            shared.access(request["member"].as_str().unwrap_or_default(), &selectors, outbound)
        }
        _ => Err(error("unknown Home command")),
    };
    let response = match result {
        Ok(value) => json!({"result": value}),
        Err(e) => json!({"error": e.to_string()}),
    };
    let _ = book::write(&mut tx, &response).await;
    if request["method"] == "stop" {
        stop.notify_one();
    }
}

pub(crate) fn running_version() -> Option<String> {
    let location = Location::new().ok()?;
    if platform::connect(&location.socket).is_err() {
        return None;
    }
    match manage(&location, json!({"method": "status"})) {
        Ok(value) => Some(value["version"].as_str().unwrap_or_default().to_string()),
        Err(_) => Some(String::new()),
    }
}

pub(crate) fn restart_with(exe: &Path) -> io::Result<()> {
    let location = Location::new()?;
    // Keep any installed auto-start unit/LaunchAgent/Run entry enabled while swapping binaries.
    let _ = stop_process(&location)?;
    let out = std::process::Command::new(exe).args(["home", "init"]).stdin(std::process::Stdio::null()).output()?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(error(if stderr.is_empty() { format!("hc home init exited with {}", out.status) } else { stderr }))
    }
}

pub fn join(paths: &Paths, args: Join) -> io::Result<Value> {
    let mut input = String::new();
    io::stdin().take((book::MAX_JOIN + 1) as u64).read_to_string(&mut input)?;
    if input.len() > book::MAX_JOIN {
        return Err(error("Home invitation is too large"));
    }
    super::member::join(paths, args, Invite::decode(&input)?)
}

pub(super) async fn enroll(addr: &HomeAddr, request: Enroll) -> io::Result<Snapshot> {
    tokio::time::timeout(Duration::from_secs(10), https::enroll(addr, request)).await.map_err(error)?
}

pub(super) async fn removed(addr: &HomeAddr, key: &SecretKey) -> io::Result<Option<Revocation>> {
    let probe = RemovalProbe::new(addr.key, key);
    let budget = Duration::from_secs((addr.servers().count().clamp(1, 5) as u64) * 2 + 1);
    tokio::time::timeout(budget, https::removed(addr, probe)).await.map_err(error)?
}
