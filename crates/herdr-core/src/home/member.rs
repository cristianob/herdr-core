use super::book::{self, Book, Enroll, Hints, HomeAddr, Invite, Member, Snapshot, clock};
use super::net::{self, CORE_ALPN, HOME_ALPN, SHARED_CORE_ALPN, error};
use super::removed_error;
use super::service::{self, Join};
use crate::machines::{Dialed, Machine};
use crate::paths::{Paths, read_state, write_atomic, write_secret, write_secret_nosync};
use crate::rpc::RpcError;
use crate::runtime::Core;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

mod links;
#[cfg(test)]
mod tests;
pub(crate) use links::Peer;

const TARGET: &str = "home:";

pub(crate) fn is_target(target: &str) -> bool {
    target.strip_prefix(TARGET).is_some_and(|key| key.parse::<EndpointId>().is_ok())
}

pub(crate) fn colliding_ssh_machine(core: &Core, id: &str) -> Option<String> {
    core.lock().machines.iter().find(|m| !m.is_home() && m.id == id).map(|m| m.name.clone())
}

pub(crate) fn identity_available(core: &Core, identity: &crate::api::CoreInfo) -> bool {
    let st = core.lock();
    identity.id != core.info.id
        && !st.machines.iter().any(|m| !m.is_home() && m.id == identity.id)
        && st
            .peers
            .get(&identity.id)
            .is_none_or(|p| p.home || (!st.peer_lines.contains_key(&identity.id) && p.outbox.is_empty()))
}

#[derive(Clone, Serialize, Deserialize)]
struct Local {
    home: HomeAddr,
    key: [u8; 32],
    request_id: [u8; 32],
    snapshot: Option<Snapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revoked: Option<book::Revocation>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    seen_removed: BTreeSet<EndpointId>,
    #[serde(skip)]
    dirty: bool,
}

fn record_removed_keys(seen: &mut BTreeSet<EndpointId>, previous: &Book, next: &Book, self_key: EndpointId) {
    for &key in previous.members.keys() {
        if key != self_key && !next.members.contains_key(&key) {
            seen.insert(key);
        }
    }
}

pub(super) fn cached_revision(paths: &Paths, addr: &HomeAddr) -> io::Result<Option<u64>> {
    let file = paths.state.join("home-member.json");
    let Some(local) = read_state::<Option<Local>>(&file)? else { return Ok(None) };
    if !local.home.identity_matches(addr) {
        return Ok(None);
    }
    let Some(snapshot) = &local.snapshot else { return Ok(None) };
    Ok(Some(snapshot.book.verify(addr.key)?.revision))
}

pub(super) fn home_host_core_id(paths: &Paths) -> io::Result<Option<String>> {
    let file = paths.state.join("home-member.json");
    let Some(local) = read_state::<Option<Local>>(&file)? else { return Ok(None) };
    if local.revoked.is_some() {
        return Ok(None);
    }
    let Some(snapshot) = &local.snapshot else { return Ok(None) };
    let book = snapshot.book.verify(local.home.key)?;
    let Some(host_key) = book.host else { return Ok(None) };
    Ok(book.members.get(&host_key).and_then(|m| m.core.as_ref()).map(|c| c.id.clone()))
}

#[derive(Default, Deserialize, Serialize)]
struct Ports {
    v4: u16,
    v6: u16,
}

#[derive(Default)]
pub(crate) struct Enrollment(Mutex<Option<tokio::sync::watch::Sender<()>>>);

fn notify_core(paths: &Paths) -> io::Result<()> {
    if let Ok(stream) = crate::platform::connect(&paths.socket) {
        crate::client::call(&stream, "home.reload", json!({})).map_err(|e| error(e.message))?;
    }
    Ok(())
}

fn save_local(path: &Path, data: &Local) -> io::Result<()> {
    write_secret(path, &serde_json::to_vec(data)?)
}

fn load_hints(paths: &Paths) -> Hints {
    let path = paths.state.join("home-hints.json");
    match read_state::<Hints>(&path) {
        Ok(hints) => hints,
        Err(err) => {
            eprintln!("core: ignoring unreadable {}: {err}", path.display());
            Hints::default()
        }
    }
}

fn save_hints(paths: &Paths, hints: &Hints) {
    if let Ok(bytes) = serde_json::to_vec(hints)
        && let Err(err) = write_secret_nosync(&paths.state.join("home-hints.json"), &bytes)
    {
        eprintln!("core: cannot cache Home hints: {err}");
    }
}

async fn try_persist_local(paths: &Paths, local: &mut Local) -> bool {
    match save_current(paths, local).await {
        Ok(()) => {
            local.dirty = false;
            true
        }
        Err(err) => {
            eprintln!("core: cannot save Home member list (will retry): {err}");
            false
        }
    }
}

async fn save_current(paths: &Paths, data: &Local) -> io::Result<()> {
    let _lock = loop {
        if let Some(lock) = join_lock(paths)? {
            break lock;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let path = paths.state.join("home-member.json");
    let current: Option<Local> = read_state(&path)?;
    let Some(current) = current.filter(|current| current.key == data.key && current.request_id == data.request_id)
    else {
        return Err(error("Home enrollment changed on this core"));
    };
    if let (Some(next), Some(previous)) = (&data.snapshot, &current.snapshot) {
        next.book.verify_update(data.home.key, &previous.book)?;
    }
    save_local(&path, data)
}

fn join_lock(paths: &Paths) -> io::Result<Option<std::fs::File>> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(paths.state.join("home-join.lock"))?;
    Ok(crate::platform::try_lock(&lock).then_some(lock))
}

pub(super) fn core_info(paths: &Paths) -> io::Result<crate::api::CoreInfo> {
    let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
    let hello = crate::client::call(&stream, "hello", json!({})).map_err(|e| error(e.message))?;
    if !hello["features"].as_array().is_some_and(|features| features.iter().any(|feature| feature == super::FEATURE)) {
        return Err(error("Home is disabled on this core. Restart the core after enabling Home in its config."));
    }
    Ok(serde_json::from_value(hello["core"].clone())?)
}

fn is_live_local(local: &Local) -> bool {
    if local.revoked.is_some() {
        return false;
    }
    let Some(snapshot) = &local.snapshot else {
        return false;
    };
    let Ok(book) = snapshot.book.verify(local.home.key) else {
        return false;
    };
    let key = SecretKey::from_bytes(&local.key).public();
    book.members.get(&key).is_some_and(|member| member.policy.live(clock()))
}

pub(super) fn has_key(paths: &Paths, addr: &HomeAddr, key: EndpointId) -> io::Result<bool> {
    let file = paths.state.join("home-member.json");
    Ok(matches!(
        read_state::<Option<Local>>(&file)?,
        Some(local)
            if local.home.identity_matches(addr)
                && local.revoked.is_none()
                && SecretKey::from_bytes(&local.key).public() == key
    ))
}

pub(super) fn designate(
    paths: &Paths,
    addr: &HomeAddr,
    info: crate::api::CoreInfo,
    record: impl FnOnce(Member) -> io::Result<Snapshot>,
) -> io::Result<()> {
    paths.create_dirs()?;
    let _lock = join_lock(paths)?.ok_or_else(|| error("another join is running"))?;
    let file = paths.state.join("home-member.json");
    let mut local = match read_state::<Option<Local>>(&file)? {
        Some(local) if local.home.identity_matches(addr) && local.revoked.is_none() => local,
        Some(local) if is_live_local(&local) => {
            return Err(error("this session already joined another Home; run `hc home leave` first"));
        }
        _ => Local {
            key: SecretKey::generate().to_bytes(),
            request_id: book::hash(addr.key.as_bytes()),
            home: addr.clone(),
            snapshot: None,
            revoked: None,
            seen_removed: BTreeSet::new(),
            dirty: false,
        },
    };
    let key = SecretKey::from_bytes(&local.key).public();
    let member = Member { key, name: info.name.clone(), core: Some(info), policy: Default::default() };
    let mut snapshot = record(member)?;
    let cached_hints = load_hints(paths);
    if let Some(previous) = local.snapshot {
        let prev_book = previous.book.verify(addr.key)?;
        let book = snapshot.book.verify_update(addr.key, &previous.book)?;
        record_removed_keys(&mut local.seen_removed, &prev_book, &book, key);
        let active_addr = book.home.as_ref().unwrap_or(addr);
        merge_hints(&mut snapshot.hints, &cached_hints, &book, active_addr, key);
    }
    save_hints(paths, &snapshot.hints);
    snapshot.hints.clear();
    local.home = addr.clone();
    local.snapshot = Some(snapshot);
    save_local(&file, &local)?;
    drop(_lock);
    notify_core(paths)
}

pub(super) fn join(paths: &Paths, args: Join, invite: Invite) -> io::Result<Value> {
    paths.create_dirs()?;
    let _lock = join_lock(paths)?.ok_or_else(|| error("another join is running"))?;
    let file = paths.state.join("home-member.json");
    let previous: Option<Local> = read_state(&file)?;
    let request_id = book::hash(invite.token.as_bytes());
    let mut enrolled = None;
    let mut local = match previous {
        Some(local) if local.request_id == request_id && local.home.identity_matches(&invite.home) => local,
        Some(local) if local.snapshot.is_some() && local.revoked.is_none() => {
            let book = local.snapshot.as_ref().unwrap().book.verify(local.home.key)?;
            let old_key = SecretKey::from_bytes(&local.key);
            if let Some(member) = book.members.get(&old_key.public()).filter(|m| m.policy.live(clock())) {
                if local.home.identity_matches(&invite.home) {
                    let removed_on_home = service::runtime()?
                        .block_on(service::removed(&invite.home, &old_key))
                        .ok()
                        .flatten()
                        .is_some_and(|receipt| receipt.verify(local.home.key, old_key.public(), book.revision).is_ok());
                    if removed_on_home {
                        Local {
                            home: invite.home.clone(),
                            key: SecretKey::generate().to_bytes(),
                            request_id,
                            snapshot: None,
                            revoked: None,
                            seen_removed: BTreeSet::new(),
                            dirty: false,
                        }
                    } else if local.home.server == invite.home.server {
                        return Err(error(
                            "this session already joined this Home; run `hc home leave` first to replace it",
                        ));
                    } else {
                        enrolled = Some(member.clone());
                        local
                    }
                } else {
                    return Err(error("this session already joined another Home; run `hc home leave` first"));
                }
            } else {
                Local {
                    home: invite.home.clone(),
                    key: SecretKey::generate().to_bytes(),
                    request_id,
                    snapshot: None,
                    revoked: None,
                    seen_removed: BTreeSet::new(),
                    dirty: false,
                }
            }
        }
        _ => Local {
            home: invite.home.clone(),
            key: SecretKey::generate().to_bytes(),
            request_id,
            snapshot: None,
            revoked: None,
            seen_removed: BTreeSet::new(),
            dirty: false,
        },
    };
    let key = SecretKey::from_bytes(&local.key);
    let core = if args.client { None } else { Some(core_info(paths)?) };
    let name = args.name.or_else(|| core.as_ref().map(|info| info.name.clone())).unwrap_or_else(|| "client".into());
    crate::addr::check_name(&name).map_err(|e| error(e.message))?;
    if let Some(snapshot) = &local.snapshot
        && enrolled.is_none()
    {
        if local.revoked.is_some() {
            return Err(removed_error());
        }
        let book = snapshot.book.verify(local.home.key)?;
        let member =
            book.members.get(&key.public()).filter(|member| member.policy.live(clock())).ok_or_else(removed_error)?;
        return Ok(json!({"joined": member.name, "key": member.key}));
    }
    let addr = invite.home.clone();
    if local.snapshot.is_none() {
        save_local(&file, &local)?;
    }
    if enrolled
        .as_ref()
        .is_some_and(|member| member.core.as_ref().map(|info| &info.id) != core.as_ref().map(|info| &info.id))
    {
        return Err(error("Home enrollment does not belong to this session"));
    }
    let member = enrolled.unwrap_or(Member { key: key.public(), name, core, policy: Default::default() });
    let request = Enroll::new(invite, member, &key)?;
    let mut snapshot = service::runtime()?.block_on(service::enroll(&addr, request))?;
    let cached_hints = load_hints(paths);
    let book = if let Some(previous) = &local.snapshot {
        let prev_book = previous.book.verify(addr.key)?;
        let book = snapshot.book.verify_update(addr.key, &previous.book)?;
        record_removed_keys(&mut local.seen_removed, &prev_book, &book, key.public());
        let active_addr = book.home.as_ref().unwrap_or(&addr);
        merge_hints(&mut snapshot.hints, &cached_hints, &book, active_addr, key.public());
        book
    } else {
        let book = snapshot.book.verify(addr.key)?;
        let active_addr = book.home.as_ref().unwrap_or(&addr);
        merge_hints(&mut snapshot.hints, &Hints::default(), &book, active_addr, key.public());
        book
    };
    let member = book.members.get(&key.public()).ok_or_else(|| error("Home did not enroll this key"))?;
    save_hints(paths, &snapshot.hints);
    snapshot.hints.clear();
    local.home = book.home.filter(|home| home.identity_matches(&addr)).unwrap_or(addr);
    local.request_id = request_id;
    local.snapshot = Some(snapshot);
    save_local(&file, &local)?;
    drop(_lock);
    if !args.client {
        notify_core(paths)?;
    }
    Ok(json!({"joined": member.name, "key": member.key}))
}

fn merge_hints(hints: &mut Hints, previous: &Hints, book: &Book, home: &HomeAddr, me: EndpointId) {
    let now = clock();
    let can_dial = |key: &EndpointId| book.allows(me, *key, now);
    hints.retain(|key, addrs| {
        if !can_dial(key) {
            return false;
        }
        addrs.retain(|addr| home.valid_hint(*addr));
        !addrs.is_empty()
    });
    for (key, addresses) in previous {
        if can_dial(key) {
            let valid: Vec<SocketAddr> = addresses.iter().copied().filter(|addr| home.valid_hint(*addr)).collect();
            if !valid.is_empty() {
                hints.entry(*key).or_insert(valid);
            }
        }
    }
}

pub(crate) struct Home {
    addr: HomeAddr,
    endpoint: Endpoint,
    view: Mutex<View>,
    link_changed: tokio::sync::Notify,
    control_connected: AtomicBool,
    instance: [u8; 32],
}

struct ControlGuard<'a>(&'a AtomicBool);

impl Drop for ControlGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct View {
    book: Book,
    hints: Hints,
    blocked: BTreeSet<EndpointId>,
    seen_removed: BTreeSet<EndpointId>,
    lines: Vec<links::Line>,
    shared: BTreeMap<EndpointId, links::Shared>,
    next_shared_id: u64,
}

impl View {
    fn trusts(&self, me: EndpointId, peer: EndpointId, outgoing: bool) -> bool {
        allowed(&self.book, &self.blocked, &self.seen_removed, me, peer, outgoing)
    }
}

fn allowed(
    book: &Book,
    blocked: &BTreeSet<EndpointId>,
    seen_removed: &BTreeSet<EndpointId>,
    me: EndpointId,
    peer: EndpointId,
    outgoing: bool,
) -> bool {
    if blocked.contains(&peer) || seen_removed.contains(&peer) {
        return false;
    }
    let (from, to) = if outgoing { (me, peer) } else { (peer, me) };
    book.allows(from, to, clock())
}

impl Home {
    pub(crate) fn id(&self) -> EndpointId {
        self.addr.key
    }

    pub(crate) fn has_core(&self, id: &str) -> bool {
        let view = self.view.lock().unwrap();
        let own = self.endpoint.id();
        view.book.members.values().any(|member| {
            member.core.as_ref().is_some_and(|core| core.id == id)
                && (view.trusts(own, member.key, true) || view.trusts(own, member.key, false))
        })
    }

    pub(crate) fn block(
        &self,
        core: &Arc<Core>,
        member: &str,
        off: bool,
    ) -> Result<crate::api::HomeBlockResult, RpcError> {
        let mut view = self.view.lock().unwrap();
        let key = view
            .book
            .key(member)
            .or_else(|| member.parse().ok())
            .ok_or_else(|| RpcError::invalid_params("unknown Home member"))?;
        if key == self.endpoint.id() {
            return Err(RpcError::invalid_params("this is your own Home key"));
        }
        let mut blocked = view.blocked.clone();
        if off {
            blocked.remove(&key);
        } else {
            blocked.insert(key);
        }
        let bytes = serde_json::to_vec(&blocked).expect("Home keys serialize");
        write_atomic(&core.paths.state.join("home-blocked.json"), &bytes)
            .map_err(|err| RpcError::internal(err.to_string()))?;
        view.blocked = blocked;
        self.reconcile(core, view);
        Ok(crate::api::HomeBlockResult { key: key.to_string(), blocked: !off })
    }

    fn trusts(&self, key: EndpointId, outgoing: bool) -> bool {
        self.view.lock().unwrap().trusts(self.endpoint.id(), key, outgoing)
    }

    pub fn sync_machines(&self, core: &Arc<Core>) {
        self.reconcile(core, self.view.lock().unwrap());
    }

    pub fn shadowed_name(&self, core_id: &str) -> Option<String> {
        let view = self.view.lock().unwrap();
        let me = self.endpoint.id();
        view.book
            .members
            .values()
            .find(|m| {
                m.core.as_ref().is_some_and(|c| c.id == core_id)
                    && (view.trusts(me, m.key, true) || view.trusts(me, m.key, false))
            })
            .map(|m| m.name.clone())
    }

    fn apply(&self, core: &Arc<Core>, book: Book, hints: Hints, seen_removed: &BTreeSet<EndpointId>) {
        let mut view = self.view.lock().unwrap();
        view.book = book;
        view.hints = hints;
        view.seen_removed.extend(seen_removed.iter().copied());
        self.reconcile(core, view);
    }

    fn reconcile(&self, core: &Arc<Core>, mut view: std::sync::MutexGuard<'_, View>) {
        let me = self.endpoint.id();
        view.cut_lines(me);
        let book = &view.book;
        let mut st = core.lock();
        let ssh_ids: BTreeSet<String> = st.machines.iter().filter(|m| !m.is_home()).map(|m| m.id.clone()).collect();
        let mut removed = Vec::new();
        st.machines.retain(|m| {
            let keep = !m.is_home()
                || (!ssh_ids.contains(&m.id)
                    && m.target[TARGET.len()..]
                        .parse::<EndpointId>()
                        .ok()
                        .is_some_and(|key| view.trusts(me, key, true)));
            if !keep {
                removed.push(m.id.clone());
            }
            keep
        });
        for id in removed {
            crate::remote::forget(core, &mut st, &id);
        }
        let mut added = Vec::new();
        {
            for member in book.members.values().filter(|member| view.trusts(me, member.key, true)) {
                let Some(info) = &member.core else { continue };
                if info.id == core.info.id {
                    continue;
                }
                if let Some(existing) = st.machines.iter_mut().find(|m| m.id == info.id) {
                    if existing.is_home() {
                        existing.host.clone_from(&info.name);
                    }
                    continue;
                }
                let name = if member.name == core.info.name || st.machines.iter().any(|m| m.name == member.name) {
                    info.id.clone()
                } else {
                    member.name.clone()
                };
                st.machines.push(Machine {
                    name,
                    target: format!("{TARGET}{}", member.key),
                    via: false,
                    temporary: member.policy.expires_at.is_some(),
                    session: None,
                    id: info.id.clone(),
                    host: info.name.clone(),
                    version: String::new(),
                    keeps_running_after_logout: None,
                    logout_linger_user: None,
                });
                added.push(info.id.clone());
            }
        }
        let inbound: BTreeSet<&str> = book
            .members
            .values()
            .filter(|m| view.trusts(me, m.key, false))
            .filter_map(|m| m.core.as_ref().map(|info| info.id.as_str()))
            .collect();
        crate::remote::forget_home_peers(core, &mut st, &inbound);
        drop(st);
        drop(view);
        for id in added {
            crate::remote::keep_up(core, id);
        }
        core.changed.notify_waiters();
        self.link_changed.notify_waiters();
    }

    async fn accept(self: Arc<Self>, core: Arc<Core>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let (home, core) = (self.clone(), core.clone());
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                if conn.alpn() == SHARED_CORE_ALPN {
                    if home.share(&core, &conn, false).await.unwrap_or(false) {
                        home.serve_shared(core, conn).await;
                    }
                } else {
                    home.serve_legacy(core, conn).await;
                }
            });
        }
    }

    async fn control(&self, core: &Arc<Core>, local: &mut Local, backoff: &mut Duration) -> io::Result<()> {
        let addr = net::control_addr(&local.home).await?;
        let conn = tokio::time::timeout(Duration::from_secs(15), self.endpoint.connect(addr, HOME_ALPN))
            .await
            .map_err(error)?
            .map_err(error)?;
        let (mut tx, mut rx) = conn.open_bi().await.map_err(error)?;
        let announce = async {
            let mut addresses = self.endpoint.watch_addr();
            let mut first = true;
            loop {
                let address = if first {
                    first = false;
                    addresses.get()
                } else {
                    addresses.updated().await.map_err(error)?
                };
                let mut hints: Vec<SocketAddr> = address.ip_addrs().copied().take(32).collect();
                for address in self.endpoint.bound_sockets() {
                    if address.ip().is_loopback() && !hints.contains(&address) {
                        hints.push(address);
                    }
                }
                book::write(&mut tx, &hints).await?;
            }
        };
        let _connected_guard = ControlGuard(&self.control_connected);
        let follow = async {
            let mut first = true;
            let mut persist_retry = tokio::time::interval(Duration::from_secs(2));
            persist_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let message = tokio::select! {
                    msg = book::read(&mut rx, book::MAX_BOOK) => msg?,
                    _ = persist_retry.tick(), if local.dirty => {
                        try_persist_local(&core.paths, local).await;
                        continue;
                    }
                };
                match message {
                    book::Control::Book(snapshot) => {
                        if self.receive(core, local, snapshot).await? {
                            return Err(removed_error());
                        }
                    }
                    book::Control::Revoked { revoked } => {
                        self.record_removal(core, local, revoked).await?;
                        return Err(removed_error());
                    }
                }
                *backoff = Duration::from_secs(1);
                self.control_connected.store(true, Ordering::Relaxed);
                if !local.home.same_transport(&self.addr) {
                    return Ok(());
                }
                if first {
                    eprintln!("core: Home control connected");
                    first = false;
                }
            }
        };
        let result = tokio::select! { biased; result = follow => result, result = announce => result };
        conn.close(0u32.into(), b"Home control closed");
        result
    }

    async fn receive(&self, core: &Arc<Core>, local: &mut Local, mut snapshot: Snapshot) -> io::Result<bool> {
        let (book, book_changed, hints_changed) = {
            let current = self.view.lock().unwrap();
            let previous = &local.snapshot.as_ref().expect("control has its enrollment book").book;
            let book = snapshot.book.verify_update(self.addr.key, previous)?;
            let active_addr = book.home.as_ref().unwrap_or(&local.home);
            merge_hints(&mut snapshot.hints, &current.hints, &book, active_addr, self.endpoint.id());
            let book_changed = book.revision != current.book.revision;
            let hints_changed = snapshot.hints != current.hints;
            if book_changed {
                record_removed_keys(&mut local.seen_removed, &current.book, &book, self.endpoint.id());
            }
            (book, book_changed, hints_changed)
        };
        let removed = !book.members.contains_key(&self.endpoint.id());
        if book_changed || hints_changed {
            if let Some(addr) = &book.home {
                if !local.home.identity_matches(addr) {
                    return Err(error("the signed Home address has a different identity"));
                }
                if self.addr.same_transport(addr) && addr.known != local.home.known {
                    net::add_relay_aliases(&self.endpoint, &local.home, addr).await?;
                }
                local.home = addr.clone();
            }
            // Apply withdrawals in memory first so lines close immediately even if disk writes fail.
            self.apply(core, book, snapshot.hints.clone(), &local.seen_removed);
            save_hints(&core.paths, &snapshot.hints);
            if book_changed {
                snapshot.hints.clear();
                local.snapshot = Some(snapshot);
                local.dirty = true;
            }
        }
        if local.dirty {
            try_persist_local(&core.paths, local).await;
        }
        Ok(removed)
    }

    async fn record_removal(&self, core: &Arc<Core>, local: &mut Local, receipt: book::Revocation) -> io::Result<()> {
        let revision = local.snapshot.as_ref().unwrap().book.verify(local.home.key)?.revision;
        receipt.verify(local.home.key, self.endpoint.id(), revision)?;
        self.apply(core, Book::default(), Hints::default(), &local.seen_removed);
        local.revoked = Some(receipt);
        local.dirty = true;
        try_persist_local(&core.paths, local).await;
        Ok(())
    }

    async fn expiry(&self, core: &Arc<Core>) {
        let mut checked = 0;
        let me = self.endpoint.id();
        loop {
            // Register the waiter before reading the view so notify_waiters covers changes before its first poll.
            let changed = self.link_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let now = clock();
            let (own_expired, deadline) = {
                let view = self.view.lock().unwrap();
                let own_expired = view.book.members.get(&me).is_some_and(|member| !member.policy.live(now));
                (own_expired, view.book.next_expiry(checked))
            };
            if own_expired {
                return;
            }
            tokio::select! {
                _ = changed => {},
                _ = book::until_expiry(deadline, now) => {
                    checked = clock();
                    self.reconcile(core, self.view.lock().unwrap());
                }
            }
        }
    }

    pub async fn dial(self: &Arc<Self>, core: &Arc<Core>, m: &Machine, hello: Value) -> Result<Dialed, RpcError> {
        let unavailable =
            |why: String| RpcError::new("unreachable", format!("cannot reach {}: {why}", m.name), "hc machine ls");
        let key: EndpointId = m
            .target
            .strip_prefix(TARGET)
            .unwrap_or_default()
            .parse()
            .map_err(|_| RpcError::invalid_params("invalid Home key"))?;
        if !self.trusts(key, true) {
            return Err(unavailable("Home membership removed".into()));
        }
        let mut addr = EndpointAddr::new(key);
        let (relay_off, hints) = {
            let view = self.view.lock().unwrap();
            let home = view.book.home.as_ref().filter(|home| home.same_transport(&self.addr)).unwrap_or(&self.addr);
            if !home.relay_off {
                for server in home.servers() {
                    addr = addr.with_relay_url(server.relay_url().map_err(|e| unavailable(e.to_string()))?);
                }
            }
            let mut hints = Vec::new();
            if let Some(peer_hints) = view.hints.get(&key) {
                for hint in peer_hints.iter().filter(|hint| home.valid_hint(**hint)) {
                    addr = addr.with_ip_addr(*hint);
                    hints.push(*hint);
                }
            }
            (home.relay_off, hints)
        };
        let conn = match tokio::time::timeout(Duration::from_secs(10), self.connect_peer(core, addr)).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(RpcError::new("unreachable", e.to_string(), "hc machine ls"));
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData || !relay_off => {
                return Err(unavailable(e.to_string()));
            }
            Err(_) if !relay_off => return Err(unavailable("no answer within 10 s".into())),
            _ => return Err(RpcError::new("unreachable", tailscale_unreachable(&m.name, &hints), "hc machine ls")),
        };
        let peer = self.keep(conn, true).map_err(|e| unavailable(e.to_string()))?;
        let peer_err = |e: &dyn std::fmt::Display| {
            if let Some(reason) = links::close_reason_text(&peer.conn) {
                RpcError::new("unreachable", reason, "hc machine ls")
            } else {
                unavailable(e.to_string())
            }
        };
        let result = async {
            let (mut tx, rx) = peer.conn.open_bi().await.map_err(|e| peer_err(&e))?;
            let mut params = hello;
            params["generation"] = crate::api::GENERATION.into();
            let req = json!({"jsonrpc": "2.0", "id": 1, "method": "hello", "params": params});
            tx.write_all(format!("{req}\n").as_bytes()).await.map_err(|e| peer_err(&e))?;
            let mut output = BufReader::new(Box::new(rx) as crate::machines::Reader);
            let mut line = String::new();
            (&mut output).take(65_536).read_line(&mut line).await.map_err(|e| peer_err(&e))?;
            if line.is_empty()
                && let Some(reason) = links::close_reason_text(&peer.conn)
            {
                return Err(RpcError::new("unreachable", reason, "hc machine ls"));
            }
            let reply: Value = serde_json::from_str(&line).map_err(|e| peer_err(&e))?;
            if let Some(e) = reply.get("error") {
                return Err(RpcError::from_json(e));
            }
            if reply["result"]["core"]["id"] != m.id || reply["result"]["framed"] != true || !peer.trusted() {
                return Err(unavailable("Home peer identity or protocol changed".into()));
            }
            Ok((tx, output, reply["result"].clone()))
        };
        match tokio::time::timeout(Duration::from_secs(5), result).await {
            Ok(Ok((tx, output, hello))) => {
                Ok(Dialed { child: None, stdin: Box::new(tx), stdout: output, stderr: None, hello, home: Some(peer) })
            }
            failure => {
                peer.finish();
                match failure {
                    Ok(Err(e)) => Err(e),
                    _ => Err(unavailable("no hello within 5 s".into())),
                }
            }
        }
    }
}

enum RunError {
    Permanent(io::Error),
    Transient(io::Error),
}

async fn wait_after_error<N, NFut>(
    err: RunError,
    backoff: &mut Duration,
    changes: &mut tokio::sync::watch::Receiver<()>,
    net_change: N,
) -> bool
where
    N: FnOnce() -> NFut,
    NFut: Future<Output = ()>,
{
    match err {
        RunError::Permanent(err) => {
            eprintln!("core: Home unavailable: {err}");
            *backoff = Duration::from_secs(1);
            changes.changed().await.is_ok()
        }
        RunError::Transient(err) => {
            eprintln!("core: Home startup failed (retrying in {}s): {err}", backoff.as_secs());
            tokio::select! {
                result = changes.changed() => {
                    *backoff = Duration::from_secs(1);
                    result.is_ok()
                }
                _ = tokio::time::sleep(*backoff) => {
                    *backoff = (*backoff * 2).min(Duration::from_secs(30));
                    true
                }
                _ = net_change() => {
                    *backoff = Duration::from_secs(1);
                    true
                }
            }
        }
    }
}

pub(crate) fn status(core: &Core) -> Result<crate::api::HomeStatusResult, RpcError> {
    use crate::api::{HomeBlockedMember, HomeShadowedMember, HomeStatusResult};
    let ssh_machines: Vec<(String, String)> =
        { core.lock().machines.iter().filter(|m| !m.is_home()).map(|m| (m.id.clone(), m.name.clone())).collect() };
    let shadowed_views =
        |book: Option<&Book>, blocked: &BTreeSet<EndpointId>, seen_removed: &BTreeSet<EndpointId>, own: EndpointId| {
            let Some(book) = book else { return Vec::new() };
            book.members
                .values()
                .filter(|member| {
                    allowed(book, blocked, seen_removed, own, member.key, true)
                        || allowed(book, blocked, seen_removed, own, member.key, false)
                })
                .filter_map(|member| {
                    let id = &member.core.as_ref()?.id;
                    let (_, machine) = ssh_machines.iter().find(|(ssh_id, _)| ssh_id == id)?;
                    Some(HomeShadowedMember { member: member.name.clone(), machine: machine.clone() })
                })
                .collect()
        };
    let blocked_views = |keys: &BTreeSet<EndpointId>, book: Option<&Book>| {
        keys.iter()
            .map(|key| HomeBlockedMember {
                key: key.to_string(),
                name: book.and_then(|book| book.members.get(key)).map(|member| member.name.clone()),
            })
            .collect()
    };
    let joined_status = |home_id: EndpointId,
                         address: String,
                         own: EndpointId,
                         book: Option<&Book>,
                         control: &str,
                         blocked_keys: &BTreeSet<EndpointId>,
                         seen_removed: &BTreeSet<EndpointId>| {
        HomeStatusResult {
            joined: true,
            home_id: Some(home_id.to_string()),
            address: Some(address),
            name: book.and_then(|book| book.members.get(&own)).map(|member| member.name.clone()),
            key: Some(own.to_string()),
            control: Some(control.into()),
            blocked: blocked_views(blocked_keys, book),
            shadowed: shadowed_views(book, blocked_keys, seen_removed, own),
        }
    };
    if let Some(home) = core.home.lock().unwrap().clone() {
        let view = home.view.lock().unwrap();
        let address = view.book.home.as_ref().unwrap_or(&home.addr).server.to_string();
        let control = if home.control_connected.load(Ordering::Relaxed) { "connected" } else { "offline" };
        return Ok(joined_status(
            home.addr.key,
            address,
            home.endpoint.id(),
            Some(&view.book),
            control,
            &view.blocked,
            &view.seen_removed,
        ));
    }
    let blocked_keys: BTreeSet<EndpointId> =
        read_state(&core.paths.state.join("home-blocked.json")).unwrap_or_default();
    let local = read_state::<Option<Local>>(&core.paths.state.join("home-member.json"))
        .map_err(|err| RpcError::internal(err.to_string()))?
        .filter(|local| local.snapshot.is_some());
    let Some(local) = local else {
        return Ok(HomeStatusResult {
            joined: false,
            home_id: None,
            address: None,
            name: None,
            key: None,
            control: None,
            blocked: blocked_views(&blocked_keys, None),
            shadowed: Vec::new(),
        });
    };
    let own = SecretKey::from_bytes(&local.key).public();
    let book = local.snapshot.as_ref().unwrap().book.verify(local.home.key).ok();
    let member = book.as_ref().and_then(|book| book.members.get(&own));
    let removed = local.revoked.is_some() || member.is_none() || member.is_some_and(|m| !m.policy.live(clock()));
    let control = if removed { "removed" } else { "offline" };
    Ok(joined_status(
        local.home.key,
        local.home.server.to_string(),
        own,
        book.as_ref(),
        control,
        &blocked_keys,
        &local.seen_removed,
    ))
}

async fn leave_local(paths: &Paths) -> io::Result<crate::api::HomeLeaveResult> {
    if !paths.state.exists() {
        return Ok(crate::api::HomeLeaveResult { left: false, home_notified: None, name: None });
    }
    let _lock = join_lock(paths)?.ok_or_else(|| error("another join is running"))?;
    let member_file = paths.state.join("home-member.json");
    let saved: Option<Local> = read_state(&member_file).ok().flatten();
    let mut home_notified = None;
    let mut name = None;
    if let Some(local) = saved {
        let key = SecretKey::from_bytes(&local.key);
        if let Some(snapshot) = &local.snapshot
            && let Ok(book) = snapshot.book.verify(local.home.key)
            && let Some(member) = book.members.get(&key.public())
        {
            name = Some(member.name.clone());
        }
        if local.revoked.is_some() {
            home_notified = Some(true);
        } else {
            home_notified = Some(service::leave(&local.home, &key).await.is_ok());
        }
    }
    let existed = match std::fs::remove_file(&member_file) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };
    for extra in ["home-blocked.json", "home-udp.json", "home-hints.json"] {
        match std::fs::remove_file(paths.state.join(extra)) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(crate::api::HomeLeaveResult { left: existed, home_notified, name })
}

pub(super) fn leave_offline(paths: &Paths) -> io::Result<crate::api::HomeLeaveResult> {
    service::runtime()?.block_on(leave_local(paths))
}

pub(crate) async fn leave(core: &Arc<Core>) -> Result<crate::api::HomeLeaveResult, RpcError> {
    let result = leave_local(&core.paths).await.map_err(|err| {
        if err.to_string() == "another join is running" {
            RpcError::new("unavailable", err.to_string(), "try again shortly")
        } else {
            RpcError::internal(err.to_string())
        }
    })?;
    reload(core).map_err(|err| RpcError::internal(err.to_string()))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while core.home.lock().unwrap().is_some() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    Ok(result)
}

pub(crate) fn reload(core: &Arc<Core>) -> io::Result<()> {
    let Some(enrollment) = &core.home_enrollment else { return Ok(()) };
    let mut sender = enrollment.0.lock().unwrap();
    if let Some(sender) = sender.as_ref() {
        sender.send_replace(());
        return Ok(());
    }
    let path = core.paths.state.join("home-member.json");
    let Some(local) = read_state::<Option<Local>>(&path)?.filter(|local| local.snapshot.is_some()) else {
        return Ok(());
    };
    let (tx, mut changes) = tokio::sync::watch::channel(());
    *sender = Some(tx);
    let core = core.clone();
    tokio::spawn(async move {
        let mut next = Some(local);
        let mut backoff = Duration::from_secs(1);
        loop {
            if let Some(local) = next.take() {
                match run(&core, local, &mut changes, &mut backoff).await {
                    Ok(true) => backoff = Duration::from_secs(1),
                    Ok(false) => return,
                    Err(err) => {
                        let keep_going = wait_after_error(err, &mut backoff, &mut changes, || async {
                            net::wait_network_change().await;
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        })
                        .await;
                        if !keep_going {
                            return;
                        }
                    }
                }
            }
            match read_state::<Option<Local>>(&path) {
                Ok(local) => next = local.filter(|local| local.snapshot.is_some()),
                Err(err) => eprintln!("core: Home unavailable: {err}"),
            }
            if next.is_none() && changes.changed().await.is_err() {
                return;
            }
        }
    });
    Ok(())
}

async fn run(
    core: &Arc<Core>,
    mut local: Local,
    changes: &mut tokio::sync::watch::Receiver<()>,
    retry_backoff: &mut Duration,
) -> Result<bool, RunError> {
    let key = SecretKey::from_bytes(&local.key);
    let snapshot = local.snapshot.as_ref().unwrap();
    let book = snapshot.book.verify(local.home.key).map_err(RunError::Permanent)?;
    if let Some(receipt) = &local.revoked {
        receipt.verify(local.home.key, key.public(), book.revision).map_err(RunError::Permanent)?;
        return Err(RunError::Permanent(removed_error()));
    }
    let Some(member) = book.members.get(&key.public()).filter(|member| member.policy.live(clock())) else {
        return Err(RunError::Permanent(removed_error()));
    };
    if member.core.as_ref().is_none_or(|info| info.id != core.info.id) {
        return Err(RunError::Permanent(error("Home enrollment does not belong to this core")));
    }
    let port_file = core.paths.state.join("home-udp.json");
    let Ports { v4, v6 } = read_state(&port_file).map_err(RunError::Permanent)?;
    let startup_err = |err: io::Error| {
        if err.kind() == io::ErrorKind::PermissionDenied { RunError::Permanent(err) } else { RunError::Transient(err) }
    };
    let binds: Vec<_> =
        net::binds(&local.home, v4, v6).await.map_err(startup_err)?.into_iter().map(net::free_port).collect();
    let blocked = read_state(&core.paths.state.join("home-blocked.json")).map_err(RunError::Permanent)?;
    let alpns = &[CORE_ALPN, SHARED_CORE_ALPN];
    let endpoint = match net::endpoint(key.clone(), alpns, Some(&local.home), &binds).await {
        Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
            let fallback = net::binds(&local.home, 0, 0).await.map_err(startup_err)?;
            net::endpoint(key.clone(), alpns, Some(&local.home), &fallback).await.map_err(startup_err)?
        }
        other => other.map_err(startup_err)?,
    };
    let sockets = endpoint.bound_sockets();
    let port4 = sockets.iter().find(|addr| addr.is_ipv4()).map_or(0, SocketAddr::port);
    let port6 = sockets.iter().find(|addr| addr.is_ipv6()).map_or(0, SocketAddr::port);
    if (v4, v6) != (port4, port6) {
        let ports = Ports { v4: port4, v6: port6 };
        write_atomic(&port_file, &serde_json::to_vec(&ports).map_err(|e| RunError::Permanent(e.into()))?)
            .map_err(RunError::Transient)?;
    }
    let home = Arc::new(Home {
        addr: local.home.clone(),
        endpoint,
        view: Mutex::new(View { blocked, seen_removed: local.seen_removed.clone(), ..View::default() }),
        link_changed: Default::default(),
        control_connected: AtomicBool::new(false),
        instance: SecretKey::generate().to_bytes(),
    });
    let mut initial_hints = load_hints(&core.paths);
    let active_addr = book.home.as_ref().unwrap_or(&local.home);
    merge_hints(&mut initial_hints, &Hints::default(), &book, active_addr, key.public());
    *core.home.lock().unwrap() = Some(home.clone());
    *retry_backoff = Duration::from_secs(1);
    home.apply(core, book, initial_hints, &local.seen_removed);
    let follow = async {
        let mut backoff = Duration::from_secs(1);
        loop {
            let result = home.control(core, &mut local, &mut backoff).await;
            if result.as_ref().is_err_and(super::was_removed) {
                return Err(RunError::Permanent(result.unwrap_err()));
            }
            if !local.home.same_transport(&home.addr) {
                return Ok(true);
            }
            if result.is_err()
                && let Ok(Some(receipt)) = service::removed(&local.home, &key).await
            {
                home.record_removal(core, &mut local, receipt).await.map_err(RunError::Permanent)?;
                return Err(RunError::Permanent(removed_error()));
            }
            if local.dirty {
                try_persist_local(&core.paths, &mut local).await;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    };
    let result = tokio::select! {
        result = follow => result,
        result = changes.changed() => Ok(result.is_ok()),
        _ = home.expiry(core) => Err(RunError::Permanent(removed_error())),
        _ = net::watch_network(&home.endpoint) => unreachable!(),
        _ = home.clone().accept(core.clone()) => Err(RunError::Transient(error("Home endpoint stopped accepting"))),
    };
    *core.home.lock().unwrap() = None;
    home.apply(core, Book::default(), Hints::default(), &local.seen_removed);
    home.endpoint.close().await;
    result
}

fn tailscale_unreachable(name: &str, hints: &[SocketAddr]) -> String {
    if let Some(addr) = hints.iter().find(|h| h.is_ipv4()).or_else(|| hints.first()) {
        format!(
            "{name} doesn't answer over Tailscale ({addr}). If this machine can't ping it either, your tailnet's access rules probably block this direction; {name} connecting here still works both ways."
        )
    } else {
        format!(
            "{name} has no Tailscale address yet. Once it connects to the Home or connects here, it works both ways."
        )
    }
}
