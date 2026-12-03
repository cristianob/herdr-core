use super::book::{self, Book, Hints, HomeAddr, Snapshot, clock};
use super::net::{self, CORE_ALPN, EXEC_ALPN, HOME_ALPN, SHARED_CORE_ALPN, error};
use super::removed_error;
use super::service;
use crate::machines::{Dialed, Machine};
use crate::paths::{Paths, read_state, write_atomic};
use crate::rpc::RpcError;
use crate::runtime::Core;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, Watcher};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

mod links;
mod store;
#[cfg(test)]
mod tests;
pub(crate) use links::Peer;
pub(super) use store::{HomeHost, cached_revision, core_info, designate, has_key, home_host_info, join, join_client};
use store::{Local, Ports, join_lock, load_hints, merge_hints, record_removed_keys, save_hints, try_persist_local};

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
        && !crate::remote::ssh_peer_claims(&st, &identity.id)
}

#[derive(Default)]
pub(crate) struct Enrollment(Mutex<Option<tokio::sync::watch::Sender<()>>>);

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
    /// Global lock order: `home.view` MUST always be acquired before `core.state`.
    fn lock_view(&self) -> std::sync::MutexGuard<'_, View> {
        debug_assert!(
            !crate::runtime::holding_state_lock(),
            "lock-order inversion: acquiring home.view while holding core.state"
        );
        self.view.lock().unwrap()
    }

    pub(crate) fn id(&self) -> EndpointId {
        self.addr.key
    }

    pub(crate) fn has_core(&self, id: &str) -> bool {
        let view = self.lock_view();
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
        let mut view = self.lock_view();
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
        self.lock_view().trusts(self.endpoint.id(), key, outgoing)
    }

    pub fn sync_machines(&self, core: &Arc<Core>) {
        self.reconcile(core, self.lock_view());
    }

    pub fn shadowed_name(&self, core_id: &str) -> Option<String> {
        let view = self.lock_view();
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
        let mut view = self.lock_view();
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
            if !net::allows_incoming(&self.addr, &incoming.remote_addr()) {
                incoming.ignore();
                continue;
            }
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
                // Pin the framed read across dirty-cache retry ticks so partial reads are never cancelled mid-frame.
                let message = {
                    let read = book::read(&mut rx, book::MAX_BOOK);
                    tokio::pin!(read);
                    loop {
                        tokio::select! {
                            msg = &mut read => break msg?,
                            _ = persist_retry.tick(), if local.dirty => {
                                try_persist_local(&core.paths, local).await;
                            }
                        }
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
            let current = self.lock_view();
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
                let view = self.lock_view();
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
                    self.reconcile(core, self.lock_view());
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
            let view = self.lock_view();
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
            _ => return Err(RpcError::new("unreachable", private_unreachable(&m.name, &hints), "hc machine ls")),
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

    /// Runs one `machine.exec` call directly against a Home member identified by its
    /// authenticated key (used for Home management when an SSH entry shadows the Home host).
    pub(crate) async fn exec_member(self: &Arc<Self>, key: EndpointId, argv: Vec<String>) -> Result<Value, RpcError> {
        let (expected_core_id, member_name, addr, relay_off, hints) = {
            let view = self.lock_view();
            let me = self.endpoint.id();
            if !view.trusts(me, key, true) {
                return Err(RpcError::new("denied", "this device cannot reach the Home host over Home", ""));
            }
            let Some(member) = view.book.members.get(&key) else {
                return Err(RpcError::new("denied", "Home host member not found in book", ""));
            };
            let Some(info) = &member.core else {
                return Err(RpcError::new("unavailable", "Home host member has no core", ""));
            };
            let home = view.book.home.as_ref().filter(|home| home.same_transport(&self.addr)).unwrap_or(&self.addr);
            let mut addr = EndpointAddr::new(key);
            if !home.relay_off {
                for server in home.servers() {
                    addr = addr.with_relay_url(
                        server.relay_url().map_err(|e| RpcError::new("unreachable", e.to_string(), ""))?,
                    );
                }
            }
            let mut hints = Vec::new();
            if let Some(peer_hints) = view.hints.get(&key) {
                for hint in peer_hints.iter().filter(|hint| home.valid_hint(**hint)) {
                    addr = addr.with_ip_addr(*hint);
                    hints.push(*hint);
                }
            }
            (info.id.clone(), member.name.clone(), addr, home.relay_off, hints)
        };
        let unavailable =
            |why: String| RpcError::new("unreachable", format!("cannot reach {member_name}: {why}"), "hc home status");
        let conn = match tokio::time::timeout(Duration::from_secs(10), self.endpoint.connect(addr, EXEC_ALPN)).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) if !relay_off => return Err(unavailable(e.to_string())),
            Err(_) if !relay_off => return Err(unavailable("no answer within 10 s".into())),
            _ => return Err(RpcError::new("unreachable", private_unreachable(&member_name, &hints), "hc home status")),
        };
        let run = async {
            let (mut tx, rx) = conn.open_bi().await.map_err(|e| unavailable(e.to_string()))?;
            let hello = json!({"jsonrpc": "2.0", "id": 1, "method": "hello", "params": {"framed": true, "generation": crate::api::GENERATION}});
            tx.write_all(format!("{hello}\n").as_bytes()).await.map_err(|e| unavailable(e.to_string()))?;
            let mut reader = BufReader::new(rx);
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), (&mut reader).take(65_536).read_line(&mut line))
                .await
                .map_err(|_| unavailable("no hello within 5 s".into()))?
                .map_err(|e| {
                    links::close_reason_text(&conn)
                        .map(|reason| RpcError::new("denied", reason, ""))
                        .unwrap_or_else(|| unavailable(e.to_string()))
                })?;
            if line.is_empty()
                && let Some(reason) = links::close_reason_text(&conn)
            {
                return Err(RpcError::new("denied", reason, ""));
            }
            let reply: Value = serde_json::from_str(&line).map_err(|e| unavailable(e.to_string()))?;
            if let Some(e) = reply.get("error") {
                return Err(RpcError::from_json(e));
            }
            if reply["result"]["core"]["id"] != expected_core_id || reply["result"]["framed"] != true {
                return Err(unavailable("Home peer identity or protocol changed".into()));
            }
            let req = json!({"jsonrpc": "2.0", "id": 2, "method": "machine.exec", "params": {"argv": argv}});
            tx.write_all(&crate::wire::encode(0, crate::wire::DATA, req.to_string().as_bytes()))
                .await
                .map_err(|e| unavailable(e.to_string()))?;
            tokio::time::timeout(Duration::from_secs(65), async {
                loop {
                    let Some((stream, kind, payload)) =
                        crate::wire::read_frame(&mut reader).await.map_err(|e| unavailable(e.to_string()))?
                    else {
                        return Err(unavailable("Home peer closed the stream".into()));
                    };
                    if stream == 0
                        && kind == crate::wire::DATA
                        && let Ok(msg) = serde_json::from_slice::<Value>(&payload)
                        && msg["id"] == 2
                    {
                        return match msg.get("error") {
                            Some(e) => Err(RpcError::from_json(e)),
                            None => Ok(msg["result"].clone()),
                        };
                    }
                }
            })
            .await
            .map_err(|_| unavailable("Home command timed out".into()))?
        }
        .await;
        conn.close(0u32.into(), b"done");
        run
    }
}

enum RunOutcome {
    Stop,
    Reload(Option<Box<Local>>),
}

enum RunError {
    Permanent(io::Error, Option<Box<Local>>),
    Transient(io::Error, Option<Box<Local>>),
}

fn same_enrollment(a: &Local, b: &Local) -> bool {
    a.key == b.key && a.request_id == b.request_id && a.home.identity_matches(&b.home)
}

fn disk_enrollment_changed(paths: &Paths, dirty: &Local) -> bool {
    match read_state::<Option<Local>>(&paths.state.join("home-member.json")) {
        Ok(None) => true,
        Ok(Some(disk)) => !same_enrollment(&disk, dirty),
        Err(_) => false,
    }
}

async fn resolve_next_local(paths: &Paths, pending_dirty: Option<Box<Local>>) -> Option<Local> {
    if let Some(mut dirty) = pending_dirty.filter(|l| l.dirty)
        && !disk_enrollment_changed(paths, &dirty)
    {
        try_persist_local(paths, &mut dirty).await;
        return Some(*dirty);
    }
    match read_state::<Option<Local>>(&paths.state.join("home-member.json")) {
        Ok(local) => local.filter(|local| local.snapshot.is_some()),
        Err(err) => {
            eprintln!("core: Home unavailable: {err}");
            None
        }
    }
}

async fn wait_after_error<N, NFut>(
    paths: &Paths,
    err: RunError,
    backoff: &mut Duration,
    changes: &mut tokio::sync::watch::Receiver<()>,
    net_change: N,
    retry_every: Duration,
) -> (bool, Option<Box<Local>>)
where
    N: FnOnce() -> NFut,
    NFut: Future<Output = ()>,
{
    match err {
        RunError::Permanent(err, mut dirty) => {
            eprintln!("core: Home unavailable: {err}");
            *backoff = Duration::from_secs(1);
            let mut retry = tokio::time::interval(retry_every);
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            retry.tick().await;
            loop {
                tokio::select! {
                    result = changes.changed() => {
                        if result.is_err() {
                            return (false, None);
                        }
                        if let Some(local) = dirty.as_mut()
                            && local.dirty
                        {
                            if disk_enrollment_changed(paths, local) {
                                return (true, None);
                            }
                            if try_persist_local(paths, local).await {
                                dirty = None;
                            }
                            continue;
                        }
                        return (true, None);
                    }
                    _ = retry.tick(), if dirty.as_ref().is_some_and(|l| l.dirty) => {
                        if let Some(local) = dirty.as_mut()
                            && try_persist_local(paths, local).await
                        {
                            dirty = None;
                        }
                    }
                }
            }
        }
        RunError::Transient(err, mut dirty) => {
            eprintln!("core: Home startup failed (retrying in {}s): {err}", backoff.as_secs());
            let keep_going = tokio::select! {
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
            };
            if keep_going
                && let Some(local) = dirty.as_mut()
                && local.dirty
                && !disk_enrollment_changed(paths, local)
            {
                try_persist_local(paths, local).await;
            }
            (keep_going, dirty.filter(|l| l.dirty))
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
    if let Some(home) = core.home() {
        let view = home.lock_view();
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
            let mut pending_dirty = None;
            if let Some(local) = next.take() {
                match run(&core, local, &mut changes, &mut backoff).await {
                    Ok(RunOutcome::Reload(dirty)) => {
                        backoff = Duration::from_secs(1);
                        pending_dirty = dirty;
                    }
                    Ok(RunOutcome::Stop) => return,
                    Err(err) => {
                        let (keep_going, dirty) = wait_after_error(
                            &core.paths,
                            err,
                            &mut backoff,
                            &mut changes,
                            || async {
                                net::wait_network_change().await;
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            },
                            Duration::from_secs(2),
                        )
                        .await;
                        if !keep_going {
                            return;
                        }
                        pending_dirty = dirty;
                    }
                }
            }
            next = resolve_next_local(&core.paths, pending_dirty).await;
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
) -> Result<RunOutcome, RunError> {
    macro_rules! bail_perm {
        ($err:expr) => {
            return Err(RunError::Permanent($err, local.dirty.then(|| Box::new(local))))
        };
    }
    macro_rules! bail_startup {
        ($err:expr) => {{
            let err = $err;
            let dirty = local.dirty.then(|| Box::new(local));
            return Err(if err.kind() == io::ErrorKind::PermissionDenied {
                RunError::Permanent(err, dirty)
            } else {
                RunError::Transient(err, dirty)
            });
        }};
    }
    let key = SecretKey::from_bytes(&local.key);
    let book = match local.snapshot.as_ref().unwrap().book.verify(local.home.key) {
        Ok(book) => book,
        Err(e) => bail_perm!(e),
    };
    if let Some(receipt) = &local.revoked {
        if let Err(e) = receipt.verify(local.home.key, key.public(), book.revision) {
            bail_perm!(e);
        }
        bail_perm!(removed_error());
    }
    let Some(member) = book.members.get(&key.public()).filter(|member| member.policy.live(clock())) else {
        bail_perm!(removed_error());
    };
    if member.core.as_ref().is_none_or(|info| info.id != core.info.id) {
        bail_perm!(error("Home enrollment does not belong to this core"));
    }
    let port_file = core.paths.state.join("home-udp.json");
    let Ports { v4, v6 } = match read_state(&port_file) {
        Ok(ports) => ports,
        Err(e) => bail_perm!(e),
    };
    let binds: Vec<_> = match net::binds(&local.home, v4, v6).await {
        Ok(binds) => binds.into_iter().map(net::free_port).collect(),
        Err(e) => bail_startup!(e),
    };
    let blocked = match read_state(&core.paths.state.join("home-blocked.json")) {
        Ok(blocked) => blocked,
        Err(e) => bail_perm!(e),
    };
    let alpns = &[CORE_ALPN, SHARED_CORE_ALPN, EXEC_ALPN];
    let endpoint = match net::endpoint(key.clone(), alpns, Some(&local.home), &binds).await {
        Ok(ep) => ep,
        Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
            let fallback = match net::binds(&local.home, 0, 0).await {
                Ok(b) => b,
                Err(e) => bail_startup!(e),
            };
            match net::endpoint(key.clone(), alpns, Some(&local.home), &fallback).await {
                Ok(ep) => ep,
                Err(e) => bail_startup!(e),
            }
        }
        Err(e) => bail_startup!(e),
    };
    let sockets = endpoint.bound_sockets();
    let port4 = sockets.iter().find(|addr| addr.is_ipv4()).map_or(0, SocketAddr::port);
    let port6 = sockets.iter().find(|addr| addr.is_ipv6()).map_or(0, SocketAddr::port);
    if (v4, v6) != (port4, port6) {
        let ports = Ports { v4: port4, v6: port6 };
        let bytes = match serde_json::to_vec(&ports) {
            Ok(bytes) => bytes,
            Err(e) => bail_perm!(e.into()),
        };
        if let Err(e) = write_atomic(&port_file, &bytes) {
            return Err(RunError::Transient(e, local.dirty.then(|| Box::new(local))));
        }
    }
    let home = Arc::new(Home {
        addr: local.home.clone(),
        endpoint,
        view: Mutex::new(View { blocked, seen_removed: local.seen_removed.clone(), ..View::default() }),
        link_changed: Default::default(),
        control_connected: AtomicBool::new(false),
        instance: SecretKey::generate().to_bytes(),
    });
    let mut initial_hints = Hints::default();
    let active_addr = book.home.as_ref().unwrap_or(&local.home);
    merge_hints(&mut initial_hints, &load_hints(&core.paths), &book, active_addr, key.public());
    *core.home.lock().unwrap() = Some(home.clone());
    core.lock().home_id = Some(home.id());
    *retry_backoff = Duration::from_secs(1);
    home.apply(core, book, initial_hints, &local.seen_removed);
    let follow = async {
        let mut backoff = Duration::from_secs(1);
        loop {
            let result = home.control(core, &mut local, &mut backoff).await;
            if result.as_ref().is_err_and(super::was_removed) {
                return Err(RunError::Permanent(result.unwrap_err(), None));
            }
            if !local.home.same_transport(&home.addr) {
                return Ok(true);
            }
            if result.is_err()
                && let Ok(Some(receipt)) = service::removed(&local.home, &key).await
            {
                home.record_removal(core, &mut local, receipt).await.map_err(|e| RunError::Permanent(e, None))?;
                return Err(RunError::Permanent(removed_error(), None));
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
        _ = home.expiry(core) => Err(RunError::Permanent(removed_error(), None)),
        _ = net::watch_network(&home.endpoint) => unreachable!(),
        _ = home.clone().accept(core.clone()) => Err(RunError::Transient(error("Home endpoint stopped accepting"), None)),
    };
    *core.home.lock().unwrap() = None;
    core.lock().home_id = None;
    home.apply(core, Book::default(), Hints::default(), &local.seen_removed);
    home.endpoint.close().await;
    let dirty = local.dirty.then(|| Box::new(local));
    match result {
        Ok(true) => Ok(RunOutcome::Reload(dirty)),
        Ok(false) => Ok(RunOutcome::Stop),
        Err(RunError::Permanent(err, _)) => Err(RunError::Permanent(err, dirty)),
        Err(RunError::Transient(err, _)) => Err(RunError::Transient(err, dirty)),
    }
}

fn private_unreachable(name: &str, hints: &[SocketAddr]) -> String {
    if let Some(addr) = hints.iter().find(|h| h.is_ipv4()).or_else(|| hints.first()) {
        if net::tailnet(addr.ip()) {
            format!(
                "{name} doesn't answer over Tailscale ({addr}). If this machine can't ping it either, your tailnet's access rules probably block this direction; {name} connecting here still works both ways."
            )
        } else {
            format!(
                "{name} doesn't answer over the private network ({addr}). Check that both machines are on the same network or tailnet; {name} connecting here still works both ways."
            )
        }
    } else {
        format!(
            "{name} has no private-network address yet. Once it connects to the Home or connects here, it works both ways."
        )
    }
}
