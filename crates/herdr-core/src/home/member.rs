use super::book::{self, Book, Enroll, Hints, HomeAddr, Invite, Member, Snapshot, clock};
use super::net::{self, CORE_ALPN, HOME_ALPN, SHARED_CORE_ALPN, error};
use super::removed_error;
use super::service::{self, Join};
use crate::machines::{Dialed, Machine};
use crate::paths::{Paths, read_state, write_atomic, write_secret};
use crate::rpc::RpcError;
use crate::runtime::Core;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

mod links;
pub(crate) use links::Peer;

const TARGET: &str = "home:";

pub(crate) fn is_target(target: &str) -> bool {
    target.strip_prefix(TARGET).is_some_and(|key| key.parse::<EndpointId>().is_ok())
}

pub(crate) fn identity_available(core: &Core, identity: &crate::api::CoreInfo) -> bool {
    identity.id != core.info.id
        && !core.lock().machines.iter().any(|m| m.id == identity.id && (m.via || !is_target(&m.target)))
}

#[derive(Serialize, Deserialize)]
struct Local {
    home: HomeAddr,
    key: [u8; 32],
    request_id: [u8; 32],
    snapshot: Option<Snapshot>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(untagged)]
enum Ports {
    Dual { v4: u16, v6: u16 },
    V4(u16),
}

impl Ports {
    fn numbers(self) -> (u16, u16) {
        match self {
            Self::Dual { v4, v6 } => (v4, v6),
            Self::V4(v4) => (v4, 0),
        }
    }
}

fn save_local(path: &Path, data: &Local) -> io::Result<()> {
    write_secret(path, &serde_json::to_vec(data)?)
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
    if current.is_none_or(|current| current.key != data.key || current.request_id != data.request_id) {
        return Err(error("Home enrollment changed on this core"));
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
    Ok(serde_json::from_value(hello["core"].clone())?)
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
        Some(local) if local.home.identity_matches(addr) => local,
        Some(local) if local.snapshot.is_some() => return Err(error("this session already joined another Home")),
        _ => Local {
            key: SecretKey::generate().to_bytes(),
            request_id: book::hash(addr.key.as_bytes()),
            home: addr.clone(),
            snapshot: None,
        },
    };
    if local.snapshot.is_none() {
        save_local(&file, &local)?;
    }
    let key = SecretKey::from_bytes(&local.key).public();
    let member = Member { key, name: info.name.clone(), core: Some(info), policy: Default::default(), multiplex: true };
    let mut snapshot = record(member)?;
    if let Some(previous) = local.snapshot {
        let book = snapshot.book.verify_update(addr.key, &previous.book, 0)?;
        snapshot.hints = previous.hints;
        snapshot.hints.retain(|key, _| book.members.contains_key(key));
    }
    local.home = addr.clone();
    local.snapshot = Some(snapshot);
    save_local(&file, &local)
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
        Some(local) if local.snapshot.is_some() => {
            let book = local.snapshot.as_ref().unwrap().book.verify(local.home.key)?;
            if let Some(member) = book.members.get(&SecretKey::from_bytes(&local.key).public()) {
                if !local.home.identity_matches(&invite.home) || local.home.server == invite.home.server {
                    return Err(error("this session already joined a Home"));
                }
                enrolled = Some(member.clone());
                local
            } else {
                Local { home: invite.home.clone(), key: SecretKey::generate().to_bytes(), request_id, snapshot: None }
            }
        }
        _ => Local { home: invite.home.clone(), key: SecretKey::generate().to_bytes(), request_id, snapshot: None },
    };
    let key = SecretKey::from_bytes(&local.key);
    let core = if args.client { None } else { Some(core_info(paths)?) };
    let name = args.name.or_else(|| core.as_ref().map(|info| info.name.clone())).unwrap_or_else(|| "client".into());
    crate::addr::check_name(&name).map_err(|e| error(e.message))?;
    if let Some(snapshot) = &local.snapshot
        && enrolled.is_none()
    {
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
    let member = enrolled.unwrap_or(Member {
        key: key.public(),
        name,
        multiplex: core.is_some(),
        core,
        policy: Default::default(),
    });
    let request = Enroll::new(invite, member, &key)?;
    let mut snapshot = service::runtime()?.block_on(service::enroll(&addr, request))?;
    let book = if let Some(previous) = &local.snapshot {
        let book = snapshot.book.verify_update(addr.key, &previous.book, 0)?;
        for (key, hints) in &previous.hints {
            if book.members.contains_key(key) {
                snapshot.hints.entry(*key).or_insert_with(|| hints.clone());
            }
        }
        book
    } else {
        snapshot.book.verify(addr.key)?
    };
    let member = book.members.get(&key.public()).ok_or_else(|| error("Home did not enroll this key"))?;
    local.home = book.home.filter(|home| home.identity_matches(&addr)).unwrap_or(addr);
    local.request_id = request_id;
    local.snapshot = Some(snapshot);
    save_local(&file, &local)?;
    Ok(json!({"joined": member.name, "key": member.key}))
}

pub(crate) struct Home {
    addr: HomeAddr,
    endpoint: Endpoint,
    view: Mutex<View>,
    link_changed: tokio::sync::Notify,
    instance: [u8; 32],
}

#[derive(Default)]
struct View {
    book: Book,
    hints: Hints,
    blocked: BTreeSet<EndpointId>,
    lines: Vec<links::Line>,
    shared: BTreeMap<EndpointId, links::Shared>,
}

impl View {
    fn trusts(&self, me: EndpointId, peer: EndpointId, outgoing: bool) -> bool {
        allowed(&self.book, &self.blocked, me, peer, outgoing)
    }
}

fn allowed(book: &Book, blocked: &BTreeSet<EndpointId>, me: EndpointId, peer: EndpointId, outgoing: bool) -> bool {
    if blocked.contains(&peer) {
        return false;
    }
    let (from, to) = if outgoing { (me, peer) } else { (peer, me) };
    book.allows(from, to, clock())
}

impl Home {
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

    fn apply(&self, core: &Arc<Core>, book: Book, hints: Hints) {
        let mut view = self.view.lock().unwrap();
        view.book = book;
        view.hints = hints;
        self.reconcile(core, view);
    }

    fn reconcile(&self, core: &Arc<Core>, mut view: std::sync::MutexGuard<'_, View>) {
        let me = self.endpoint.id();
        view.cut_lines(me);
        let book = &view.book;
        let mut st = core.lock();
        let mut removed = Vec::new();
        st.machines.retain(|m| {
            let keep = m.via
                || !is_target(&m.target)
                || m.target[TARGET.len()..].parse::<EndpointId>().ok().is_some_and(|key| view.trusts(me, key, true));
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
                    if !existing.via && is_target(&existing.target) {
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
        let addr = net::control_addr(&self.addr).await?;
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
        let follow = async {
            let mut first = true;
            loop {
                let snapshot: Snapshot = book::read(&mut rx, book::MAX_BOOK).await?;
                let removed = self.receive(core, local, snapshot).await?;
                *backoff = Duration::from_secs(1);
                if removed {
                    return Err(removed_error());
                }
                if local.home != self.addr {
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
        let (book, changed) = {
            let current = self.view.lock().unwrap();
            let previous = &local.snapshot.as_ref().expect("control has its enrollment book").book;
            let book = snapshot.book.verify_update(self.addr.key, previous, current.book.revision)?;
            snapshot.hints.retain(|key, _| book.members.contains_key(key));
            for (key, hints) in &current.hints {
                if book.members.contains_key(key) {
                    snapshot.hints.entry(*key).or_insert_with(|| hints.clone());
                }
            }
            let changed = book.revision != current.book.revision || snapshot.hints != current.hints;
            (book, changed)
        };
        let removed = !book.members.contains_key(&self.endpoint.id());
        if changed {
            if let Some(addr) = &book.home {
                if !local.home.identity_matches(addr) {
                    return Err(error("the signed Home address has a different identity"));
                }
                local.home = addr.clone();
            }
            self.apply(core, book, snapshot.hints.clone());
            local.snapshot = Some(snapshot);
            save_current(&core.paths, local).await?;
        }
        Ok(removed)
    }

    async fn expiry(&self, core: &Arc<Core>) -> ! {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let view = self.view.lock().unwrap();
            if view.book.members.values().any(|member| !member.policy.live(clock())) {
                self.reconcile(core, view);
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
        if !self.addr.relay_off {
            for server in self.addr.servers() {
                addr = addr.with_relay_url(server.relay_url().map_err(|e| unavailable(e.to_string()))?);
            }
        }
        if let Some(hints) = self.view.lock().unwrap().hints.get(&key) {
            for hint in hints {
                if !self.addr.relay_off || net::tailnet(hint.ip()) || (self.addr.loopback() && hint.ip().is_loopback())
                {
                    addr = addr.with_ip_addr(*hint);
                }
            }
        }
        let conn = tokio::time::timeout(Duration::from_secs(10), self.connect_peer(core, addr))
            .await
            .map_err(|_| unavailable("no answer within 10 s".into()))?
            .map_err(|e| unavailable(e.to_string()))?;
        let peer = self.keep(conn, true).map_err(|e| unavailable(e.to_string()))?;
        let result = async {
            let (mut tx, rx) = peer.conn.open_bi().await.map_err(|e| unavailable(e.to_string()))?;
            let mut params = hello;
            params["generation"] = crate::api::GENERATION.into();
            let req = json!({"jsonrpc": "2.0", "id": 1, "method": "hello", "params": params});
            tx.write_all(format!("{req}\n").as_bytes()).await.map_err(|e| unavailable(e.to_string()))?;
            let mut output = BufReader::new(Box::new(rx) as crate::machines::Reader);
            let mut line = String::new();
            (&mut output).take(65_536).read_line(&mut line).await.map_err(|e| unavailable(e.to_string()))?;
            let reply: Value = serde_json::from_str(&line).map_err(|e| unavailable(e.to_string()))?;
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

pub(crate) async fn start(core: Arc<Core>) {
    let mut attempted = None;
    loop {
        match read_state::<Option<Local>>(&core.paths.state.join("home-member.json")) {
            Ok(Some(local))
                if local.snapshot.is_some()
                    && attempted
                        .as_ref()
                        .is_none_or(|attempted| attempted != &(local.key, local.request_id, local.home.clone())) =>
            {
                attempted = Some((local.key, local.request_id, local.home.clone()));
                if let Err(e) = run(&core, local).await {
                    eprintln!("core: Home unavailable: {e}");
                }
            }
            Err(e) => {
                eprintln!("core: Home unavailable: {e}");
                return;
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn run(core: &Arc<Core>, mut local: Local) -> io::Result<()> {
    let key = SecretKey::from_bytes(&local.key);
    let snapshot = local.snapshot.as_ref().unwrap();
    let book = snapshot.book.verify(local.home.key)?;
    let Some(member) = book.members.get(&key.public()) else {
        return Err(removed_error());
    };
    if member.core.as_ref().is_none_or(|info| info.id != core.info.id) {
        return Err(error("Home enrollment does not belong to this core"));
    }
    let port_file = core.paths.state.join("home-udp.json");
    let (v4, v6) = read_state::<Option<Ports>>(&port_file)?.unwrap_or(Ports::V4(0)).numbers();
    let binds: Vec<_> = net::binds(&local.home, v4, v6).await?.into_iter().map(net::free_port).collect();
    let blocked = read_state(&core.paths.state.join("home-blocked.json"))?;
    let alpns = &[CORE_ALPN, SHARED_CORE_ALPN];
    let endpoint = match net::endpoint(key.clone(), alpns, Some(&local.home), &binds).await {
        Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
            let fallback = net::binds(&local.home, 0, 0).await?;
            net::endpoint(key.clone(), alpns, Some(&local.home), &fallback).await?
        }
        other => other?,
    };
    let sockets = endpoint.bound_sockets();
    let port4 = sockets.iter().find(|addr| addr.is_ipv4()).map_or(0, SocketAddr::port);
    let port6 = sockets.iter().find(|addr| addr.is_ipv6()).map_or(0, SocketAddr::port);
    if (v4, v6) != (port4, port6) {
        let ports = Ports::Dual { v4: port4, v6: port6 };
        write_atomic(&port_file, &serde_json::to_vec(&ports)?)?;
    }
    let home = Arc::new(Home {
        addr: local.home.clone(),
        endpoint,
        view: Mutex::new(View { blocked, ..View::default() }),
        link_changed: Default::default(),
        instance: SecretKey::generate().to_bytes(),
    });
    *core.home.lock().unwrap() = Some(home.clone());
    home.apply(core, book, snapshot.hints.clone());
    let enrollment_file = core.paths.state.join("home-member.json");
    let request_id = local.request_id;
    let raw_key = local.key;
    let enrollment_changed = async {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let current: Option<Local> = read_state(&enrollment_file)?;
            if current.is_none_or(|current| {
                (current.key, current.request_id) != (raw_key, request_id) || current.home != home.addr
            }) {
                return Ok(());
            }
        }
    };
    let follow = async {
        let mut backoff = Duration::from_secs(1);
        loop {
            if let Ok(Some(snapshot)) = service::removed(&local.home, &key).await
                && home.receive(core, &mut local, snapshot).await?
            {
                return Err(removed_error());
            }
            let result = home.control(core, &mut local, &mut backoff).await;
            if result.as_ref().is_err_and(super::was_removed) {
                return result;
            }
            if local.home != home.addr {
                return Ok(());
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    };
    let result = tokio::select! {
        result = follow => result,
        result = enrollment_changed => result,
        _ = home.expiry(core) => unreachable!(),
        _ = net::watch_network(&home.endpoint) => unreachable!(),
        _ = home.clone().accept(core.clone()) => Err(error("Home endpoint stopped accepting")),
    };
    *core.home.lock().unwrap() = None;
    home.apply(core, Book::default(), Hints::default());
    home.endpoint.close().await;
    result
}
