use super::book::{self, Book, Enroll, Hints, HomeAddr, Invite, Member, Snapshot};
use super::net::{self, CORE_ALPN, HOME_ALPN, error};
use super::service::{self, Join};
use crate::machines::{Dialed, Machine};
use crate::paths::{Paths, read_state, write_atomic};
use crate::rpc::RpcError;
use crate::runtime::Core;
use iroh::endpoint::{Connection, WeakConnectionHandle};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

const TARGET: &str = "home:";

pub(crate) fn is_target(target: &str) -> bool {
    target.strip_prefix(TARGET).is_some_and(|key| key.parse::<EndpointId>().is_ok())
}

#[derive(Serialize, Deserialize)]
struct Local {
    home: HomeAddr,
    key: [u8; 32],
    request_id: [u8; 32],
    snapshot: Option<Snapshot>,
}

fn save_local(path: &Path, data: &Local) -> io::Result<()> {
    write_atomic(path, &serde_json::to_vec(data)?)
}

pub(super) fn join(paths: &Paths, args: Join, invite: Invite) -> io::Result<Value> {
    paths.create_dirs()?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(paths.state.join("home-join.lock"))?;
    if !crate::platform::try_lock(&lock) {
        return Err(error("another join is running"));
    }
    let file = paths.state.join("home-member.json");
    let previous: Option<Local> = read_state(&file)?;
    let request_id = book::hash(invite.token.as_bytes());
    let mut local = match previous {
        Some(local) if local.request_id == request_id && local.home == invite.home => local,
        Some(local) if local.snapshot.is_some() => return Err(error("this session already joined a Home")),
        _ => Local { home: invite.home.clone(), key: SecretKey::generate().to_bytes(), request_id, snapshot: None },
    };
    let key = SecretKey::from_bytes(&local.key);
    let core = if args.client {
        None
    } else {
        let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
        let hello = crate::client::call(&stream, "hello", json!({})).map_err(|e| error(e.message))?;
        Some(serde_json::from_value::<crate::api::CoreInfo>(hello["core"].clone())?)
    };
    let name = args.name.or_else(|| core.as_ref().map(|info| info.name.clone())).unwrap_or_else(|| "client".into());
    crate::addr::check_name(&name).map_err(|e| error(e.message))?;
    if let Some(snapshot) = &local.snapshot {
        let book = snapshot.book.verify(local.home.key)?;
        let member = book.members.get(&key.public()).ok_or_else(|| error("previous enrollment was removed"))?;
        return Ok(json!({"joined": member.name, "key": member.key}));
    }
    let addr = invite.home.clone();
    local.home = addr.clone();
    save_local(&file, &local)?;
    let member = Member { key: key.public(), name, core };
    let request = Enroll::new(invite, member, &key)?;
    let snapshot = service::runtime()?.block_on(service::enroll(&addr, request))?;
    let book = snapshot.book.verify(addr.key)?;
    let member = book.members.get(&key.public()).ok_or_else(|| error("Home did not enroll this key"))?;
    local.snapshot = Some(snapshot);
    save_local(&file, &local)?;
    Ok(json!({"joined": member.name, "key": member.key}))
}

pub(crate) struct Home {
    addr: HomeAddr,
    endpoint: Endpoint,
    view: Mutex<(Book, Hints)>,
    lines: Mutex<Vec<(EndpointId, WeakConnectionHandle)>>,
}

pub(crate) struct Peer {
    pub conn: Connection,
    home: Arc<Home>,
}

impl Peer {
    pub fn trusted(&self) -> bool {
        self.conn.close_reason().is_none() && self.home.trusts(self.conn.remote_id())
    }
}

impl Home {
    fn trusts(&self, key: EndpointId) -> bool {
        let view = self.view.lock().unwrap();
        view.0.members.contains_key(&self.endpoint.id()) && view.0.members.contains_key(&key)
    }

    fn keep(self: &Arc<Self>, conn: Connection) -> io::Result<Peer> {
        let id = conn.remote_id();
        if !self.trusts(id) {
            conn.close(1u32.into(), b"unknown Home member");
            return Err(error("unknown Home member"));
        }
        let mut lines = self.lines.lock().unwrap();
        lines.retain(|(_, line)| line.upgrade().is_some_and(|conn| conn.close_reason().is_none()));
        lines.push((id, conn.weak_handle()));
        Ok(Peer { conn, home: self.clone() })
    }

    fn apply(&self, core: &Arc<Core>, book: Book, hints: Hints) {
        let me = self.endpoint.id();
        let enrolled = book.members.contains_key(&me);
        self.lines.lock().unwrap().retain(|(key, line)| {
            let Some(conn) = line.upgrade() else { return false };
            if !enrolled || !book.members.contains_key(key) {
                conn.close(1u32.into(), b"Home membership removed");
                return false;
            }
            conn.close_reason().is_none()
        });
        let mut st = core.lock();
        let mut removed = Vec::new();
        st.machines.retain(|m| {
            let keep = m.via
                || !is_target(&m.target)
                || (enrolled
                    && m.target[TARGET.len()..]
                        .parse::<EndpointId>()
                        .ok()
                        .is_some_and(|key| book.members.contains_key(&key)));
            if !keep {
                removed.push(m.id.clone());
            }
            keep
        });
        for id in removed {
            crate::remote::forget(core, &mut st, &id);
        }
        let mut added = Vec::new();
        if enrolled {
            for member in book.members.values().filter(|member| member.key != me) {
                let Some(info) = &member.core else { continue };
                if info.id == core.info.id || st.machines.iter().any(|m| m.id == info.id) {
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
                    temporary: false,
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
        *self.view.lock().unwrap() = (book, hints);
        drop(st);
        for id in added {
            crate::remote::keep_up(core, id);
        }
        core.changed.notify_waiters();
    }

    async fn accept(self: Arc<Self>, core: Arc<Core>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let (home, core) = (self.clone(), core.clone());
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let id = conn.remote_id();
                let Ok(peer) = home.keep(conn) else { return };
                let member = home.view.lock().unwrap().0.members.get(&id).cloned();
                let Some(member) = member else { return };
                let result = tokio::time::timeout(Duration::from_secs(5), peer.conn.accept_bi()).await;
                if let Ok(Ok((tx, rx))) = result {
                    let _ = crate::server::serve_home_peer(core, &peer, member.core.as_ref(), rx, tx).await;
                }
                peer.conn.close(0u32.into(), b"Home line closed");
            });
        }
    }

    async fn control(&self, core: &Arc<Core>, local: &mut Local) -> io::Result<()> {
        let addr = EndpointAddr::new(self.addr.key).with_relay_url(self.addr.server.relay_url()?);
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
                let mut snapshot: Snapshot = book::read(&mut rx, book::MAX_BOOK).await?;
                let book = snapshot.book.verify(self.addr.key)?;
                if first {
                    eprintln!("core: Home control connected");
                    first = false;
                }
                let current = self.view.lock().unwrap();
                if book.revision < current.0.revision {
                    return Err(error("Home sent an older member list"));
                }
                snapshot.hints.retain(|key, _| book.members.contains_key(key));
                for (key, hints) in &current.1 {
                    if book.members.contains_key(key) {
                        snapshot.hints.entry(*key).or_insert_with(|| hints.clone());
                    }
                }
                if book.revision != current.0.revision || snapshot.hints != current.1 {
                    drop(current);
                    let hints = snapshot.hints.clone();
                    local.snapshot = Some(snapshot);
                    self.apply(core, book, hints);
                    save_local(&core.paths.state.join("home-member.json"), local)?;
                }
            }
        };
        let result = tokio::select! { result = announce => result, result = follow => result };
        conn.close(0u32.into(), b"Home control closed");
        result
    }

    pub async fn dial(self: &Arc<Self>, m: &Machine, hello: Value) -> Result<Dialed, RpcError> {
        let unavailable =
            |why: String| RpcError::new("unreachable", format!("cannot reach {}: {why}", m.name), "hc machine ls");
        let key: EndpointId = m
            .target
            .strip_prefix(TARGET)
            .unwrap_or_default()
            .parse()
            .map_err(|_| RpcError::invalid_params("invalid Home key"))?;
        if !self.trusts(key) {
            return Err(unavailable("Home membership removed".into()));
        }
        let relay = self.addr.server.relay_url().map_err(|e| unavailable(e.to_string()))?;
        let mut addr = EndpointAddr::new(key).with_relay_url(relay);
        if let Some(hints) = self.view.lock().unwrap().1.get(&key) {
            for hint in hints {
                addr = addr.with_ip_addr(*hint);
            }
        }
        let conn = tokio::time::timeout(Duration::from_secs(10), self.endpoint.connect(addr, CORE_ALPN))
            .await
            .map_err(|_| unavailable("no answer within 10 s".into()))?
            .map_err(|e| unavailable(e.to_string()))?;
        let peer = self.keep(conn).map_err(|e| unavailable(e.to_string()))?;
        net::log_paths(peer.conn.clone(), key);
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
                peer.conn.close(1u32.into(), b"Home hello failed");
                match failure {
                    Ok(Err(e)) => Err(e),
                    _ => Err(unavailable("no hello within 5 s".into())),
                }
            }
        }
    }
}

pub(crate) async fn start(core: Arc<Core>) {
    if let Err(e) = run(&core).await {
        eprintln!("core: Home unavailable: {e}");
    }
}

async fn run(core: &Arc<Core>) -> io::Result<()> {
    let mut local = loop {
        if let Some(saved) = read_state::<Option<Local>>(&core.paths.state.join("home-member.json"))?
            && saved.snapshot.is_some()
        {
            break saved;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let key = SecretKey::from_bytes(&local.key);
    let snapshot = local.snapshot.as_ref().unwrap();
    let book = snapshot.book.verify(local.home.key)?;
    let Some(member) = book.members.get(&key.public()) else {
        return Err(error("this core was removed from Home"));
    };
    if member.core.as_ref().is_none_or(|info| info.id != core.info.id) {
        return Err(error("Home enrollment does not belong to this core"));
    }
    let port_file = core.paths.state.join("home-udp.json");
    let port = read_state::<Option<u16>>(&port_file)?.unwrap_or(0);
    let bind = SocketAddr::new(local.home.server.bind_ip().into(), port);
    let endpoint = net::endpoint(key, &[CORE_ALPN], Some(&local.home), Some(bind), false).await?;
    if port == 0 {
        let port = endpoint.bound_sockets().first().ok_or_else(|| error("no Home UDP socket"))?.port();
        write_atomic(&port_file, &serde_json::to_vec(&port)?)?;
    }
    let home =
        Arc::new(Home { addr: local.home.clone(), endpoint, view: Default::default(), lines: Default::default() });
    core.home.set(home.clone()).map_err(|_| error("Home endpoint already started"))?;
    home.apply(core, book, snapshot.hints.clone());
    tokio::spawn(home.clone().accept(core.clone()));
    loop {
        let _ = home.control(core, &mut local).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
