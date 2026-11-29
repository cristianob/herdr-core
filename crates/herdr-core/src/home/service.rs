use super::book::{self, Book, Enroll, Hints, HomeAddr, Invite, Server, SignedBook, Snapshot};
use super::net::{self, HOME_ALPN, error};
use crate::paths::{Paths, write_atomic};
use crate::platform::{self, AsyncListener};
use clap::{Args, Subcommand};
use iroh::{EndpointId, SecretKey};
use iroh_relay::server::{Access, AccessControl, ClientRequest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod https;

#[derive(Subcommand)]
pub enum HomeCmd {
    /// Create and start a Home on this machine.
    Init {
        /// IPv4 address clients will use.
        #[arg(long, required_unless_present = "host", conflicts_with = "host")]
        ip: Option<Ipv4Addr>,
        /// DNS name clients will use.
        #[arg(long)]
        host: Option<String>,
        /// HTTPS and relay port.
        #[arg(long, default_value_t = 443)]
        port: u16,
        /// Optional UDP port for QUIC address discovery.
        #[arg(long)]
        qad_port: Option<u16>,
    },
    /// Run this Home in the foreground.
    Serve,
    /// Print a one-use invitation that expires in ten minutes.
    Invite,
    /// List enrolled devices.
    Ls,
    /// Remove a device and close its relay connections.
    Rm {
        /// Member name or key.
        member: String,
    },
    /// Stop this Home process.
    Stop,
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
    state: PathBuf,
    socket: PathBuf,
}

impl Location {
    fn new(paths: &Paths) -> Self {
        let state = paths.state.join("home");
        let socket = paths.socket.with_extension("home.sock");
        Self { state, socket }
    }
}

#[derive(Serialize, Deserialize)]
struct State {
    addr: HomeAddr,
    key: [u8; 32],
    cert: Vec<u8>,
    ca: Vec<u8>,
    leaf_key: Vec<u8>,
    book: Book,
    invites: BTreeMap<String, Redemption>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Redemption {
    deadline: u64,
    used_by: Option<EndpointId>,
}

struct Shared {
    path: PathBuf,
    state: Mutex<State>,
    hints: Mutex<Hints>,
    updates: tokio::sync::watch::Sender<()>,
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
        if id == state.addr.key || state.book.members.contains_key(&id) {
            Access::Allow
        } else {
            Access::Deny { reason: None }
        }
    }
}

fn clock() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn token_hash(token: &str) -> String {
    book::hash(token).iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn snapshot(&self, state: &State) -> io::Result<Snapshot> {
        Ok(Snapshot {
            book: SignedBook::new(&state.book, &SecretKey::from_bytes(&state.key))?,
            hints: self.hints.lock().unwrap().clone(),
        })
    }

    fn invite(&self) -> io::Result<Value> {
        let token = format!("{}{}", platform::random_hex(), platform::random_hex());
        let mut state = self.lock();
        let now = clock();
        let mut invites = state.invites.clone();
        invites.retain(|_, value| value.deadline > now);
        invites.insert(token_hash(&token), Redemption { deadline: now + 600, used_by: None });
        self.persist(&mut state, None, invites)?;
        let payload = Invite { home: state.addr.clone(), token }.encode()?;
        Ok(json!({"token": payload, "expires_in_secs": 600}))
    }

    fn enroll(&self, enroll: Enroll) -> io::Result<Snapshot> {
        let mut state = self.lock();
        let token = token_hash(&enroll.token);
        let redemption = state
            .invites
            .get(&token)
            .filter(|invite| invite.deadline > clock())
            .ok_or_else(|| error("invitation is invalid or expired"))?;
        enroll.verify(state.addr.key)?;
        let member = enroll.member;
        if let Some(key) = redemption.used_by {
            return if key == member.key && state.book.members.contains_key(&key) {
                self.snapshot(&state)
            } else {
                Err(error("invitation has already been used"))
            };
        }
        crate::addr::check_name(&member.name).map_err(|e| error(e.message))?;
        if member.key == state.addr.key || state.book.members.contains_key(&member.key) {
            return Err(error("this key already belongs to the Home"));
        }
        if let Some(core) = &member.core {
            crate::addr::check_name(&core.name).map_err(|e| error(e.message))?;
            if core.id.len() != 32 || !core.id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(error("invalid core id"));
            }
        }
        if state
            .book
            .members
            .values()
            .any(|m| m.name == member.name || matches!((&m.core, &member.core), (Some(a), Some(b)) if a.id == b.id))
        {
            return Err(error("a Home member already uses that name or core id"));
        }
        if state.book.members.len() >= 128 {
            return Err(error("Home has reached its member limit"));
        }
        let mut book = state.book.clone();
        book.revision += 1;
        let mut invites = state.invites.clone();
        invites.get_mut(&token).unwrap().used_by = Some(member.key);
        book.members.insert(member.key, member);
        self.persist(&mut state, Some(book), invites)?;
        self.updates.send_replace(());
        self.snapshot(&state)
    }

    fn remove(&self, member: &str) -> io::Result<EndpointId> {
        let mut state = self.lock();
        let key = state
            .book
            .members
            .values()
            .find(|m| m.name == member || m.key.to_string() == member)
            .ok_or_else(|| error("no such Home member"))?
            .key;
        let mut book = state.book.clone();
        book.revision += 1;
        book.members.remove(&key);
        let invites = state.invites.clone();
        self.persist(&mut state, Some(book), invites)?;
        self.hints.lock().unwrap().remove(&key);
        self.updates.send_replace(());
        Ok(key)
    }

    fn persist(&self, state: &mut State, book: Option<Book>, invites: BTreeMap<String, Redemption>) -> io::Result<()> {
        let old_book = book.map(|book| std::mem::replace(&mut state.book, book));
        let old_invites = std::mem::replace(&mut state.invites, invites);
        let saved = save(&self.path, state);
        if saved.is_err() {
            state.invites = old_invites;
            if let Some(book) = old_book {
                state.book = book;
            }
        }
        saved
    }

    async fn control(&self, conn: &iroh::endpoint::Connection) -> io::Result<()> {
        let id = conn.remote_id();
        let member = self.lock().book.members.get(&id).cloned().ok_or_else(|| error("unknown member"))?;
        let (mut tx, mut rx) =
            tokio::time::timeout(Duration::from_secs(5), conn.accept_bi()).await.map_err(error)?.map_err(error)?;
        let announce = async {
            loop {
                let mut addresses: Vec<SocketAddr> = book::read(&mut rx, book::MAX_JOIN).await?;
                addresses.truncate(32);
                addresses.sort_unstable();
                addresses.dedup();
                if member.core.is_some() && self.lock().book.members.contains_key(&id) {
                    let previous = self.hints.lock().unwrap().insert(id, addresses.clone());
                    if previous.as_ref() != Some(&addresses) {
                        self.updates.send_replace(());
                    }
                }
            }
        };
        let push = async {
            let mut updates = self.updates.subscribe();
            loop {
                let snapshot = {
                    let state = self.lock();
                    if !state.book.members.contains_key(&id) {
                        return Err(error("Home membership removed"));
                    }
                    self.snapshot(&state)?
                };
                book::write(&mut tx, &snapshot).await?;
                updates.changed().await.map_err(error)?;
            }
        };
        tokio::select! { result = announce => result, result = push => result }
    }
}

fn save(path: &Path, state: &State) -> io::Result<()> {
    write_atomic(path, &serde_json::to_vec(state)?)
}

impl State {
    fn new(server: Server, qad: Option<u16>) -> io::Result<Self> {
        let (cert, ca, leaf_key) = https::certificates(&server.host)?;
        let key = SecretKey::generate();
        Ok(Self {
            addr: HomeAddr { server, qad, ca_sha256: book::hash(&ca), key: key.public() },
            key: key.to_bytes(),
            cert,
            ca,
            leaf_key,
            book: Book::default(),
            invites: BTreeMap::new(),
        })
    }
}

pub fn run(paths: &Paths, cmd: HomeCmd) -> io::Result<Value> {
    let location = Location::new(paths);
    let file = location.state.join("home.json");
    match cmd {
        HomeCmd::Serve => {
            runtime()?.block_on(serve(location))?;
            Ok(Value::Null)
        }
        HomeCmd::Init { ip, host, port, qad_port } => {
            let host = host.or_else(|| ip.map(|ip| ip.to_string())).ok_or_else(|| error("give --host or --ip"))?;
            let server = Server::try_from(format!("{host}:{port}"))?;
            if qad_port == Some(0) {
                return Err(error("the UDP port must be nonzero"));
            }
            platform::private_dir(&location.state)?;
            platform::private_dir(location.socket.parent().expect("socket has a parent"))?;
            let _init = lock_file(location.state.join("init.lock"))?;
            match std::fs::read(&file) {
                Ok(bytes) => {
                    let state: State = serde_json::from_slice(&bytes)?;
                    if state.addr.server != server || state.addr.qad != qad_port {
                        return Err(error("Home was initialized with a different address"));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => save(&file, &State::new(server.clone(), qad_port)?)?,
                Err(e) => return Err(e),
            }
            if platform::connect(&location.socket).is_err() {
                let log =
                    std::fs::OpenOptions::new().create(true).append(true).open(location.state.join("home.log"))?;
                let mut cmd = std::process::Command::new(std::env::current_exe()?);
                cmd.args(["home", "serve"]);
                platform::spawn_detached(cmd, log, false)?;
            }
            crate::client::wait_for_socket(&location.socket, "Home").map_err(error)?;
            Ok(json!({"listening": server, "qad_port": qad_port}))
        }
        HomeCmd::Ls => manage(&location, json!({"method": "ls"})),
        HomeCmd::Invite => manage(&location, json!({"method": "invite"})),
        HomeCmd::Rm { member } => manage(&location, json!({"method": "rm", "member": member})),
        HomeCmd::Stop => manage(&location, json!({"method": "stop"})),
    }
}

pub(super) fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()
}

fn lock_file(path: PathBuf) -> io::Result<std::fs::File> {
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path)?;
    if !platform::try_lock(&lock) {
        return Err(error("another Home operation is running"));
    }
    Ok(lock)
}

fn manage(location: &Location, request: Value) -> io::Result<Value> {
    let mut stream = platform::connect(&location.socket).map_err(|e| error(format!("Home is not running: {e}")))?;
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
    let _running = lock_file(location.state.join("home.lock"))?;
    let path = location.state.join("home.json");
    let state: State = serde_json::from_slice(&std::fs::read(&path)?)?;
    let addr = state.addr.clone();
    let key = SecretKey::from_bytes(&state.key);
    let bind = SocketAddr::new(addr.server.bind_ip().into(), addr.server.port);
    let tls = https::server_tls(&state)?;
    let shared = Arc::new(Shared {
        path,
        state: Mutex::new(state),
        hints: Default::default(),
        updates: tokio::sync::watch::channel(()).0,
    });
    let (http, relay, _qad) = https::listen(shared.clone(), &tls, bind, addr.qad).await?;
    let term = platform::termination();
    tokio::pin!(term);
    let endpoint = net::endpoint(key, &[HOME_ALPN], Some(&addr), None, true).await?;
    let mut local = AsyncListener::serve(AsyncListener::bind(&location.socket)?)?;
    let stop = Arc::new(tokio::sync::Notify::new());
    let mut tasks = tokio::task::JoinSet::new();
    let result = loop {
        tokio::select! {
            socket = local.accept() => {
                let (rx, tx) = match socket { Ok(socket) => socket, Err(e) => break Err(e) };
                tasks.spawn(local_request(shared.clone(), relay.clone(), stop.clone(), rx, tx));
            }
            connection = endpoint.accept() => {
                let Some(connection) = connection else { break Err(error("Home endpoint closed")); };
                let shared = shared.clone();
                tasks.spawn(async move {
                    if let Ok(conn) = connection.await {
                        let _ = shared.control(&conn).await;
                        conn.close(0u32.into(), b"Home control closed");
                    }
                });
            }
            result = http.accept() => {
                let (stream, _) = match result { Ok(socket) => socket, Err(e) => break Err(e) };
                tasks.spawn(https::connection(stream, shared.clone(), relay.clone(), https::acceptor(&tls)));
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            _ = stop.notified() => break Ok(()),
            _ = &mut term => break Ok(()),
        }
    };
    platform::remove_endpoint(&location.socket);
    result
}

async fn local_request(
    shared: Arc<Shared>,
    relay: iroh_relay::server::http_server::RelayService,
    stop: Arc<tokio::sync::Notify>,
    mut rx: platform::AsyncRead,
    mut tx: platform::AsyncWrite,
) {
    let Ok(Ok(request)) =
        tokio::time::timeout(Duration::from_secs(5), book::read::<Value>(&mut rx, book::MAX_JOIN)).await
    else {
        return;
    };
    let result = match request["method"].as_str() {
        Some("invite") => shared.invite(),
        Some("ls") => Ok(json!({"members": shared.lock().book.members.values().collect::<Vec<_>>()})),
        Some("rm") => shared.remove(request["member"].as_str().unwrap_or_default()).map(|key| {
            relay.clients().disconnect(key, None);
            json!({"removed": key})
        }),
        Some("stop") => Ok(json!({"stopped": true})),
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
