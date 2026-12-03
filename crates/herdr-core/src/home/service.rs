use super::book::{self, Enroll, HomeAddr, Invite, LeaveRequest, RemovalProbe, Revocation, Server, Snapshot, clock};
use super::net::{self, HOME_ALPN, error};
use crate::paths::{Paths, write_secret};
use crate::platform::{self, AsyncListener};
use clap::{Args, Subcommand, ValueEnum};
use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

mod add;
mod https;
mod state;
#[cfg(test)]
mod tests;

pub use add::HomeAddArgs;
use state::{HINT_FLUSH_INTERVAL, Shared, State, inbound_names, kick_removed};

const START_ERROR: &str = "HC_HOME_START_ERROR";
const START_SOCKET: &str = "HC_HOME_START_SOCKET";
const DEFAULT_PRIVATE_PORT: u16 = 7501;
const MAX_CONTROL_TASKS: usize = 256;
const ACCEPT_LOG_INTERVAL: Duration = Duration::from_secs(5);

struct ErrorLogThrottle {
    last: Option<std::time::Instant>,
    suppressed: u64,
}

impl ErrorLogThrottle {
    fn new() -> Self {
        Self { last: None, suppressed: 0 }
    }

    fn log(&mut self, prefix: &str, err: &io::Error) {
        let now = std::time::Instant::now();
        match self.last {
            Some(prev) if now.saturating_duration_since(prev) < ACCEPT_LOG_INTERVAL => {
                self.suppressed += 1;
            }
            _ => {
                if self.suppressed > 0 {
                    eprintln!("{prefix}: {err} (+{} suppressed)", self.suppressed);
                    self.suppressed = 0;
                } else {
                    eprintln!("{prefix}: {err}");
                }
                self.last = Some(now);
            }
        }
    }
}

#[derive(Subcommand)]
pub enum HomeCmd {
    /// Create and start a Home on this machine (private LAN/tailnet by default; pass --ip or --host for public with relay).
    #[command(
        after_help = "Anyone with a shell as the OS user running Home can manage it. Run untrusted sandboxes under a separate OS account."
    )]
    Init {
        /// Public IPv4 or IPv6 address clients will use (enables the relay).
        #[arg(long, conflicts_with = "host")]
        ip: Option<IpAddr>,
        /// Public DNS name clients will use (enables the relay).
        #[arg(long)]
        host: Option<String>,
        /// Port to listen on (default: 7501 private, 443 public).
        #[arg(long)]
        port: Option<u16>,
    },
    /// Run this Home in the foreground.
    #[command(hide = true)]
    Serve,
    /// Print a one-use invitation that expires in ten minutes.
    Invite(InviteArgs),
    /// Add a machine to your Home over SSH (installs Herdr there when missing).
    Add(HomeAddArgs),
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
        /// Whether this member can open, read, or control terminals on other machines (when off, helpers started on it can only send reports to their parent terminal).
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
    /// Enroll a temporary sandbox (defaults to outbound off; override with `--outbound on`).
    #[arg(long, requires = "ttl", conflicts_with_all = ["list", "cancel"])]
    pub(super) temp: bool,
    /// Sandbox lifetime from joining, e.g. 30m or 4h.
    #[arg(long, requires = "temp", value_parser = ttl, conflicts_with_all = ["list", "cancel"])]
    pub(super) ttl: Option<u64>,
    /// Who can open terminals here: everyone, nobody, or comma-separated members.
    #[arg(long, value_delimiter = ',', conflicts_with_all = ["list", "cancel"])]
    pub(super) inbound: Vec<String>,
    /// Whether the enrolled member can open, read, or control terminals on other machines.
    #[arg(long, conflicts_with_all = ["list", "cancel"])]
    #[serde(default)]
    pub(super) outbound: Option<Outbound>,
    /// List pending unused invitations without printing their secret codes.
    #[arg(long, conflicts_with = "cancel")]
    #[serde(default)]
    pub(super) list: bool,
    /// Cancel pending unused invitations (all, or pass an id prefix from --list).
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    #[serde(default)]
    pub(super) cancel: Option<String>,
    /// Query whether a specific invitation id prefix was redeemed (internal, used by `hc home add`).
    #[arg(long, hide = true, value_name = "ID", conflicts_with_all = ["temp", "ttl", "inbound", "outbound", "list", "cancel"])]
    #[serde(default)]
    pub(super) status: Option<String>,
}

impl InviteArgs {
    pub(crate) fn is_restricted(&self) -> bool {
        self.temp || !self.inbound.is_empty() || matches!(self.outbound, Some(Outbound::Off))
    }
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
    /// An invite code (`herdr-home/0:...`) or an SSH host running the Home (e.g. `rohan`).
    pub(super) target: Option<String>,
    /// Name other members will see.
    #[arg(long)]
    pub(super) name: Option<String>,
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

fn rpc_io(e: crate::rpc::RpcError) -> io::Error {
    if e.hint.trim().is_empty() { error(e.message) } else { error(format!("{} ({})", e.message, e.hint.trim())) }
}

fn is_no_local_home(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused)
}

fn validate_member_selector(member: &str) -> io::Result<()> {
    if crate::addr::check_name(member).is_ok() || member.parse::<iroh::EndpointId>().is_ok() {
        Ok(())
    } else {
        Err(error(format!("invalid Home member {member:?}")))
    }
}

fn invite_cli_args(args: &InviteArgs) -> io::Result<Vec<String>> {
    let mut cmd = vec!["--json".into(), "home".into(), "invite".into()];
    if args.list {
        cmd.push("--list".into());
    } else if let Some(prefix) = &args.cancel {
        cmd.push("--cancel".into());
        if !prefix.is_empty() {
            if !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(error(format!("invalid invitation id prefix {prefix:?}")));
            }
            cmd.push(prefix.clone());
        }
    } else if let Some(id) = &args.status {
        if !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(error(format!("invalid invitation id {id:?}")));
        }
        cmd.push("--status".into());
        cmd.push(id.clone());
    } else {
        if args.temp {
            cmd.push("--temp".into());
            if let Some(secs) = args.ttl {
                cmd.push("--ttl".into());
                cmd.push(format!("{secs}s"));
            }
        }
        if !args.inbound.is_empty() {
            add::validate_inbound_selectors(&args.inbound)?;
            cmd.push("--inbound".into());
            cmd.push(args.inbound.join(","));
        }
        if let Some(outbound) = args.outbound {
            cmd.push("--outbound".into());
            cmd.push(match outbound {
                Outbound::On => "on".into(),
                Outbound::Off => "off".into(),
            });
        }
    }
    Ok(cmd)
}

fn invoke_invite(location: &Location, args: InviteArgs) -> io::Result<Value> {
    if args.list {
        let out = manage(location, json!({"method": "invite_list"}))?;
        if !out["invites"].is_array() {
            return Err(error("Home returned an unexpected response to --list (update the Home service)"));
        }
        return Ok(out);
    }
    if let Some(prefix) = args.cancel {
        let out = manage(location, json!({"method": "invite_cancel", "prefix": prefix}))?;
        if !out["cancelled"].is_u64() {
            return Err(error("Home returned an unexpected response to --cancel (update the Home service)"));
        }
        return Ok(out);
    }
    if let Some(id) = args.status {
        let out = manage(location, json!({"method": "invite_status", "id": id}))?;
        if !out["used"].is_boolean() {
            return Err(error("Home returned an unexpected response to --status (update the Home service)"));
        }
        return Ok(out);
    }
    let want_outbound_off = match args.outbound {
        Some(Outbound::On) => false,
        Some(Outbound::Off) => true,
        None => args.temp,
    };
    let method = if args.outbound.is_some() { "invite_with_policy" } else { "invite" };
    let out = manage(location, json!({"method": method, "args": args}))?;
    if !out["token"].is_string() {
        return Err(error("Home returned an unexpected invitation response"));
    }
    if want_outbound_off && args.outbound.is_some() && out["outbound_off"] != true {
        return Err(error("Home service does not support --outbound off on invitations; update the Home service"));
    }
    Ok(out)
}

fn manage_or_remote(location: &Location, request: Value, remote_args: &[String]) -> io::Result<Value> {
    match manage(location, request) {
        Ok(val) => Ok(val),
        Err(err) if is_no_local_home(&err) => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            add::remote_manage(&paths, remote_args, err)
        }
        Err(err) => Err(err),
    }
}

pub fn run(cmd: HomeCmd) -> io::Result<Value> {
    let location = Location::new()?;
    let file = location.state.join("home.json");
    match cmd {
        HomeCmd::Serve => {
            let startup_failure =
                std::env::var_os(START_ERROR).map(PathBuf::from).unwrap_or_else(|| location.state.join("start-error"));
            let result = serve_runtime().and_then(|runtime| runtime.block_on(serve(location, &startup_failure)));
            if let Err(reason) = &result {
                let _ = write_secret(&startup_failure, reason.to_string().as_bytes());
            }
            result.map(|()| Value::Null)
        }
        HomeCmd::Init { ip, host, port } => {
            let result = init(&location, &file, ip, host, port);
            if let Err(err) = &result
                && file.exists()
                && let Ok(mut log) =
                    std::fs::OpenOptions::new().create(true).append(true).open(location.state.join("home.log"))
            {
                let _ = writeln!(log, "Home: init failed: {err}");
            }
            result
        }
        HomeCmd::Ls => {
            manage_or_remote(&location, json!({"method": "ls"}), &["--json".into(), "home".into(), "ls".into()])
        }
        HomeCmd::Invite(args) => {
            let remote_args = invite_cli_args(&args)?;
            match invoke_invite(&location, args) {
                Ok(val) => Ok(val),
                Err(err) if is_no_local_home(&err) => {
                    let paths = Paths::from_env().map_err(|e| error(e.message))?;
                    add::remote_manage(&paths, &remote_args, err)
                }
                Err(err) => Err(err),
            }
        }
        HomeCmd::Add(args) => add::run(&location, args),
        HomeCmd::Rm { member } => match manage(&location, json!({"method": "rm", "member": member})) {
            Ok(val) => Ok(val),
            Err(err) if is_no_local_home(&err) => {
                validate_member_selector(&member)?;
                let paths = Paths::from_env().map_err(|e| error(e.message))?;
                add::remote_manage(&paths, &["--json".into(), "home".into(), "rm".into(), member], err)
            }
            Err(err) => Err(err),
        },
        HomeCmd::Access { member, inbound, outbound } => {
            match manage(
                &location,
                json!({"method": "access", "member": member, "inbound": inbound, "outbound": outbound}),
            ) {
                Ok(val) => Ok(val),
                Err(err) if is_no_local_home(&err) => {
                    validate_member_selector(&member)?;
                    add::validate_inbound_selectors(&inbound)?;
                    let mut remote_args = vec!["--json".into(), "home".into(), "access".into(), member];
                    if !inbound.is_empty() {
                        remote_args.push("--inbound".into());
                        remote_args.push(inbound.join(","));
                    }
                    if let Some(outbound) = outbound {
                        remote_args.push("--outbound".into());
                        remote_args.push(match outbound {
                            Outbound::On => "on".into(),
                            Outbound::Off => "off".into(),
                        });
                    }
                    let paths = Paths::from_env().map_err(|e| error(e.message))?;
                    add::remote_manage(&paths, &remote_args, err)
                }
                Err(err) => Err(err),
            }
        }
        HomeCmd::Block(params) => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            let stream = crate::client::connect_or_start(&paths).map_err(|e| error(e.message))?;
            crate::client::call(&stream, "home.block", serde_json::to_value(params)?).map_err(rpc_io)
        }
        HomeCmd::Status => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            let stream = crate::client::connect_or_start(&paths).map_err(|e| error(e.message))?;
            crate::client::call(&stream, "home.status", json!({})).map_err(rpc_io)
        }
        HomeCmd::Leave => {
            let paths = Paths::from_env().map_err(|e| error(e.message))?;
            if let Some(stream) = crate::client::connect_existing(&paths) {
                crate::client::call(&stream, "home.leave", json!({})).map_err(rpc_io)
            } else {
                serde_json::to_value(super::member::leave_offline(&paths)?).map_err(Into::into)
            }
        }
        HomeCmd::Stop => {
            let result = stop_process(&location);
            platform::disable_home_service(&location.session);
            result
        }
    }
}

fn default_qad(server: &Server, relay_off: bool) -> Option<u16> {
    if relay_off {
        return None;
    }
    if !platform::QAD_IPV6_LOOPBACK && server.host.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| ip.is_loopback()) {
        return None;
    }
    Some(server.port)
}

/// Spawns `hc home serve` with the same environment isolation core autostart uses.
fn spawn_home(exe: &Path, location: &Location, log: &Path, startup_failure: Option<&Path>) -> io::Result<()> {
    let mut cmd = std::process::Command::new(exe);
    let clean = platform::core_environment(&mut cmd, &location.state, true);
    cmd.args(["home", "serve"]);
    if let Some(failure) = startup_failure {
        cmd.env(START_SOCKET, &location.socket).env(START_ERROR, failure);
    }
    crate::client::spawn_service(cmd, log, clean)
}

fn init(
    location: &Location,
    file: &Path,
    ip: Option<IpAddr>,
    host: Option<String>,
    port: Option<u16>,
) -> io::Result<Value> {
    let paths = Paths::from_env().map_err(|e| error(e.message))?;
    platform::tighten_private_dir(&location.state)?;
    platform::tighten_private_dir(location.socket.parent().expect("socket has a parent"))?;
    let _init = lock_file(location.state.join("init.lock"))?;
    let rt = runtime()?;
    let public_arg = host.or_else(|| ip.map(|ip| ip.to_string()));
    let pick_private = || {
        rt.block_on(net::private_ips())
            .into_iter()
            .next()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .to_string()
    };
    let (mut state, server, relay_off, fresh) = match std::fs::read(file) {
        Ok(bytes) => {
            let saved = serde_json::from_slice::<State>(&bytes)?;
            let (req_host, req_port, req_relay_off) = match public_arg {
                Some(host) => {
                    (host, port.unwrap_or(if saved.addr.relay_off { 443 } else { saved.addr.server.port }), false)
                }
                None if saved.addr.relay_off => {
                    (saved.addr.server.host.clone(), port.unwrap_or(saved.addr.server.port), true)
                }
                None => (pick_private(), port.unwrap_or(DEFAULT_PRIVATE_PORT), true),
            };
            let req_server = Server::new(req_host, req_port)?;
            (saved, req_server, req_relay_off, false)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let (server, relay_off) = match public_arg {
                Some(host) => (Server::new(host, port.unwrap_or(443))?, false),
                None => (Server::new(pick_private(), port.unwrap_or(DEFAULT_PRIVATE_PORT))?, true),
            };
            let qad_port = default_qad(&server, relay_off);
            let fresh = State::new(server.clone(), qad_port, relay_off)?;
            (fresh, server, relay_off, true)
        }
        Err(e) => return Err(e),
    };
    let moved = !fresh && (state.addr.server != server || state.addr.relay_off != relay_off);
    let qad_port = if !fresh && !moved { state.addr.qad } else { default_qad(&server, relay_off) };
    if let Ok(status) = manage(location, json!({"method": "status"})) {
        if let Some(waiting) = status["waiting"].as_str() {
            return Err(error(format!("Home is running but {waiting}")));
        }
        if moved {
            return Err(error("stop the Home before changing its address"));
        }
    } else {
        let _running = lock_file(location.state.join("home.lock"))?;
        let mut candidate = state.addr.clone();
        candidate.server = server.clone();
        candidate.qad = qad_port;
        candidate.relay_off = relay_off;
        let binds = rt.block_on(net::binds_for_home(&candidate, server.port, server.port))?;
        https::check_binds(&binds, &candidate)?;
        let known = rt.block_on(net::known_servers(&server, relay_off));
        state.addr.server = server.clone();
        state.addr.qad = qad_port;
        state.addr.relay_off = relay_off;
        let changed = state.set_known(known);
        if moved || changed || state.renewal_due() {
            https::issue_leaf(&mut state)?;
        }
        state.include_owner(file, &paths, fresh)?;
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
            spawn_home(&exe, location, &log, Some(&startup_failure))?;
        }
        crate::client::wait_for_startup(&location.socket, "Home", || std::fs::read_to_string(&startup_failure).ok())
            .map_err(error)?;
        confirm_listening(location, &startup_failure, &log)?;
    }
    let mut out = json!({
        "listening": server,
        "qad_port": qad_port,
        "relay_off": relay_off,
        "designated_core": state.designated,
    });
    if moved {
        out["moved"] = true.into();
    }
    if !relay_off {
        let (keeps_running_after_logout, logout_linger_user) = rt.block_on(platform::home_logout_linger());
        if let Some(keeps) = keeps_running_after_logout {
            out["keeps_running_after_logout"] = keeps.into();
        }
        if let Some(user) = logout_linger_user {
            out["logout_linger_user"] = user.into();
        }
    }
    Ok(out)
}

fn confirm_listening(location: &Location, startup_failure: &Path, log: &Path) -> io::Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match manage(location, json!({"method": "status"})) {
            Ok(status) => match status["waiting"].as_str() {
                None => return Ok(()),
                Some(msg) if msg.starts_with("starting on ") && std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Some(msg) => return Err(error(format!("Home is running but {msg}"))),
            },
            Err(_) => {
                if let Ok(reason) = std::fs::read_to_string(startup_failure) {
                    let reason = reason.trim();
                    if !reason.is_empty() {
                        return Err(error(reason));
                    }
                }
                return Err(error(format!("Home exited during startup; see {}", log.display())));
            }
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

fn serve_runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()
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

async fn serve(location: Location, startup_failure: &Path) -> io::Result<()> {
    platform::raise_nofile_limit();
    let interactive_init = std::env::var_os(START_ERROR).is_some();
    platform::tighten_private_dir(&location.state)?;
    platform::tighten_private_dir(location.socket.parent().expect("socket has a parent"))?;
    let _running = lock_file(location.state.join("home.lock"))?;
    if platform::connect(&location.socket).is_ok() {
        return Err(error("another Home is already listening on this socket"));
    }
    let path = location.state.join("home.json");
    let mut state: State = serde_json::from_slice(&std::fs::read(&path)?)?;
    let paths = Paths::from_env()
        .map_err(|e| error(format!("cannot locate member cache for rollback check: {}", e.message)))?;
    let cached = super::member::cached_revision(&paths, &state.addr).map_err(|e| {
        error(format!(
            "cannot verify this device's cached Home membership for rollback check: {e} (fix or remove home-member.json, or remove home.json and create a fresh Home)"
        ))
    })?;
    if let Some(cached) = cached
        && state.book.revision < cached
    {
        return Err(error(
            "Home state is older than this device's cached member list; refusing to start a restored backup (run `hc home leave` on this device, remove home.json, and create a fresh Home instead)",
        ));
    }
    let mut save_state = state.sync_host();
    if https::leaf_needs_migration(&state) || state.renewal_due() {
        https::issue_leaf(&mut state)?;
        save_state = true;
    }
    if save_state {
        state::save(&path, &state)?;
    }
    let addr = state.addr.clone();
    let key = SecretKey::from_bytes(&state.key);
    let (tls, leaf) = https::server_tls(&state)?;
    let shared = Arc::new(Shared::new(path, state));
    *shared.waiting.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!("starting on {}", addr.server));
    let term = platform::termination();
    tokio::pin!(term);
    let stop = Arc::new(tokio::sync::Notify::new());
    let mut local = AsyncListener::serve(AsyncListener::bind(&location.socket)?)?;
    let control_task = tokio::spawn({
        let (shared, stop) = (shared.clone(), stop.clone());
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            let mut accept_errors = ErrorLogThrottle::new();
            loop {
                tokio::select! {
                    socket = local.accept() => match socket {
                        Ok((rx, tx)) => {
                            tasks.spawn(local_request(shared.clone(), stop.clone(), rx, tx));
                        }
                        Err(e) => {
                            accept_errors.log("Home: local accept error", &e);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    },
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
        }
    });
    let local_relay = addr.relay_loopback();
    let bound = {
        let mut backoff = Duration::from_secs(1);
        loop {
            let attempt = async {
                let binds = net::binds_for_home(&addr, addr.server.port, addr.server.port).await?;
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
                Ok((http, relay, qad, endpoint)) => {
                    let _ = shared.relay.set(relay.clone());
                    *shared.waiting.lock().unwrap_or_else(|p| p.into_inner()) = None;
                    break Ok(Some((http, relay, qad, endpoint)));
                }
                Err(err) if !interactive_init && net::is_transient_bind_error(&err) => {
                    let message = format!("waiting for {}: {err}", addr.server);
                    *shared.waiting.lock().unwrap_or_else(|p| p.into_inner()) = Some(message);
                    eprintln!("Home: startup bind failed (retrying in {}s): {err}", backoff.as_secs());
                    tokio::select! {
                        _ = stop.notified() => break Ok(None),
                        _ = &mut term => break Ok(None),
                        _ = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                        }
                        _ = net::wait_network_change() => {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            backoff = Duration::from_secs(1);
                        }
                    }
                }
                Err(err) => break Err(err),
            }
        }
    };
    let result = match bound {
        Ok(None) => Ok(()),
        Err(err) => {
            let _ = write_secret(startup_failure, err.to_string().as_bytes());
            Err(err)
        }
        Ok(Some((http, relay, _qad, endpoint))) => {
            let _ = std::fs::remove_file(startup_failure);
            let mut tasks = tokio::task::JoinSet::new();
            let mut https_tasks = tokio::task::JoinSet::new();
            let conn_limit = Arc::new(https::ConnLimit::default());
            let mut accept_delay: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
            let mut https_errors = ErrorLogThrottle::new();
            let expiry = shared.expire_members(&relay);
            tokio::pin!(expiry);
            let maintenance_task = tokio::spawn({
                let (shared, leaf) = (shared.clone(), leaf.clone());
                async move {
                    let mut certificates = tokio::time::interval(Duration::from_secs(60));
                    certificates.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        certificates.tick().await;
                        if let Err(e) = shared.refresh_leaf(&leaf).await {
                            eprintln!("Home: cannot renew its certificate: {e}");
                        }
                    }
                }
            });
            let mut hint_tick = tokio::time::interval(HINT_FLUSH_INTERVAL);
            hint_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut http_turn = 0usize;
            let outcome = loop {
                tokio::select! {
                    connection = endpoint.accept(), if tasks.len() < MAX_CONTROL_TASKS => {
                        let Some(connection) = connection else { break Err(error("Home endpoint closed")); };
                        if !net::allows_incoming(&addr, &connection.remote_addr()) {
                            connection.ignore();
                            continue;
                        }
                        let shared = shared.clone();
                        tasks.spawn(async move {
                            if let Ok(conn) = connection.await.inspect_err(net::log_incoming_kx_mismatch) {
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
                    result = https::accept(&http, &mut http_turn), if accept_delay.is_none() && https_tasks.len() < https::MAX_HTTPS_TASKS => match result {
                        Ok((stream, peer_ip)) => {
                            if !stream.peer_addr().ok().is_some_and(|peer| addr.allows_ip(peer.ip())) {
                                drop(stream);
                                continue;
                            }
                            if let Some(guard) = conn_limit.try_acquire(peer_ip) {
                                https_tasks.spawn(https::connection(
                                    stream,
                                    guard,
                                    shared.clone(),
                                    relay.clone(),
                                    https::acceptor(&tls),
                                ));
                            }
                        }
                        Err(e) => {
                            https_errors.log("Home: HTTPS accept error", &e);
                            accept_delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(50))));
                        }
                    },
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                    Some(_) = https_tasks.join_next(), if !https_tasks.is_empty() => {},
                    _ = &mut expiry => unreachable!(),
                    _ = hint_tick.tick() => shared.flush_hints(),
                    _ = stop.notified() => break Ok(()),
                    _ = &mut term => break Ok(()),
                }
            };
            maintenance_task.abort();
            outcome
        }
    };
    control_task.abort();
    platform::remove_endpoint(&location.socket);
    result
}

async fn local_request(
    shared: Arc<Shared>,
    stop: Arc<tokio::sync::Notify>,
    mut rx: platform::AsyncRead,
    mut tx: platform::AsyncWrite,
) {
    let Ok(Ok(request)) =
        tokio::time::timeout(Duration::from_secs(5), book::read::<Value>(&mut rx, book::MAX_JOIN)).await
    else {
        return;
    };
    let is_stop = request["method"] == "stop";
    let result = tokio::task::spawn_blocking(move || {
        let wait_msg = shared.waiting.lock().unwrap_or_else(|p| p.into_inner()).clone();
        match request["method"].as_str() {
            Some("invite" | "invite_with_policy") => {
                serde_json::from_value(request["args"].clone()).map_err(error).and_then(|args| shared.invite(args))
            }
            Some("invite_list") => Ok(shared.list_invites()),
            Some("invite_cancel") => shared.cancel_invites(request["prefix"].as_str().unwrap_or_default()),
            Some("invite_status") => shared.invite_status(request["id"].as_str().unwrap_or_default()),
            Some("status") => {
                let snap = shared.read_snapshot();
                let mut out =
                    json!({"version": env!("CARGO_PKG_VERSION"), "listening": snap.addr.server, "pid": std::process::id()});
                if let Some(reason) = wait_msg {
                    out["waiting"] = reason.into();
                }
                Ok(out)
            }
            Some("ls") => {
                let snap = shared.read_snapshot();
                let online = shared.online.lock().unwrap_or_else(|p| p.into_inner());
                let members: Vec<Value> = snap
                    .book
                    .members
                    .values()
                    .map(|member| {
                        let mut entry = serde_json::to_value(member).unwrap_or_default();
                        entry["online"] = online.get(&member.key).is_some_and(|&n| n > 0).into();
                        if let Some(names) = inbound_names(&snap.book, &member.policy) {
                            entry["inbound_names"] = json!(names);
                        }
                        entry
                    })
                    .collect();
                let mut out = json!({"members": members, "recent_joins": snap.recent_joins});
                if let Some(reason) = wait_msg {
                    out["waiting"] = reason.into();
                }
                Ok(out)
            }
            Some("rm") => shared.remove(request["member"].as_str().unwrap_or_default()).map(|key| {
                if let Some(relay) = shared.relay.get() {
                    kick_removed(relay, key);
                }
                json!({"removed": key})
            }),
            Some("stop") => Ok(json!({"stopped": true})),
            Some("access") => {
                let selectors: Vec<String> = serde_json::from_value(request["inbound"].clone()).unwrap_or_default();
                let outbound: Option<Outbound> =
                    serde_json::from_value(request["outbound"].clone()).unwrap_or_default();
                shared.access(request["member"].as_str().unwrap_or_default(), &selectors, outbound)
            }
            _ => Err(error("unknown Home command")),
        }
    })
    .await
    .map_err(error)
    .and_then(|inner| inner);
    let response = match result {
        Ok(value) => json!({"result": value}),
        Err(e) => json!({"error": e.to_string()}),
    };
    let _ = book::write(&mut tx, &response).await;
    if is_stop {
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
    let was_waiting = manage(&location, json!({"method": "status"})).ok().is_some_and(|v| v["waiting"].is_string());
    // Keep any installed auto-start unit/LaunchAgent/Run entry enabled while swapping binaries.
    let _ = stop_process(&location)?;
    let log = location.state.join("home.log");
    let startup_failure = location.state.join("start-error");
    let _ = std::fs::remove_file(&startup_failure);
    let failure_path = (!was_waiting).then_some(startup_failure.as_path());
    if !platform::install_home_service(exe, &location.session, &log)? {
        spawn_home(exe, &location, &log, failure_path)?;
    }
    crate::client::wait_for_startup(&location.socket, "Home", || {
        failure_path.and_then(|path| std::fs::read_to_string(path).ok())
    })
    .map_err(error)?;
    if !was_waiting {
        confirm_listening(&location, &startup_failure, &log)?;
    }
    Ok(())
}

fn read_tty_invite(mut reader: impl io::BufRead) -> io::Result<Invite> {
    let mut input = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        input.push_str(&line);
        if input.len() > book::MAX_JOIN {
            return Err(error("Home invitation is too large"));
        }
        let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
        if !clean.starts_with("herdr-home/0:") && !"herdr-home/0:".starts_with(&clean) {
            break;
        }
        if let Ok(invite) = Invite::decode(&input) {
            return Ok(invite);
        }
    }
    Invite::decode(&input)
}

pub fn join(paths: &Paths, mut args: Join) -> io::Result<Value> {
    use std::io::IsTerminal;
    let invite = match args.target.take() {
        Some(arg) => {
            let trimmed: String = arg.chars().filter(|c| !c.is_whitespace()).collect();
            let raw = if trimmed.starts_with("herdr-home/") {
                if trimmed.len() > book::MAX_JOIN {
                    return Err(error("Home invitation is too large"));
                }
                arg
            } else {
                crate::machines::fetch_home_invite(paths, &arg)?
            };
            Invite::decode(&raw)?
        }
        None if io::stdin().is_terminal() => {
            eprint!("Invite code (or run 'hc join <ssh-host>'): ");
            let _ = io::stderr().flush();
            let reader = io::BufReader::new(io::stdin().take((book::MAX_JOIN + 1) as u64));
            read_tty_invite(reader)?
        }
        None => {
            let mut input = String::new();
            io::stdin().take((book::MAX_JOIN + 1) as u64).read_to_string(&mut input)?;
            if input.len() > book::MAX_JOIN {
                return Err(error("Home invitation is too large"));
            }
            Invite::decode(&input)?
        }
    };
    super::member::join(paths, args, invite)
}

#[doc(hidden)]
pub fn join_client(paths: &Paths, invite: &str, name: Option<&str>) -> io::Result<Value> {
    let config = crate::config::load(&paths.config).map_err(|e| error(e.message))?;
    super::require_enabled(config.experimental.home).map_err(|e| error(e.message))?;
    let invite = Invite::decode(invite)?;
    super::member::join_client(paths, name.map(str::to_owned), invite)
}

pub(super) async fn enroll(addr: &HomeAddr, request: Enroll) -> io::Result<Snapshot> {
    tokio::time::timeout(Duration::from_secs(10), https::enroll(addr, request)).await.map_err(error)?
}

pub(super) async fn removed(addr: &HomeAddr, key: &SecretKey) -> io::Result<Option<Revocation>> {
    let probe = RemovalProbe::new(addr.key, key);
    let budget = Duration::from_secs((addr.servers().count().clamp(1, 5) as u64) * 2 + 1);
    tokio::time::timeout(budget, https::removed(addr, probe)).await.map_err(error)?
}

pub(super) async fn leave(addr: &HomeAddr, key: &SecretKey) -> io::Result<()> {
    let request = LeaveRequest::new(addr.key, key);
    let budget = Duration::from_secs((addr.servers().count().clamp(1, 5) as u64) * 2 + 1);
    tokio::time::timeout(budget, https::leave(addr, request)).await.map_err(error)?
}
