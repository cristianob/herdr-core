#![cfg(unix)]

mod common;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::{Session, framed::Viewer};
use serde_json::{Value, json};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use tokio::io::AsyncBufReadExt;

fn set_home(session: &Session, enabled: bool) {
    let config = session.root.join("config/herdr-core/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(config, format!("[experimental]\nhome = {enabled}\n")).unwrap();
}

fn enabled_session() -> Session {
    let session = Session::new();
    set_home(&session, true);
    session
}

fn rpc(session: &Session, method: &str, params: Value) -> Value {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(session.socket()).unwrap();
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    writeln!(stream, "{request}").unwrap();
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[test]
fn home_commands_require_opt_in_without_starting_a_core_or_home() {
    let session = Session::new();
    for args in [
        &["home", "init", "--ip", "127.0.0.1"][..],
        &["home", "serve"],
        &["home", "invite"],
        &["home", "ls"],
        &["home", "access", "boat"],
        &["home", "block", "boat"],
        &["home", "status"],
        &["home", "leave"],
        &["home", "rm", "boat"],
        &["home", "stop"],
        &["join"],
        &["home", "--help"],
        &["help", "home"],
        &["--json", "join", "--help"],
    ] {
        let (_, reply) = session.err(args);
        assert_eq!(reply["error"]["kind"], "home_disabled", "{args:?}: {reply}");
        assert!(reply["error"]["hint"].as_str().unwrap().contains("[experimental]"));
    }
    assert!(!session.connect_ok());
    assert!(!session.root.join("state/herdr-home").exists());
    assert!(!session.root.join("state/herdr-core/test").exists());
}

#[test]
fn a_disabled_core_ignores_saved_enrollment_and_does_not_advertise_home() {
    let home = Home::new();
    let member = enabled_session();
    join(&member, &home.invite(), &["--name", "boat"]);
    let features = || rpc(&member, "hello", json!({}))["result"]["features"].as_array().unwrap().clone();
    assert!(features().contains(&json!("home")));
    assert_eq!(rpc(&member, "home.reload", json!({}))["result"], Value::Null);
    member.json(&["server", "stop"]);
    let state = member.root.join("state/herdr-core/test");
    let saved = std::fs::read(state.join("home-member.json")).unwrap();
    std::fs::remove_file(state.join("home-udp.json")).ok();
    set_home(&member, false);
    member.json(&["server", "start"]);
    assert!(!features().contains(&json!("home")));
    for (method, params) in [
        ("home.reload", json!({})),
        ("home.block", json!({"member":"boat"})),
        ("home.status", json!({})),
        ("home.leave", json!({})),
    ] {
        assert_eq!(rpc(&member, method, params)["error"]["data"]["kind"], "home_disabled");
    }
    assert_eq!(member.json(&["machine", "ls"])["machines"], json!([]));
    assert!(!state.join("home-udp.json").exists());
    assert_eq!(std::fs::read(state.join("home-member.json")).unwrap(), saved);
}

struct Home(Session);

impl Home {
    fn new() -> Self {
        Self::start("--ip", "127.0.0.1", None)
    }

    fn start(host_flag: &str, host: &str, qad: Option<u16>) -> Self {
        let home = Self(enabled_session());
        let port = free_port();
        let mut args = vec!["home", "init", host_flag, host, "--port", &port];
        let qad = qad.map(|port| port.to_string());
        if let Some(qad) = &qad {
            args.extend(["--qad-port", qad]);
        }
        home.0.json(&args);
        home
    }

    fn invite(&self) -> String {
        self.invite_with(&[])
    }

    fn invite_with(&self, options: &[&str]) -> String {
        self.0.json(&[&["home", "invite"][..], options].concat())["token"].as_str().unwrap().to_owned()
    }

    fn state(&self) -> Value {
        load(&self.0, "state/herdr-home/test/home.json")
    }
}

fn free_port() -> String {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string()
}

fn load(session: &Session, file: &str) -> Value {
    serde_json::from_slice(&std::fs::read(session.root.join(file)).unwrap()).unwrap()
}

fn machine(session: &Session, name: &str) -> Value {
    session.json(&["machine", "ls"])["machines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|machine| machine["name"] == name)
        .cloned()
        .unwrap_or_default()
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.0.hc(&["home", "stop"]);
    }
}

fn join(session: &Session, token: &str, args: &[&str]) -> Value {
    let raw = session.hc_input(&[&["join"][..], args].concat(), token.as_bytes());
    assert!(raw.status.success(), "{}", String::from_utf8_lossy(&raw.stderr));
    serde_json::from_slice(&raw.stdout).unwrap()
}

fn eventually(within: Duration, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < within, "condition timed out after {within:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn home_outlives_its_launching_terminal_and_recreates_its_socket_directory() {
    use std::process::Stdio;

    let home = Home(enabled_session());
    let port = free_port();
    let launched = home.0.json(&[
        "run",
        "--bg",
        "--rm",
        "--",
        home.0.bin.to_str().unwrap(),
        "home",
        "init",
        "--ip",
        "127.0.0.1",
        "--port",
        &port,
    ]);
    let terminal = launched["address"].as_str().unwrap();
    eventually(Duration::from_secs(5), || {
        !home.0.hc(&["get", terminal]).status.success() && home.0.hc(&["home", "ls"]).status.success()
    });
    let before: Vec<_> =
        home.0.json(&["home", "ls"])["members"].as_array().unwrap().iter().map(|m| m["key"].clone()).collect();
    home.0.json(&["home", "stop"]);
    std::fs::remove_dir_all(home.0.root.join("run/herdr-core/home")).unwrap();
    let mut daemon = home.0.cmd().args(["home", "serve"]).stdin(Stdio::null()).spawn().unwrap();
    eventually(Duration::from_secs(5), || home.0.hc(&["home", "ls"]).status.success());
    let after: Vec<_> =
        home.0.json(&["home", "ls"])["members"].as_array().unwrap().iter().map(|m| m["key"].clone()).collect();
    assert_eq!(after, before);
    home.0.json(&["home", "stop"]);
    assert!(daemon.wait().unwrap().success());
}

#[test]
fn home_init_reports_the_bind_failure_without_waiting_for_startup() {
    let session = enabled_session();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port().to_string();
    let start = Instant::now();
    let (code, error) = session.err(&["home", "init", "--ip", "127.0.0.1", "--port", &port]);
    assert_ne!(code, 0);
    assert!(error["error"]["message"].as_str().unwrap().contains("in use"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(!session.connect_ok(), "failed bind must not start or designate the core");
    assert!(!session.root.join("state/herdr-home/test/home.json").exists());
    assert!(!session.root.join("state/herdr-core/test/home-member.json").exists());
    drop(occupied);
    session.json(&["home", "init", "--ip", "127.0.0.1", "--port", &port]);
    session.json(&["home", "stop"]);
}

#[test]
fn waiting_home_serve_can_be_inspected_and_stopped_with_hc() {
    use std::process::Stdio;
    let home = Home::new();
    let server = home.state()["addr"]["server"].as_str().unwrap().to_string();
    home.0.json(&["home", "stop"]);
    let occupied = TcpListener::bind(&server).unwrap();
    let mut daemon = home.0.cmd().args(["home", "serve"]).stdin(Stdio::null()).spawn().unwrap();
    eventually(Duration::from_secs(5), || {
        let out = home.0.hc(&["--json", "home", "ls"]);
        if !out.status.success() {
            return false;
        }
        let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        val["waiting"].as_str().is_some_and(|w| w.contains(&server) && w.contains("in use"))
    });
    let (_, init_err) = home.0.err(&["home", "init"]);
    assert!(init_err["error"]["message"].as_str().unwrap().contains("waiting for"), "{init_err}");
    let log = std::fs::read_to_string(home.0.root.join("state/herdr-home/test/home.log")).unwrap();
    assert!(log.contains("Home: init failed:"), "{log}");
    assert_eq!(home.0.json(&["home", "stop"])["stopped"], true);
    assert!(daemon.wait().unwrap().success());
    drop(occupied);
}

#[test]
fn hc_update_on_a_waiting_home_keeps_it_retrying_until_the_port_frees() {
    use std::process::Stdio;
    let mut session = enabled_session();
    let copy = session.root.join("herdr-core");
    std::fs::copy(common::BIN, &copy).unwrap();
    session.bin = copy;
    let home = Home(session);
    let port = free_port();
    home.0.json(&["home", "init", "--ip", "127.0.0.1", "--port", &port]);
    let server = home.state()["addr"]["server"].as_str().unwrap().to_string();
    home.0.json(&["home", "stop"]);
    let occupied = TcpListener::bind(&server).unwrap();
    let mut old_daemon = home.0.cmd().args(["home", "serve"]).stdin(Stdio::null()).spawn().unwrap();
    eventually(Duration::from_secs(5), || {
        let out = home.0.hc(&["--json", "home", "ls"]);
        out.status.success()
            && serde_json::from_slice::<Value>(&out.stdout)
                .ok()
                .is_some_and(|v| v["waiting"].as_str().is_some_and(|w| w.contains("in use")))
    });
    let updated = home.0.json(&["update", "--from", common::BIN, "--force"]);
    assert_eq!(updated["home_restarted"], true, "{updated}");
    assert!(old_daemon.wait().unwrap().success());
    eventually(Duration::from_secs(5), || {
        let out = home.0.hc(&["--json", "home", "ls"]);
        out.status.success()
            && serde_json::from_slice::<Value>(&out.stdout)
                .ok()
                .is_some_and(|v| v["waiting"].as_str().is_some_and(|w| w.contains("in use")))
    });
    drop(occupied);
    eventually(Duration::from_secs(5), || {
        let out = home.0.hc(&["--json", "home", "ls"]);
        out.status.success()
            && serde_json::from_slice::<Value>(&out.stdout).ok().is_some_and(|v| v["waiting"].is_null())
    });
}

#[test]
fn home_serve_retries_transient_bind_race_until_port_is_free() {
    use std::process::Stdio;
    let home = Home::new();
    let server = home.state()["addr"]["server"].as_str().unwrap().to_string();
    home.0.json(&["home", "stop"]);
    let occupied = TcpListener::bind(&server).unwrap();
    let mut daemon = home.0.cmd().args(["home", "serve"]).stdin(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(daemon.try_wait().unwrap().is_none(), "home serve should retry transient bind race instead of exiting");
    drop(occupied);
    eventually(Duration::from_secs(5), || {
        let out = home.0.hc(&["--json", "home", "ls"]);
        out.status.success()
            && serde_json::from_slice::<Value>(&out.stdout).ok().is_some_and(|v| v["waiting"].is_null())
    });
    home.0.json(&["home", "stop"]);
    assert!(daemon.wait().unwrap().success());
}

#[test]
fn home_init_on_privileged_port_explains_permission_and_does_not_designate_core() {
    if TcpListener::bind("127.0.0.1:443").err().map(|e| e.kind()) != Some(std::io::ErrorKind::PermissionDenied) {
        return;
    }
    let session = enabled_session();
    let (code, error) = session.err(&["home", "init", "--ip", "127.0.0.1"]);
    assert_ne!(code, 0);
    let message = error["error"]["message"].as_str().unwrap();
    assert!(message.contains("ports below 1024") && message.contains("--port"), "{error}");
    assert!(!session.connect_ok(), "failed privileged bind must not start or designate the core");
    assert!(!session.root.join("state/herdr-home/test/home.json").exists());
    assert!(!session.root.join("state/herdr-core/test/home-member.json").exists());
}

#[test]
fn an_expired_sandbox_with_only_its_cached_book_can_join_again() {
    let home = Home::new();
    let sandbox = enabled_session();
    let token = home.invite_with(&["--temp", "--ttl", "2s"]);
    let first = join(&sandbox, &token, &["--name", "sandbox"]);
    let path = sandbox.root.join("state/herdr-core/test/home-member.json");
    let stale = std::fs::read(&path).unwrap();
    sandbox.json(&["server", "stop"]);
    eventually(Duration::from_secs(5), || {
        home.0.json(&["home", "ls"])["members"].as_array().unwrap().iter().all(|m| m["key"] != first["key"])
    });
    assert_eq!(std::fs::read(&path).unwrap(), stale);
    let second = join(&sandbox, &home.invite(), &["--name", "sandbox"]);
    assert_ne!(second["key"], first["key"]);
}

#[test]
fn joins_are_key_bound_and_use_the_pinned_ca() {
    let home = Home::new();
    let token = home.invite();
    let encoded = token.strip_prefix("herdr-home/0:").unwrap();
    let raw = URL_SAFE_NO_PAD.decode(encoded).unwrap();
    let mut forged: Value = serde_json::from_slice(&raw).unwrap();
    let wrong = enabled_session();
    forged["home"]["ca_sha256"][0] = (forged["home"]["ca_sha256"][0].as_u64().unwrap() ^ 1).into();
    let forged = format!("herdr-home/0:{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap()));
    let rejected = wrong.hc_input(&["join", "--client"], forged.as_bytes());
    assert!(!rejected.status.success(), "accepted wrong CA pin");
    assert_eq!(home.0.json(&["home", "ls"])["members"].as_array().unwrap().len(), 1);

    let a = enabled_session();
    let first = join(&a, &token, &["--client", "--name", "phone"]);
    let file = a.root.join("state/herdr-core/test/home-member.json");
    let mut local: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    // Reproduce the local state after the server committed and its response was lost.
    local["snapshot"] = Value::Null;
    herdr_core::paths::write_atomic(&file, &serde_json::to_vec(&local).unwrap()).unwrap();
    let retry = join(&a, &token, &["--client", "--name", "new-name"]);
    assert_eq!(retry, first);
    assert!(!wrong.hc_input(&["join", "--client", "--name", "another"], token.as_bytes()).status.success());
    let members = home.0.json(&["home", "ls"]);
    assert_eq!(members["members"].as_array().unwrap().len(), 2);
    assert!(
        members["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|member| member["name"] == "phone" && member["core"].is_null())
    );
}

#[test]
fn cores_attach_from_cached_direct_hints_and_lose_access_on_removal() {
    let home = Home::new();
    let a = enabled_session();
    let b = enabled_session();
    join(&a, &home.invite(), &["--name", "desk"]);
    let second = join(&b, &home.invite(), &["--name", "box"]);
    let status = || machine(&a, "box");
    eventually(Duration::from_secs(15), || status()["state"] == "connected");
    assert_eq!(status()["home"], true);
    let key = second["key"].as_str().unwrap();
    let a_state = a.root.join("state/herdr-core/test");
    let b_state = b.root.join("state/herdr-core/test");
    eventually(Duration::from_secs(8), || {
        let Ok(bytes) = std::fs::read(a_state.join("home-hints.json")) else { return false };
        let cache: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        cache[key].as_array().is_some_and(|hints| !hints.is_empty())
    });
    let port = std::fs::read(b_state.join("home-udp.json")).unwrap();
    home.0.json(&["home", "stop"]);
    assert!(b.hc(&["server", "restart"]).status.success());
    assert!(a.hc(&["server", "restart"]).status.success());
    eventually(Duration::from_secs(15), || {
        status()["state"] == "connected" && a.hc(&["exec", "--on", "box", "true"]).status.success()
    });
    assert_eq!(std::fs::read(b_state.join("home-udp.json")).unwrap(), port);
    let run = a.json(&["run", "--bg", "--on", "box", "stty raw -echo; printf 'ready'; cat"]);
    let address = run["address"].as_str().unwrap();
    let mut viewer = Viewer::attach(&a, address, 80, 24, json!({}));
    viewer.shows("ready");
    viewer.typed(b"direct");
    viewer.shows("direct");

    let state = home.state();
    let (_, port) = state["addr"]["server"].as_str().unwrap().rsplit_once(':').unwrap();
    home.0.json(&["home", "init", "--ip", "127.0.0.1", "--port", port]);
    eventually(Duration::from_secs(25), || {
        [a_state.as_path(), b_state.as_path()].into_iter().all(|state| {
            let logs = std::fs::read_to_string(state.join("core.log")).unwrap_or_default();
            logs.matches("Home control connected").count() >= 2
        })
    });
    let running = b.root.join("exec-running");
    let mut exec = a
        .cmd()
        .args([
            "exec",
            "--on",
            "box",
            "--",
            "sh",
            "-c",
            "echo $$ > \"$1\"; exec sleep 30",
            "sh",
            running.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();
    eventually(Duration::from_secs(3), || running.is_file());
    let start = Instant::now();
    home.0.json(&["home", "rm", "box"]);
    viewer.until("revoked viewer to close", |viewer| viewer.closed.is_some());
    assert!(start.elapsed() < Duration::from_secs(1));
    eventually(Duration::from_secs(1), || exec.try_wait().unwrap().is_some_and(|status| !status.success()));
}

#[tokio::test]
async fn coreless_client_attaches_over_the_relay_with_no_ip_transport() {
    use herdr_core::wire;
    use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey, endpoint::presets};

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let qad_port = udp.local_addr().unwrap().port();
    drop(udp);
    let home = Home::start("--host", "localhost", Some(qad_port));
    let server = enabled_session();
    let server_key: EndpointId =
        join(&server, &home.invite(), &["--name", "desk"])["key"].as_str().unwrap().parse().unwrap();
    let client = enabled_session();
    let joined = join(&client, &home.invite(), &["--client"]);
    let state = |session: &Session, file: &str| -> Value {
        serde_json::from_slice(&std::fs::read(session.root.join("state/herdr-core/test").join(file)).unwrap()).unwrap()
    };
    let local = state(&client, "home-member.json");
    eventually(Duration::from_secs(8), || {
        let cache = state(&server, "home-member.json");
        let book: Value = serde_json::from_str(cache["snapshot"]["book"]["payload"].as_str().unwrap()).unwrap();
        book["members"].get(joined["key"].as_str().unwrap()).is_some()
    });
    let service = home.state();
    let key = SecretKey::from_bytes(&serde_json::from_value(local["key"].clone()).unwrap());
    let ca: Vec<u8> = serde_json::from_value(service["ca"].clone()).unwrap();
    let relay: RelayUrl = format!("https://{}", service["addr"]["server"].as_str().unwrap()).parse().unwrap();
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .clear_ip_transports()
        .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay.clone()])))
        .ca_tls_config(iroh_relay::tls::CaTlsConfig::custom_roots([ca.into()]))
        .bind()
        .await
        .unwrap();
    let run = server.json(&["run", "--bg", "stty raw -echo; printf 'hello phone'; cat"]);
    let test = async {
        let conn =
            endpoint.connect(EndpointAddr::new(server_key).with_relay_url(relay), b"herdr-core/0").await.unwrap();
        let (mut tx, rx) = conn.open_bi().await.unwrap();
        let mut rx = tokio::io::BufReader::new(rx);
        tx.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"hello\",\"params\":{\"framed\":true}}\n")
            .await
            .unwrap();
        let mut line = String::new();
        rx.read_line(&mut line).await.unwrap();
        let hello: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(hello["result"]["framed"], true);
        let attach = json!({"jsonrpc":"2.0", "id":2, "method":"terminal.attach", "params":{"terminal":run["address"], "cols":80, "rows":24}});
        tx.write_all(&wire::encode(0, wire::DATA, attach.to_string().as_bytes())).await.unwrap();
        let (_, _, reply) = wire::read_frame(&mut rx).await.unwrap().unwrap();
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        let channel = reply["result"]["channel"].as_u64().unwrap() as u32;
        loop {
            let (stream, kind, bytes) = wire::read_frame(&mut rx).await.unwrap().unwrap();
            if stream == channel && kind == wire::DATA && String::from_utf8_lossy(&bytes).contains("hello phone") {
                break;
            }
        }
        assert!(conn.paths().iter().any(|path| path.is_selected() && path.is_relay()));
        tx.write_all(&wire::encode(channel, wire::DATA, b"echo-one")).await.unwrap();
        loop {
            let (stream, kind, bytes) = wire::read_frame(&mut rx).await.unwrap().unwrap();
            if stream == channel && kind == wire::DATA && bytes.windows(8).any(|part| part == b"echo-one") {
                break;
            }
        }
        let machines = server.json(&["machine", "ls"]);
        assert_eq!(machines["machines"].as_array().unwrap().len(), 1);
        assert_eq!(machines["machines"][0]["id"], service["designated"]);
    };
    tokio::time::timeout(Duration::from_secs(15), test).await.unwrap();
}

#[tokio::test]
async fn a_same_instance_can_replace_its_stream_and_then_its_connection() {
    use iroh::{
        Endpoint, EndpointAddr, RelayMode, SecretKey,
        endpoint::{Connection, RecvStream, SendStream, presets},
    };
    use tokio::io::BufReader;

    async fn open(conn: &Connection, identity: &Value) -> (SendStream, BufReader<RecvStream>) {
        let (mut tx, rx) = conn.open_bi().await.unwrap();
        let mut rx = BufReader::new(rx);
        let hello = json!({"jsonrpc":"2.0","id":1,"method":"hello","params":{"framed":true,"core":identity}});
        tx.write_all(format!("{hello}\n").as_bytes()).await.unwrap();
        let mut line = String::new();
        rx.read_line(&mut line).await.unwrap();
        let reply: Value = serde_json::from_str(&line).expect(&line);
        assert_eq!(reply["result"]["framed"], true, "{reply}");
        (tx, rx)
    }

    let home = Home::new();
    let receiver = &home.0;
    let sender = enabled_session();
    let joined = join(&sender, &home.invite(), &["--name", "sender"]);
    eventually(Duration::from_secs(8), || machine(receiver, "sender")["state"] == "connected");
    let identity = sender.json(&["server", "status"])["core"].clone();
    let local = load(&sender, "state/herdr-core/test/home-member.json");
    let key = SecretKey::from_bytes(&serde_json::from_value(local["key"].clone()).unwrap());
    sender.json(&["server", "stop"]);
    let owner = receiver.json(&["home", "ls"])["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|member| member["key"] != joined["key"])
        .unwrap()["key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let port = load(receiver, "state/herdr-core/test/home-udp.json")["v4"].as_u64().unwrap();
    let address = EndpointAddr::new(owner).with_ip_addr(format!("127.0.0.1:{port}").parse().unwrap());
    let endpoint =
        Endpoint::builder(presets::Minimal).secret_key(key).relay_mode(RelayMode::Disabled).bind().await.unwrap();
    let dial = async || {
        let conn = endpoint.connect(address.clone(), b"herdr-core/1").await.unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        tx.write_all(&[37; 32]).await.unwrap();
        tx.finish().unwrap();
        rx.read_exact(&mut [0; 32]).await.unwrap();
        conn
    };
    let exercise = async {
        let first = dial().await;
        let (_first_tx, mut first_rx) = open(&first, &identity).await;
        let (_replacement_tx, _replacement_rx) = open(&first, &identity).await;
        let old_stream = herdr_core::wire::read_frame(&mut first_rx).await;
        assert!(matches!(old_stream, Ok(None) | Err(_)));
        let newer = dial().await;
        let (_tx, _rx) = open(&newer, &identity).await;
        assert!(first.close_reason().is_some());
    };
    tokio::time::timeout(Duration::from_secs(3), exercise).await.unwrap();
    endpoint.close().await;
}

#[test]
fn home_cli_reports_friendly_missing_error_online_state_and_access_names() {
    let empty = enabled_session();
    let (_, missing) = empty.err(&["home", "ls"]);
    assert_eq!(missing["error"]["message"], "no Home runs here; start one with hc home init");

    let home = Home::new();
    let desk = enabled_session();
    let box_core = enabled_session();
    join(&desk, &home.invite(), &["--name", "desk"]);
    join(&box_core, &home.invite(), &["--name", "box"]);
    let access = home.0.json(&["home", "access", "box", "--inbound", "desk", "--outbound", "off"]);
    assert_eq!(access["inbound_names"], json!(["desk"]));
    eventually(Duration::from_secs(8), || {
        home.0.json(&["home", "ls"])["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "box" && m["online"] == true && m["inbound_names"] == json!(["desk"]))
    });
}

#[test]
fn home_status_and_leave_track_membership_and_keep_local_terminals() {
    let home1 = Home::new();
    let desk = enabled_session();
    let boat = enabled_session();
    let initial = desk.json(&["home", "status"]);
    assert_eq!(initial["enabled"], true);
    assert_eq!(initial["joined"], false);
    assert_eq!(initial["removed"], false);
    assert_eq!(initial["blocked"], json!([]));

    let desk_joined = join(&desk, &home1.invite(), &["--name", "desk"]);
    let boat_joined = join(&boat, &home1.invite(), &["--name", "boat"]);
    eventually(Duration::from_secs(10), || {
        let st = desk.json(&["home", "status"]);
        st["joined"] == true && st["control"] == "connected" && machine(&desk, "boat")["state"] == "connected"
    });
    let connected = desk.json(&["home", "status"]);
    assert_eq!(connected["home_id"], home1.state()["addr"]["key"]);
    assert_eq!(connected["address"], home1.state()["addr"]["server"]);
    assert_eq!(connected["name"], "desk");
    assert_eq!(connected["key"], desk_joined["key"]);
    assert_eq!(connected["removed"], false);

    // Local blocks show up with names in home.status.
    desk.json(&["home", "block", "boat"]);
    let blocked = desk.json(&["home", "status"]);
    assert_eq!(blocked["blocked"], json!([{"key": boat_joined["key"], "name": "boat"}]));

    // Start a local terminal, then leave the Home: terminal stays live, Home machines vanish.
    let term = desk.json(&["run", "--bg", "sleep 60"]);
    let addr = term["address"].as_str().unwrap();
    let left = desk.json(&["home", "leave"]);
    assert_eq!(left["left"], true);
    let after_leave = desk.json(&["home", "status"]);
    assert_eq!(after_leave["joined"], false);
    assert_eq!(desk.json(&["machine", "ls"])["machines"], json!([]));
    assert_eq!(desk.json(&["get", addr])["state"], "live", "leaving Home must not disturb local terminals");
    desk.json(&["kill", addr]);

    // Joining a completely new Home works directly after leaving, with no manual file deletion.
    let home2 = Home::new();
    let rejoined = join(&desk, &home2.invite(), &["--name", "desk"]);
    assert_ne!(rejoined["key"], desk_joined["key"]);
    eventually(Duration::from_secs(10), || {
        let st = desk.json(&["home", "status"]);
        st["home_id"] == home2.state()["addr"]["key"] && st["control"] == "connected"
    });
}

#[test]
fn leaving_and_rejoining_the_same_home_uses_signed_self_removal() {
    let home = Home::new();
    let desk = enabled_session();
    let boat = enabled_session();
    let phone = enabled_session();
    join(&desk, &home.invite(), &["--name", "desk"]);
    let first = join(&boat, &home.invite(), &["--name", "boat"]);
    let first_phone = join(&phone, &home.invite(), &["--client", "--name", "phone"]);
    eventually(Duration::from_secs(8), || machine(&desk, "boat")["state"] == "connected");

    // Online leave removes both core and --client entries on the Home immediately and revokes their keys.
    let left_boat = boat.json(&["home", "leave"]);
    assert_eq!(left_boat["left"], true);
    assert_eq!(left_boat["home_notified"], true);
    let left_phone = phone.json(&["home", "leave"]);
    assert_eq!(left_phone["left"], true);
    assert_eq!(left_phone["home_notified"], true);
    let members = home.0.json(&["home", "ls"])["members"].as_array().unwrap().clone();
    assert!(!members.iter().any(|m| m["name"] == "boat" || m["name"] == "phone"), "{members:?}");
    assert!(home.state()["revoked"].as_array().unwrap().iter().any(|k| k == &first["key"]));
    assert!(home.state()["revoked"].as_array().unwrap().iter().any(|k| k == &first_phone["key"]));

    // Colliding with another live member's name is rejected.
    let collide = boat.hc_input(&["join", "--name", "desk"], home.invite().as_bytes());
    assert!(!collide.status.success());

    // Rejoining with fresh invites works for both core and --client.
    let second = join(&boat, &home.invite(), &["--name", "boat"]);
    assert_ne!(second["key"], first["key"]);
    let second_phone = join(&phone, &home.invite(), &["--client", "--name", "phone"]);
    assert_ne!(second_phone["key"], first_phone["key"]);
    eventually(Duration::from_secs(8), || {
        boat.json(&["home", "status"])["control"] == "connected" && machine(&desk, "boat")["state"] == "connected"
    });

    // Leaving while the Home is unreachable works locally, reports home_notified=false, and a later join tells the user to run `hc home rm`.
    home.0.json(&["home", "stop"]);
    let offline_leave = boat.json(&["home", "leave"]);
    assert_eq!(offline_leave["left"], true);
    assert_eq!(offline_leave["home_notified"], false);
    assert_eq!(offline_leave["name"], "boat");
    home.0.json(&["home", "init"]);
    let blocked_rejoin = boat.hc_input(&["--json", "join", "--name", "boat"], home.invite().as_bytes());
    assert!(!blocked_rejoin.status.success());
    let err: Value = serde_json::from_slice(&blocked_rejoin.stderr).unwrap();
    let msg = err["error"]["message"].as_str().unwrap();
    assert!(msg.contains("hc home rm boat"), "{err}");
    home.0.json(&["home", "rm", "boat"]);
    let third = join(&boat, &home.invite(), &["--name", "boat"]);
    assert_ne!(third["key"], second["key"]);
}

#[test]
fn a_fresh_invite_cannot_evict_another_member_by_claiming_its_core_id() {
    let home = Home::new();
    let desk = enabled_session();
    let boat = enabled_session();
    let attacker = enabled_session();
    join(&desk, &home.invite(), &["--name", "desk"]);
    let boat_joined = join(&boat, &home.invite(), &["--name", "boat"]);
    eventually(Duration::from_secs(8), || machine(&desk, "boat")["state"] == "connected");

    // Copy boat's non-secret core id into an untrusted sandbox's core.json before starting its core.
    let boat_core_json = std::fs::read(boat.root.join("state/herdr-core/test/core.json")).unwrap();
    let attacker_state = attacker.root.join("state/herdr-core/test");
    std::fs::create_dir_all(&attacker_state).unwrap();
    std::fs::write(attacker_state.join("core.json"), &boat_core_json).unwrap();

    // Even with a fresh sandbox invite, claiming boat's core id (under boat's name or another name) must fail.
    let sandbox_invite = home.invite_with(&["--temp", "--ttl", "1h", "--inbound", "everyone"]);
    let same_name = attacker.hc_input(&["--json", "join", "--name", "boat"], sandbox_invite.as_bytes());
    assert!(!same_name.status.success(), "sandbox must not evict boat by name+core_id");
    let diff_name = attacker.hc_input(&["--json", "join", "--name", "impostor"], sandbox_invite.as_bytes());
    assert!(!diff_name.status.success(), "sandbox must not evict boat by core_id");

    // Real boat stays enrolled, unrevoked, and connected to desk.
    let members = home.0.json(&["home", "ls"])["members"].as_array().unwrap().clone();
    assert!(members.iter().any(|m| m["name"] == "boat" && m["key"] == boat_joined["key"]), "{members:?}");
    assert!(!home.state()["revoked"].as_array().unwrap().iter().any(|k| k == &boat_joined["key"]));
    assert_eq!(boat.json(&["home", "status"])["removed"], false);
    assert_eq!(machine(&desk, "boat")["state"], "connected");
}

#[test]
fn offline_removed_client_and_stopped_core_can_rejoin_without_deleting_files() {
    let home = Home::new();
    // Case 1: coreless --client removed on Home, then re-invited.
    let phone = enabled_session();
    let first_phone = join(&phone, &home.invite(), &["--client", "--name", "phone"]);
    home.0.json(&["home", "rm", "phone"]);
    let second_phone = join(&phone, &home.invite(), &["--client", "--name", "phone"]);
    assert_ne!(first_phone["key"], second_phone["key"]);

    // Case 2: stopped core removed on Home, then re-invited while still stopped.
    let box_core = enabled_session();
    let first_box = join(&box_core, &home.invite(), &["--name", "box"]);
    box_core.json(&["server", "stop"]);
    home.0.json(&["home", "rm", "box"]);
    let second_box = join(&box_core, &home.invite(), &["--name", "box"]);
    assert_ne!(first_box["key"], second_box["key"]);
    eventually(Duration::from_secs(10), || box_core.json(&["home", "status"])["control"] == "connected");
}

#[test]
fn removal_is_remembered_after_the_device_was_offline() {
    let home = Home::new();
    let member = enabled_session();
    let token = home.invite();
    let joined = join(&member, &token, &["--name", "boat"]);
    let path = "state/herdr-core/test/home-member.json";
    let mut stale = load(&member, path);
    member.json(&["server", "stop"]);
    home.0.json(&["home", "rm", "boat"]);
    member.json(&["server", "start"]);
    eventually(Duration::from_secs(20), || {
        let attempt = member.hc_input(&["join", "--name", "boat"], token.as_bytes());
        let problem: Value = serde_json::from_slice(&attempt.stderr).unwrap_or_default();
        !attempt.status.success() && problem["error"]["kind"] == "home_removed"
    });
    let new_token = home.invite();
    let removed = std::fs::read(member.root.join(path)).unwrap();
    let persisted: Value = serde_json::from_slice(&removed).unwrap();
    assert_eq!(persisted["revoked"]["key"], joined["key"]);
    assert_eq!(persisted["snapshot"]["book"], stale["snapshot"]["book"]);
    let invite = URL_SAFE_NO_PAD.decode(new_token.strip_prefix("herdr-home/0:").unwrap()).unwrap();
    let invite: Value = serde_json::from_slice(&invite).unwrap();
    use sha2::{Digest, Sha256};
    let request_id: [u8; 32] = Sha256::digest(invite["token"].as_str().unwrap()).into();
    stale["request_id"] = json!(request_id);
    stale["snapshot"] = Value::Null;
    herdr_core::paths::write_atomic(&member.root.join(path), &serde_json::to_vec(&stale).unwrap()).unwrap();
    let replay = member.hc_input(&["join", "--name", "boat"], new_token.as_bytes());
    assert!(!replay.status.success());
    let error: Value = serde_json::from_slice(&replay.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "home_removed");
    herdr_core::paths::write_atomic(&member.root.join(path), &removed).unwrap();
    let reenrolled = join(&member, &new_token, &["--name", "boat"]);
    assert_ne!(joined["key"], reenrolled["key"]);
}

#[test]
fn a_burst_of_sandbox_joins_expires_without_leaving_members_in_the_book() {
    let home = Home::new();
    let rooms: Vec<_> = (0..12)
        .map(|i| (enabled_session(), home.invite_with(&["--temp", "--ttl", "4s"]), format!("room-{i}")))
        .collect();
    std::thread::scope(|scope| {
        for batch in rooms.chunks(4) {
            let joins: Vec<_> = batch
                .iter()
                .map(|(session, token, name)| {
                    scope.spawn(move || {
                        assert_eq!(join(session, token, &["--name", name])["joined"], *name);
                    })
                })
                .collect();
            for join in joins {
                join.join().unwrap();
            }
        }
    });
    eventually(Duration::from_secs(6), || home.0.json(&["home", "ls"])["members"].as_array().unwrap().len() == 1);
    assert_eq!(home.state()["revoked"].as_array().unwrap().len(), rooms.len());
}

#[test]
fn a_new_address_preserves_home_and_member_keys() {
    let home = Home::new();
    let member = enabled_session();
    let joined = join(&member, &home.invite(), &["--name", "boat"]);
    let original = home.state();
    home.0.json(&["home", "stop"]);
    // Omitting --port or changing host without --readdress must never silently readdress.
    let (_, refused_default_port) = home.0.err(&["home", "init", "--ip", "127.0.0.1"]);
    assert!(refused_default_port["error"]["message"].as_str().unwrap().contains("--readdress"));
    let port = free_port();
    let (_, refused_readdress) = home.0.err(&["home", "init", "--host", "localhost", "--port", &port]);
    assert!(refused_readdress["error"]["message"].as_str().unwrap().contains("--readdress"));
    // No address flags restarts the saved Home unchanged.
    let restarted = home.0.json(&["home", "init"]);
    assert_eq!(restarted["listening"], original["addr"]["server"]);
    assert_eq!(home.state()["addr"]["server"], original["addr"]["server"]);
    home.0.json(&["home", "stop"]);
    home.0.json(&["home", "init", "--readdress", "--host", "localhost", "--port", &port]);
    let moved = home.state();
    assert_eq!(original["ca"], moved["ca"]);
    assert_eq!(original["addr"]["key"], moved["addr"]["key"]);
    assert_ne!(original["cert"], moved["cert"]);
    let token = home.invite();
    assert_eq!(join(&member, &token, &["--name", "boat"]), joined);
    assert_eq!(join(&member, &token, &["--name", "boat"]), joined);
    assert_eq!(load(&member, "state/herdr-core/test/home-member.json")["home"]["server"], moved["addr"]["server"]);
}

#[test]
fn readdress_keeps_saved_relay_mode_and_qad_port_and_refusal_names_what_differs() {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let qad_port = udp.local_addr().unwrap().port();
    drop(udp);
    let home = Home::start("--ip", "127.0.0.1", Some(qad_port));
    let server = home.state()["addr"]["server"].as_str().unwrap().to_string();
    let (_, port) = server.rsplit_once(':').unwrap();
    home.0.json(&["home", "stop"]);

    // Same ip & port without --qad-port must explain that qad-port differs.
    let (_, err) = home.0.err(&["home", "init", "--ip", "127.0.0.1", "--port", port]);
    let msg = err["error"]["message"].as_str().unwrap();
    assert!(msg.contains("qad-port"), "{msg}");

    // --readdress with only --host keeps the saved port and qad_port.
    let moved = home.0.json(&["home", "init", "--readdress", "--host", "localhost"]);
    assert_eq!(moved["listening"], format!("localhost:{port}"));
    assert_eq!(moved["qad_port"], qad_port);
    assert_eq!(moved["relay_off"], false);

    // Turning relay_off on keeps relay_off across a subsequent --readdress --host.
    home.0.json(&["home", "stop"]);
    let moved_off = home.0.json(&["home", "init", "--readdress", "--relay-off"]);
    assert_eq!(moved_off["relay_off"], true);
    assert_eq!(moved_off["qad_port"], Value::Null);
    home.0.json(&["home", "stop"]);
    let (_, relay_diff) = home.0.err(&["home", "init", "--host", "localhost", "--port", port]);
    assert!(relay_diff["error"]["message"].as_str().unwrap().contains("relay mode"), "{relay_diff}");
    let still_off = home.0.json(&["home", "init", "--readdress", "--ip", "127.0.0.1"]);
    assert_eq!(still_off["relay_off"], true);
    assert_eq!(still_off["listening"], format!("127.0.0.1:{port}"));
}

#[test]
fn hc_update_restarts_a_running_home_on_the_new_binary() {
    let mut session = enabled_session();
    let copy = session.root.join("herdr-core");
    std::fs::copy(common::BIN, &copy).unwrap();
    session.bin = copy;
    let home = Home(session);
    let port = free_port();
    home.0.json(&["home", "init", "--ip", "127.0.0.1", "--port", &port]);
    let before = home.state();
    let updated = home.0.json(&["update", "--from", common::BIN, "--force"]);
    assert_eq!(updated["home_restarted"], true, "{updated}");
    assert_eq!(home.state()["addr"]["key"], before["addr"]["key"]);
    assert_eq!(home.state()["addr"]["server"], before["addr"]["server"]);
    assert!(home.0.hc(&["home", "ls"]).status.success());

    // If restarting Home fails during update, the message points to `hc home init` (the Home was stopped without disabling auto-start).
    std::fs::write(home.0.root.join("state/herdr-home/test/home.json"), b"{corrupt").unwrap();
    let failed = home.0.hc(&["update", "--from", common::BIN, "--force"]);
    assert!(failed.status.success(), "{}", String::from_utf8_lossy(&failed.stderr));
    let out: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(out["home_restarted"], false, "{out}");
    assert!(!home.0.hc(&["home", "ls"]).status.success());
}

#[test]
fn leaving_the_home_on_the_home_machine_still_allows_restart_and_update() {
    let mut session = enabled_session();
    let copy = session.root.join("herdr-core");
    std::fs::copy(common::BIN, &copy).unwrap();
    session.bin = copy;
    let home = Home(session);
    let port = free_port();
    home.0.json(&["home", "init", "--ip", "127.0.0.1", "--port", &port]);
    let before = home.state();
    assert_eq!(home.0.json(&["home", "leave"])["left"], true);
    assert_eq!(home.0.json(&["home", "status"])["joined"], false);

    let updated = home.0.json(&["update", "--from", common::BIN, "--force"]);
    assert_eq!(updated["home_restarted"], true, "{updated}");
    assert!(home.0.hc(&["home", "ls"]).status.success());

    home.0.json(&["home", "stop"]);
    let restarted = home.0.json(&["home", "init"]);
    assert_eq!(restarted["listening"], before["addr"]["server"]);
    assert_eq!(home.state()["designated"], Value::Null);
    assert_eq!(home.0.json(&["home", "status"])["joined"], false);
}

#[test]
fn local_console_manages_the_home_with_its_core_stopped_and_sessions_stay_isolated() {
    let home = Home::new();
    let owner = home.state()["designated"].clone();
    home.0.json(&["server", "stop"]);
    let list = home.0.json(&["home", "ls"]);
    assert_eq!(list["members"][0]["core"]["id"], owner);
    assert!(!home.0.connect_ok());
    // Another HC_SESSION uses its own Home state dir and socket, never touching this Home.
    let other_ls = home.0.cmd().env("HC_SESSION", "another").args(["--json", "home", "ls"]).output().unwrap();
    assert!(!other_ls.status.success());
    let other_stop = home.0.cmd().env("HC_SESSION", "another").args(["--json", "home", "stop"]).output().unwrap();
    assert!(!other_stop.status.success());
    assert!(home.0.hc(&["home", "ls"]).status.success(), "the first session's Home is still running");
    assert!(!home.0.root.join("state/herdr-core/another").exists());
    assert!(!home.0.root.join("state/herdr-home/another").exists());
    let port = free_port();
    let other_init = home
        .0
        .cmd()
        .env("HC_SESSION", "another")
        .args(["--json", "home", "init", "--ip", "127.0.0.1", "--port", &port])
        .output()
        .unwrap();
    assert!(other_init.status.success(), "{}", String::from_utf8_lossy(&other_init.stderr));
    assert!(home.0.root.join("state/herdr-home/another/home.json").is_file());
    assert!(home.0.root.join("run/herdr-core/home/another.sock").exists());
    assert!(home.0.cmd().env("HC_SESSION", "another").args(["--json", "home", "stop"]).status().unwrap().success());
    assert!(home.0.cmd().env("HC_SESSION", "another").args(["--json", "server", "stop"]).status().unwrap().success());
    assert!(home.0.hc(&["home", "ls"]).status.success(), "stopping the other session kept the first Home running");
}

#[test]
fn a_sandbox_accepts_only_selected_members_and_expires_with_home_offline() {
    let home = Home::new();
    let desk = enabled_session();
    let phone = enabled_session();
    let box_core = enabled_session();
    let desk_joined = join(&desk, &home.invite(), &["--name", "desk"]);
    let phone_joined = join(&phone, &home.invite(), &["--name", "phone"]);
    let token = home.invite_with(&["--temp", "--ttl", "6s", "--inbound", "desk"]);
    let box_joined = join(&box_core, &token, &["--name", "box"]);
    assert!(!home.0.hc(&["home", "access", "box", "--outbound", "on"]).status.success());
    eventually(Duration::from_secs(4), || machine(&desk, "box")["state"] == "connected");
    assert!(machine(&phone, "box").is_null());
    assert_eq!(box_core.json(&["machine", "ls"])["machines"], json!([]));
    // Hints are scoped to reachable peers and stored separately from home-member.json.
    eventually(Duration::from_secs(5), || {
        let Ok(bytes) = std::fs::read(box_core.root.join("state/herdr-core/test/home-hints.json")) else {
            return false;
        };
        let hints: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        hints.get(desk_joined["key"].as_str().unwrap()).is_some()
    });
    let box_hints = load(&box_core, "state/herdr-core/test/home-hints.json");
    assert!(
        box_hints.get(phone_joined["key"].as_str().unwrap()).is_none(),
        "sandbox got unreachable peer hint: {box_hints}"
    );
    assert!(
        box_hints.get(desk_joined["key"].as_str().unwrap()).is_some(),
        "sandbox missing allowed peer hint: {box_hints}"
    );
    let phone_hints = load(&phone, "state/herdr-core/test/home-hints.json");
    assert!(
        phone_hints.get(box_joined["key"].as_str().unwrap()).is_none(),
        "phone got unreachable sandbox hint: {phone_hints}"
    );
    let terminal = box_core.json(&["run", "--bg", "stty raw -echo; printf ready; cat"]);
    let address = format!("box/{}", terminal["address"].as_str().unwrap());
    let mut viewer = Viewer::attach(&desk, &address, 80, 24, json!({}));
    viewer.shows("ready");
    home.0.json(&["home", "stop"]);
    viewer.until("sandbox to expire without Home online", |viewer| viewer.closed.is_some());
    assert!(machine(&desk, "box").is_null());
    assert!(box_core.hc(&["get", terminal["address"].as_str().unwrap()]).status.success());
    // The expired sandbox stops retrying and reports removed even with the Home offline.
    eventually(Duration::from_secs(5), || {
        let st = box_core.json(&["home", "status"]);
        st["removed"] == true && st["control"] == "removed"
    });
}

#[test]
fn local_block_survives_restart_and_can_be_cleared_offline() {
    let home = Home::new();
    let desk = enabled_session();
    let boat = enabled_session();
    let desk_key = join(&desk, &home.invite(), &["--name", "desk"]);
    let boat_key = join(&boat, &home.invite(), &["--name", "boat"]);
    eventually(Duration::from_secs(5), || machine(&desk, "boat")["state"] == "connected");
    eventually(Duration::from_secs(5), || {
        [(&desk, &boat_key), (&boat, &desk_key)].into_iter().all(|(session, joined)| {
            let Ok(bytes) = std::fs::read(session.root.join("state/herdr-core/test/home-hints.json")) else {
                return false;
            };
            let hints: Value = serde_json::from_slice(&bytes).unwrap_or_default();
            hints[joined["key"].as_str().unwrap()].as_array().is_some_and(|addrs| !addrs.is_empty())
        })
    });
    home.0.json(&["home", "stop"]);
    assert_eq!(desk.json(&["home", "block", "boat"])["blocked"], true);
    assert!(machine(&desk, "boat").is_null());
    desk.json(&["server", "restart"]);
    eventually(Duration::from_secs(5), || desk.hc(&["home", "block", "boat", "--off"]).status.success());
    eventually(Duration::from_secs(8), || machine(&desk, "boat")["state"] == "connected");
}

#[test]
fn withdrawing_one_direction_leaves_the_reverse_viewer_connected() {
    let home = Home::new();
    let desk = enabled_session();
    let boat = enabled_session();
    join(&desk, &home.invite(), &["--name", "desk"]);
    join(&boat, &home.invite(), &["--name", "boat"]);
    eventually(Duration::from_secs(5), || {
        machine(&desk, "boat")["state"] == "connected" && machine(&boat, "desk")["state"] == "connected"
    });
    let desk_terminal = common::run(&desk, &["sh", "-c", "stty raw -echo; printf desk-ready; cat"]);
    let boat_terminal = common::run(&boat, &["sh", "-c", "stty raw -echo; printf boat-ready; cat"]);
    let mut desk_view = Viewer::attach(&desk, &format!("boat/{boat_terminal}"), 80, 24, json!({}));
    let mut boat_view = Viewer::attach(&boat, &format!("desk/{desk_terminal}"), 80, 24, json!({}));
    desk_view.shows("boat-ready");
    boat_view.shows("desk-ready");
    home.0.json(&["home", "access", "desk", "--outbound", "off"]);
    desk_view.until("desk lost outbound access", |viewer| viewer.closed.is_some());
    assert!(machine(&desk, "boat").is_null());
    assert_eq!(machine(&boat, "desk")["state"], "connected");
    boat_view.typed(b"still-allowed");
    boat_view.shows("still-allowed");
    assert!(!String::from_utf8_lossy(&boat_view.raw).contains("line to desk lost"));
}

#[test]
fn a_home_core_cannot_claim_an_existing_ssh_machine() {
    let home = Home::new();
    let mut desk = enabled_session();
    let claimant = enabled_session();
    desk.env.push(common::fake_ssh(&desk, &[("sshbox", &claimant)]));
    desk.json(&["machine", "add", "sshbox"]);
    let claimant_id = machine(&desk, "sshbox")["id"].clone();
    let ssh_ready = || machine(&desk, "sshbox")["state"] == "connected";
    eventually(Duration::from_secs(5), ssh_ready);
    join(&desk, &home.invite(), &["--name", "desk"]);
    home.0.json(&["home", "access", "desk", "--outbound", "off"]);
    join(&claimant, &home.invite(), &["--name", "claimant"]);
    eventually(Duration::from_secs(8), || machine(&claimant, "desk")["state"] == "unreachable");
    assert_eq!(machine(&desk, "sshbox")["id"], claimant_id);
    assert!(machine(&desk, "claimant").is_null());
    assert_eq!(machine(&desk, "sshbox")["state"], "connected");
    assert!(desk.hc(&["exec", "--on", "sshbox", "true"]).status.success());
    drop(desk);
}

#[test]
fn an_ipv6_home_and_a_member_with_an_occupied_saved_port_still_connect() {
    let home = Home::start("--ip", "::1", None);
    let desk = enabled_session();
    let boat = enabled_session();
    let udp = std::net::UdpSocket::bind("[::1]:0").unwrap();
    let taken = udp.local_addr().unwrap().port();
    boat.json(&["server", "start"]);
    let saved_ports = boat.root.join("state/herdr-core/test/home-udp.json");
    std::fs::write(&saved_ports, format!("{{\"v4\":0,\"v6\":{taken}}}")).unwrap();
    join(&desk, &home.invite(), &["--name", "desk"]);
    join(&boat, &home.invite(), &["--name", "boat"]);
    eventually(Duration::from_secs(8), || machine(&desk, "boat")["state"] == "connected");
    let ports: Value = serde_json::from_slice(&std::fs::read(saved_ports).unwrap()).unwrap();
    assert!((1..=65535).contains(&ports["v6"].as_u64().unwrap()));
    assert_ne!(ports["v6"], taken);
    assert!(desk.hc(&["exec", "--on", "boat", "true"]).status.success());
}

#[tokio::test]
async fn removing_a_member_closes_lines_even_while_it_is_dialing() {
    use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, endpoint::presets};

    let home = Home::new();
    let desk = enabled_session();
    let client = enabled_session();
    let desk_key: EndpointId =
        join(&desk, &home.invite(), &["--name", "desk"])["key"].as_str().unwrap().parse().unwrap();
    let client_key = join(&client, &home.invite(), &["--client"])["key"].as_str().unwrap().to_owned();
    eventually(Duration::from_secs(5), || {
        load(&desk, "state/herdr-core/test/home-member.json")["snapshot"]["book"]["payload"]
            .as_str()
            .is_some_and(|payload| payload.contains(&client_key))
    });
    let port = load(&desk, "state/herdr-core/test/home-udp.json")["v4"].as_u64().unwrap() as u16;
    let address = EndpointAddr::new(desk_key).with_ip_addr(([127, 0, 0, 1], port).into());
    let secret = load(&client, "state/herdr-core/test/home-member.json")["key"].clone();
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&serde_json::from_value(secret).unwrap()))
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
    let first = endpoint.connect(address.clone(), b"herdr-core/0").await.unwrap();
    assert!(first.close_reason().is_none());
    let mut dialing = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let (endpoint, address) = (endpoint.clone(), address.clone());
        dialing.spawn(async move { endpoint.connect(address, b"herdr-core/0").await });
    }
    let removal = tokio::task::spawn_blocking(move || {
        home.0.json(&["home", "rm", "client"]);
        home
    });
    let _home = removal.await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        first.closed().await;
        while let Some(result) = dialing.join_next().await {
            if let Ok(conn) = result.unwrap() {
                conn.closed().await;
            }
        }
    })
    .await
    .expect("all direct QUIC connections to the removed key must close");
}
