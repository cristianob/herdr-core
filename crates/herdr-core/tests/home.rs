#![cfg(unix)]

mod common;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::{Session, framed::Viewer};
use serde_json::{Value, json};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use tokio::io::AsyncBufReadExt;

struct Home(Session);

impl Home {
    fn new() -> Self {
        Self::start("--ip", "127.0.0.1", None)
    }

    fn start(host_flag: &str, host: &str, qad: Option<u16>) -> Self {
        let home = Self(Session::new());
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
        let mut args = vec!["home", "init", host_flag, host, "--port", &port];
        let qad = qad.map(|port| port.to_string());
        if let Some(qad) = &qad {
            args.extend(["--qad-port", qad]);
        }
        home.0.json(&args);
        home
    }

    fn invite(&self) -> String {
        self.0.json(&["home", "invite"])["token"].as_str().unwrap().to_owned()
    }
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
fn joins_are_key_bound_and_use_the_pinned_ca() {
    let home = Home::new();
    let token = home.invite();
    let encoded = token.strip_prefix("herdr-home/0:").unwrap();
    let raw = URL_SAFE_NO_PAD.decode(encoded).unwrap();
    let mut forged: Value = serde_json::from_slice(&raw).unwrap();
    let wrong = Session::new();
    forged["home"]["ca_sha256"][0] = (forged["home"]["ca_sha256"][0].as_u64().unwrap() ^ 1).into();
    let forged = format!("herdr-home/0:{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap()));
    let rejected = wrong.hc_input(&["join", "--client"], forged.as_bytes());
    assert!(!rejected.status.success(), "accepted wrong CA pin");
    assert_eq!(home.0.json(&["home", "ls"])["members"], json!([]));

    let a = Session::new();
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
    assert_eq!(members["members"].as_array().unwrap().len(), 1);
    assert_eq!(members["members"][0]["core"], Value::Null);
}

#[test]
fn cores_attach_from_cached_direct_hints_and_lose_access_on_removal() {
    let home = Home::new();
    let a = Session::new();
    let b = Session::new();
    join(&a, &home.invite(), &["--name", "desk"]);
    let second = join(&b, &home.invite(), &["--name", "box"]);
    let status = || a.json(&["machine", "ls"])["machines"][0].clone();
    eventually(Duration::from_secs(15), || status()["state"] == "connected");
    assert_eq!(status()["home"], true);
    let key = second["key"].as_str().unwrap();
    let a_state = a.root.join("state/herdr-core/test");
    let b_state = b.root.join("state/herdr-core/test");
    eventually(Duration::from_secs(8), || {
        let cache: Value = serde_json::from_slice(&std::fs::read(a_state.join("home-member.json")).unwrap()).unwrap();
        cache["snapshot"]["hints"][key].as_array().is_some_and(|hints| !hints.is_empty())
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

    let home_file = home.0.root.join("state/herdr-core/test/home/home.json");
    let state: Value = serde_json::from_slice(&std::fs::read(home_file).unwrap()).unwrap();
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
    let server = Session::new();
    let server_key: EndpointId =
        join(&server, &home.invite(), &["--name", "desk"])["key"].as_str().unwrap().parse().unwrap();
    let client = Session::new();
    join(&client, &home.invite(), &["--client"]);
    let state = |session: &Session, file: &str| -> Value {
        serde_json::from_slice(&std::fs::read(session.root.join("state/herdr-core/test").join(file)).unwrap()).unwrap()
    };
    let local = state(&client, "home-member.json");
    let service = state(&home.0, "home/home.json");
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
        assert_eq!(server.json(&["machine", "ls"])["machines"], json!([]));
    };
    tokio::time::timeout(Duration::from_secs(15), test).await.unwrap();
}
