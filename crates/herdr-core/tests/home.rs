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
        load(&self.0, "state/herdr-home/home.json")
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
    assert_eq!(home.0.json(&["home", "ls"])["members"].as_array().unwrap().len(), 1);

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
    let a = Session::new();
    let b = Session::new();
    join(&a, &home.invite(), &["--name", "desk"]);
    let second = join(&b, &home.invite(), &["--name", "box"]);
    let status = || machine(&a, "box");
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
    let server = Session::new();
    let server_key: EndpointId =
        join(&server, &home.invite(), &["--name", "desk"])["key"].as_str().unwrap().parse().unwrap();
    let client = Session::new();
    join(&client, &home.invite(), &["--client"]);
    let state = |session: &Session, file: &str| -> Value {
        serde_json::from_slice(&std::fs::read(session.root.join("state/herdr-core/test").join(file)).unwrap()).unwrap()
    };
    let local = state(&client, "home-member.json");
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

#[test]
fn removal_is_remembered_after_the_device_was_offline() {
    let home = Home::new();
    let member = Session::new();
    let token = home.invite();
    let joined = join(&member, &token, &["--name", "boat"]);
    let path = "state/herdr-core/test/home-member.json";
    let mut stale = load(&member, path);
    member.json(&["server", "stop"]);
    home.0.json(&["home", "rm", "boat"]);
    member.json(&["server", "start"]);
    eventually(Duration::from_secs(5), || {
        let attempt = member.hc_input(&["join", "--name", "boat"], token.as_bytes());
        let problem: Value = serde_json::from_slice(&attempt.stderr).unwrap_or_default();
        !attempt.status.success() && problem["error"]["kind"] == "home_removed"
    });
    let new_token = home.invite();
    let removed = std::fs::read(member.root.join(path)).unwrap();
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
    let rooms: Vec<_> =
        (0..12).map(|i| (Session::new(), home.invite_with(&["--temp", "--ttl", "4s"]), format!("room-{i}"))).collect();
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
    let member = Session::new();
    let joined = join(&member, &home.invite(), &["--name", "boat"]);
    let original = home.state();
    home.0.json(&["home", "stop"]);
    let port = free_port();
    home.0.json(&["home", "init", "--host", "localhost", "--port", &port]);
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
fn local_console_manages_the_home_from_another_session_with_its_core_stopped() {
    let home = Home::new();
    let owner = home.state()["designated"].clone();
    home.0.json(&["server", "stop"]);
    let output = home.0.cmd().env("HC_SESSION", "another").args(["--json", "home", "ls"]).output().unwrap();
    assert!(output.status.success());
    let list: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(list["members"][0]["core"]["id"], owner);
    assert!(!home.0.connect_ok());
    assert!(!home.0.root.join("state/herdr-core/another").exists());
}

#[test]
fn a_sandbox_accepts_only_selected_members_and_expires_with_home_offline() {
    let home = Home::new();
    let desk = Session::new();
    let phone = Session::new();
    let box_core = Session::new();
    join(&desk, &home.invite(), &["--name", "desk"]);
    join(&phone, &home.invite(), &["--name", "phone"]);
    let token = home.invite_with(&["--temp", "--ttl", "6s", "--inbound", "desk"]);
    join(&box_core, &token, &["--name", "box"]);
    assert!(!home.0.hc(&["home", "access", "box", "--outbound", "on"]).status.success());
    eventually(Duration::from_secs(4), || machine(&desk, "box")["state"] == "connected");
    assert!(machine(&phone, "box").is_null());
    assert_eq!(box_core.json(&["machine", "ls"])["machines"], json!([]));
    let terminal = box_core.json(&["run", "--bg", "stty raw -echo; printf ready; cat"]);
    let address = format!("box/{}", terminal["address"].as_str().unwrap());
    let mut viewer = Viewer::attach(&desk, &address, 80, 24, json!({}));
    viewer.shows("ready");
    home.0.json(&["home", "stop"]);
    viewer.until("sandbox to expire without Home online", |viewer| viewer.closed.is_some());
    assert!(machine(&desk, "box").is_null());
    assert!(box_core.hc(&["get", terminal["address"].as_str().unwrap()]).status.success());
}

#[test]
fn local_block_survives_restart_and_can_be_cleared_offline() {
    let home = Home::new();
    let desk = Session::new();
    let boat = Session::new();
    let desk_key = join(&desk, &home.invite(), &["--name", "desk"]);
    let boat_key = join(&boat, &home.invite(), &["--name", "boat"]);
    eventually(Duration::from_secs(5), || machine(&desk, "boat")["state"] == "connected");
    eventually(Duration::from_secs(5), || {
        [(&desk, &boat_key), (&boat, &desk_key)].into_iter().all(|(session, joined)| {
            load(session, "state/herdr-core/test/home-member.json")["snapshot"]["hints"]
                [joined["key"].as_str().unwrap()]
            .as_array()
            .is_some_and(|hints| !hints.is_empty())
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
    let desk = Session::new();
    let boat = Session::new();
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
    let mut desk = Session::new();
    let claimant = Session::new();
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
    let desk = Session::new();
    let boat = Session::new();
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
    let desk = Session::new();
    let client = Session::new();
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
