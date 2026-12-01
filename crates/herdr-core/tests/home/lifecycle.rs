use crate::*;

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
fn a_new_address_preserves_home_and_member_keys() {
    let home = Home::new();
    let member = enabled_session();
    let joined = join(&member, &home.invite(), &["--name", "boat"]);
    let original = home.state();
    home.0.json(&["home", "stop"]);
    // Changing port or host without --readdress must never silently readdress.
    let port = free_port();
    let (_, refused_port) = home.0.err(&["home", "init", "--port", &port]);
    assert!(refused_port["error"]["message"].as_str().unwrap().contains("--readdress"));
    let (_, refused_readdress) = home.0.err(&["home", "init", "--host", "localhost", "--port", &port]);
    assert!(refused_readdress["error"]["message"].as_str().unwrap().contains("--readdress"));
    // No flags (or matching --ip alone) restarts the saved Home unchanged.
    let restarted = home.0.json(&["home", "init", "--ip", "127.0.0.1"]);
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

    // Passing a different --qad-port without --readdress explains that qad-port differs.
    let other_qad = if qad_port == 65535 { qad_port - 1 } else { qad_port + 1 }.to_string();
    let (_, err) = home.0.err(&["home", "init", "--ip", "127.0.0.1", "--port", port, "--qad-port", &other_qad]);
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
    let (_, relay_diff) = home.0.err(&["home", "init", "--relay-on"]);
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
