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

    // With Home off, nothing about Home appears in help text, --skill, machine add help, schema, or hello.methods.
    for help_args in [&["--help"][..], &["machine", "add", "--help"][..]] {
        let out = session.hc(help_args);
        assert!(out.status.success(), "{help_args:?}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
        assert!(!text.contains("home") && !text.contains("join"), "Home leaked into {help_args:?}:\n{text}");
    }
    let skill_off = session.hc(&["--skill"]);
    assert!(skill_off.status.success());
    let skill_off_text = String::from_utf8_lossy(&skill_off.stdout).to_lowercase();
    for needle in ["home sandboxes", "home machine", "hc home", "hc join"] {
        assert!(!skill_off_text.contains(needle), "Home leaked into --skill ({needle})");
    }
    assert!(
        try_join_client(&session, "herdr-home/0:invalid", None).is_err(),
        "join_client must refuse when Home is disabled"
    );
    assert!(!session.root.join("state/herdr-core/test/home-member.json").exists());
    let schema = session.json(&["schema"]);
    let schema_text = schema.to_string().to_lowercase();
    assert!(!schema_text.contains("\"home.") && !schema_text.contains("shadows_home"), "Home leaked into schema");
    let methods = rpc(&session, "hello", json!({}))["result"]["methods"].as_array().unwrap().clone();
    assert!(
        !methods.iter().any(|m| m.as_str().is_some_and(|s| s.starts_with("home."))),
        "Home methods leaked into hello with Home off: {methods:?}"
    );
    // Even with missing/empty params, home.* RPCs return home_disabled before param validation.
    assert_eq!(rpc(&session, "home.block", json!({}))["error"]["data"]["kind"], "home_disabled");
    session.json(&["server", "stop"]);

    // With Home on, `hc home serve` is hidden from help while Home RPC methods and --skill sandbox text appear.
    set_home(&session, true);
    let skill_on = session.hc(&["--skill"]);
    assert!(skill_on.status.success());
    assert!(String::from_utf8_lossy(&skill_on.stdout).contains("## Home sandboxes"));
    let home_help = session.hc(&["home", "--help"]);
    assert!(home_help.status.success(), "{}", String::from_utf8_lossy(&home_help.stderr));
    let home_help_text = String::from_utf8_lossy(&home_help.stdout);
    assert!(
        !home_help_text.lines().any(|l| l.trim_start().starts_with("serve")),
        "serve must be hidden:\n{home_help_text}"
    );
    let enabled_schema = session.json(&["schema"]);
    assert!(enabled_schema.to_string().contains("\"home.status\""));
    let enabled_methods = rpc(&session, "hello", json!({}))["result"]["methods"].as_array().unwrap().clone();
    assert!(enabled_methods.contains(&json!("home.status")), "{enabled_methods:?}");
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
    let copy = session.root.join(".local/bin/herdr-core");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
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
fn a_new_address_preserves_home_and_member_keys() {
    let home = Home::new();
    let member = enabled_session();
    let joined = join(&member, &home.invite(), &["--name", "boat"]);
    let original = home.state();

    // Changing port or host while Home is running is refused.
    let port = free_port();
    let (_, running_port) = home.0.err(&["home", "init", "--port", &port]);
    assert!(running_port["error"]["message"].as_str().unwrap().contains("stop the Home"), "{running_port}");
    let (_, running_host) = home.0.err(&["home", "init", "--host", "localhost", "--port", &port]);
    assert!(running_host["error"]["message"].as_str().unwrap().contains("stop the Home"), "{running_host}");

    // Matching --ip alone restarts a stopped Home unchanged and preserves any saved custom QAD setting.
    home.0.json(&["home", "stop"]);
    let custom_qad = free_port().parse::<u16>().unwrap();
    let mut with_qad = home.state();
    with_qad["addr"]["qad"] = json!(custom_qad);
    std::fs::write(home.0.root.join("state/herdr-home/test/home.json"), serde_json::to_vec(&with_qad).unwrap())
        .unwrap();
    let restarted = home.0.json(&["home", "init", "--ip", "127.0.0.1"]);
    assert_eq!(restarted["listening"], original["addr"]["server"]);
    assert_eq!(restarted["qad_port"], custom_qad, "unchanged resume must preserve saved QAD port: {restarted}");
    assert!(restarted.get("moved").is_none());
    assert_eq!(home.state()["addr"]["server"], original["addr"]["server"]);

    // Re-running `hc home init` on a stopped Home with a different address moves it directly,
    // prints that offline devices may need a new invite, and preserves Home/CA/member keys.
    home.0.json(&["home", "stop"]);
    let moved_out = home.0.hc(&["home", "init", "--host", "localhost", "--port", &port]);
    assert!(moved_out.status.success(), "{}", String::from_utf8_lossy(&moved_out.stderr));
    let moved_json: Value = serde_json::from_slice(&moved_out.stdout).unwrap();
    assert_eq!(moved_json["moved"], true, "{moved_json}");
    assert_eq!(moved_json["listening"], format!("localhost:{port}"));
    let moved = home.state();
    assert_eq!(original["ca"], moved["ca"]);
    assert_eq!(original["addr"]["key"], moved["addr"]["key"]);
    assert_ne!(original["cert"], moved["cert"]);
    let token = home.invite();
    assert_eq!(join(&member, &token, &["--name", "boat"]), joined);
    assert_eq!(join(&member, &token, &["--name", "boat"]), joined);
    assert_eq!(load(&member, "state/herdr-core/test/home-member.json")["home"]["server"], moved["addr"]["server"]);

    // Human output on a TTY move prints the offline-devices note.
    home.0.json(&["home", "stop"]);
    let port2 = free_port();
    let move_cmd = format!("exec '{}' home init --ip 127.0.0.1 --port {port2}", home.0.bin.display());
    let move_term = home.0.json(&["run", "--bg", "--", "sh", "-c", &move_cmd])["address"].as_str().unwrap().to_owned();
    eventually(Duration::from_secs(5), || home.0.json(&["get", &move_term])["state"] == "finished");
    let screen = common::text(&home.0, &move_term);
    assert!(
        screen.contains(&format!("Home moved to 127.0.0.1:{port2}. Devices that were offline may need a new invite.")),
        "unexpected human move output:\n{screen}"
    );
}

#[test]
fn private_home_init_defaults_to_private_ips_no_relay_and_rejects_removed_flags() {
    let home = Home(enabled_session());
    let port = free_port();
    let init = home.0.json(&["home", "init", "--port", &port]);
    assert_eq!(init["relay_off"], true, "{init}");
    assert_eq!(init["qad_port"], Value::Null, "{init}");
    assert!(init.get("keeps_running_after_logout").is_none(), "private Home should emit no linger warnings: {init}");

    // Moving a stopped private Home to public (--host) turns the relay on with the default QAD port.
    home.0.json(&["home", "stop"]);
    let pub_port = free_port();
    let moved = home.0.json(&["home", "init", "--host", "localhost", "--port", &pub_port]);
    assert_eq!(moved["moved"], true, "{moved}");
    assert_eq!(moved["relay_off"], false, "{moved}");
    assert_eq!(moved["listening"], format!("localhost:{pub_port}"));
    assert_eq!(moved["qad_port"], pub_port.parse::<u16>().unwrap());

    // Running plain `hc home init` (no --ip/--host) on a stopped public Home moves it back to private.
    home.0.json(&["home", "stop"]);
    let priv_port2 = free_port();
    let back_private = home.0.json(&["home", "init", "--port", &priv_port2]);
    assert_eq!(back_private["moved"], true, "{back_private}");
    assert_eq!(back_private["relay_off"], true, "{back_private}");
    assert_eq!(back_private["qad_port"], Value::Null, "{back_private}");

    // Removed init flags are rejected.
    for removed in [
        &["home", "init", "--relay-off"][..],
        &["home", "init", "--relay-on"][..],
        &["home", "init", "--qad-port", "443"][..],
        &["home", "init", "--readdress"][..],
    ] {
        let out = home.0.hc(removed);
        assert!(!out.status.success(), "removed flag {removed:?} unexpectedly succeeded");
    }
}

#[test]
fn hc_update_restarts_a_running_home_on_the_new_binary() {
    let mut session = enabled_session();
    let copy = session.root.join(".local/bin/herdr-core");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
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
    assert_ne!(home.state()["addr"]["relay_off"], true, "update must keep public mode");
    assert_eq!(home.state()["addr"]["qad"], before["addr"]["qad"], "update must preserve saved qad");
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
    let copy = session.root.join(".local/bin/herdr-core");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::copy(common::BIN, &copy).unwrap();
    session.bin = copy;
    let home = Home(session);
    let port = free_port();
    home.0.json(&["home", "init", "--ip", "127.0.0.1", "--port", &port]);
    let before = home.state();
    let owner_key = home.0.json(&["home", "status"])["key"].as_str().unwrap().to_owned();
    assert_eq!(before["book"]["host"], owner_key, "fresh Home sets book.host to designated member key");

    // A joining member receives the signed book with `host` identifying the Home machine's member key.
    let client = enabled_session();
    join_client(&client, &home.invite(), None);
    let client_payload = load(&client, "state/herdr-core/test/home-member.json")["snapshot"]["book"]["payload"]
        .as_str()
        .unwrap()
        .to_owned();
    let client_book: Value = serde_json::from_str(&client_payload).unwrap();
    assert_eq!(client_book["host"], owner_key, "{client_book}");

    // Upgrading an older home.json missing book.host backfills book.host on restart.
    home.0.json(&["home", "stop"]);
    let mut legacy = home.state();
    legacy["book"].as_object_mut().unwrap().remove("host");
    let rev_before = legacy["book"]["revision"].as_u64().unwrap();
    std::fs::write(home.0.root.join("state/herdr-home/test/home.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
    home.0.json(&["home", "init", "--ip", "127.0.0.1"]);
    assert_eq!(home.state()["book"]["host"], owner_key);
    assert!(home.state()["book"]["revision"].as_u64().unwrap() > rev_before);

    assert_eq!(home.0.json(&["home", "leave"])["left"], true);
    assert_eq!(home.0.json(&["home", "status"])["joined"], false);
    assert!(home.state()["book"].get("host").is_none(), "leaving clears book.host");

    let updated = home.0.json(&["update", "--from", common::BIN, "--force"]);
    assert_eq!(updated["home_restarted"], true, "{updated}");
    assert!(home.0.hc(&["home", "ls"]).status.success());

    home.0.json(&["home", "stop"]);
    let restarted = home.0.json(&["home", "init", "--ip", "127.0.0.1"]);
    assert_eq!(restarted["listening"], before["addr"]["server"]);
    assert_eq!(home.state()["designated"], Value::Null);
    assert!(home.state()["book"].get("host").is_none());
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

#[cfg(target_os = "linux")]
#[test]
fn home_and_core_starts_isolate_agent_environment() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    let setup_polluted = |s: &mut Session| {
        std::fs::write(
            s.root.join(".bash_profile"),
            "export LOGIN_ONLY=from-profile\nexport PATH=\"$HOME/login-bin:$PATH\"\n",
        )
        .unwrap();
        for (dir, out) in [("login-bin", "login"), ("agent-bin", "agent")] {
            let dir_path = s.root.join(dir);
            std::fs::create_dir_all(&dir_path).unwrap();
            let tool = dir_path.join("which-tool");
            std::fs::write(&tool, format!("#!/bin/sh\nprintf '%s' '{out}'\n")).unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let agent_bin = s.root.join("agent-bin");
        s.env.extend([
            ("SHELL".into(), "/bin/bash".into()),
            ("CLAUDECODE".into(), "1".into()),
            ("CODEX_CI".into(), "1".into()),
            ("CODEX_THREAD_ID".into(), "agent-123".into()),
            ("FOO".into(), "bar".into()),
            ("PATH".into(), format!("{}:/usr/bin:/bin", agent_bin.display())),
        ]);
    };

    let proc_env = |pid: u64| -> BTreeMap<String, String> {
        let raw = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
        raw.split(|&b| b == 0)
            .filter_map(|entry| {
                let text = String::from_utf8_lossy(entry);
                text.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned()))
            })
            .collect()
    };

    let assert_proc_clean = |pid: u64, root: &std::path::Path, label: &str| {
        let env = proc_env(pid);
        for banned in ["CLAUDECODE", "CODEX_CI", "CODEX_THREAD_ID", "FOO"] {
            assert!(!env.contains_key(banned), "{label}: {banned} leaked into pid {pid}: {env:?}");
        }
        assert_eq!(env.get("LOGIN_ONLY").map(String::as_str), Some("from-profile"), "{label}: missing login export");
        let path = env.get("PATH").cloned().unwrap_or_default();
        let login_dir = root.join("login-bin").display().to_string();
        let agent_dir = root.join("agent-bin").display().to_string();
        let login_pos = path.find(&login_dir).unwrap_or_else(|| panic!("{label}: login-bin missing from PATH={path}"));
        if let Some(agent_pos) = path.find(&agent_dir) {
            assert!(login_pos < agent_pos, "{label}: agent-bin preceded login-bin in PATH={path}");
        }
    };

    let assert_core_clean = |s: &Session, label: &str| {
        let pid = s.json(&["server", "status"])["pid"].as_u64().unwrap();
        assert_proc_clean(pid, &s.root, label);
        let out = s.hc(&[
            "exec",
            "printf '%s|%s|%s|%s|%s|' \"${LOGIN_ONLY-}\" \"${CLAUDECODE-}\" \"${CODEX_CI-}\" \"${CODEX_THREAD_ID-}\" \"${FOO-}\"; which-tool",
        ]);
        assert!(out.status.success(), "{label}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "from-profile|||||login", "{label}");
    };

    // 1. `hc home init` (private Home) isolates both Home service and designated core.
    let mut home_session = enabled_session();
    let installed = home_session.root.join(".local/bin/herdr-core");
    std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
    std::fs::copy(common::BIN, &installed).unwrap();
    home_session.bin = installed;
    setup_polluted(&mut home_session);
    let mut home = Home(home_session);
    let port = free_port();
    home.0.json(&["home", "init", "--port", &port]);
    let home_pid = home_socket_status(&home.0)["pid"].as_u64().unwrap();
    assert_proc_clean(home_pid, &home.0.root, "home init daemon");
    assert_core_clean(&home.0, "home init core");

    // 2. Restarting Home (`hc home stop` + `hc home init`) and core (`hc server restart`) stay isolated.
    home.0.json(&["home", "stop"]);
    home.0.json(&["home", "init"]);
    let restarted_home_pid = home_socket_status(&home.0)["pid"].as_u64().unwrap();
    assert_proc_clean(restarted_home_pid, &home.0.root, "home restart daemon");
    home.0.json(&["server", "restart"]);
    assert_core_clean(&home.0, "server restart core");

    // 3. `hc join` isolates the member core it starts.
    let mut member = enabled_session();
    setup_polluted(&mut member);
    join(&member, &home.invite(), &["--name", "member"]);
    assert_core_clean(&member, "join core");

    // 4. `hc home add` isolates the target core it starts even when SSH target shell has agent vars.
    let mut target = enabled_session();
    setup_polluted(&mut target);
    let polluted_ssh = home.0.root.join("polluted-ssh");
    let tr = target.root.display();
    let tbin = target.bin.parent().unwrap().display();
    std::fs::write(
        &polluted_ssh,
        format!(
            "#!/bin/sh\nshift\nexec env -i HOME={tr} SHELL=/bin/bash \
             PATH={tr}/agent-bin:{tbin}:/usr/bin:/bin \
             CLAUDECODE=1 CODEX_CI=1 CODEX_THREAD_ID=agent-123 FOO=bar \
             HC_SESSION=test HC_SETTLE_MS=0 \
             XDG_RUNTIME_DIR={tr}/run XDG_STATE_HOME={tr}/state XDG_CONFIG_HOME={tr}/config \
             sh -c \"$*\"\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&polluted_ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    home.0.env.push(("HC_SSH".into(), polluted_ssh.display().to_string()));
    home.0.json(&["home", "add", "target", "--name", "target"]);
    assert_core_clean(&target, "home add target core");

    // 5. `hc update --from` isolates both core and restarted Home (running core, and stopped core with dest != exe).
    let updated = home.0.json(&["update", "--from", common::BIN, "--force"]);
    assert_eq!(updated["home_restarted"], true, "{updated}");
    assert_proc_clean(home_socket_status(&home.0)["pid"].as_u64().unwrap(), &home.0.root, "update daemon");
    assert_core_clean(&home.0, "update running core");

    home.0.json(&["server", "stop"]);
    let stopped_update =
        home.0.program(common::BIN).args(["--json", "update", "--from", common::BIN, "--force"]).output().unwrap();
    assert!(stopped_update.status.success(), "{}", String::from_utf8_lossy(&stopped_update.stderr));
    assert_proc_clean(home_socket_status(&home.0)["pid"].as_u64().unwrap(), &home.0.root, "update stopped daemon");
    assert_core_clean(&home.0, "update stopped core (dest != exe)");
}
