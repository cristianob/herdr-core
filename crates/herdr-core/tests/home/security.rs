use crate::*;

#[test]
fn outbound_off_sandbox_cannot_read_get_wait_or_execute_in_parent_shell() {
    let home = Home::new();
    let owner = enabled_session();
    let sandbox = enabled_session();
    join(&owner, &home.invite(), &["--name", "owner"]);
    join(&sandbox, &home.invite_with(&["--temp", "--ttl", "5m", "--inbound", "owner"]), &["--name", "sandbox"]);
    eventually(Duration::from_secs(10), || machine(&owner, "sandbox")["state"] == "connected");

    // Plain shell parent on owner runs a helper on sandbox.
    let shell = owner.json(&["run", "--bg", "--", "sh"]);
    let parent_addr = shell["address"].as_str().unwrap();
    let owner_id = owner.json(&["server", "status"])["core"]["id"].as_str().unwrap().to_owned();
    let marker = owner.root.join("pwned-by-sandbox");

    let run = owner
        .cmd()
        .env("HC_TERMINAL_ID", parent_addr)
        .args(["--json", "run", "--bg", "--on", "sandbox", "--", "sh", "-c", "sleep 30"])
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let child_addr = serde_json::from_slice::<Value>(&run.stdout).unwrap()["address"].as_str().unwrap().to_owned();
    let local_child = child_addr.rsplit('/').next().unwrap();

    // Wait for sandbox to see the parent peer line.
    let target = format!("{owner_id}/{parent_addr}");
    eventually(Duration::from_secs(5), || sandbox.json(&["get", local_child])["parent"].is_string());

    // All of send (to plain shell), read, get, wait must be denied.
    for args in [
        vec!["--json", "send", &target, &format!("touch '{}'", marker.display())],
        vec!["--json", "read", &target],
        vec!["--json", "get", &target],
        vec!["--json", "wait", &target, "--timeout", "1"],
    ] {
        let out = sandbox.cmd().env("HC_TERMINAL_ID", local_child).args(&args).output().unwrap();
        assert!(
            !out.status.success(),
            "sandbox callback {args:?} unexpectedly succeeded: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["kind"], "denied", "{args:?}: {err}");
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(!marker.exists(), "sandbox must not execute commands in a plain shell parent");
    assert!(!common::text(&owner, parent_addr).contains("pwned-by-sandbox"));
}

#[test]
fn outbound_off_sandbox_can_report_tagged_to_live_parent_agent() {
    let home = Home::new();
    let owner = enabled_session();
    let sandbox = enabled_session();
    join(&owner, &home.invite(), &["--name", "owner"]);
    join(&sandbox, &home.invite_with(&["--temp", "--ttl", "5m", "--inbound", "owner"]), &["--name", "sandbox"]);
    eventually(Duration::from_secs(10), || machine(&owner, "sandbox")["state"] == "connected");

    // Fake parent agent on owner: emits OSC 7501 idle, echoes stdin lines.
    let agent = owner.json(&[
        "run",
        "--bg",
        "--",
        "sh",
        "-c",
        "printf '\\033]7501;state=idle\\007'; while IFS= read -r line; do printf 'GOT:%s\\n' \"$line\"; done",
    ]);
    let parent_addr = agent["address"].as_str().unwrap();
    eventually(Duration::from_secs(5), || owner.json(&["get", parent_addr])["status"]["state"] == "idle");
    let owner_id = owner.json(&["server", "status"])["core"]["id"].as_str().unwrap().to_owned();

    let run = owner
        .cmd()
        .env("HC_TERMINAL_ID", parent_addr)
        .args(["--json", "run", "--bg", "--on", "sandbox", "--", "sh", "-c", "sleep 30"])
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let child_addr = serde_json::from_slice::<Value>(&run.stdout).unwrap()["address"].as_str().unwrap().to_owned();
    let local_child = child_addr.rsplit('/').next().unwrap();
    let target = format!("{owner_id}/{parent_addr}");

    // --force is refused even for a live agent.
    let forced = sandbox
        .cmd()
        .env("HC_TERMINAL_ID", local_child)
        .args(["--json", "send", "--force", &target, "hi"])
        .output()
        .unwrap();
    assert!(!forced.status.success());
    let err: Value = serde_json::from_slice(&forced.stderr).unwrap();
    assert_eq!(err["error"]["kind"], "denied", "{err}");

    // Normal send from sandbox arrives wrapped in server-side <hc from="sandbox/tN"> tag.
    let sent =
        sandbox.cmd().env("HC_TERMINAL_ID", local_child).args(["--json", "send", &target, "done"]).output().unwrap();
    assert!(sent.status.success(), "{}", String::from_utf8_lossy(&sent.stderr));
    eventually(Duration::from_secs(5), || {
        common::text(&owner, parent_addr).contains(&format!("GOT:<hc from=\"sandbox/{local_child}\">done</hc>"))
    });
    // Omitted caller (e.g. ppid) is still forced-tagged with the machine name.
    let no_caller = sandbox.hc(&["--json", "send", &target, "ping"]);
    assert!(no_caller.status.success(), "{}", String::from_utf8_lossy(&no_caller.stderr));
    eventually(Duration::from_secs(5), || {
        common::text(&owner, parent_addr).contains("GOT:<hc from=\"sandbox\">ping</hc>")
    });
}

#[test]
fn toggling_outbound_off_applies_immediately_without_restarting_cores() {
    let home = Home::new();
    let a = enabled_session();
    let b = enabled_session();
    join(&a, &home.invite(), &["--name", "a"]);
    join(&b, &home.invite(), &["--name", "b"]);
    eventually(Duration::from_secs(10), || machine(&a, "b")["state"] == "connected");

    // Parent shell on A starts work on B while B has outbound: on.
    let shell = a.json(&["run", "--bg", "--", "sh"]);
    let parent_addr = shell["address"].as_str().unwrap();
    let a_id = a.json(&["server", "status"])["core"]["id"].as_str().unwrap().to_owned();
    let run = a
        .cmd()
        .env("HC_TERMINAL_ID", parent_addr)
        .args(["--json", "run", "--bg", "--on", "b", "--", "sh", "-c", "sleep 30"])
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let child_addr = serde_json::from_slice::<Value>(&run.stdout).unwrap()["address"].as_str().unwrap().to_owned();
    let local_child = child_addr.rsplit('/').next().unwrap();
    let target = format!("{a_id}/{parent_addr}");

    // Before toggle: B can read A's parent terminal.
    let ok_read = b.cmd().env("HC_TERMINAL_ID", local_child).args(["--json", "read", &target]).output().unwrap();
    assert!(ok_read.status.success(), "{}", String::from_utf8_lossy(&ok_read.stderr));

    // Toggle B to outbound off without restarting A or B.
    home.0.json(&["home", "access", "b", "--outbound", "off"]);
    eventually(Duration::from_secs(8), || {
        let out = b.cmd().env("HC_TERMINAL_ID", local_child).args(["--json", "read", &target]).output().unwrap();
        !out.status.success()
            && serde_json::from_slice::<Value>(&out.stderr).ok().is_some_and(|e| e["error"]["kind"] == "denied")
    });
    let forced =
        b.cmd().env("HC_TERMINAL_ID", local_child).args(["--json", "send", "--force", &target, "hi"]).output().unwrap();
    assert!(!forced.status.success());
    let err: Value = serde_json::from_slice(&forced.stderr).unwrap();
    assert_eq!(err["error"]["kind"], "denied", "{err}");
}
