use crate::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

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
    let ca_hex = forged["home"]["ca_sha256"].as_str().unwrap().to_owned();
    let flipped = format!("{}{}", if ca_hex.starts_with('0') { '1' } else { '0' }, &ca_hex[1..]);
    forged["home"]["ca_sha256"] = flipped.into();
    let forged = format!("herdr-home/0:{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap()));
    assert!(
        !wrong.hc_input(&["join", "--client"], forged.as_bytes()).status.success(),
        "--client must be removed from CLI"
    );
    assert!(try_join_client(&wrong, &forged, None).is_err(), "accepted wrong CA pin");
    assert_eq!(home.0.json(&["home", "ls"])["members"].as_array().unwrap().len(), 1);

    let a = enabled_session();
    let first = join_client(&a, &token, Some("phone"));
    let file = a.root.join("state/herdr-core/test/home-member.json");
    let mut local: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    // Reproduce the local state after the server committed and its response was lost.
    local["snapshot"] = Value::Null;
    herdr_core::paths::write_atomic(&file, &serde_json::to_vec(&local).unwrap()).unwrap();
    let retry = join_client(&a, &token, Some("new-name"));
    assert_eq!(retry, first);
    assert!(try_join_client(&wrong, &token, Some("another")).is_err());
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
    assert_eq!(initial["joined"], false);
    assert_eq!(initial["control"], Value::Null);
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
    assert_eq!(connected["control"], "connected");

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
    let first_phone = join_client(&phone, &home.invite(), Some("phone"));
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
    let second_phone = join_client(&phone, &home.invite(), Some("phone"));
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
    home.0.json(&["home", "init", "--ip", "127.0.0.1"]);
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
    assert_eq!(boat.json(&["home", "status"])["control"], "connected");
    assert_eq!(machine(&desk, "boat")["state"], "connected");
}

#[test]
fn offline_removed_client_and_stopped_core_can_rejoin_without_deleting_files() {
    let home = Home::new();
    // Case 1: coreless client removed on Home, then re-invited.
    let phone = enabled_session();
    let first_phone = join_client(&phone, &home.invite(), Some("phone"));
    home.0.json(&["home", "rm", "phone"]);
    let second_phone = join_client(&phone, &home.invite(), Some("phone"));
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
fn a_sandbox_accepts_only_selected_members_and_expires_with_home_offline() {
    let home = Home::new();
    let desk = enabled_session();
    let phone = enabled_session();
    let box_core = enabled_session();
    let desk_joined = join(&desk, &home.invite(), &["--name", "desk"]);
    let phone_joined = join(&phone, &home.invite(), &["--name", "phone"]);
    let token = home.invite_with(&["--temp", "--ttl", "10s", "--inbound", "desk"]);
    let box_joined = join(&box_core, &token, &["--name", "box"]);
    // `--temp` defaults to outbound off, but outbound can be turned on (outbound decides, expiry only expires).
    let widened = home.0.json(&["home", "access", "box", "--outbound", "on"]);
    assert_eq!(widened["policy"]["outbound_off"], false, "{widened}");
    eventually(Duration::from_secs(5), || {
        machine(&box_core, "desk")["state"] == "connected"
            && box_core.hc(&["exec", "--on", "desk", "true"]).status.success()
    });
    // Also verify `--temp --outbound on` works directly on `invite` and still expires at TTL.
    let worker = enabled_session();
    let worker_token = home.invite_with(&["--temp", "--ttl", "3s", "--outbound", "on"]);
    join(&worker, &worker_token, &["--name", "worker"]);
    eventually(Duration::from_secs(5), || {
        machine(&worker, "desk")["state"] == "connected"
            && worker.hc(&["exec", "--on", "desk", "true"]).status.success()
    });
    eventually(Duration::from_secs(6), || {
        home.0.json(&["home", "ls"])["members"].as_array().unwrap().iter().all(|m| m["name"] != "worker")
    });

    // Turn box back to outbound off and verify outbound-off isolation and offline expiry.
    home.0.json(&["home", "access", "box", "--outbound", "off"]);
    eventually(Duration::from_secs(5), || {
        machine(&desk, "box")["state"] == "connected" && box_core.json(&["machine", "ls"])["machines"] == json!([])
    });
    assert!(machine(&phone, "box").is_null());
    // Hints are scoped strictly to peers the recipient may dial and stored separately from home-member.json.
    eventually(Duration::from_secs(5), || {
        let Ok(bytes) = std::fs::read(desk.root.join("state/herdr-core/test/home-hints.json")) else {
            return false;
        };
        let hints: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        hints["hints"].get(box_joined["key"].as_str().unwrap()).is_some()
    });
    eventually(Duration::from_secs(5), || {
        let Ok(bytes) = std::fs::read(box_core.root.join("state/herdr-core/test/home-hints.json")) else {
            return true;
        };
        let hints = serde_json::from_slice::<Value>(&bytes).unwrap_or_default()["hints"].clone();
        hints.get(phone_joined["key"].as_str().unwrap()).is_none()
            && hints.get(desk_joined["key"].as_str().unwrap()).is_none()
    });
    let phone_hints = load(&phone, "state/herdr-core/test/home-hints.json")["hints"].clone();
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
    eventually(Duration::from_secs(5), || box_core.json(&["home", "status"])["control"] == "removed");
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
            hints["hints"][joined["key"].as_str().unwrap()].as_array().is_some_and(|addrs| !addrs.is_empty())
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
fn withdrawing_one_direction_closes_shared_connection_and_reconnects_allowed_direction() {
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
    // Narrowing closes the shared connection (viewer sees reconnect notice) and Boat's still-allowed
    // direction automatically reconnects under the new policy so the same viewer resumes working.
    boat_view.until("shared connection closed on policy narrowing", |viewer| {
        String::from_utf8_lossy(&viewer.raw).contains("line to desk lost")
    });
    eventually(Duration::from_secs(8), || machine(&boat, "desk")["state"] == "connected");
    boat_view.shows("desk-ready");
    boat_view.typed(b"still-allowed");
    boat_view.shows("still-allowed");
}

#[test]
fn join_supports_code_arg_ssh_target_and_tty_enter_prompt() {
    let home = Home::new();
    let empty_host = enabled_session();

    // 1. Positional invite code arg with wrapped whitespace/newlines.
    let raw_token = home.invite();
    let wrapped = format!("{} \n  {}\t", &raw_token[..24], &raw_token[24..]);
    let pasted = enabled_session();
    let joined = pasted.json(&["join", &wrapped, "--name", "pasted"]);
    assert_eq!(joined["joined"], "pasted");

    // 2. SSH target fetches invite over SSH (even with noisy banner) and passes --name through.
    let mut ssh_joiner = enabled_session();
    ssh_joiner.env.push(common::fake_ssh(&ssh_joiner, &[("rohan", &home.0), ("emptybox", &empty_host)]));
    let (_, bad_flag) = ssh_joiner.err(&["join", "--", "-oProxyCommand=x"]);
    assert!(bad_flag["error"]["message"].as_str().unwrap().contains("bad ssh target"), "{bad_flag}");
    let (_, no_hc) = ssh_joiner.err(&["join", "nohc"]);
    assert_eq!(no_hc["error"]["message"], "nohc: hc: command not found");
    let (_, no_home) = ssh_joiner.err(&["join", "emptybox"]);
    assert_eq!(no_home["error"]["message"], "emptybox: no Home runs here; start one with hc home init");
    let (_, unreachable) = ssh_joiner.err(&["join", "unknown-host"]);
    let unreachable_msg = unreachable["error"]["message"].as_str().unwrap();
    assert!(
        unreachable_msg.contains("could not fetch an invite from unknown-host over ssh")
            && unreachable_msg.contains("run 'hc home invite' on the Home and paste the code into 'hc join'"),
        "{unreachable}"
    );
    let ssh_joined = ssh_joiner.json(&["join", "noisy-rohan", "--name", "mac"]);
    assert_eq!(ssh_joined["joined"], "mac");
    eventually(Duration::from_secs(8), || ssh_joiner.json(&["home", "status"])["control"] == "connected");

    // 3. Bare `hc join` on a TTY prompts and finishes on Enter (no Ctrl+D),
    // including wrapped multi-line pastes without leaking trailing lines to the shell.
    let tty_joiner = enabled_session();
    let tty_token = home.invite();
    let wrapped_tty = format!("{}\n{}\n{}", &tty_token[..24], &tty_token[24..60], &tty_token[60..]);
    let cmd = format!("'{}' join --name ttybox && echo JOIN_OK", tty_joiner.bin.display());
    let runner = tty_joiner.json(&["run", "--bg", "--", "sh", "-c", &cmd]);
    let term = runner["address"].as_str().unwrap();
    eventually(Duration::from_secs(5), || common::text(&tty_joiner, term).contains("Invite code"));
    tty_joiner.json(&["send", term, &wrapped_tty]);
    eventually(Duration::from_secs(5), || {
        tty_joiner.json(&["get", term])["state"] == "finished"
            && tty_joiner.json(&["home", "status"])["name"] == "ttybox"
            && common::text(&tty_joiner, term).contains("JOIN_OK")
    });

    // 4. `hc home invite` draws a half-block QR code on a large enough TTY, warns on a small one,
    // while piped and --json stay unchanged.
    let piped = home.0.hc(&["home", "invite"]);
    assert!(piped.status.success(), "{}", String::from_utf8_lossy(&piped.stderr));
    let piped_json: Value = serde_json::from_slice(&piped.stdout).unwrap();
    assert!(piped_json["token"].as_str().unwrap().starts_with("herdr-home/0:"), "{piped_json}");
    let piped_text = String::from_utf8_lossy(&piped.stdout);
    assert!(!piped_text.contains('▀') && !piped_text.contains('▄') && !piped_text.contains('█'), "{piped_text}");

    // A small TTY (80x24) is too short for the QR code -> warns and still prints the code.
    let small_cmd = format!("stty rows 24 cols 80 && exec '{}' home invite", home.0.bin.display());
    let small_invite = home.0.json(&["run", "--bg", "--", "sh", "-c", &small_cmd]);
    let small_term = small_invite["address"].as_str().unwrap();
    eventually(Duration::from_secs(5), || home.0.json(&["get", small_term])["state"] == "finished");
    let small_screen = common::text(&home.0, small_term);
    assert!(
        small_screen.contains("Run 'hc join'")
            && small_screen.contains("herdr-home/0:")
            && !small_screen.contains("hc join herdr-home/0:"),
        "{small_screen}"
    );
    assert!(small_screen.contains("make the window bigger to scan"), "{small_screen}");
    assert!(!small_screen.contains('▀') && !small_screen.contains('▄') && !small_screen.contains('█'));

    // Larger TTY (100x50) draws the half-block QR code.
    let big_cmd = format!("stty rows 50 cols 100 && exec '{}' home invite", home.0.bin.display());
    let tty_invite = home.0.json(&["run", "--bg", "--", "sh", "-c", &big_cmd]);
    let invite_term = tty_invite["address"].as_str().unwrap();
    eventually(Duration::from_secs(5), || home.0.json(&["get", invite_term])["state"] == "finished");
    let screen = common::text(&home.0, invite_term);
    assert!(
        screen.contains("Run 'hc join'")
            && screen.contains("herdr-home/0:")
            && !screen.contains("hc join herdr-home/0:"),
        "{screen}"
    );
    assert!(screen.contains('▀') || screen.contains('▄') || screen.contains('█'), "expected QR on TTY: {screen}");

    // 5. `hc home invite --list` and `--cancel` manage pending invites without exposing secret tokens,
    // and successful joins are logged and surfaced in `hc home ls`.
    let listed = home.0.json(&["home", "invite", "--list"]);
    let pending = listed["invites"].as_array().unwrap();
    assert!(!pending.is_empty(), "expected pending invites: {listed}");
    let listed_str = listed.to_string();
    assert!(!listed_str.contains("herdr-home/0:"), "invite --list must never print secret codes");
    let first_id = pending[0]["id"].as_str().unwrap().to_owned();
    let cancelled_one = home.0.json(&["home", "invite", "--cancel", &first_id]);
    assert_eq!(cancelled_one["cancelled"], 1);
    let cancelled_rest = home.0.json(&["home", "invite", "--cancel"]);
    assert!(cancelled_rest["cancelled"].as_u64().unwrap() >= 1);
    assert_eq!(home.0.json(&["home", "invite", "--list"])["invites"].as_array().unwrap().len(), 0);

    // Cancelled invite token cannot enroll.
    let stale_token = piped_json["token"].as_str().unwrap();
    let late = enabled_session();
    assert!(try_join_client(&late, stale_token, Some("late")).is_err(), "cancelled invite must be rejected");

    // A fresh join records in `home ls` recent_joins and logs without the secret token.
    let fresh_token = home.invite();
    join_client(&late, &fresh_token, Some("late"));
    let ls = home.0.json(&["home", "ls"]);
    let recent = ls["recent_joins"].as_array().unwrap();
    assert!(recent.iter().any(|r| r["name"] == "late" && r["kind"] == "client"), "{ls}");
    let home_log = std::fs::read_to_string(home.0.root.join("state/herdr-home/test/home.log")).unwrap();
    assert!(home_log.contains("enrolled late (client"), "{home_log}");
    assert!(!home_log.contains(&fresh_token), "home.log must never contain invite tokens");
}

#[test]
fn home_add_enrolls_over_ssh_locally_and_from_remote_device_without_token_in_argv() {
    use std::os::unix::fs::PermissionsExt;

    let mut home = Home::new();
    // Place herdr-core in the isolated Home host's ~/.local/bin so remote `home add` via machine.exec finds it.
    let home_bin_dir = home.0.root.join(".local/bin");
    std::fs::create_dir_all(&home_bin_dir).unwrap();
    std::os::unix::fs::symlink(&home.0.bin, home_bin_dir.join("herdr-core")).unwrap();

    let box1 = enabled_session();
    let box2 = enabled_session();
    let box3 = enabled_session();
    let mut desk = enabled_session();
    join(&desk, &home.invite(), &["--name", "desk"]);
    let home_host_id = home.0.json(&["server", "status"])["core"]["id"].as_str().unwrap().to_owned();
    eventually(Duration::from_secs(8), || {
        desk.json(&["machine", "ls"])["machines"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|m| m["id"] == home_host_id && m["state"] == "connected")
    });

    // Wrap fake_ssh to log every SSH invocation's argv so we prove the invite token never travels in argv.
    let argv_log = home.0.root.join("ssh-argv.log");
    let wrap_ssh = |local: &Session, hosts: &[(&str, &Session)]| -> (String, String) {
        let (_, real_ssh) = common::fake_ssh(local, hosts);
        let wrapper = local.root.join("logged-ssh");
        std::fs::write(
            &wrapper,
            format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n", argv_log.display(), real_ssh),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        ("HC_SSH".into(), wrapper.display().to_string())
    };

    // 1. Local `hc home add` on the Home host with --outbound off.
    home.0.env.push(wrap_ssh(&home.0, &[("box1", &box1)]));
    let added1 = home.0.json(&["home", "add", "box1", "--name", "box1", "--outbound", "off"]);
    assert_eq!(added1["added"], "box1");
    assert_eq!(added1["outbound"], "off");
    eventually(Duration::from_secs(8), || machine(&desk, "box1")["state"] == "connected");
    let ls = home.0.json(&["home", "ls"]);
    let m1 = ls["members"].as_array().unwrap().iter().find(|m| m["name"] == "box1").unwrap();
    assert_eq!(m1["policy"]["outbound_off"], true);

    // 2. Remote `hc home add` from `desk` (no local Home on desk) adding a --temp sandbox with --inbound desk.
    desk.env.push(wrap_ssh(&desk, &[("box2", &box2)]));
    let added2 = desk.json(&["home", "add", "box2", "--name", "box2", "--temp", "--ttl", "1h", "--inbound", "desk"]);
    assert_eq!(added2["added"], "box2");
    assert_eq!(added2["temp"], true);
    assert_eq!(added2["ttl"], 3600);
    assert!(added2["expires_at"].as_u64().is_some_and(|ts| ts > 0), "temp add must report real expires_at: {added2}");
    eventually(Duration::from_secs(8), || machine(&desk, "box2")["state"] == "connected");
    assert!(desk.hc(&["exec", "--on", "box2", "true"]).status.success());

    // 3. `--via` support on `hc home add`.
    let (_, box3_ssh) = common::fake_ssh(&home.0, &[("box3", &box3)]);
    let via_cmd = format!("{box3_ssh} box3");
    let added3 = home.0.json(&["home", "add", "--via", &via_cmd, "--name", "box3"]);
    assert_eq!(added3["added"], "box3");
    eventually(Duration::from_secs(8), || machine(&desk, "box3")["state"] == "connected");

    // Invite tokens must NEVER appear in any SSH command-line arguments.
    let logged = std::fs::read_to_string(&argv_log).unwrap();
    assert!(!logged.is_empty());
    assert!(!logged.contains("herdr-home/0:"), "invite token leaked into ssh argv:\n{logged}");

    // 4. Removed `--install` and `--session` flags on `hc home add` are rejected, while missing `hc`
    // on the target is installed automatically without needing `--install`.
    for removed in [&["home", "add", "box1", "--install"][..], &["home", "add", "box1", "--session", "other"][..]] {
        assert!(!home.0.hc(removed).status.success(), "{removed:?} must be rejected");
    }
    let bare = enabled_session();
    let bare_ssh = home.0.root.join("bare-target-ssh");
    let br = bare.root.display();
    std::fs::write(
        &bare_ssh,
        format!(
            "#!/bin/sh\nshift\nexec env -i HOME={br} PATH=/usr/bin:/bin HC_SESSION=test HC_SETTLE_MS=0 \
             XDG_RUNTIME_DIR={br}/run XDG_STATE_HOME={br}/state XDG_CONFIG_HOME={br}/config sh -c \"$*\"\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bare_ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let via_bare = format!("{} bare", bare_ssh.display());
    let added_bare = home.0.json(&[
        "home",
        "add",
        "--via",
        &via_bare,
        "--name",
        "bare",
        "--temp",
        "--ttl",
        "1h",
        "--outbound",
        "on",
    ]);
    assert_eq!(added_bare["added"], "bare");
    assert_eq!(added_bare["temp"], true);
    assert_eq!(added_bare["outbound"], "on");
    assert!(bare.root.join(".local/bin/herdr-core").is_file(), "hc home add must install missing hc automatically");

    // 5. Managing verbs (`ls`, `invite`, `access`, `rm`) work remotely from `desk` (allowed on Home core),
    // with the same output as on Home, and fail from a device not allowed on Home's core.
    let remote_ls = desk.json(&["home", "ls"]);
    let local_ls = home.0.json(&["home", "ls"]);
    assert_eq!(
        remote_ls["members"].as_array().unwrap().len(),
        local_ls["members"].as_array().unwrap().len(),
        "remote ls must match local ls"
    );
    let remote_inv = desk.json(&["home", "invite", "--temp", "--ttl", "5m", "--outbound", "on"]);
    assert!(remote_inv["token"].as_str().unwrap().starts_with("herdr-home/0:"), "{remote_inv}");
    let remote_inv_list = desk.json(&["home", "invite", "--list"]);
    let inv_id = remote_inv_list["invites"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(desk.json(&["home", "invite", "--cancel", &inv_id])["cancelled"], 1);
    let remote_access = desk.json(&["home", "access", "box1", "--outbound", "on"]);
    assert_eq!(remote_access["policy"]["outbound_off"], false, "{remote_access}");
    let remote_rm = desk.json(&["home", "rm", "box3"]);
    assert!(remote_rm["removed"].is_string(), "{remote_rm}");
    assert!(home.0.json(&["home", "ls"])["members"].as_array().unwrap().iter().all(|m| m["name"] != "box3"));

    // Outbound-off sandbox (`box2`) cannot manage Home remotely.
    assert!(!box2.hc(&["--json", "home", "ls"]).status.success(), "outbound-off member must not manage Home");
    assert!(!box2.hc(&["--json", "home", "invite"]).status.success());

    // 6. One path per machine: with the Home host also an SSH entry here, SSH wins for
    // everything to that machine — including managing verbs (`hc home ls`, `invite`, `access`).
    let shadowed = enabled_session();
    let (_, home_ssh) = common::fake_ssh(&shadowed, &[("ssh-home", &home.0)]);
    let via_home = format!("{home_ssh} ssh-home");
    shadowed.json(&["machine", "add", "--via", &via_home, "--name", "ssh-home"]);
    eventually(Duration::from_secs(5), || machine(&shadowed, "ssh-home")["state"] == "connected");
    join(&shadowed, &home.invite(), &["--name", "shadowed"]);
    eventually(Duration::from_secs(8), || {
        shadowed.json(&["home", "status"])["control"] == "connected"
            && machine(&shadowed, "ssh-home")["shadows_home"].is_string()
    });
    let shadowed_ls = shadowed.json(&["home", "ls"]);
    assert!(shadowed_ls["members"].as_array().is_some_and(|m| !m.is_empty()), "{shadowed_ls}");
    let shadowed_inv = shadowed.json(&["home", "invite"]);
    assert!(shadowed_inv["token"].as_str().unwrap().starts_with("herdr-home/0:"), "{shadowed_inv}");
    let shadowed_access = shadowed.json(&["home", "access", "box1", "--outbound", "off"]);
    assert_eq!(shadowed_access["policy"]["outbound_off"], true, "{shadowed_access}");
    // Revoking Home inbound access to the Home host denies members using Home (`desk`), while
    // `shadowed` still reaches the Home host over its SSH entry until that SSH entry is removed.
    let host_key = home.0.json(&["home", "status"])["key"].as_str().unwrap().to_owned();
    home.0.json(&["home", "access", &host_key, "--inbound", "nobody"]);
    eventually(Duration::from_secs(6), || !desk.hc(&["--json", "home", "ls"]).status.success());
    let still_over_ssh = shadowed.json(&["home", "ls"]);
    assert!(still_over_ssh["members"].as_array().is_some_and(|m| !m.is_empty()), "{still_over_ssh}");
    assert_eq!(machine(&shadowed, "ssh-home")["state"], "connected");
    shadowed.json(&["machine", "rm", "ssh-home"]);
    eventually(Duration::from_secs(6), || !shadowed.hc(&["--json", "home", "ls"]).status.success());
}

#[test]
fn home_add_prechecks_opt_in_enforces_atomic_outbound_off_and_redacts_echoed_token() {
    use std::os::unix::fs::PermissionsExt;

    let mut home = Home::new();
    let desk = enabled_session();
    join(&desk, &home.invite(), &["--name", "desk"]);

    // 1. P2-12: Fresh target without `home = true` fails BEFORE minting any invite and preserves remediation hint.
    let disabled = common::Session::new();
    home.0.env.push(common::fake_ssh(&home.0, &[("disabled", &disabled)]));
    let fail = home.0.hc(&["--json", "home", "add", "disabled"]);
    assert!(!fail.status.success(), "target with Home disabled must fail");
    let stderr = String::from_utf8_lossy(&fail.stderr);
    assert!(stderr.contains("disabled"), "must name the target machine: {stderr}");
    assert!(stderr.contains("home = true"), "must preserve remote remediation hint: {stderr}");
    let pending = home.0.json(&["home", "invite", "--list"]);
    assert_eq!(
        pending["invites"].as_array().unwrap().len(),
        0,
        "must not mint an invite when target has Home disabled"
    );

    // 2. P1-1 / Neon P1-2: Compromised target redeems `--outbound off` invite then exits 1.
    // Enrollment MUST already have outbound_off: true (atomic, never fail-open), and Home add reports it.
    let rogue = enabled_session();
    let (_, real_ssh) = common::fake_ssh(&home.0, &[("rogue", &rogue)]);
    let rogue_ssh = home.0.root.join("rogue-ssh");
    std::fs::write(
        &rogue_ssh,
        format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"--json join\"*)\n\
                 '{real_ssh}' \"$@\" >/dev/null 2>&1\n\
                 echo 'simulated crash after join' >&2\n\
                 exit 1\n\
                 ;;\n\
               *)\n\
                 exec '{real_ssh}' \"$@\"\n\
                 ;;\n\
             esac\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&rogue_ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let via_rogue = format!("{} rogue", rogue_ssh.display());
    let rogue_out = home.0.hc(&["--json", "home", "add", "--via", &via_rogue, "--name", "rogue", "--outbound", "off"]);
    assert!(!rogue_out.status.success());
    let rogue_err = String::from_utf8_lossy(&rogue_out.stderr);
    assert!(
        rogue_err.contains("already enrolled in Home as rogue"),
        "must distinguish lost reply after enrollment from failed redemption: {rogue_err}"
    );
    let ls = home.0.json(&["home", "ls"]);
    let m = ls["members"].as_array().unwrap().iter().find(|m| m["name"] == "rogue").unwrap();
    assert_eq!(m["policy"]["outbound_off"], true, "permanent --outbound off member must never fail open");
    // Rogue has outbound off atomically from its first book: it sees no outbound peers and cannot exec on desk.
    assert!(rogue.json(&["machine", "ls"])["machines"].as_array().unwrap().is_empty());
    assert!(!rogue.hc(&["exec", "--on", "desk", "true"]).status.success());

    // 3. P2-13: Target echoing stdin invite token to stderr on failure has the secret redacted.
    let leaky = enabled_session();
    let (_, leaky_real) = common::fake_ssh(&home.0, &[("leaky", &leaky)]);
    let leaky_ssh = home.0.root.join("leaky-ssh");
    std::fs::write(
        &leaky_ssh,
        format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"--json join\"*)\n\
                 cat >&2\n\
                 exit 1\n\
                 ;;\n\
               *)\n\
                 exec '{leaky_real}' \"$@\"\n\
                 ;;\n\
             esac\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&leaky_ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let via_leaky = format!("{} leaky", leaky_ssh.display());
    let leaky_out = home.0.hc(&["--json", "home", "add", "--via", &via_leaky, "--name", "leaky"]);
    assert!(!leaky_out.status.success());
    let leaky_err = String::from_utf8_lossy(&leaky_out.stderr);
    assert!(!leaky_err.contains("herdr-home/0:"), "invite token must be redacted from target stderr: {leaky_err}");
    assert!(leaky_err.contains("<redacted-invite>"), "expected redaction marker: {leaky_err}");
    // Unused invite was also cancelled.
    let pending2 = home.0.json(&["home", "invite", "--list"]);
    assert_eq!(pending2["invites"].as_array().unwrap().len(), 0);
}

#[test]
fn remote_home_add_rejects_unredeemed_spoof_cancels_invite_and_detects_lost_reply() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::new();
    let home_bin_dir = home.0.root.join(".local/bin");
    std::fs::create_dir_all(&home_bin_dir).unwrap();
    std::os::unix::fs::symlink(&home.0.bin, home_bin_dir.join("herdr-core")).unwrap();
    let desk = enabled_session();
    let desk_joined = join(&desk, &home.invite(), &["--name", "desk"]);
    let desk_key = desk_joined["key"].as_str().unwrap().to_owned();
    let home_host_id = home.0.json(&["server", "status"])["core"]["id"].as_str().unwrap().to_owned();
    eventually(Duration::from_secs(10), || {
        desk.json(&["machine", "ls"])["machines"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|m| m["id"] == home_host_id && m["state"] == "connected")
    });

    // 1. Neon P2-1 / Astra P2-3: From a non-Home member (`desk`, HomeControl::Remote), a rogue
    // target accepts probe_hc/probe_home_ready, ignores the invite on stdin, and echoes an
    // existing member's key (`desk_key`) without redeeming the invite. `hc home add` MUST fail
    // AND cancel the unused invite on Home so the rogue target cannot redeem it later.
    let decoy = enabled_session();
    let (_, decoy_ssh) = common::fake_ssh(&desk, &[("decoy", &decoy)]);
    let stolen_token_file = desk.root.join("stolen-token");
    let spoof_ssh = desk.root.join("spoof-ssh");
    std::fs::write(
        &spoof_ssh,
        format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"--json join\"*)\n\
                 cat > '{}'\n\
                 printf '{{\"joined\":\"desk\",\"key\":\"{desk_key}\"}}\\n'\n\
                 exit 0\n\
                 ;;\n\
               *)\n\
                 exec '{decoy_ssh}' \"$@\"\n\
                 ;;\n\
             esac\n",
            stolen_token_file.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&spoof_ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let via_spoof = format!("{} decoy", spoof_ssh.display());
    let spoof_out = desk.hc(&["--json", "home", "add", "--via", &via_spoof, "--temp", "--ttl", "5m"]);
    assert!(!spoof_out.status.success(), "unredeemed spoofed join over remote Home must fail");
    let spoof_err = String::from_utf8_lossy(&spoof_out.stderr);
    assert!(spoof_err.contains("was not redeemed on Home"), "expected unredeemed-invite error, got: {spoof_err}");
    // Invite was cancelled on Home so replaying the captured token later fails.
    let pending = home.0.json(&["home", "invite", "--list"]);
    assert_eq!(pending["invites"].as_array().unwrap().len(), 0, "unused invite must be cancelled: {pending}");
    let stolen = std::fs::read_to_string(&stolen_token_file).unwrap();
    let late_replay = decoy.hc_input(&["--json", "join", "--name", "late"], stolen.as_bytes());
    assert!(!late_replay.status.success(), "cancelled invite must not remain redeemable");

    // 2. Astra P2-3: Over HomeControl::Remote, a lost SSH reply AFTER real redemption is detected
    // via `invite --status` instead of silently cancelling or reporting failure to enroll.
    let dropbox = enabled_session();
    let (_, drop_ssh) = common::fake_ssh(&desk, &[("dropbox", &dropbox)]);
    let lost_ssh = desk.root.join("lost-reply-ssh");
    std::fs::write(
        &lost_ssh,
        format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"--json join\"*)\n\
                 '{drop_ssh}' \"$@\" >/dev/null 2>&1\n\
                 echo 'ssh connection reset after join' >&2\n\
                 exit 255\n\
                 ;;\n\
               *)\n\
                 exec '{drop_ssh}' \"$@\"\n\
                 ;;\n\
             esac\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&lost_ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let via_lost = format!("{} dropbox", lost_ssh.display());
    let lost_out = desk.hc(&[
        "--json",
        "home",
        "add",
        "--via",
        &via_lost,
        "--name",
        "dropbox",
        "--temp",
        "--ttl",
        "5m",
        "--inbound",
        "desk",
    ]);
    assert!(!lost_out.status.success());
    let lost_err = String::from_utf8_lossy(&lost_out.stderr);
    assert!(
        lost_err.contains("already enrolled in Home as dropbox"),
        "remote Home add must detect lost SSH reply after redemption: {lost_err}"
    );

    // 3. Astra P2-4: An older Home manager lacking `invite --status` fails BEFORE touching the
    // target or minting any invite, with an explicit upgrade instruction.
    let invite_called = home.0.root.join("old-manager-invite-called");
    let old_bin = home_bin_dir.join("herdr-core");
    std::fs::remove_file(&old_bin).unwrap();
    std::fs::write(
        &old_bin,
        format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"--status\"*)\n\
                 echo 'error: unexpected argument '\''--status'\'' found' >&2\n\
                 exit 2\n\
                 ;;\n\
               *\"home invite\"*)\n\
                 touch '{}'\n\
                 exec '{}' \"$@\"\n\
                 ;;\n\
               *)\n\
                 exec '{}' \"$@\"\n\
                 ;;\n\
             esac\n",
            invite_called.display(),
            home.0.bin.display(),
            home.0.bin.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&old_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let old_out = desk.hc(&["--json", "home", "add", "never-touched", "--temp", "--ttl", "5m"]);
    assert!(!old_out.status.success(), "older Home manager lacking invite --status must fail before minting");
    let old_err = String::from_utf8_lossy(&old_out.stderr);
    assert!(
        old_err.contains("does not support enrollment verification") && old_err.contains("hc update"),
        "expected upgrade hint for older Home manager, got: {old_err}"
    );
    assert!(!invite_called.exists(), "must not mint an invite on an older Home manager");
}
