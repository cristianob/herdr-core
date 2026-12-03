use super::*;
use crate::events::{Filter, Sink};
use crate::paths::Paths;
use std::sync::atomic::AtomicBool;

#[tokio::test]
async fn orphan_notifications_require_the_parent_cores_current_connection() {
    let root = crate::test_tmp().join(format!("hc-orphan-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let parent = Arc::new(Conn::default());
    let neighbor = Arc::new(Conn::default());
    for (conn, id, name) in [(&parent, "parent-id", "parent"), (&neighbor, "neighbor-id", "neighbor")] {
        assert!(peer_joined(&core, conn, &json!({"core": {"id": id, "name": name}})));
    }
    let notice = json!({"parent": "parent-id/t3"});
    assert_eq!(orphaned(&core, Some(&neighbor), &notice).await.unwrap_err().kind, "denied");
    assert!(orphaned(&core, Some(&parent), &notice).await.is_ok());
    let replacement = Arc::new(Conn::default());
    assert!(peer_joined(&core, &replacement, &json!({"core": {"id": "parent-id", "name": "parent"}})));
    assert_eq!(orphaned(&core, Some(&parent), &notice).await.unwrap_err().kind, "denied");
    assert!(orphaned(&core, Some(&replacement), &notice).await.is_ok());
    for conn in [&neighbor, &replacement] {
        peer_left(&core, conn);
    }
    drop(core);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn removing_or_replacing_a_machine_drops_its_status_poll() {
    for replacement in [false, true] {
        let root = std::path::PathBuf::from(format!("/var/tmp/hc-poll-{}", crate::platform::random_hex()));
        let paths = Paths {
            socket: root.join("core.sock"),
            holder_socket: root.join("holder.sock"),
            state: root.clone(),
            config: root.join("config.toml"),
        };
        paths.create_dirs().unwrap();
        let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
        let machine: Machine = serde_json::from_value(json!({
            "name": "away", "target": "away", "id": "away", "host": "away",
            "version": "test", "session": null
        }))
        .unwrap();
        core.lock().machines.push(machine.clone());
        let mut child = tokio::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let dialed = crate::machines::Dialed {
            stdin: Box::new(child.stdin.take().unwrap()),
            stdout: tokio::io::BufReader::new(Box::new(child.stdout.take().unwrap())),
            stderr: Some(child.stderr.take().unwrap()),
            child: Some(child),
            home: None,
            hello: json!({}),
        };
        let owner = core.clone();
        let task = tokio::spawn(async move { hold(&owner, &machine, dialed).await });
        core.lock().line_tasks.insert("away".into(), task.abort_handle());
        let line = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(LineState::Connected(line)) = core.lock().lines.get("away")
                    && !lock(&line.pending).is_empty()
                {
                    break line.clone();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let weak = Arc::downgrade(&line);
        drop(line);
        {
            let mut st = core.lock();
            forget(&core, &mut st, "away");
            if replacement {
                st.lines.insert("away".into(), LineState::Connecting);
            } else {
                st.machines.clear();
            }
        }
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("removed line is still retained by a detached poll");
        drop(core);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[tokio::test]
async fn a_send_on_an_already_closed_line_fails_without_waiting() {
    for writer_gone in [false, true] {
        let (frames, mut rx) = mpsc::unbounded_channel();
        let line = Line::new(frames, &json!({}));
        if writer_gone {
            rx.close();
        } else {
            line.close(); // The writer may not have finished shutting down yet.
        }
        let sent = tokio::time::timeout(
            Duration::from_millis(200),
            line.call("away", "terminal.send", json!({"terminal": "t1", "text": "hi"}), Duration::from_secs(30)),
        )
        .await
        .expect("a closed transport must not hold a send");
        assert!(sent.unwrap_err().message.contains("lost the line"));
        assert!(lock(&line.pending).is_empty());
    }
}

#[test]
fn automatic_input_requires_support_at_every_hop() {
    for features in [json!([]), json!(["automatic_input"])] {
        let (frames, _rx) = mpsc::unbounded_channel();
        let line = Line::new(frames, &json!({"features": features}));
        for reply in [json!({}), json!({"automatic_input": false}), json!({"automatic_input": true})] {
            assert_eq!(
                automatic_input(&line, &reply),
                !features.as_array().unwrap().is_empty() && reply["automatic_input"] == true
            );
        }
    }
}

#[tokio::test]
async fn automatic_input_survives_relays_but_not_a_capability_downgrade() {
    for (feature, confirmed) in [(false, true), (true, false), (true, true)] {
        let root = crate::test_tmp().join(format!(
            "hc-automatic-relay-{}-{}",
            std::process::id(),
            crate::platform::random_hex()
        ));
        let paths = Paths {
            socket: root.join("core.sock"),
            holder_socket: root.join("holder.sock"),
            state: root.clone(),
            config: root.join("config.toml"),
        };
        paths.create_dirs().unwrap();
        let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
        let machine = Machine {
            name: "away".into(),
            target: "away".into(),
            via: false,
            temporary: false,
            session: None,
            id: "remote".into(),
            host: "away".into(),
            version: "test".into(),
            keeps_running_after_logout: None,
            logout_linger_user: None,
        };
        let conn = Arc::new(Conn::default());
        conn.with(|out| out.open(7));
        let (old_frames, mut old_rx) = mpsc::unbounded_channel();
        conn.outbox().set_relayed(7, true);
        core.lock().relayed.insert(
            (conn_key(&conn), 7),
            Relayed {
                active_at: std::time::Instant::now(),
                automatic_input: true,
                line: Line::new(old_frames, &json!({"features": ["automatic_input"]})),
                there: 9,
                conn: conn.clone(),
                machine: machine.id.clone(),
                terminal: "t1".into(),
                params: json!({"terminal": "t1"}),
                size_pending: false,
            },
        );
        assert!(relay_in(&core, &conn, 7, wire::AUTOMATIC_INPUT, b"\x1b"));
        let frame = old_rx.recv().await.unwrap();
        assert_eq!(frame, wire::encode(9, wire::AUTOMATIC_INPUT, b"\x1b"));
        let (frames, mut rx) = mpsc::unbounded_channel();
        let line = Line::new(frames, &json!({"features": if feature { vec!["automatic_input"] } else { vec![] }}));
        let task = tokio::spawn(reattach(core.clone(), machine, line.clone()));
        let request = rx.recv().await.unwrap();
        let request: Value = serde_json::from_slice(&request[wire::HEADER..]).unwrap();
        line.take_reply(json!({"id": request["id"], "result": {"channel": 10, "automatic_input": confirmed}}));
        task.await.unwrap();
        if feature && confirmed {
            assert!(core.lock().relayed.contains_key(&(conn_key(&conn), 7)));
            assert!(relay_in(&core, &conn, 7, wire::AUTOMATIC_INPUT, b"[48;24;80t"));
            assert_eq!(rx.recv().await.unwrap(), wire::encode(10, wire::AUTOMATIC_INPUT, b"[48;24;80t"));
        } else {
            assert!(!core.lock().relayed.contains_key(&(conn_key(&conn), 7)));
            assert!(!lock(&line.streams).contains_key(&10));
            assert_eq!(rx.recv().await.unwrap(), wire::encode(10, wire::CLOSE, b""));
            let close = conn.outbox().next_frame().unwrap();
            assert_eq!(close[4], wire::CLOSE);
        }
        drop(core);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[tokio::test]
async fn reattach_applies_missed_sizes_without_replaying_delivered_activity() {
    let root = crate::test_tmp().join(format!("hc-reattach-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let machine: Machine = serde_json::from_value(json!({
        "name": "away", "target": "away", "id": "away", "host": "away", "version": "test"
    }))
    .unwrap();
    let conn = Arc::new(Conn::default());
    let (old_frames, _old_rx) = mpsc::unbounded_channel();
    let old = Line::new(old_frames, &json!({}));
    let (frames, mut rx) = mpsc::unbounded_channel();
    let line = Line::new(frames, &json!({}));
    let now = std::time::Instant::now();
    for (ch, active_at, target, via) in
        [(7, now - Duration::from_secs(1), "t1", &old), (8, now, "t1", &old), (9, now, "t2", &line)]
    {
        conn.with(|out| {
            out.open(ch);
            out.set_relayed(ch, true);
        });
        core.lock().relayed.insert(
            (conn_key(&conn), ch),
            Relayed {
                active_at,
                automatic_input: false,
                line: via.clone(),
                there: ch,
                conn: conn.clone(),
                machine: machine.id.clone(),
                terminal: target.into(),
                params: json!({"terminal": target, "cols": 80, "rows": 24}),
                size_pending: false,
            },
        );
    }
    let task = tokio::spawn(reattach(core.clone(), machine, line.clone()));
    let frame = rx.recv().await.unwrap();
    let first: Value = serde_json::from_slice(&frame[wire::HEADER..]).unwrap();
    let size = [132, 0, 45, 0];
    assert!(relay_in(&core, &conn, 7, wire::RESIZE, &size));
    line.take_reply(json!({"id": first["id"], "result": {"channel": 17}}));
    assert_eq!(rx.recv().await.unwrap(), wire::encode(17, wire::RESIZE, &size));
    let frame = rx.recv().await.unwrap();
    let second: Value = serde_json::from_slice(&frame[wire::HEADER..]).unwrap();
    let missed = [90, 0, 30, 0];
    assert!(relay_in(&core, &conn, 8, wire::RESIZE, &missed));
    assert!(relay_in(&core, &conn, 7, wire::FOCUS, &[1]));
    assert!(relay_in(&core, &conn, 9, wire::RESIZE, &size));
    assert_eq!(rx.try_recv().unwrap(), wire::encode(17, wire::FOCUS, &[1]));
    assert_eq!(rx.try_recv().unwrap(), wire::encode(9, wire::RESIZE, &size));
    line.take_reply(json!({"id": second["id"], "result": {"channel": 18}}));
    task.await.unwrap();
    assert!(rx.try_recv().is_err(), "a newer viewer is already in control and B was never disconnected");
    {
        let st = core.lock();
        assert_eq!(st.relayed[&(conn_key(&conn), 7)].params["cols"], 132);
        assert_eq!(st.relayed[&(conn_key(&conn), 8)].params["cols"], 90);
    }
    assert!(relay_in(&core, &conn, 8, wire::FOCUS, &[1]));
    assert_eq!(rx.try_recv().unwrap(), wire::encode(18, wire::RESIZE, &missed));
    assert_eq!(rx.try_recv().unwrap(), wire::encode(18, wire::FOCUS, &[1]));
    drop(core);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn reconnect_rejects_downgrade_before_mapping_fallback_data() {
    for stalled in [false, true] {
        // The immediate relay is capable, but its deeper path has downgraded.
        let (frames, mut rx) = mpsc::unbounded_channel();
        let line = Line::new(frames, &json!({"features": ["resize_notifications"]}));
        let conn = Arc::new(Conn::default());
        conn.with(|out| {
            out.open(7);
            if stalled {
                out.data(7, &vec![120; wire::WINDOW]);
                while out.next_frame().is_some() {}
            }
        });
        let calling = line.clone();
        let sink = conn.clone();
        let task = tokio::spawn(async move {
            calling
                .call_into(
                    "relay",
                    "terminal.attach",
                    json!({"observe": true, "resumed": true, "resize_notifications": true}),
                    Some(((sink, 7), true)),
                    Duration::from_secs(1),
                )
                .await
        });
        let request = rx.recv().await.unwrap();
        let request: Value = serde_json::from_slice(&request[wire::HEADER..]).unwrap();
        line.take_reply(json!({"id": request["id"], "result": {"channel": 9, "resize_notifications": false}}));
        // Model buffered DATA consumed before the awakened caller can run.
        if let Some(Stream { sink: (sink, here), .. }) = lock(&line.streams).get(&9) {
            sink.with(|out| {
                out.data(*here, b"unsupported fallback paint");
            });
        }
        assert!(task.await.unwrap().is_err(), "downgraded reattach must be rejected");
        conn.with(|out| {
            assert_eq!(out.queued(7), 0, "rejected fallback DATA must not enter the downstream queue");
            out.close(7, b"");
            let frame = out.next_frame().expect("CLOSE must not wait for credit");
            assert_eq!(wire::decode_header(frame[..wire::HEADER].try_into().unwrap()).unwrap().1, wire::CLOSE);
            assert!(out.next_frame().is_none());
        });
        assert!(!lock(&line.streams).contains_key(&9), "rejected stream must never be mapped");
    }
}

#[tokio::test]
async fn failed_reattach_drains_pending_data_before_close() {
    let root =
        crate::test_tmp().join(format!("hc-reattach-drain-{}-{}", std::process::id(), crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let machine = Machine {
        name: "away".into(),
        target: "away".into(),
        via: false,
        temporary: false,
        session: None,
        id: "remote".into(),
        host: "away".into(),
        version: "test".into(),
        keeps_running_after_logout: None,
        logout_linger_user: None,
    };
    let conn = Arc::new(Conn::default());
    conn.with(|out| {
        out.open(7);
        assert!(out.data(7, &vec![b'x'; wire::WINDOW]));
        while out.next_frame().is_some() {}
        assert!(out.data(7, b"last output before the line dropped"));
        assert!(out.next_frame().is_none(), "pending output must wait for credit");
    });
    let (old_frames, old_rx) = mpsc::unbounded_channel();
    let old_line = Line::new(old_frames, &json!({}));
    core.lock().relayed.insert(
        (conn_key(&conn), 7),
        Relayed {
            active_at: std::time::Instant::now(),
            automatic_input: true,
            line: old_line,
            there: 9,
            conn: conn.clone(),
            machine: machine.id.clone(),
            terminal: "t1".into(),
            params: json!({"terminal": "t1"}),
            size_pending: false,
        },
    );
    drop(old_rx); // The viewer survives its old line.
    let (frames, mut rx) = mpsc::unbounded_channel();
    let line = Line::new(frames, &json!({}));
    let task = tokio::spawn(reattach(core.clone(), machine, line.clone()));
    let request = rx.recv().await.unwrap();
    let request: Value = serde_json::from_slice(&request[wire::HEADER..]).unwrap();
    assert_eq!(request["method"], "terminal.attach");
    line.take_reply(crate::rpc::response(
        request["id"].clone(),
        Err(RpcError::new("finished", "terminal finished", "")),
    ));
    task.await.unwrap();
    assert!(core.lock().relayed.is_empty());
    conn.with(|out| {
        out.credit(7, wire::WINDOW);
        let data = out.next_frame().expect("queued output before CLOSE");
        assert_eq!(wire::decode_header(data[..wire::HEADER].try_into().unwrap()).unwrap().1, wire::DATA);
        assert_eq!(&data[wire::HEADER..], b"last output before the line dropped");
        let close = out.next_frame().expect("CLOSE after queued output");
        assert_eq!(wire::decode_header(close[..wire::HEADER].try_into().unwrap()).unwrap().1, wire::CLOSE);
        assert!(out.next_frame().is_none());
    });
    drop(core);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn remote_misses_and_renames_keep_subscribers_on_the_current_machine() {
    let root =
        crate::test_tmp().join(format!("hc-doc-missed-{}-{}", std::process::id(), crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let machine = Machine {
        name: "rohan".into(),
        target: "rohan".into(),
        via: false,
        temporary: false,
        session: None,
        id: "remote".into(),
        host: "rohan".into(),
        version: "test".into(),
        keeps_running_after_logout: None,
        logout_linger_user: None,
    };
    let (tx, mut rx) = mpsc::channel(4);
    let (filtered_tx, mut filtered_rx) = mpsc::channel(4);
    {
        let mut st = core.lock();
        st.events.seq = 7;
        st.machines.push(machine.clone());
        core.subscribe(&mut st, Filter::default(), Sink::Plain { tx, behind: Arc::new(AtomicBool::new(false)) });
        core.subscribe(
            &mut st,
            Filter { terminal: Some("t1".into()), ..Default::default() },
            Sink::Plain { tx: filtered_tx, behind: Arc::new(AtomicBool::new(false)) },
        );
    }
    let (frames, _rx) = mpsc::unbounded_channel();
    let line = Line::new(frames, &json!({}));
    mirror_events(&core, &machine, &line, b"{\"method\":\"missed\",\"params\":{\"seq\":9999,\"terminals\":[]}}\n");
    let msg: Value = serde_json::from_str(&rx.try_recv().expect("local missed notification")).unwrap();
    assert_eq!(msg["method"], "missed");
    assert_eq!(msg["params"]["seq"], 7);
    assert!(filtered_rx.try_recv().is_err());
    mirror_replace(&core, &machine, vec![json!({"address":"t1", "state":"live", "status":{"state":"working"}})]);
    rx.try_recv().unwrap();
    let conn = Arc::new(Conn::default());
    conn.with(|out| {
        out.open(1);
        assert!(out.data_lines(1, &vec![b'\n'; wire::MAX_PENDING]));
    });
    {
        let mut st = core.lock();
        core.subscribe(
            &mut st,
            Filter { terminal: Some("renamed/t1".into()), ..Default::default() },
            Sink::Framed { conn: conn.clone(), channel: 1 },
        );
        st.machines[0].name = "renamed".into();
        rename_mirror(&core, &mut st, &machine.id, "rohan", "renamed");
    }
    let mut bytes = Vec::new();
    conn.with(|out| {
        while let Some(frame) = out.next_frame() {
            bytes.extend_from_slice(&frame[wire::HEADER..]);
        }
    });
    let missed = bytes
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .find(|line| line["method"] == "missed")
        .expect("backpressure snapshot");
    assert_eq!(missed["params"]["terminals"][0]["address"], "renamed/t1");
    let removed: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
    let created: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
    assert_eq!(removed["params"]["terminal"], "rohan/t1");
    assert_eq!(removed["params"]["type"], "removed");
    assert_eq!(created["params"]["terminal"], "renamed/t1");
    assert_eq!(created["params"]["data"]["status"]["state"], "working");
    mirror_events(&core, &machine, &line, b"{\"method\":\"event\",\"params\":{\"type\":\"status\",\"terminal\":\"t1\",\"data\":{\"status\":{\"state\":\"blocked\"}}}}\n");
    let status: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
    assert_eq!(status["params"]["terminal"], "renamed/t1");
    assert_eq!(core.lock().mirrors[&machine.id]["renamed/t1"]["status"]["state"], "blocked");
    core.lock().machines.clear();
    mirror_event(&core, &machine, json!({"type": "doc", "data": {"name": "app", "version": 1}}));
    assert!(rx.try_recv().is_err(), "removed machines must not emit doc events");
    drop(core);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_line_lost_notice_shows_even_if_the_line_dropped_mid_sequence() {
    let mut peer = ghostty_vt::Terminal::new(48, 3, 1 << 20);
    peer.write(b"top-row\r\nsecond-row\r\nbottom-row");
    let mut viewer = ghostty_vt::Terminal::new(48, 3, 1 << 20);
    viewer.write(&peer.paint(0));
    let before = viewer.plain_text();
    viewer.write(b"\x1b_Gm=1;AAAA");
    viewer.write(lost_notice("rohan", 48).as_bytes());
    assert!(viewer.plain_text().contains("[line to rohan lost; reconnecting...]"));
    viewer.write(&peer.paint(0));
    let after = viewer.plain_text();
    assert_eq!(after, before, "the notice must not add lines to scrollback");
}

#[test]
fn the_line_lost_notice_fits_narrow_grids_without_changing_autowrap() {
    for (cols, text) in [(11, "[line lost]"), (4, "lost"), (1, "!"), (0, "!")] {
        for wrap in [true, false] {
            let mut viewer = ghostty_vt::Terminal::new(cols.max(1), 2, 1 << 20);
            viewer.write(if wrap { b"\x1b[?7h" } else { b"\x1b[?7l" });
            assert_eq!(viewer.dec_mode(7), wrap);
            viewer.write(b"x\r\ny");
            viewer.write(lost_notice("rohan", u64::from(cols)).as_bytes());
            assert_eq!(viewer.dec_mode(7), wrap);
            assert_eq!(viewer.plain_text().trim_end(), format!("x\n{text}"), "width {cols}, autowrap {wrap}");
            assert_eq!(viewer.paint(1), viewer.paint(0), "no scrollback at width {cols}, autowrap {wrap}");
        }
    }
}

#[test]
fn frames_on_a_connection_that_never_relayed_do_not_wait_for_the_state_lock() {
    let root = crate::test_tmp().join(format!("hc-relay-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let conn = Arc::new(Conn::default());
    // Stands in for output being parsed.
    let parsing = core.lock();
    let (done, credited) = std::sync::mpsc::channel();
    let c = core.clone();
    let credit =
        std::thread::spawn(move || done.send(relay_in(&c, &conn, 7, wire::CREDIT, &1u32.to_le_bytes())).unwrap());
    let relayed = credited.recv_timeout(std::time::Duration::from_secs(2));
    drop(parsing);
    credit.join().unwrap();
    assert_eq!(relayed, Ok(false));
    drop(core);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn frames_on_a_local_channel_do_not_wait_for_the_state_lock_when_another_channel_is_relayed() {
    let root = crate::test_tmp().join(format!("hc-relay-shared-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let conn = Arc::new(Conn::default());
    conn.with(|out| {
        out.open(1);
        out.set_relayed(1, true);
        out.open(2);
    });
    // Stands in for output being parsed.
    let parsing = core.lock();
    let (done, credited) = std::sync::mpsc::channel();
    let c = core.clone();
    let credit =
        std::thread::spawn(move || done.send(relay_in(&c, &conn, 2, wire::CREDIT, &1u32.to_le_bytes())).unwrap());
    let relayed = credited.recv_timeout(std::time::Duration::from_secs(2));
    drop(parsing);
    credit.join().unwrap();
    assert_eq!(relayed, Ok(false));
    drop(core);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn outbound_off_callbacks_mirror_caps_key_grants_and_ssh_peer_protection() {
    let root = crate::test_tmp().join(format!("hc-sec-p1-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let home_id = iroh::SecretKey::generate().public();
    let key1 = iroh::SecretKey::generate().public();
    let key2 = iroh::SecretKey::generate().public();
    let sandbox: Machine = serde_json::from_value(json!({
        "name": "sandbox", "target": format!("home:{key1}"), "id": "sb-core", "host": "home", "version": "test"
    }))
    .unwrap();
    let impostor: Machine = serde_json::from_value(json!({
        "name": "sandbox2", "target": format!("home:{key2}"), "id": "sb-core", "host": "home", "version": "test"
    }))
    .unwrap();
    core.lock().machines.push(sandbox.clone());

    let parent_id = core
        .lock()
        .reg
        .create(crate::terminals::NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0)
        .unwrap();
    let grant1 = grant_key(Some(home_id), &sandbox).unwrap();
    let grant2 = grant_key(Some(home_id), &impostor).unwrap();
    assert_ne!(grant1, grant2, "C5: Home grant keys must bind to member key, not bare core id");
    assert_ne!(grant1, sandbox.id);
    // Insert grant1 (plus a legacy bare core-id grant that must not authorize a Home line).
    {
        let mut st = core.lock();
        let t = st.reg.terminals.get_mut(&parent_id).unwrap();
        t.afar.insert(grant1.clone());
        t.afar.insert(sandbox.id.clone());
        t.pid = Some(999999);
        st.screens.insert(parent_id, ghostty_vt::Terminal::new(80, 24, core.history_bytes()));
    }

    let (frames, mut rx) = mpsc::unbounded_channel();
    let line = Line::new(frames, &json!({}));
    let call_reply = |rx: &mut mpsc::UnboundedReceiver<Vec<u8>>| -> Value {
        let frame = rx.try_recv().expect("reply frame");
        serde_json::from_slice(&frame[wire::HEADER..]).unwrap()
    };

    // 1. Restricted peer: read, get, wait, and send --force are denied.
    for (id, method, params) in [
        (1, "terminal.read", json!({"terminal": "t1"})),
        (2, "terminal.get", json!({"terminal": "t1"})),
        (3, "terminal.wait", json!({"terminal": "t1", "timeout": 1})),
        (4, "terminal.send", json!({"terminal": "t1", "text": "x", "force": true})),
    ] {
        from_machine(
            core.clone(),
            sandbox.clone(),
            line.clone(),
            json!({"id": id, "method": method, "params": params}),
            grant1.clone(),
            true,
            None,
        )
        .await;
        let reply = call_reply(&mut rx);
        assert_eq!(reply["error"]["data"]["kind"], "denied", "{method}: {reply}");
    }

    // 2. C5: Different key reusing retired core id (even with bare core id in t.afar) is denied.
    from_machine(
        core.clone(),
        impostor.clone(),
        line.clone(),
        json!({"id": 5, "method": "terminal.get", "params": {"terminal": "t1"}}),
        grant2,
        false,
        None,
    )
    .await;
    assert_eq!(call_reply(&mut rx)["error"]["data"]["kind"], "denied");

    // 3. Unrestricted callback still denies wait --children and send --force (defense in depth).
    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"id": 6, "method": "terminal.wait", "params": {"terminal": "t1", "children": "all", "timeout": 1}}),
        grant1.clone(),
        false,
        None,
    )
    .await;
    assert_eq!(call_reply(&mut rx)["error"]["data"]["kind"], "denied");
    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"id": 7, "method": "terminal.send", "params": {"terminal": "t1", "text": "y", "force": true}}),
        grant1.clone(),
        false,
        None,
    )
    .await;
    assert_eq!(call_reply(&mut rx)["error"]["data"]["kind"], "denied");

    // 4. Outbound-off refuses --force, --wait, and any non-parent terminal id on terminal.send.
    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"id": 8, "method": "terminal.send", "params": {"terminal": "t1", "text": "hi", "force": true}}),
        grant1.clone(),
        true,
        None,
    )
    .await;
    assert_eq!(call_reply(&mut rx)["error"]["data"]["kind"], "denied");

    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"id": 9, "method": "terminal.send", "params": {"terminal": "t1", "caller": "t1", "text": "hi", "wait": true}}),
        grant1.clone(),
        true,
        None,
    )
    .await;
    assert_eq!(call_reply(&mut rx)["error"]["data"]["kind"], "denied");

    let other_id = {
        let mut st = core.lock();
        st.reg.create(crate::terminals::NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0).unwrap()
    };
    let other_addr = crate::terminals::address(other_id);
    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"id": 10, "method": "terminal.send", "params": {"terminal": other_addr, "text": "hi"}}),
        grant1.clone(),
        true,
        None,
    )
    .await;
    assert_eq!(call_reply(&mut rx)["error"]["data"]["kind"], "denied");

    // 5. Remote notes stay capped per parent at MAX_AFAR_NOTES_PER_PARENT (32)
    // and each note body is capped at MAX_AFAR_NOTE_BYTES on a UTF-8 boundary.
    let huge_utf8 = format!("a{}", "é".repeat(3000)); // 6001 bytes; 4095 is last valid char boundary <= 4096
    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"method": "notes", "params": {"parent": "t1", "text": huge_utf8}}),
        grant1.clone(),
        true,
        None,
    )
    .await;
    for i in 0..40 {
        from_machine(
            core.clone(),
            sandbox.clone(),
            line.clone(),
            json!({"method": "notes", "params": {"parent": "t1", "text": format!("msg-{i}")}}),
            grant1.clone(),
            true,
            None,
        )
        .await;
    }
    {
        let st = core.lock();
        let notes = &st.afar_notes[&parent_id];
        assert_eq!(notes.len(), MAX_AFAR_NOTES_PER_PARENT);
        assert_eq!(notes[0].text.len(), 4095);
        assert!(notes[0].text.starts_with("aé"));
        assert_eq!(notes[1].text, "msg-0");
    }

    // 5b. Restricted terminal.send skips last_send wait bookkeeping; unrestricted records it.
    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"id": 11, "method": "terminal.send", "params": {"terminal": "t1", "caller": "t9", "text": "report"}}),
        grant1.clone(),
        true,
        None,
    )
    .await;
    let reply = call_reply(&mut rx);
    assert!(reply.get("result").is_some(), "restricted send to parent should succeed: {reply}");
    assert!(core.lock().last_send.is_empty(), "restricted callbacks must not leave last_send records");

    from_machine(
        core.clone(),
        sandbox.clone(),
        line.clone(),
        json!({"id": 12, "method": "terminal.send", "params": {"terminal": "t1", "caller": "t9", "text": "hello"}}),
        grant1.clone(),
        false,
        None,
    )
    .await;
    let reply = call_reply(&mut rx);
    assert!(reply.get("result").is_some(), "unrestricted send to parent should succeed: {reply}");
    assert!(core.lock().last_send.contains_key(&("sandbox/t9".to_string(), parent_id)));

    // 6. C3 / P2-4: mirror_event & mirror_replace reject spoofed `/`-containing addresses, non-object data,
    // cap line buffer, and enforce retained total-byte budget per machine.
    mirror_replace(
        &core,
        &sandbox,
        vec![
            json!("not-an-object"),
            json!({"address": "here/t1", "state": "live"}),
            json!({"address": "other/t2", "state": "live"}),
            json!({"address": "t3", "state": "live"}),
        ],
    );
    {
        let st = core.lock();
        let m = &st.mirrors[&sandbox.id];
        assert_eq!(m.len(), 1);
        assert!(m.contains_key("sandbox/t3"));
    }
    mirror_event(
        &core,
        &sandbox,
        json!({"type": "created", "terminal": "here/t1", "data": {"address": "here/t1", "state": "live"}}),
    );
    // Non-object created/restarted data must be ignored rather than panicking.
    mirror_event(&core, &sandbox, json!({"type": "created", "terminal": "t9", "data": [1, 2, 3]}));
    mirror_event(&core, &sandbox, json!({"type": "restarted", "terminal": "t9", "data": "bad"}));
    assert!(!core.lock().mirrors[&sandbox.id].contains_key("t1"));
    assert!(!core.lock().mirrors[&sandbox.id].contains_key("here/t1"));
    assert!(!core.lock().mirrors[&sandbox.id].contains_key("sandbox/t9"));
    // Retained-byte budget caps total mirrored data per machine.
    let big_title = "x".repeat(600_000);
    for i in 10..20 {
        mirror_event(
            &core,
            &sandbox,
            json!({"type": "created", "terminal": format!("t{i}"), "data": {"address": format!("t{i}"), "title": big_title}}),
        );
    }
    assert!(core.lock().mirror_bytes[&sandbox.id] <= MAX_MIRROR_TOTAL_BYTES);
    assert!(core.lock().mirrors[&sandbox.id].len() < 10, "retained mirror byte budget must reject excess records");
    let huge = vec![b'x'; MAX_MIRROR_LINE_BYTES + 1];
    assert!(!mirror_events(&core, &sandbox, &line, &huge), "C3: oversized newline-free mirror buffer must close line");

    // 7. C13 / P2-9: Home peer cannot take over an existing non-Home SSH peer's reverse route
    // while connected, with queued notes, or while offline with live child terminals referencing it.
    let ssh_conn = Arc::new(Conn::default());
    let mut home_conn_inner = Conn::default();
    home_conn_inner.home = true;
    let home_conn = Arc::new(home_conn_inner);
    let peer_hello = json!({"core": {"id": "ssh-peer-1", "name": "box"}, "calls_you": "here"});
    assert!(peer_joined(&core, &ssh_conn, &peer_hello));
    assert!(!peer_joined(&core, &home_conn, &peer_hello), "C13: Home peer must not hijack an SSH peer route");
    // Disconnect the SSH peer with an empty outbox, but keep a live child whose parent is `box/t1`.
    let child_id = {
        let mut st = core.lock();
        st.reg
            .create(
                crate::terminals::NewTerminal {
                    argv: vec!["sh".into()],
                    parent: Some("box/t1".into()),
                    ..Default::default()
                },
                1,
            )
            .unwrap()
    };
    peer_left(&core, &ssh_conn);
    assert!(!peer_joined(&core, &home_conn, &peer_hello), "P2-9: offline SSH peer with live children stays reserved");
    assert!(!core.lock().peers["ssh-peer-1"].home);
    // Once the child finishes (and has no un-noted news), Home migration is allowed.
    {
        let mut st = core.lock();
        st.reg.finish(child_id, Some(0), None, "exited", 2);
    }
    assert!(peer_joined(&core, &home_conn, &peer_hello), "SSH peer with no line, outbox, or live children can migrate");

    drop(core);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn forward_waiting_reconnect_uses_only_remaining_user_timeout_and_fails_output_waits() {
    let root = crate::test_tmp().join(format!("hc-wait-deadline-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: root.join("core.sock"),
        holder_socket: root.join("holder.sock"),
        state: root.clone(),
        config: root.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    std::fs::write(&paths.config, "machine_timeout = 15\n").unwrap();
    let core = Core::start(paths, crate::api::CoreInfo { id: "here".into(), name: "here".into() }).unwrap();
    let m: Machine = serde_json::from_value(json!({
        "name": "box", "target": "box", "id": "box-id", "host": "ssh", "version": "test"
    }))
    .unwrap();
    core.lock().machines.push(m.clone());

    // 1. Waited terminal.run: after reconnect, retry gets only remaining user timeout (not 60s ready_timeout or 15s machine_timeout).
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let line1 = Line::new(tx1, &json!({}));
    core.lock().lines.insert(m.id.clone(), LineState::Connected(line1.clone()));
    let c2 = core.clone();
    let m2 = m.clone();
    let server = tokio::spawn(async move {
        let frame1 = rx1.recv().await.expect("first run frame");
        let req1: Value = serde_json::from_slice(&frame1[wire::HEADER..]).unwrap();
        assert_eq!(req1["method"], "terminal.run");
        let mark = req1["params"]["labels"]["hc.run"].as_str().unwrap().to_string();
        line1.close();

        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let line2 = Line::new(tx2, &json!({}));
        c2.lock().lines.insert(m2.id.clone(), LineState::Connected(line2.clone()));
        c2.changed.notify_waiters();

        let list_frame = rx2.recv().await.expect("list frame");
        let list_req: Value = serde_json::from_slice(&list_frame[wire::HEADER..]).unwrap();
        assert_eq!(list_req["method"], "terminal.list");
        assert_eq!(list_req["params"]["labels"]["hc.run"], mark);
        line2.take_reply(json!({"id": list_req["id"], "result": {"terminals": [{"address": "t7"}]}}));

        let wait_frame = rx2.recv().await.expect("retried wait frame");
        let wait_req: Value = serde_json::from_slice(&wait_frame[wire::HEADER..]).unwrap();
        assert_eq!(wait_req["method"], "terminal.wait");
        let retry_timeout = wait_req["params"]["timeout"].as_f64().expect("retry timeout");
        assert!(
            retry_timeout <= 1.5,
            "recovered run wait must not include ready_timeout (60s) or machine_timeout (15s), got {retry_timeout}"
        );
        line2.take_reply(json!({"id": wait_req["id"], "result": {"timed_out": true, "reason": "timeout"}}));

        let get_frame = rx2.recv().await.expect("get frame");
        let get_req: Value = serde_json::from_slice(&get_frame[wire::HEADER..]).unwrap();
        line2.take_reply(json!({"id": get_req["id"], "result": {"address": "t7", "state": "live"}}));
        let read_frame = rx2.recv().await.expect("read frame");
        let read_req: Value = serde_json::from_slice(&read_frame[wire::HEADER..]).unwrap();
        assert_eq!(read_req["params"]["no_stitch"], true, "recovered run read must not scroll live full-screen apps");
        line2.take_reply(json!({"id": read_req["id"], "result": {"text": ""}}));
    });
    let res = route::forward(
        &core,
        &m,
        "terminal.run",
        json!({"argv": ["sh", "-c", "sleep 5"], "wait": true, "timeout": 1.5}),
    )
    .await
    .unwrap();
    assert_eq!(res["wait"]["timed_out"], true);
    server.await.unwrap();

    // 2. Slow reconnect while LineState::Connecting is bounded by the remaining user timeout, not machine_timeout (15s).
    let (tx3, mut rx3) = mpsc::unbounded_channel();
    let line3 = Line::new(tx3, &json!({}));
    core.lock().lines.insert(m.id.clone(), LineState::Connected(line3.clone()));
    let c3 = core.clone();
    let m3 = m.clone();
    let drop_to_connecting = tokio::spawn(async move {
        let _ = rx3.recv().await.expect("wait frame");
        c3.lock().lines.insert(m3.id.clone(), LineState::Connecting);
        line3.close();
    });
    let started = std::time::Instant::now();
    let err = route::forward(&core, &m, "terminal.wait", json!({"terminal": "t1", "timeout": 0.25})).await.unwrap_err();
    drop_to_connecting.await.unwrap();
    assert!(route::line_lost(&err), "expected lost-line error, got: {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "slow redial must stop at the user wait deadline (0.25s), took {:?}",
        started.elapsed()
    );

    // 3. Interrupted output wait returns lost-line error immediately instead of retrying blind.
    let (tx4, mut rx4) = mpsc::unbounded_channel();
    let line4 = Line::new(tx4, &json!({}));
    core.lock().lines.insert(m.id.clone(), LineState::Connected(line4.clone()));
    let c4 = core.clone();
    let m4 = m.clone();
    let (tx5, mut rx5) = mpsc::unbounded_channel();
    let line5 = Line::new(tx5, &json!({}));
    let drop_output_wait = tokio::spawn(async move {
        let frame = rx4.recv().await.expect("output wait frame");
        let req: Value = serde_json::from_slice(&frame[wire::HEADER..]).unwrap();
        assert_eq!(req["params"]["output"], "DONE");
        c4.lock().lines.insert(m4.id.clone(), LineState::Connected(line5));
        line4.close();
        c4.changed.notify_waiters();
    });
    let err = route::forward(&core, &m, "terminal.wait", json!({"terminal": "t1", "timeout": 5.0, "output": "DONE"}))
        .await
        .unwrap_err();
    drop_output_wait.await.unwrap();
    assert!(route::line_lost(&err), "interrupted output wait must return lost-line error, got: {err:?}");
    assert!(rx5.try_recv().is_err(), "interrupted output wait must not send a blind retry");

    // 4. tell_peer sends one notes RPC per child so a long note for one child cannot hide another.
    let (ptx, mut prx) = mpsc::unbounded_channel();
    let pline = Line::new(ptx, &json!({}));
    {
        let mut st = core.lock();
        st.peers.insert(
            "peer-1".into(),
            Peer { name: "desk".into(), calls_me: "box".into(), outbox: Vec::new(), home: false },
        );
        st.peer_lines.insert("peer-1".into(), (1, pline));
        route::tell_peer(&core, &mut st, "desk/t1", &["<hc>note-1</hc>".into(), "<hc>note-2</hc>".into()]);
    }
    let f1 = prx.try_recv().expect("first child note frame");
    let f2 = prx.try_recv().expect("second child note frame");
    let m1: Value = serde_json::from_slice(&f1[wire::HEADER..]).unwrap();
    let m2: Value = serde_json::from_slice(&f2[wire::HEADER..]).unwrap();
    assert_eq!(m1["params"]["text"], "<hc>note-1</hc>");
    assert_eq!(m2["params"]["text"], "<hc>note-2</hc>");
    assert!(prx.try_recv().is_err());

    // 5. Slow reply on reconnected terminal.wait stops at the absolute recovery deadline (not machine_timeout).
    let (tx6, mut rx6) = mpsc::unbounded_channel();
    let line6 = Line::new(tx6, &json!({}));
    core.lock().lines.insert(m.id.clone(), LineState::Connected(line6.clone()));
    let c6 = core.clone();
    let m6 = m.clone();
    let stalled_wait = tokio::spawn(async move {
        let _ = rx6.recv().await.expect("first wait");
        let (tx7, mut rx7) = mpsc::unbounded_channel();
        let line7 = Line::new(tx7, &json!({}));
        c6.lock().lines.insert(m6.id.clone(), LineState::Connected(line7));
        line6.close();
        c6.changed.notify_waiters();
        let _ = rx7.recv().await.expect("retried wait");
        // Keep line7 open without replying past the 0.25s recovery deadline.
        tokio::time::sleep(Duration::from_millis(400)).await;
    });
    let started = std::time::Instant::now();
    let err = route::forward(&core, &m, "terminal.wait", json!({"terminal": "t1", "timeout": 0.25})).await.unwrap_err();
    assert!(route::line_lost(&err), "unknown wait outcome at deadline must return lost-line error, got: {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "slow reconnected wait must stop at absolute recovery deadline (0.25s), took {:?}",
        started.elapsed()
    );
    stalled_wait.await.unwrap();

    // 6. Stalled get/read collection on terminal.run stops at deadline and preserves known address + observed wait outcome.
    let (tx8, mut rx8) = mpsc::unbounded_channel();
    let line8 = Line::new(tx8, &json!({}));
    core.lock().lines.insert(m.id.clone(), LineState::Connected(line8.clone()));
    let c8 = core.clone();
    let m8 = m.clone();
    let stalled_collect = tokio::spawn(async move {
        let _ = rx8.recv().await.expect("first run");
        let (tx9, mut rx9) = mpsc::unbounded_channel();
        let line9 = Line::new(tx9, &json!({}));
        c8.lock().lines.insert(m8.id.clone(), LineState::Connected(line9.clone()));
        line8.close();
        c8.changed.notify_waiters();

        let list_frame = rx9.recv().await.expect("list");
        let list_req: Value = serde_json::from_slice(&list_frame[wire::HEADER..]).unwrap();
        line9.take_reply(json!({"id": list_req["id"], "result": {"terminals": [{"address": "t8", "state": "live"}]}}));

        let wait_frame = rx9.recv().await.expect("wait");
        let wait_req: Value = serde_json::from_slice(&wait_frame[wire::HEADER..]).unwrap();
        line9.take_reply(json!({"id": wait_req["id"], "result": {"ended": true, "reason": "exit", "exit_code": 7}}));

        // Stall terminal.get past the 0.25s deadline.
        let _ = rx9.recv().await.expect("get");
        tokio::time::sleep(Duration::from_millis(400)).await;
    });
    let started = std::time::Instant::now();
    let res = route::forward(&core, &m, "terminal.run", json!({"argv": ["sh"], "wait": true, "timeout": 0.25}))
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "stalled collection must stop at absolute recovery deadline, took {:?}",
        started.elapsed()
    );
    assert_eq!(res["address"], "box/t8");
    assert_eq!(res["state"], "finished");
    assert_eq!(res["exit_code"], 7);
    assert_eq!(res["wait"]["reason"], "exit");
    assert_eq!(res["wait"]["exit_code"], 7);
    stalled_collect.await.unwrap();

    drop(core);
    let _ = std::fs::remove_dir_all(root);
}
