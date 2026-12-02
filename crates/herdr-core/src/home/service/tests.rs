use super::state::EXPIRED_TOMBSTONE_GRACE;
use super::*;
use crate::api::CoreInfo;
use crate::home::book::{Inbound, Member, Policy};
use std::collections::BTreeSet;
use std::net::SocketAddr;

fn make_member(name: &str, policy: Policy) -> Member {
    let key = SecretKey::generate().public();
    Member { key, name: name.into(), core: Some(CoreInfo { id: format!("{name:0<32}"), name: name.into() }), policy }
}

#[test]
fn filtered_hints_only_include_peers_recipient_can_dial() {
    let mut state = State::new(Server::new("127.0.0.1".into(), 8443).unwrap(), None, false).unwrap();
    let desk = make_member("desk", Policy::default());
    let phone = make_member("phone", Policy::default());
    let sandbox = make_member(
        "sandbox",
        Policy {
            inbound: Inbound::Selected(BTreeSet::from([desk.key])),
            outbound_off: true,
            expires_at: Some(clock() + 3600),
        },
    );
    let (desk_key, phone_key, sandbox_key) = (desk.key, phone.key, sandbox.key);
    state.book.members.insert(desk_key, desk);
    state.book.members.insert(phone_key, phone);
    state.book.members.insert(sandbox_key, sandbox);
    let shared = Shared::new(PathBuf::new(), state);
    {
        let mut hints = shared.hints.lock().unwrap();
        hints.insert(desk_key, vec!["10.0.0.1:1001".parse().unwrap()]);
        hints.insert(phone_key, vec!["10.0.0.2:1002".parse().unwrap()]);
        hints.insert(sandbox_key, vec!["10.0.0.3:1003".parse().unwrap()]);
    }
    let state = shared.lock();
    let now = clock();
    // Outbound-off sandbox cannot dial anyone and must not receive any peer IP hints.
    let sandbox_hints = shared.filtered_hints(&state.book, sandbox_key, now);
    assert!(sandbox_hints.is_empty(), "sandbox must not receive peer hints: {sandbox_hints:?}");

    let phone_hints = shared.filtered_hints(&state.book, phone_key, now);
    assert_eq!(phone_hints.keys().copied().collect::<Vec<_>>(), vec![desk_key]);

    let desk_hints = shared.filtered_hints(&state.book, desk_key, now);
    assert_eq!(desk_hints.keys().copied().collect::<BTreeSet<_>>(), BTreeSet::from([phone_key, sandbox_key]));
}

#[test]
fn oversized_book_is_refused_before_commit_while_reductions_and_revocations_succeed() {
    let dir = crate::test_tmp().join(format!("hc-book-cap-{}", platform::random_hex()));
    platform::private_dir(&dir).unwrap();
    let file = dir.join("home.json");
    let mut state = State::new(Server::new("127.0.0.1".into(), 8443).unwrap(), None, false).unwrap();
    let mut keys = Vec::new();
    for i in 0..80 {
        let m = make_member(&format!("m{i}"), Policy::default());
        keys.push(m.key);
        state.book.members.insert(m.key, m);
    }
    let all_keys: BTreeSet<_> = keys.iter().copied().collect();
    // Fill selected lists up close to MAX_SIGNED_BOOK (~384 KiB).
    let mut oversized_hit = false;
    for &k in &keys {
        let mut candidate = state.clone();
        candidate.book.members.get_mut(&k).unwrap().policy.inbound = Inbound::Selected(all_keys.clone());
        candidate.book.revision += 1;
        if candidate.check_book_size().is_err() {
            oversized_hit = true;
            // Even when full, shrinking an existing policy or revoking a member must still succeed.
            let mut shrink = candidate.clone();
            shrink.book.members.get_mut(&k).unwrap().policy.inbound = Inbound::Nobody;
            assert!(shrink.check_book_growth(Some(&candidate)).is_ok());
            break;
        }
        state = candidate;
    }
    assert!(oversized_hit, "80 members with full selected lists should exceed MAX_SIGNED_BOOK");
    state::save(&file, &state).unwrap();
    let shared = Shared::new(file, state);
    // Revoking a member always works and resulting Snapshot fits under MAX_BOOK.
    let target = keys[0];
    let removed = shared.remove(&target.to_string()).unwrap();
    assert_eq!(removed, target);
    let snap = {
        let st = shared.lock();
        let signed = book::SignedBook::new(&st.book, &SecretKey::from_bytes(&st.key)).unwrap();
        book::Snapshot { book: signed, hints: shared.filtered_hints(&st.book, keys[1], clock()) }
    };
    let wire = serde_json::to_vec(&book::Control::Book(snap)).unwrap();
    assert!(wire.len() <= book::MAX_BOOK, "snapshot wire size {} > MAX_BOOK", wire.len());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rapid_hint_updates_coalesce_to_the_newest_address_on_flush() {
    let mut state = State::new(Server::new("127.0.0.1".into(), 8443).unwrap(), None, false).unwrap();
    let desk = make_member("desk", Policy::default());
    let desk_key = desk.key;
    state.book.members.insert(desk_key, desk);
    let shared = Arc::new(Shared::new(PathBuf::new(), state));
    let (mut client, mut server) = tokio::io::duplex(4096);
    let mut updates = shared.updates.subscribe();
    let runner = {
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = shared.announce_hints(desk_key, true, &mut server).await;
        })
    };
    let a1: Vec<SocketAddr> = vec!["10.0.0.1:1001".parse().unwrap()];
    let a2: Vec<SocketAddr> = vec!["10.0.0.1:1002".parse().unwrap()];
    let a3: Vec<SocketAddr> = vec!["10.0.0.1:1003".parse().unwrap()];
    let a4: Vec<SocketAddr> = vec!["10.0.0.1:1004".parse().unwrap()];
    for addrs in [&a1, &a2, &a3, &a4] {
        book::write(&mut client, addrs).await.unwrap();
    }
    drop(client);
    let _ = runner.await;
    // None of the burst notifies directly; one flush delivers a single update with the newest address.
    assert!(!updates.has_changed().unwrap());
    shared.flush_hints();
    updates.changed().await.unwrap();
    assert_eq!(shared.hints.lock().unwrap().get(&desk_key), Some(&a4));
    // A second flush with no new hints does not wake subscribers again.
    shared.flush_hints();
    assert!(!updates.has_changed().unwrap());

    // Subsequent churn from the same member is held until HINT_MIN_INTERVAL elapses, then publishes the newest value.
    let (mut client2, mut server2) = tokio::io::duplex(4096);
    let runner2 = {
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = shared.announce_hints(desk_key, true, &mut server2).await;
        })
    };
    let a5: Vec<SocketAddr> = vec!["10.0.0.1:1005".parse().unwrap()];
    let a6: Vec<SocketAddr> = vec!["10.0.0.1:1006".parse().unwrap()];
    book::write(&mut client2, &a5).await.unwrap();
    book::write(&mut client2, &a6).await.unwrap();
    drop(client2);
    let _ = runner2.await;
    let t0 = tokio::time::Instant::now();
    shared.flush_hints_at(t0 + Duration::from_secs(1));
    assert!(!updates.has_changed().unwrap(), "churn within HINT_MIN_INTERVAL must not fan out");
    assert_eq!(shared.hints.lock().unwrap().get(&desk_key), Some(&a4));
    shared.flush_hints_at(t0 + state::HINT_MIN_INTERVAL + Duration::from_secs(1));
    updates.changed().await.unwrap();
    assert_eq!(shared.hints.lock().unwrap().get(&desk_key), Some(&a6));
}

#[test]
fn expired_sandbox_tombstones_are_pruned_after_grace_while_manual_removals_stay() {
    let dir = crate::test_tmp().join(format!("hc-tombstone-{}", platform::random_hex()));
    platform::private_dir(&dir).unwrap();
    let file = dir.join("home.json");
    let mut state = State::new(Server::new("127.0.0.1".into(), 8443).unwrap(), None, false).unwrap();
    let device = make_member("desk", Policy::default());
    let now = clock();
    let sandbox = make_member("sandbox", Policy { expires_at: Some(now), outbound_off: true, ..Policy::default() });
    let (device_key, sandbox_key) = (device.key, sandbox.key);
    state.book.members.insert(device_key, device);
    state.book.members.insert(sandbox_key, sandbox);
    let shared = Shared::new(file, state);
    {
        let mut st = shared.lock();
        shared.revoke(&mut st, &[device_key, sandbox_key]).unwrap();
        assert!(st.revoked.contains(&device_key));
        assert!(st.revoked.contains(&sandbox_key));
        assert!(st.expired_revoked.contains_key(&sandbox_key));
        assert!(!st.expired_revoked.contains_key(&device_key));
        let recorded = st.expired_revoked[&sandbox_key];
        assert!(!st.prune_expired_tombstones(recorded + EXPIRED_TOMBSTONE_GRACE - 1, EXPIRED_TOMBSTONE_GRACE));
        assert!(st.revoked.contains(&sandbox_key));
        assert!(st.prune_expired_tombstones(recorded + EXPIRED_TOMBSTONE_GRACE, EXPIRED_TOMBSTONE_GRACE));
        assert!(!st.revoked.contains(&sandbox_key));
        assert!(st.expired_revoked.is_empty());
        assert!(st.revoked.contains(&device_key), "manual revocations must never be pruned");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn removed_probe_outer_timeout_covers_fallback_past_stalled_addresses() {
    use tokio::net::TcpListener;

    // Two stalled listeners that accept TCP and never speak TLS (each hits the 2s per-address timeout).
    let stall1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let real = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let real_port = real.local_addr().unwrap().port();

    let mut state =
        State::new(Server::new("127.0.0.1".into(), stall1.local_addr().unwrap().port()).unwrap(), None, false).unwrap();
    state.addr.known = vec![
        Server::new("127.0.0.1".into(), stall2.local_addr().unwrap().port()).unwrap(),
        Server::new("127.0.0.1".into(), real_port).unwrap(),
    ];
    https::issue_leaf(&mut state).unwrap();
    let revoked_key = SecretKey::generate();
    state.revoked.insert(revoked_key.public());
    state.book.revision = 5;
    let addr = state.addr.clone();
    let (tls, _) = https::server_tls(&state).unwrap();
    let shared = Arc::new(Shared::new(PathBuf::new(), state));
    let relay = iroh_relay::server::http_server::RelayService::new(
        iroh_relay::server::http_server::Handlers::default(),
        Default::default(),
        None,
        iroh_relay::KeyCache::new(16),
        shared.clone(),
        Arc::new(iroh_relay::server::Metrics::default()),
    );
    let conns = Arc::new(https::ConnLimit::default());

    let hold1 = tokio::spawn(async move {
        let _keep = stall1.accept().await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let hold2 = tokio::spawn(async move {
        let _keep = stall2.accept().await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let answer = tokio::spawn(async move {
        let (stream, peer) = real.accept().await.unwrap();
        let guard = conns.try_acquire(peer.ip().to_canonical()).unwrap();
        https::connection(stream, guard, shared, relay, https::acceptor(&tls)).await;
    });

    let receipt = super::removed(&addr, &revoked_key).await.unwrap().expect("must reach 3rd address");
    receipt.verify(addr.key, revoked_key.public(), 5).unwrap();
    hold1.abort();
    hold2.abort();
    let _ = answer.await;
}

#[test]
fn leave_accepts_validly_signed_unlisted_keys_and_rejects_bad_signatures() {
    let state = State::new(Server::new("127.0.0.1".into(), 8443).unwrap(), None, false).unwrap();
    let home_key = state.addr.key;
    let shared = Shared::new(PathBuf::new(), state);
    let unlisted = SecretKey::generate();
    assert_eq!(shared.leave(LeaveRequest::new(home_key, &unlisted)).unwrap(), None);
    let wrong_home = SecretKey::generate().public();
    assert!(shared.leave(LeaveRequest::new(wrong_home, &unlisted)).is_err());
}

#[test]
fn confirm_listening_points_at_home_log_when_service_exits_without_start_error() {
    let dir = crate::test_tmp().join(format!("hc-confirm-{}", platform::random_hex()));
    platform::private_dir(&dir).unwrap();
    let location = Location { state: dir.clone(), socket: dir.join("missing.sock"), session: "test".into() };
    let start_error = dir.join("start-error");
    let log = dir.join("home.log");
    let err = confirm_listening(&location, &start_error, &log).unwrap_err();
    assert!(err.to_string().contains(&log.display().to_string()), "{err}");
    std::fs::write(&start_error, "bind failed: permission denied\n").unwrap();
    let err = confirm_listening(&location, &start_error, &log).unwrap_err();
    assert_eq!(err.to_string(), "bind failed: permission denied");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_tty_invite_handles_single_line_wrapped_paste_and_empty_line_abort() {
    let home = HomeAddr {
        key: SecretKey::generate().public(),
        server: Server::new("127.0.0.1".into(), 8443).unwrap(),
        known: Vec::new(),
        qad: None,
        ca_sha256: [7; 32],
        relay_off: true,
    };
    let invite = Invite { home, token: "a".repeat(64) };
    let code = invite.encode().unwrap();

    // Single-line paste completes on the first newline without consuming anything after.
    let single = format!("{code}\nignored-trailing-command\n");
    let mut cursor = io::Cursor::new(single.as_bytes());
    let decoded = read_tty_invite(&mut cursor).unwrap();
    assert_eq!(decoded.token, invite.token);
    assert_eq!(cursor.position() as usize, code.len() + 1);

    // Multi-line wrapped paste consumes all fragments and stops once complete.
    let wrapped = format!("{}\n{}\n{}\n", &code[..24], &code[24..64], &code[64..]);
    let mut cursor = io::Cursor::new(wrapped.as_bytes());
    let decoded = read_tty_invite(&mut cursor).unwrap();
    assert_eq!(decoded.token, invite.token);
    assert_eq!(cursor.position() as usize, wrapped.len());

    // Partial/garbage input ends on an empty line with a decode error.
    let bad = b"herdr-home/0:partial\n\nstill-buffered\n";
    let mut cursor = io::Cursor::new(&bad[..]);
    assert!(read_tty_invite(&mut cursor).is_err());
    assert_eq!(cursor.position() as usize, b"herdr-home/0:partial\n\n".len());

    // Non-code input (e.g. a hostname typed at the prompt) fails immediately on the first Enter.
    let non_code = b"mac-mini\nstill-buffered\n";
    let mut cursor = io::Cursor::new(&non_code[..]);
    assert!(read_tty_invite(&mut cursor).is_err());
    assert_eq!(cursor.position() as usize, b"mac-mini\n".len());
}
