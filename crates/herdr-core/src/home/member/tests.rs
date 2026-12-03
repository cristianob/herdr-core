use super::store::save_local;
use super::*;
use crate::home::book::Member;

#[test]
fn private_unreachable_distinguishes_tailnet_lan_and_empty_hints() {
    let tail = vec!["[fd7a:115c:a1e0::1]:55624".parse().unwrap(), "100.65.168.11:55624".parse().unwrap()];
    let msg = private_unreachable("mac", &tail);
    assert!(msg.contains("mac doesn't answer over Tailscale (100.65.168.11:55624)"));
    assert!(msg.contains("tailnet's access rules") && msg.contains("mac connecting here still works both ways"));
    let lan = vec!["192.168.1.50:55624".parse().unwrap()];
    let lan_msg = private_unreachable("mac", &lan);
    assert!(lan_msg.contains("mac doesn't answer over the private network (192.168.1.50:55624)"));
    assert!(!lan_msg.contains("tailnet's access rules"));
    let empty = private_unreachable("mac", &[]);
    assert!(empty.contains("mac has no private-network address yet"));
}

#[test]
fn saved_ports_persist_per_bound_ip_regardless_of_socket_order() {
    let binds: Vec<SocketAddr> = vec![
        "100.87.26.114:0".parse().unwrap(),
        "192.168.1.233:0".parse().unwrap(),
        "[fd7a:115c:a1e0::1]:0".parse().unwrap(),
    ];
    // Reversed order matches iroh's non-default-first registration order.
    let bound: Vec<SocketAddr> = vec![
        "[fd7a:115c:a1e0::1]:53000".parse().unwrap(),
        "192.168.1.233:42000".parse().unwrap(),
        "100.87.26.114:41000".parse().unwrap(),
    ];
    let saved = Ports::from_bound(&binds, &bound);
    assert_eq!(saved.v4, 41000, "primary v4 port must follow ranked binds order, not bound_sockets order");
    assert_eq!(saved.v6, 53000);
    assert_eq!(saved.apply("100.87.26.114:41000".parse().unwrap()), "100.87.26.114:41000".parse().unwrap());
    assert_eq!(saved.apply("192.168.1.233:41000".parse().unwrap()), "192.168.1.233:42000".parse().unwrap());
    assert_eq!(saved.apply("[fd7a:115c:a1e0::1]:53000".parse().unwrap()), "[fd7a:115c:a1e0::1]:53000".parse().unwrap());
    // Legacy home-udp.json without by_ip falls back to v4/v6.
    let legacy: Ports = serde_json::from_str(r#"{"v4":40000,"v6":50000}"#).unwrap();
    assert_eq!(legacy.apply("192.168.1.233:40000".parse().unwrap()), "192.168.1.233:40000".parse().unwrap());
    assert_eq!(legacy.apply("[::1]:50000".parse().unwrap()), "[::1]:50000".parse().unwrap());
}

#[tokio::test]
async fn wait_after_error_retries_transient_and_parks_permanent() {
    let dir = crate::test_tmp().join(format!("hc-wait-err-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: dir.join("core.sock"),
        holder_socket: dir.join("holder.sock"),
        state: dir.join("state"),
        config: dir.join("config.toml"),
    };
    let (tx, mut changes) = tokio::sync::watch::channel(());
    let mut backoff = Duration::from_millis(20);
    let transient = || RunError::Transient(io::Error::new(io::ErrorKind::AddrNotAvailable, "no tailscale"), None);
    // Transient errors back off and double.
    assert!(
        wait_after_error(
            &paths,
            transient(),
            &mut backoff,
            &mut changes,
            std::future::pending::<()>,
            Duration::from_millis(20)
        )
        .await
        .0
    );
    assert_eq!(backoff, Duration::from_millis(40));
    // Network change wakes transient waits immediately and resets backoff.
    backoff = Duration::from_secs(30);
    let start = tokio::time::Instant::now();
    assert!(
        wait_after_error(&paths, transient(), &mut backoff, &mut changes, || async {}, Duration::from_millis(20))
            .await
            .0
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(backoff, Duration::from_secs(1));
    // Permanent errors park until enrollment changes.
    let p_clone = Paths {
        socket: dir.join("core.sock"),
        holder_socket: dir.join("holder.sock"),
        state: dir.join("state"),
        config: dir.join("config.toml"),
    };
    let waiter = tokio::spawn(async move {
        wait_after_error(
            &p_clone,
            RunError::Permanent(removed_error(), None),
            &mut backoff,
            &mut changes,
            || async {},
            Duration::from_millis(20),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!waiter.is_finished(), "permanent error must park instead of retrying");
    tx.send_replace(());
    assert!(waiter.await.unwrap().0);
}

#[test]
fn seen_removed_blocks_resurrected_key_even_at_higher_revision() {
    let a = SecretKey::generate().public();
    let b = SecretKey::generate().public();
    let mk = |key, name: &str| Member {
        key,
        name: name.into(),
        core: Some(crate::api::CoreInfo { id: format!("{name:0<32}"), name: name.into() }),
        policy: Default::default(),
    };
    let book1 = Book { revision: 1, members: BTreeMap::from([(a, mk(a, "a")), (b, mk(b, "b"))]), ..Book::default() };
    let book2 = Book { revision: 2, members: BTreeMap::from([(a, mk(a, "a"))]), ..Book::default() };
    let mut seen = BTreeSet::new();
    record_removed_keys(&mut seen, &book1, &book2, a);
    assert!(seen.contains(&b));
    let resurrected =
        Book { revision: 5, members: BTreeMap::from([(a, mk(a, "a")), (b, mk(b, "b"))]), ..Book::default() };
    assert!(!allowed(&resurrected, &BTreeSet::new(), &seen, a, b, true));
    assert!(!allowed(&resurrected, &BTreeSet::new(), &seen, a, b, false));
}

#[tokio::test]
async fn failed_cache_write_keeps_dirty_and_retries_when_writable() {
    let dir = crate::test_tmp().join(format!("hc-cache-retry-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: dir.join("core.sock"),
        holder_socket: dir.join("holder.sock"),
        state: dir.join("state"),
        config: dir.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let home_key = SecretKey::generate();
    let member_key = SecretKey::generate();
    let peer_key = SecretKey::generate().public();
    let home = HomeAddr {
        server: book::Server::new("127.0.0.1".into(), 8443).unwrap(),
        qad: None,
        ca_sha256: [1; 32],
        key: home_key.public(),
        known: Vec::new(),
        relay_off: false,
    };
    let mk = |key, name: &str| Member {
        key,
        name: name.into(),
        core: Some(crate::api::CoreInfo { id: format!("{name:0<32}"), name: name.into() }),
        policy: Default::default(),
    };
    let b1 = Book {
        revision: 1,
        members: BTreeMap::from([(member_key.public(), mk(member_key.public(), "me")), (peer_key, mk(peer_key, "p"))]),
        ..Book::default()
    };
    let b2 = Book {
        revision: 2,
        members: BTreeMap::from([(member_key.public(), mk(member_key.public(), "me"))]),
        ..Book::default()
    };
    let mut local = Local {
        home: home.clone(),
        key: member_key.to_bytes(),
        request_id: [2; 32],
        snapshot: Some(Snapshot { book: book::SignedBook::new(&b1, &home_key).unwrap(), hints: Hints::default() }),
        revoked: None,
        seen_removed: BTreeSet::new(),
        dirty: false,
    };
    save_local(&paths.state.join("home-member.json"), &local).unwrap();

    // Test direct save_local failure via an unwritable path first, then verify try_persist_local succeeds once writable.
    let bad_paths = Paths {
        socket: dir.join("missing/core.sock"),
        holder_socket: dir.join("missing/holder.sock"),
        state: dir.join("missing/nested/nowhere"),
        config: dir.join("missing/config.toml"),
    };
    local.snapshot = Some(Snapshot { book: book::SignedBook::new(&b2, &home_key).unwrap(), hints: Hints::default() });
    local.seen_removed.insert(peer_key);
    local.dirty = true;
    assert!(!try_persist_local(&bad_paths, &mut local).await);
    assert!(local.dirty, "failed write must keep local.dirty = true for retry");

    // Once writable, retry persists revision 2 and seen_removed to disk.
    assert!(try_persist_local(&paths, &mut local).await);
    assert!(!local.dirty, "successful retry clears local.dirty");
    let reloaded: Local = read_state::<Option<Local>>(&paths.state.join("home-member.json")).unwrap().unwrap();
    assert_eq!(reloaded.snapshot.unwrap().book.verify(home.key).unwrap().revision, 2);
    assert!(reloaded.seen_removed.contains(&peer_key));

    // P1-5 & Astra P2-2: a dirty own-removal receipt survives spurious `hc home reload` signals
    // while persistence is failing, and retries inside wait_after_error until durable on disk.
    let receipt = book::Revocation::new(&home_key, member_key.public(), 3);
    local.revoked = Some(receipt);
    local.dirty = true;
    // Block `join_lock` with a directory so `try_persist_local` fails immediately instead of
    // waiting on flock, while `home-member.json` remains readable with the same enrollment.
    let lock_path = paths.state.join("home-join.lock");
    let _ = std::fs::remove_file(&lock_path);
    std::fs::create_dir(&lock_path).unwrap();
    let (tx, mut changes) = tokio::sync::watch::channel(());
    let p_retry = Paths {
        socket: dir.join("core.sock"),
        holder_socket: dir.join("holder.sock"),
        state: dir.join("state"),
        config: dir.join("config.toml"),
    };
    let dirty_box = Box::new(local.clone());
    let waiter = tokio::spawn(async move {
        let mut backoff = Duration::from_millis(10);
        wait_after_error(
            &p_retry,
            RunError::Permanent(removed_error(), Some(dirty_box)),
            &mut backoff,
            &mut changes,
            || async {},
            Duration::from_millis(20),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    // Spurious `hc home reload` while disk still has the same enrollment must NOT discard `dirty`.
    tx.send_replace(());
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!waiter.is_finished(), "spurious reload must not discard dirty removal receipt");
    let still_unflushed: Local = read_state::<Option<Local>>(&paths.state.join("home-member.json")).unwrap().unwrap();
    assert!(still_unflushed.revoked.is_none());
    std::fs::remove_dir(&lock_path).unwrap();
    // Give the retry loop time to flush the removal receipt to disk while staying parked.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let disk: Local = read_state::<Option<Local>>(&paths.state.join("home-member.json")).unwrap().unwrap();
        if disk.revoked.is_some() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "dirty removal receipt was never persisted on retry");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!waiter.is_finished(), "removed device stays parked even after receipt is durable");
    tx.send_replace(());
    assert!(waiter.await.unwrap().0);

    // Astra P2-2: resolve_next_local keeps dirty in-memory state (e.g. a signed transport-address
    // change) across reloads when disk still has the same enrollment, and switches when disk changes.
    let mut moved = local.clone();
    moved.revoked = None;
    moved.home.server = book::Server::new("127.0.0.1".into(), 41901).unwrap();
    moved.dirty = true;
    let _ = std::fs::remove_file(&lock_path);
    std::fs::create_dir(&lock_path).unwrap();
    let kept = resolve_next_local(&paths, Some(Box::new(moved.clone()))).await.unwrap();
    assert_eq!(
        kept.home.server.to_string(),
        moved.home.server.to_string(),
        "dirty transport change must survive reload"
    );
    assert!(kept.dirty, "still dirty while persistence fails");
    std::fs::remove_dir(&lock_path).unwrap();
    let flushed = resolve_next_local(&paths, Some(Box::new(kept))).await.unwrap();
    assert!(!flushed.dirty, "dirty transport change flushes once writable");
    let on_disk: Local = read_state::<Option<Local>>(&paths.state.join("home-member.json")).unwrap().unwrap();
    assert_eq!(on_disk.home.server.to_string(), moved.home.server.to_string());

    // Genuine enrollment replacement wakes wait_after_error even while dirty is still unflushed.
    let mut replaced = local.clone();
    replaced.key = SecretKey::generate().to_bytes();
    replaced.request_id = [9; 32];
    replaced.revoked = None;
    let (tx2, mut changes2) = tokio::sync::watch::channel(());
    let p_retry2 = Paths {
        socket: dir.join("core.sock"),
        holder_socket: dir.join("holder.sock"),
        state: dir.join("state"),
        config: dir.join("config.toml"),
    };
    let dirty_again = Box::new(local.clone());
    let waiter2 = tokio::spawn(async move {
        let mut backoff = Duration::from_millis(10);
        wait_after_error(
            &p_retry2,
            RunError::Permanent(removed_error(), Some(dirty_again)),
            &mut backoff,
            &mut changes2,
            || async {},
            Duration::from_secs(60),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    save_local(&paths.state.join("home-member.json"), &replaced).unwrap();
    tx2.send_replace(());
    let (keep_going, surviving) = waiter2.await.unwrap();
    assert!(keep_going, "genuine enrollment replacement must wake wait_after_error");
    assert!(surviving.is_none(), "old dirty receipt is dropped once replaced by new enrollment");
    let switched = resolve_next_local(&paths, Some(Box::new(moved))).await.unwrap();
    assert_eq!(switched.key, replaced.key, "resolve_next_local must switch to the new disk enrollment");

    // Restore `local` (with revocation rev 3) before testing cached_revision.
    save_local(&paths.state.join("home-member.json"), &local).unwrap();

    // P2-2: cached_revision uses the max of snapshot revision (2) and signed removal receipt revision (3).
    assert_eq!(cached_revision(&paths, &home).unwrap(), Some(3));
    // Corrupt home-member.json must return Err rather than Ok(None).
    std::fs::write(paths.state.join("home-member.json"), b"{not valid json").unwrap();
    assert!(cached_revision(&paths, &home).is_err(), "corrupt member cache must fail rollback check");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_unversioned_hint_cache_is_discarded_once_while_v2_cache_is_preserved() {
    let dir = crate::test_tmp().join(format!("hc-hints-v2-{}", crate::platform::random_hex()));
    let paths = Paths {
        socket: dir.join("core.sock"),
        holder_socket: dir.join("holder.sock"),
        state: dir.join("state"),
        config: dir.join("config.toml"),
    };
    paths.create_dirs().unwrap();
    let home_key = SecretKey::generate();
    let me = SecretKey::generate().public();
    let peer = SecretKey::generate().public();
    let home = HomeAddr {
        server: book::Server::new("home.example.com".into(), 443).unwrap(),
        qad: None,
        ca_sha256: [1; 32],
        key: home_key.public(),
        known: Vec::new(),
        relay_off: false,
    };
    let hints_file = paths.state.join("home-hints.json");

    // Pre-upgrade bare `{ "<peer>": ["10.0.0.5:41900"] }` cache is discarded once on load.
    let legacy = serde_json::json!({ peer.to_string(): ["10.0.0.5:41900"] });
    std::fs::write(&hints_file, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(load_hints(&paths).is_empty(), "legacy unversioned hint cache must be discarded");
    assert!(!hints_file.exists(), "legacy hint cache file must be removed once");

    // Version-2 hints saved after observation-checked updates are preserved across restarts.
    let verified: Hints = BTreeMap::from([(peer, vec!["10.0.0.5:41900".parse().unwrap()])]);
    save_hints(&paths, &verified);
    let loaded = load_hints(&paths);
    assert_eq!(loaded, verified, "v2 hint cache must preserve subsequently verified hints");
    let mk = |key, name: &str| Member {
        key,
        name: name.into(),
        core: Some(crate::api::CoreInfo { id: format!("{name:0<32}"), name: name.into() }),
        policy: Default::default(),
    };
    let book = Book {
        revision: 1,
        members: BTreeMap::from([(me, mk(me, "me")), (peer, mk(peer, "peer"))]),
        ..Book::default()
    };
    let mut initial = Hints::default();
    merge_hints(&mut initial, &loaded, &book, &home, me);
    assert_eq!(initial, verified);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn closed_future_observes_signed_expiry_immediately_and_wins_biased_select() {
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let now = crate::home::book::clock();
    // Already past signed expiry: closed_future must win a biased select ahead of ready work.
    let closed = links::closed_future(rx.clone(), std::future::pending::<()>(), Some(now));
    let mut work_ran = false;
    tokio::select! {
        biased;
        () = closed => {},
        () = async { work_ran = true; } => {},
    }
    assert!(!work_ran, "expired peer must cancel pending work before it resumes or publishes");

    // Expiring 1s from now: resolves on its own without waiting for ended or transport close.
    let start = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(3), links::closed_future(rx, std::future::pending::<()>(), Some(now + 1)))
        .await
        .expect("closed_future must wake when expires_at passes");
    assert!(start.elapsed() < Duration::from_secs(3));
}
