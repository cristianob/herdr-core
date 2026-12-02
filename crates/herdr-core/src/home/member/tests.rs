use super::store::save_local;
use super::*;
use crate::home::book::Member;

#[test]
fn tailscale_unreachable_explains_tailnet_direction_and_prefers_v4_hint() {
    let hints = vec!["[fd7a:115c:a1e0::1]:55624".parse().unwrap(), "100.65.168.11:55624".parse().unwrap()];
    let msg = tailscale_unreachable("mac", &hints);
    assert!(msg.contains("mac doesn't answer over Tailscale (100.65.168.11:55624)"));
    assert!(msg.contains("tailnet's access rules") && msg.contains("mac connecting here still works both ways"));
    let empty = tailscale_unreachable("mac", &[]);
    assert!(empty.contains("mac has no Tailscale address yet"));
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
    let transient = || RunError::Transient(io::Error::new(io::ErrorKind::AddrNotAvailable, "no tailscale"));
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
    );
    assert_eq!(backoff, Duration::from_millis(40));
    // Network change wakes transient waits immediately and resets backoff.
    backoff = Duration::from_secs(30);
    let start = tokio::time::Instant::now();
    assert!(
        wait_after_error(&paths, transient(), &mut backoff, &mut changes, || async {}, Duration::from_millis(20)).await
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
    assert!(waiter.await.unwrap());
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

    // P1-5: a dirty own-removal receipt retries inside wait_after_error until durable on disk.
    let receipt = book::Revocation::new(&home_key, member_key.public(), 3);
    local.revoked = Some(receipt);
    local.dirty = true;
    // Temporarily hold join_lock so the first persistence attempts fail, then release it.
    let held = store::join_lock(&paths).unwrap().unwrap();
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
    drop(held);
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
    assert!(waiter.await.unwrap());

    // P2-2: cached_revision uses the max of snapshot revision (2) and signed removal receipt revision (3).
    assert_eq!(cached_revision(&paths, &home).unwrap(), Some(3));
    // Corrupt home-member.json must return Err rather than Ok(None).
    std::fs::write(paths.state.join("home-member.json"), b"{not valid json").unwrap();
    assert!(cached_revision(&paths, &home).is_err(), "corrupt member cache must fail rollback check");

    let _ = std::fs::remove_dir_all(&dir);
}
