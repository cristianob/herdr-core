use super::*;
use crate::api::CoreInfo;
use crate::home::book::Member;

fn make_member(name: &str, policy: Policy) -> Member {
    let key = SecretKey::generate().public();
    Member {
        key,
        name: name.into(),
        core: Some(CoreInfo { id: format!("{name:0<32}"), name: name.into() }),
        policy,
    }
}

#[test]
fn filtered_hints_only_include_peers_reachable_in_either_direction() {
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
    let sandbox_hints = shared.filtered_hints(&state.book, sandbox_key, now);
    assert_eq!(sandbox_hints.keys().copied().collect::<Vec<_>>(), vec![desk_key]);

    let phone_hints = shared.filtered_hints(&state.book, phone_key, now);
    assert_eq!(phone_hints.keys().copied().collect::<Vec<_>>(), vec![desk_key]);

    let desk_hints = shared.filtered_hints(&state.book, desk_key, now);
    assert_eq!(desk_hints.keys().copied().collect::<BTreeSet<_>>(), BTreeSet::from([phone_key, sandbox_key]));
}

#[test]
fn hint_rate_limit_enforces_per_member_interval() {
    let state = State::new(Server::new("127.0.0.1".into(), 8443).unwrap(), None, false).unwrap();
    let shared = Shared::new(PathBuf::new(), state);
    let a = SecretKey::generate().public();
    let b = SecretKey::generate().public();
    assert!(shared.hint_wait(a, Duration::from_secs(3)).is_none());
    shared.hint_times.lock().unwrap().insert(a, std::time::Instant::now());
    assert!(shared.hint_wait(a, Duration::from_secs(3)).is_some());
    assert!(shared.hint_wait(b, Duration::from_secs(3)).is_none());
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
