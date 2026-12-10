use super::MuxParentIdleSnapshot;

#[test]
fn empty_mux_parent_closes_on_first_idle_check() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(snapshot.should_close(0, 0));
}

#[test]
fn active_tcp_generic_udp_or_xudp_session_prevents_idle_close() {
    for active_session_count in [1, 2, 3] {
        let mut snapshot = MuxParentIdleSnapshot::default();
        assert!(!snapshot.should_close(active_session_count, 0));
        assert!(!snapshot.should_close(active_session_count, 0));
    }
}

#[test]
fn newly_added_session_defers_empty_parent_close_by_one_check() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(!snapshot.should_close(0, 1));
    assert!(snapshot.should_close(0, 1));
}

#[test]
fn parent_closes_on_check_after_last_session_is_observed_gone() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(!snapshot.should_close(1, 1));
    assert!(!snapshot.should_close(0, 1));
    assert!(snapshot.should_close(0, 1));
}

#[test]
fn session_churn_between_checks_defers_empty_parent_close() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(!snapshot.should_close(0, 1));
    assert!(snapshot.should_close(0, 1));
}
