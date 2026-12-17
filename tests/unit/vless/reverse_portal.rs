use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::mux::{read_mux_frame, MuxClientWorker, MuxCommand, MuxStatus};
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::{
    decode_reverse_control, ControlState, PortalWorker, REVERSE_INTERNAL_DOMAIN,
};

async fn start_portal() -> (
    std::sync::Arc<PortalWorker>,
    std::sync::Arc<MuxClientWorker>,
    tokio::io::DuplexStream,
    u16,
) {
    let (client_parent, portal_peer) = tokio::io::duplex(128 * 1024);
    let client = MuxClientWorker::spawn(client_parent, 256, 4096).unwrap();
    let worker = PortalWorker::spawn(std::sync::Arc::clone(&client))
        .await
        .unwrap();
    let mut portal_peer = portal_peer;
    let initial = read_mux_frame(&mut portal_peer).await.unwrap();
    assert_eq!(initial.status, MuxStatus::New);
    let MuxCommand::Udp {
        destination,
        packet,
        global_id,
    } = initial.command
    else {
        panic!("expected UDP Reverse control New")
    };
    assert_eq!(
        destination.destination,
        VlessDestination::Domain(REVERSE_INTERNAL_DOMAIN.into(), 0)
    );
    assert_eq!(global_id, None);
    assert!(packet.is_empty(), "upstream control New carries no payload");
    assert!(!initial.option.has_data);
    let active = tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut portal_peer))
        .await
        .expect("immediate ACTIVE Keep deadline")
        .expect("immediate ACTIVE Keep");
    assert_eq!(active.id(), initial.mux_id);
    assert_eq!(active.status, MuxStatus::Keep);
    let MuxCommand::Udp { packet, .. } = active.command else {
        panic!("expected UDP ACTIVE Keep")
    };
    assert_eq!(
        decode_reverse_control(&packet).unwrap().state,
        ControlState::Active
    );
    (worker, client, portal_peer, initial.mux_id)
}

async fn open_and_drop_tcp(client: &std::sync::Arc<MuxClientWorker>, count: usize) {
    for _ in 0..count {
        let child = client
            .open_tcp(&VlessDestination::Ip("127.0.0.1".parse().unwrap(), 80), &[])
            .await
            .unwrap();
        drop(child);
        tokio::task::yield_now().await;
    }
}

async fn next_control_frame(peer: &mut tokio::io::DuplexStream, id: u16) -> MuxCommand {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(2), read_mux_frame(peer))
            .await
            .expect("control frame deadline")
            .expect("read control frame");
        if frame.id() == id {
            return frame.command;
        }
    }
}

async fn close_portal(worker: &PortalWorker, client: &MuxClientWorker) {
    worker.client().close();
    client.wait_closed().await;
    worker.wait_control_closed().await;
}

#[tokio::test(start_paused = true)]
async fn c01_c02_immediate_active_and_ten_second_heartbeat_cadence() {
    let (worker, client, mut peer, control_id) = start_portal().await;
    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    assert_eq!(worker.control_state(), ControlState::Active);
    let early = tokio::time::timeout(Duration::from_millis(1), read_mux_frame(&mut peer)).await;
    assert!(
        early.is_err(),
        "no heartbeat is due before the fifth 2-second evaluation"
    );

    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    let command = next_control_frame(&mut peer, control_id).await;
    let MuxCommand::Udp { packet, .. } = command else {
        panic!("expected ACTIVE heartbeat UDP Keep")
    };
    assert_eq!(
        decode_reverse_control(&packet).unwrap().state,
        ControlState::Active
    );

    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    let early = tokio::time::timeout(Duration::from_millis(1), read_mux_frame(&mut peer)).await;
    assert!(
        early.is_err(),
        "no additional heartbeat is due before the next modulo-5 boundary"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    let command = next_control_frame(&mut peer, control_id).await;
    assert!(
        matches!(command, MuxCommand::Udp { packet, .. } if decode_reverse_control(&packet).unwrap().state == ControlState::Active)
    );
    close_portal(&worker, &client).await;
}

#[tokio::test(start_paused = true)]
async fn c04_c05_exactly_256_lifetime_sessions_do_not_drain() {
    let (worker, client, _peer, _control_id) = start_portal().await;
    // The persistent control child contributes one to Xray's lifetime count.
    open_and_drop_tcp(&client, 255).await;
    assert_eq!(client.total_connections(), 256);
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(worker.control_state(), ControlState::Active);
    close_portal(&worker, &client).await;
}

#[tokio::test(start_paused = true)]
async fn c06_c09_drain_is_sent_once_then_control_ends() {
    let (worker, client, mut peer, control_id) = start_portal().await;
    open_and_drop_tcp(&client, 256).await;
    assert_eq!(client.total_connections(), 257);

    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(worker.control_state(), ControlState::Drain);
    let command = next_control_frame(&mut peer, control_id).await;
    let MuxCommand::Udp { packet, .. } = command else {
        panic!("expected DRAIN control Keep")
    };
    assert_eq!(
        decode_reverse_control(&packet).unwrap().state,
        ControlState::Drain
    );
    let end = tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut peer))
        .await
        .expect("control End deadline")
        .expect("control End frame");
    assert_eq!(end.id(), control_id);
    assert_eq!(end.status, MuxStatus::End);
    worker.wait_control_closed().await;

    tokio::time::advance(Duration::from_secs(20)).await;
    tokio::task::yield_now().await;
    let extra = tokio::time::timeout(Duration::from_millis(1), read_mux_frame(&mut peer)).await;
    assert!(extra.is_err(), "DRAIN terminates heartbeat transmission");
    assert_eq!(worker.control_state(), ControlState::Drain);
    close_portal(&worker, &client).await;
}

#[tokio::test(start_paused = true)]
async fn c10_existing_application_child_survives_control_end() {
    let (worker, client, mut peer, control_id) = start_portal().await;
    let mut child = client
        .open_tcp(&VlessDestination::Ip("127.0.0.1".parse().unwrap(), 80), &[])
        .await
        .unwrap();
    let child_new = read_mux_frame(&mut peer).await.unwrap();
    let child_id = child_new.id();
    assert_eq!(child_new.status, MuxStatus::New);
    open_and_drop_tcp(&client, 255).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(worker.control_state(), ControlState::Drain);

    let mut saw_drain = false;
    let mut saw_control_end = false;
    for _ in 0..600 {
        let frame = tokio::time::timeout(Duration::from_secs(2), read_mux_frame(&mut peer))
            .await
            .expect("parent frame deadline")
            .expect("read parent frame");
        if frame.id() == control_id {
            match frame.status {
                MuxStatus::Keep => {
                    let MuxCommand::Udp { packet, .. } = frame.command else {
                        panic!("expected control UDP packet")
                    };
                    saw_drain =
                        decode_reverse_control(&packet).unwrap().state == ControlState::Drain;
                }
                MuxStatus::End => {
                    saw_control_end = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_drain && saw_control_end,
        "DRAIN Keep precedes control End"
    );

    let payload = b"surviving-child";
    let keep = crate::mux::encode_mux_keep_data(child_id, payload).unwrap();
    peer.write_all(&keep).await.unwrap();
    let mut response = [0u8; 15];
    child.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, payload);
    assert!(matches!(worker.control_state(), ControlState::Drain));
    drop(child);
    close_portal(&worker, &client).await;
}

#[tokio::test(start_paused = true)]
async fn c11_c12_parent_eof_and_task_cancellation_stop_control_worker() {
    let (worker, client, peer, _control_id) = start_portal().await;
    drop(peer);
    tokio::task::yield_now().await;
    client.wait_closed().await;
    worker.wait_control_closed().await;

    let (worker, client, _peer, _control_id) = start_portal().await;
    worker.abort_control_task();
    worker.wait_control_closed().await;
    assert_eq!(worker.client().total_connections(), 1);
    close_portal(&worker, &client).await;
}
