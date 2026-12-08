use platform::mock::MockPlatform;

use super::*;

use core::net::SocketAddrV4;
use core::str::FromStr;

extern crate std;

fn bidi_tcp_comms(mut network: Network<MockPlatform>, comms: fn(&mut Network<MockPlatform>)) {
    let listener_fd = network
        .socket(Protocol::Tcp)
        .expect("Failed to create TCP socket");
    let listen_addr = SocketAddr::V4(SocketAddrV4::from_str("10.0.0.2:8080").unwrap());

    network
        .bind(&listener_fd, &listen_addr)
        .expect("Failed to bind TCP socket");
    network
        .listen(&listener_fd, 1)
        .expect("Failed to listen on TCP socket");

    let client_fd = network
        .socket(Protocol::Tcp)
        .expect("Failed to create TCP socket");
    let err = network
        .connect(&client_fd, &listen_addr, false)
        .unwrap_err();
    assert!(
        matches!(err, ConnectError::InProgress),
        "Expected InProgress error, got {err:?}",
    );

    comms(&mut network);

    let server_fd = loop {
        match network.accept(&listener_fd, None) {
            Ok(fd) => break fd,
            Err(AcceptError::NoConnectionsReady) => {}
            Err(other) => panic!("Unexpected accept error: {other:?}"),
        }
    };

    let client_to_server_data = b"Hello from client!";
    let bytes_sent = network
        .send(&client_fd, client_to_server_data, SendFlags::empty(), None)
        .expect("Failed to send data");
    assert_eq!(bytes_sent, client_to_server_data.len());

    comms(&mut network);

    let mut server_buffer = [0u8; 1024];
    let bytes_received = network
        .receive(&server_fd, &mut server_buffer, ReceiveFlags::empty(), None)
        .expect("Failed to receive data");
    assert_eq!(&server_buffer[..bytes_received], client_to_server_data);

    let server_to_client_data = b"Hello from server!";
    let bytes_sent = network
        .send(&server_fd, server_to_client_data, SendFlags::empty(), None)
        .expect("Failed to send data");
    assert_eq!(bytes_sent, server_to_client_data.len());

    comms(&mut network);

    let mut client_buffer = [0u8; 1024];
    let bytes_received = network
        .receive(&client_fd, &mut client_buffer, ReceiveFlags::empty(), None)
        .expect("Failed to receive data");
    assert_eq!(&client_buffer[..bytes_received], server_to_client_data);

    network.close(&client_fd, CloseBehavior::Immediate).unwrap();
    network.close(&server_fd, CloseBehavior::Immediate).unwrap();
    network
        .close(&listener_fd, CloseBehavior::Immediate)
        .unwrap();
}

#[test]
fn test_bidirectional_tcp_communication_default() {
    let line = Line::new(MockPlatform::new());
    let network = Network::new(&line);
    bidi_tcp_comms(network, |_| {});
}

#[test]
fn test_bidirectional_tcp_communication_manual() {
    let line = Line::new(MockPlatform::new());
    let mut network = Network::new(&line);
    network.set_platform_interaction(PlatformInteraction::Manual);
    bidi_tcp_comms(network, |nw| {
        while nw.perform_platform_interaction().call_again_immediately() {}
    });
}

#[test]
fn test_bidirectional_tcp_communication_automatic() {
    let line = Line::new(MockPlatform::new());
    let mut network = Network::new(&line);
    network.set_platform_interaction(PlatformInteraction::Automatic);
    bidi_tcp_comms(network, |_| {});
}

#[test]
fn test_reset_after_poisoning_clears_torn_state_and_frees_ports() {
    let line = Line::new(MockPlatform::new());
    let mut network = Network::new(&line);

    let listen_addr = SocketAddr::V4(SocketAddrV4::from_str("10.0.0.2:8080").unwrap());
    let listener_fd = network
        .socket(Protocol::Tcp)
        .expect("Failed to create TCP socket");
    network
        .bind(&listener_fd, &listen_addr)
        .expect("Failed to bind TCP socket");
    network
        .listen(&listener_fd, 1)
        .expect("Failed to listen on TCP socket");

    network.reset_after_poisoning();

    assert_eq!(
        network.socket_set.iter().count(),
        0,
        "reset_after_poisoning must leave socket_set fully empty"
    );

    let new_listener_fd = network
        .socket(Protocol::Tcp)
        .expect("Failed to create TCP socket after reset");
    network
        .bind(&new_listener_fd, &listen_addr)
        .expect("port 8080 must be free again after reset_after_poisoning");
    network
        .listen(&new_listener_fd, 1)
        .expect("Failed to listen on TCP socket after reset");

    let client_fd = network
        .socket(Protocol::Tcp)
        .expect("Failed to create TCP socket");
    let err = network
        .connect(&client_fd, &listen_addr, false)
        .unwrap_err();
    assert!(
        matches!(err, ConnectError::InProgress),
        "Expected InProgress error, got {err:?}",
    );
}

fn arm_listener(network: &mut Network<MockPlatform>) -> usize {
    let listen_addr = SocketAddr::V4(SocketAddrV4::from_str("10.0.0.2:8080").unwrap());
    let listener_fd = network
        .socket(Protocol::Tcp)
        .expect("Failed to create TCP socket");
    network
        .bind(&listener_fd, &listen_addr)
        .expect("Failed to bind TCP socket");
    network
        .listen(&listener_fd, 1)
        .expect("Failed to listen on TCP socket");
    network
        .listen_queue_index(8080)
        .expect("listen() armed a shared accept queue row for 8080")
}

#[test]
fn test_reclaim_orphaned_listen_queue_needs_a_known_dead_referent() {
    const REFERENT: u32 = 0x5eed;

    let platform = MockPlatform::new();
    let line = Line::new(platform);
    let mut network = Network::new(&line);
    let index = arm_listener(&mut network);
    network.listen_queues[index].ref_pids = [0; MAX_QUEUE_REF_OWNERS];
    network.reclaim_tick = 512;
    network.maintain_listening_queues();
    assert_eq!(
        network.listen_queue_index(8080),
        Some(index),
        "a port nobody closed must stay armed even when this platform cannot name a referent"
    );

    let platform = MockPlatform::new();
    let line = Line::new(platform);
    let mut network = Network::new(&line);
    let index = arm_listener(&mut network);
    network.listen_queues[index].ref_pids = [0; MAX_QUEUE_REF_OWNERS];
    network.listen_queues[index].ref_pids[0] = REFERENT;
    network.reclaim_tick = 512;
    network.maintain_listening_queues();
    assert_eq!(
        network.listen_queue_index(8080),
        Some(index),
        "a port with a live referent must stay armed"
    );

    let platform = MockPlatform::new();
    let line = Line::new(platform);
    let mut network = Network::new(&line);
    let index = arm_listener(&mut network);
    network.listen_queues[index].ref_pids = [0; MAX_QUEUE_REF_OWNERS];
    network.listen_queues[index].ref_pids[0] = REFERENT;
    platform.mark_dead(REFERENT);
    network.reclaim_tick = 512;
    network.maintain_listening_queues();
    assert_eq!(
        network.listen_queue_index(8080),
        None,
        "a port whose only referent died without closing must be reclaimed"
    );
}
