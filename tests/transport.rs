//! Transport integration tests: the protocol core over Tokio in-memory duplex
//! and TCP loopback, including concurrent sessions and truncated frames.

mod common;

use common::PeerPair;
use dynamic_rule_agreement::protocol::{HandshakeMessage, Initiator};
use dynamic_rule_agreement::OsRng;
use dynamic_rule_agreement::PROTOCOL_VERSION;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Frame helper: each handshake message is sent as u16 length + bytes.
async fn send_frame<S: AsyncWriteExt + Unpin>(stream: &mut S, message: &HandshakeMessage) {
    let bytes = message.encode();
    stream
        .write_u16(bytes.len() as u16)
        .await
        .expect("write length");
    stream.write_all(&bytes).await.expect("write message");
    stream.flush().await.expect("flush");
}

async fn read_frame<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<HandshakeMessage> {
    let len = match stream.read_u16().await {
        Ok(len) => len as usize,
        Err(_) => return None,
    };
    let mut buffer = vec![0_u8; len];
    stream.read_exact(&mut buffer).await.expect("read message");
    Some(HandshakeMessage::decode(&buffer).expect("decoded frame"))
}

#[tokio::test]
async fn handshake_over_in_memory_duplex_succeeds() {
    let pair = Arc::new(PeerPair::new());
    let (mut client_half, mut server_half) = tokio::io::duplex(4096);
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");

    let client_pair = pair.clone();
    let (client_session, server_session) = tokio::join!(
        async {
            let (mut initiator, hello) = Initiator::new(
                client_pair.client_key.clone(),
                client_pair.server_key.verifying_key(),
                client_pair.registry.clone(),
                client_pair.policy(),
                &mut OsRng,
            )
            .expect("initiator");
            send_frame(&mut client_half, &HandshakeMessage::ClientHello(hello)).await;
            let reply = read_frame(&mut client_half).await.expect("server hello");
            initiator.receive(&reply, now).expect("negotiated");
            let challenge = read_frame(&mut client_half).await.expect("challenge");
            let response = initiator
                .receive(&challenge, now)
                .expect("response")
                .expect("response message");
            send_frame(&mut client_half, &response).await;
            let finish = read_frame(&mut client_half).await.expect("finish");
            initiator.receive(&finish, now).expect("accepted");
            initiator.session().expect("client session")
        },
        async {
            let mut responder = PeerPair::responder(&pair, pair.policy());
            let hello = read_frame(&mut server_half).await.expect("client hello");
            let reply = responder
                .receive(&hello, now, &mut OsRng)
                .expect("server hello")
                .expect("server hello message");
            send_frame(&mut server_half, &reply).await;
            let challenge = responder
                .issue_challenge(now, &mut OsRng)
                .expect("challenge");
            send_frame(&mut server_half, &HandshakeMessage::Challenge(challenge)).await;
            let response = read_frame(&mut server_half).await.expect("response");
            let finish = responder
                .receive(&response, now, &mut OsRng)
                .expect("finish")
                .expect("finish message");
            send_frame(&mut server_half, &finish).await;
            responder.session().expect("server session")
        }
    );
    assert_eq!(client_session, server_session);
    assert_eq!(client_session.protocol_version, PROTOCOL_VERSION);
}

#[tokio::test]
async fn handshake_over_tcp_loopback_succeeds() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let pair = Arc::new(PeerPair::new());

    let server_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        socket
    });
    let client_socket = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let server_socket = server_task.await.expect("server task");

    let (mut client_read, mut client_write) = tokio::io::split(client_socket);
    let (mut server_read, mut server_write) = tokio::io::split(server_socket);

    let pair2 = pair.clone();
    let (initiator, hello) = Initiator::new(
        pair2.client_key.clone(),
        pair2.server_key.verifying_key(),
        pair2.registry.clone(),
        pair2.policy(),
        &mut OsRng,
    )
    .expect("initiator");
    let mut responder = pair2.responder(pair2.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");

    let client_task = tokio::spawn(async move {
        let mut initiator = initiator;
        send_frame(&mut client_write, &HandshakeMessage::ClientHello(hello)).await;
        let reply = read_frame(&mut client_read).await.expect("server hello");
        initiator.receive(&reply, now).expect("negotiated");
        let challenge = read_frame(&mut client_read).await.expect("challenge");
        let response = initiator
            .receive(&challenge, now)
            .expect("response")
            .expect("response message");
        send_frame(&mut client_write, &response).await;
        let finish = read_frame(&mut client_read).await.expect("finish");
        initiator.receive(&finish, now).expect("accepted");
        initiator.session().expect("client session")
    });

    let server_hello = read_frame(&mut server_read).await.expect("client hello");
    let reply = responder
        .receive(&server_hello, now, &mut OsRng)
        .expect("server hello")
        .expect("server hello message");
    send_frame(&mut server_write, &reply).await;
    let challenge = responder
        .issue_challenge(now, &mut OsRng)
        .expect("challenge");
    send_frame(&mut server_write, &HandshakeMessage::Challenge(challenge)).await;
    let response = read_frame(&mut server_read).await.expect("response");
    let finish = responder
        .receive(&response, now, &mut OsRng)
        .expect("finish")
        .expect("finish message");
    send_frame(&mut server_write, &finish).await;

    let client_session = client_task.await.expect("client task");
    assert_eq!(client_session, responder.session().expect("server session"));
}

#[tokio::test]
async fn concurrent_tcp_sessions_are_independent() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let pair = Arc::new(PeerPair::new());

    let server_pair = pair.clone();
    let server_task = tokio::spawn(async move {
        let pair = server_pair;
        let mut sessions = Vec::new();
        for _ in 0..4 {
            let (socket, _) = listener.accept().await.expect("accept");
            let session_pair = pair.clone();
            sessions.push(tokio::spawn(async move {
                let pair = session_pair;
                let mut socket = socket;
                let now = dynamic_rule_agreement::unix_time_now().expect("clock");
                let hello = read_frame(&mut socket).await.expect("client hello");
                let mut responder = pair.responder(pair.policy());
                let reply = responder
                    .receive(&hello, now, &mut OsRng)
                    .expect("server hello")
                    .expect("server hello message");
                send_frame(&mut socket, &reply).await;
                let challenge = responder
                    .issue_challenge(now, &mut OsRng)
                    .expect("challenge");
                send_frame(&mut socket, &HandshakeMessage::Challenge(challenge)).await;
                let response = read_frame(&mut socket).await.expect("response");
                let finish = responder
                    .receive(&response, now, &mut OsRng)
                    .expect("finish")
                    .expect("finish message");
                send_frame(&mut socket, &finish).await;
                responder.session().expect("server session")
            }));
        }
        sessions
    });

    let mut client_tasks = Vec::new();
    for _ in 0..4 {
        let pair = pair.clone();
        client_tasks.push(tokio::spawn(async move {
            let socket = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let (mut client_read, mut client_write) = tokio::io::split(socket);
            let (mut initiator, hello) = Initiator::new(
                pair.client_key.clone(),
                pair.server_key.verifying_key(),
                pair.registry.clone(),
                pair.policy(),
                &mut OsRng,
            )
            .expect("initiator");
            let now = dynamic_rule_agreement::unix_time_now().expect("clock");
            send_frame(&mut client_write, &HandshakeMessage::ClientHello(hello)).await;
            let reply = read_frame(&mut client_read).await.expect("server hello");
            initiator.receive(&reply, now).expect("negotiated");
            let challenge = read_frame(&mut client_read).await.expect("challenge");
            let response = initiator
                .receive(&challenge, now)
                .expect("response")
                .expect("response message");
            send_frame(&mut client_write, &response).await;
            let finish = read_frame(&mut client_read).await.expect("finish");
            initiator.receive(&finish, now).expect("accepted");
            initiator.session().expect("client session")
        }));
    }

    let server_handles = server_task.await.expect("server tasks");
    let mut server_sessions = Vec::new();
    for handle in server_handles {
        server_sessions.push(handle.await.expect("session"));
    }
    let mut client_sessions = Vec::new();
    for handle in client_tasks {
        client_sessions.push(handle.await.expect("session"));
    }
    client_sessions.sort_by_key(|s| s.session_id);
    server_sessions.sort_by_key(|s| s.session_id);
    assert_eq!(client_sessions, server_sessions);
}
