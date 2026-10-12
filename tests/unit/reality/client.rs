//! REALITY client handshake tests: auth round-trip against the server-side
//! verification functions and a full in-process handshake mirror.

use super::*;
use crate::codec::{Codec, Reader};
use crate::protocol::enums::NamedGroup;
use crate::protocol::structs::ClientHelloPayload;
use crate::reality::auth::derive_reality_auth_key;
use crate::reality::decision::RealityAccepted;
use crate::reality::handshake::{ObservedTargetTls13ServerFlight, RealityObservedServerHello};
use crate::reality::session::{open_reality_session_id, RealityClientAuth};
use crate::reality::tls13::{
    complete_reality_tls13_handshake, read_tls_record_from_stream, RealityTls13ServerState,
};
use crate::tls::server_hello::{TlsExtension, TlsServerHello};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use x25519_dalek::StaticSecret;

fn test_config(server_public_key: [u8; 32]) -> RealityClientConfig {
    RealityClientConfig {
        server_name: "www.example.com".to_string(),
        server_public_key,
        short_id: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        client_version: DEFAULT_REALITY_CLIENT_VERSION,
    }
}

fn parse_client_hello(message: &[u8]) -> ClientHelloPayload {
    // Codec reads the ClientHello body; the 4-byte handshake header stays on
    // the raw message (transcript + AAD use it).
    let mut reader = Reader::init(&message[4..]);
    ClientHelloPayload::read(&mut reader).expect("parse crafted ClientHello")
}

#[test]
fn client_hello_auth_round_trips_through_server_verification() {
    let server_static = StaticSecret::random();
    let server_public = x25519_dalek::PublicKey::from(&server_static);
    let config = test_config(*server_public.as_bytes());

    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let client_secret = StaticSecret::random();
    let (message, session_id) =
        build_auth_client_hello(&client_secret, &random, &config).expect("craft ClientHello");

    // Server side: derive the auth key from its static private key.
    let private_b64 = URL_SAFE_NO_PAD.encode(server_static.as_bytes());
    let payload = parse_client_hello(&message);
    let auth = derive_reality_auth_key(&payload, &private_b64)
        .expect("derive")
        .expect("auth eligible");
    let opened = match open_reality_session_id(&payload, &message, &auth.auth_key)
        .expect("open session id")
    {
        crate::reality::session::RealitySessionOpenResult::Opened(auth) => auth,
        crate::reality::session::RealitySessionOpenResult::AuthFailed => {
            panic!("crafted auth must open server verification")
        }
    };

    assert_eq!(opened.short_id, config.short_id);
    assert_eq!(opened.client_version, DEFAULT_REALITY_CLIENT_VERSION);
    // unix_time must be the crafting moment (allow slack for slow clocks).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    assert!(now.abs_diff(opened.unix_time) <= 5, "unix_time drifted");
    assert_eq!(session_id.len(), 32);
    assert_eq!(payload.session_id.as_bytes(), session_id.as_slice());
}

#[test]
fn wrong_server_public_key_fails_server_verification() {
    let server_static = StaticSecret::random();
    let other_static = StaticSecret::random();
    let config = test_config(*x25519_dalek::PublicKey::from(&other_static).as_bytes());

    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let client_secret = StaticSecret::random();
    let (message, _) =
        build_auth_client_hello(&client_secret, &random, &config).expect("craft ClientHello");

    let private_b64 = URL_SAFE_NO_PAD.encode(server_static.as_bytes());
    let payload = parse_client_hello(&message);
    let auth = derive_reality_auth_key(&payload, &private_b64)
        .expect("derive")
        .expect("auth eligible");
    let result = open_reality_session_id(&payload, &message, &auth.auth_key).unwrap();
    assert!(matches!(
        result,
        crate::reality::session::RealitySessionOpenResult::AuthFailed
    ));
}

#[tokio::test]
async fn full_handshake_mirror_against_server_state() {
    // Client config with an arbitrary server static key: the mirror test
    // drives the accepted TLS 1.3 path directly (pre-auth is covered above).
    let server_static = StaticSecret::random();
    let config = test_config(*x25519_dalek::PublicKey::from(&server_static).as_bytes());

    // Synthetic observed target flight: X25519 group, TLS_AES_128_GCM_SHA256.
    let observed = RealityObservedServerHello {
        server_hello: TlsServerHello {
            legacy_version: [0x03, 0x03],
            random: [0x42u8; 32],
            session_id_echo: Vec::new(),
            cipher_suite: crate::reality::tls13::TLS_AES_128_GCM_SHA256,
            compression_method: 0,
            extensions: vec![TlsExtension {
                extension_type: crate::reality::tls13::EXT_KEY_SHARE,
                data: {
                    let mut body = Vec::new();
                    body.extend_from_slice(&0x001du16.to_be_bytes());
                    body.extend_from_slice(&32u16.to_be_bytes());
                    body.extend_from_slice(&[0x33u8; 32]);
                    body
                },
            }],
        },
        raw_handshake_message: Vec::new(),
        selected_key_share_group: NamedGroup::X25519,
    };
    let flight = ObservedTargetTls13ServerFlight::default();
    let accepted = RealityAccepted {
        auth: crate::reality::RealityAuthResult {
            auth_key: [0u8; 32],
            client_public_key: [0u8; 32],
        },
        client: RealityClientAuth {
            client_version: DEFAULT_REALITY_CLIENT_VERSION,
            unix_time: 0,
            short_id: config.short_id,
        },
        sni: Some(config.server_name.clone()),
    };
    let state = RealityTls13ServerState::new(accepted, observed, flight).expect("server state");

    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        // Production shape: the record layer consumes the ClientHello record
        // and the accepted handshake runs on exactly what the client sent.
        let hello_record = read_tls_record_from_stream(&mut server_io)
            .await
            .expect("read ClientHello record");
        assert_eq!(hello_record.content_type, TlsRecordContentType::Handshake);
        let message = hello_record.payload().to_vec();
        let mut reader = Reader::init(&message[4..]);
        let payload = ClientHelloPayload::read(&mut reader).expect("parse client ClientHello");

        let app = complete_reality_tls13_handshake(server_io, &payload, &message, None, state)
            .await
            .expect("server handshake");
        let mut app = app;
        let mut buf = [0u8; 64];
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let n = app.read(&mut buf).await.expect("server read");
        app.write_all(&buf[..n]).await.expect("server echo");
        app.flush().await.expect("server flush");
    });

    let mut client = connect_reality_client(client_io, &config)
        .await
        .expect("client handshake");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.write_all(b"reality-mirror-echo").await.unwrap();
    client.flush().await.unwrap();
    let mut response = [0u8; 19];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read_exact(&mut response),
    )
    .await
    .expect("echo timeout")
    .expect("echo read");
    assert_eq!(&response, b"reality-mirror-echo");

    tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
        .await
        .expect("server task timeout")
        .unwrap();
}
