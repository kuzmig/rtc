//! DTLS interop server for the e2e harness (openssl/pion/boringssl peers).
//!
//! Generates a self-signed certificate, listens for DTLS clients and echoes
//! application data. Prints the RFC 5705 exporter hash per connection for
//! cross-side key verification. Drives the Sans-I/O Endpoint over a plain
//! UDP socket (unconnected: `send_to`, multiple peers supported).
//!
//! Usage:
//!   dtls_srv --port N [--keylog FILE] [--duration SECS]
//!
//! cert.pem/key.pem are written on startup (an openssl peer trusts the
//! server via -CAfile cert.pem) and reused on subsequent runs.

use std::collections::HashSet;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use crypto::{RTCCryptoProvider, default_provider};
use rtc_dtls::config::ConfigBuilder;
use rtc_dtls::crypto::Certificate;
use rtc_dtls::endpoint::{Endpoint, EndpointEvent};
use shared::TransportProtocol;

const POLL_MS: u64 = 50;

struct Args {
    port: u16,
    cert: String,
    key: String,
    keylog: Option<String>,
    duration: Option<u64>,
}

fn parse_args() -> Args {
    let mut port = 4444u16;
    let mut cert = "cert.pem".to_string();
    let mut key = "key.pem".to_string();
    let mut keylog = None;
    let mut duration = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = it.next().expect("value").parse().expect("number"),
            "--cert" => cert = it.next().expect("value"),
            "--key" => key = it.next().expect("value"),
            "--keylog" => keylog = Some(it.next().expect("value")),
            "--duration" => duration = Some(it.next().expect("value").parse().expect("number")),
            other => panic!("unknown argument: {other}"),
        }
    }
    Args {
        port,
        cert,
        key,
        keylog,
        duration,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let args = parse_args();
    let provider = default_provider().expect("default crypto provider");

    // Self-signed certificate via the crate's own generator: the serialized
    // PEM (PRIVATE_KEY + CERTIFICATE blocks) is persisted split into key.pem
    // / cert.pem so an openssl peer can trust the server (-CAfile cert.pem).
    let (key_pem, cert_pem, certificate) = if std::path::Path::new(&args.key).exists()
        && std::path::Path::new(&args.cert).exists()
    {
        let key_pem = std::fs::read_to_string(&args.key).expect("read key");
        let cert_pem = std::fs::read_to_string(&args.cert).expect("read cert");
        // from_pem expects the serialize_pem-style underscore tag; normalize
        // standard openssl PEMs (tag "PRIVATE KEY") before loading. Base64
        // payloads contain no spaces, so the replace is safe.
        let pem = format!("{key_pem}{cert_pem}").replace("PRIVATE KEY", "PRIVATE_KEY");
        let certificate = Certificate::from_pem(&pem, provider.crypto()).expect("load certificate");
        (key_pem, cert_pem, certificate)
    } else {
        let certificate =
            Certificate::generate_self_signed(vec!["localhost".to_string()], provider.crypto())
                .expect("generate certificate");
        let pem = certificate.serialize_pem().expect("serialize pem");
        // Split: key.pem = PRIVATE KEY block, cert.pem = CERTIFICATE blocks
        // (Certificate::from_pem expects the key first, the certs after).
        let mut key_pem = String::new();
        let mut cert_pem = String::new();
        let mut in_key = false;
        for line in pem.lines() {
            // serialize_pem tags the key block PRIVATE_KEY (underscore).
            if line.starts_with("-----BEGIN PRIVATE_KEY") {
                in_key = true;
            }
            if line.starts_with("-----END PRIVATE_KEY") {
                in_key = false;
            }
            if in_key {
                key_pem.push_str(line);
                key_pem.push('\n');
            } else {
                cert_pem.push_str(line);
                cert_pem.push('\n');
            }
        }
        std::fs::write(&args.key, &key_pem).expect("write key pem");
        std::fs::write(&args.cert, &cert_pem).expect("write cert pem");
        (key_pem, cert_pem, certificate)
    };

    let server_config = Arc::new(
        ConfigBuilder::default()
            .with_crypto_provider(provider.clone() as Arc<dyn crypto::RTCCryptoProvider>)
            .with_certificates(vec![certificate])
            .build(false, None)
            .expect("server config"),
    );

    // Unconnected socket: `send_to` per peer (multiple clients supported).
    let socket = UdpSocket::bind(("0.0.0.0", args.port)).expect("bind udp");
    socket
        .set_read_timeout(Some(Duration::from_millis(POLL_MS)))
        .unwrap();
    let local = socket.local_addr().unwrap();
    println!("dtls_srv: listening on udp/{local}");

    let mut endpoint = Endpoint::new(local, TransportProtocol::UDP, Some(server_config));

    let started = Instant::now();
    let mut buf = vec![0u8; 2000];

    loop {
        if let Some(secs) = args.duration
            && started.elapsed() >= Duration::from_secs(secs)
        {
            println!("dtls_srv: duration elapsed, exiting");
            return;
        }

        while let Some(t) = endpoint.poll_transmit() {
            socket
                .send_to(&t.message, t.transport.peer_addr)
                .expect("send_to");
        }

        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let events = endpoint
                    .read(Instant::now(), peer, None, BytesMut::from(&buf[..n]))
                    .expect("endpoint read");
                for event in events {
                    match event {
                        EndpointEvent::HandshakeComplete => {
                            println!("handshake completed with {peer}");
                            let state = endpoint
                                .get_connection_state(peer)
                                .expect("connection state");
                            let exporter = state
                                .export_keying_material("EXTRACTOR-dtls_srtp", &[], 32)
                                .expect("exporter");
                            println!("exporter: {}", hex(exporter.as_ref()));
                            if let Some(path) = &args.keylog {
                                std::fs::write(
                                    format!("{path}.{peer}"),
                                    format!("{}\n", hex(exporter.as_ref())),
                                )
                                .expect("keylog write");
                            }
                        }
                        EndpointEvent::ApplicationData(data) => {
                            let text = String::from_utf8_lossy(&data);
                            println!("received from {peer}: {text}");
                            endpoint
                                .write(Instant::now(), peer, &data)
                                .expect("echo write");
                        }
                        _ => {}
                    }
                }
            }
            Err(_) => {}
        }

        while let Some(t) = endpoint.poll_transmit() {
            socket
                .send_to(&t.message, t.transport.peer_addr)
                .expect("send_to");
        }
    }
}
