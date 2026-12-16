//! DTLS interop client for the e2e harness (openssl/pion/boringssl peers).
//!
//! Handshakes against a DTLS server, sends one application-data message,
//! waits for the echo, prints the RFC 5705 exporter hash for cross-side
//! key verification, then exits. Drives the Sans-I/O Endpoint over a plain
//! UDP socket (connected: `send`, not `send_to` - send_to fails with
//! EISCONN on macOS/BSD once a socket is connected).
//!
//! Usage:
//!   dtls_cli --server <addr:port> [--message TEXT] [--exporter-label L]
//!            [--exporter-len N] [--keylog FILE] [--timeout SECS]
//!
//! Exit codes: 0 - echo received; 1 - timeout/failure.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use crypto::{RTCCryptoProvider, default_provider};
use rtc_dtls::config::ConfigBuilder;
use rtc_dtls::endpoint::{Endpoint, EndpointEvent};
use shared::TransportProtocol;

const POLL_MS: u64 = 50;

struct Args {
    server: String,
    message: String,
    exporter_label: String,
    exporter_len: usize,
    keylog: Option<String>,
    timeout: Duration,
}

fn parse_args() -> Args {
    let mut server = "127.0.0.1:4444".to_string();
    let mut message = "hello from rtc-dtls".to_string();
    let mut exporter_label = "EXTRACTOR-dtls_srtp".to_string();
    let mut exporter_len = 32usize;
    let mut keylog = None;
    let mut timeout = 10u64;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--server" => server = it.next().expect("value for --server"),
            "--message" => message = it.next().expect("value for --message"),
            "--exporter-label" => exporter_label = it.next().expect("value"),
            "--exporter-len" => exporter_len = it.next().expect("value").parse().expect("number"),
            "--keylog" => keylog = Some(it.next().expect("value")),
            "--timeout" => timeout = it.next().expect("value").parse().expect("number"),
            other => panic!("unknown argument: {other}"),
        }
    }
    Args {
        server,
        message,
        exporter_label,
        exporter_len,
        keylog,
        timeout: Duration::from_secs(timeout),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let args = parse_args();
    let provider = default_provider().expect("default crypto provider");
    let remote: std::net::SocketAddr = args.server.parse().expect("--server addr:port");

    let client_config = Arc::new(
        ConfigBuilder::default()
            .with_crypto_provider(provider.clone() as Arc<dyn crypto::RTCCryptoProvider>)
            .with_insecure_skip_verify(true)
            .build(true, Some(remote))
            .expect("client config"),
    );

    // Connected UDP socket: `send` only (send_to fails with EISCONN on BSD).
    let socket = UdpSocket::bind("0.0.0.0:0").expect("bind udp");
    socket
        .set_read_timeout(Some(Duration::from_millis(POLL_MS)))
        .unwrap();
    socket.connect(remote).expect("connect udp");

    let now = Instant::now();
    let mut endpoint = Endpoint::new(socket.local_addr().unwrap(), TransportProtocol::UDP, None);
    endpoint
        .connect(now, remote, client_config, None)
        .expect("connect handshake");

    let deadline = Instant::now() + args.timeout;
    let mut sent_message = false;
    let mut buf = vec![0u8; 2000];

    loop {
        if Instant::now() >= deadline {
            eprintln!("dtls_cli: timeout before the echo");
            std::process::exit(1);
        }

        // Deliver everything the endpoint queued (ClientHello first).
        while let Some(t) = endpoint.poll_transmit() {
            socket.send(&t.message).expect("send");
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
                            if !sent_message {
                                endpoint
                                    .write(Instant::now(), remote, args.message.as_bytes())
                                    .expect("write app data");
                                sent_message = true;
                            }
                        }
                        EndpointEvent::ApplicationData(data) => {
                            let echoed = String::from_utf8_lossy(&data);
                            println!("echo received: {echoed}");
                            if echoed != args.message {
                                eprintln!("dtls_cli: echo mismatch");
                                std::process::exit(1);
                            }
                            let state = endpoint
                                .get_connection_state(remote)
                                .expect("connection state");
                            let exporter = state
                                .export_keying_material(
                                    &args.exporter_label,
                                    &[],
                                    args.exporter_len,
                                )
                                .expect("exporter");
                            let hexed = hex(exporter.as_ref());
                            println!("exporter: {hexed}");
                            if let Some(path) = &args.keylog {
                                std::fs::write(path, format!("{hexed}\n")).expect("keylog write");
                            }
                            println!("ok");
                            return;
                        }
                        other => eprintln!("event received"),
                    }
                }
            }
            Err(_) => {} // timeout: timers advance below
        }

        // Retransmits/HRR flights armed by timers.
        while let Some(t) = endpoint.poll_transmit() {
            socket.send(&t.message).expect("send");
        }
    }
}
