use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use canon_mfnp::{
    ButtonEventHandler, MFNP_CMD_BUTTON, MFNP_CMD_DISCOVER, MFNP_EVENT_TYPE_SCAN, MFNP_STATUS_BUSY,
    MFNP_STATUS_BUTTON, MFNP_STATUS_OK, MFNP_SUBCMD_ACK, MFNP_SUBCMD_POLL, MFNP_SUBCMD_REGISTER,
    MFNP_SUBCMD_UNREGISTER, MFNP_TYPE_RESP, MfnpButtonEvent, MfnpClient, MfnpClientRegistration,
    MfnpOptions, encode_header,
};

#[derive(Default)]
struct RecordingHandler {
    events: Mutex<Vec<MfnpButtonEvent>>,
}

impl ButtonEventHandler for RecordingHandler {
    fn handles_button(&self, _client_name: &str, button_code: u8) -> bool {
        button_code == 2 || button_code == 4
    }

    fn on_button_pressed(&self, event: MfnpButtonEvent) -> Option<oneshot::Receiver<()>> {
        self.events.lock().unwrap().push(event);
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(());
        Some(rx)
    }
}

#[tokio::test]
async fn mfnp_client_discovers_registers_polls_acks_dispatches_and_unregisters() {
    let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_udp.local_addr().unwrap().port();

    let registered_hosts = Arc::new(Mutex::new(Vec::<String>::new()));
    let ack_count = Arc::new(AtomicU32::new(0));
    let unregister_cookies = Arc::new(Mutex::new(Vec::<u32>::new()));

    let reg_hosts_srv = Arc::clone(&registered_hosts);
    let ack_cnt_srv = Arc::clone(&ack_count);
    let unreg_srv = Arc::clone(&unregister_cookies);

    let mock_cancel = CancellationToken::new();
    let mock_cancel_srv = mock_cancel.clone();
    let mock_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let mut poll_idx: u32 = 0;
        let cookie: u32 = 0x0000_fa42;
        loop {
            let (n, peer) = tokio::select! {
                _ = mock_cancel_srv.cancelled() => break,
                res = mock_udp.recv_from(&mut buf) => match res {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            if n < 16 || &buf[0..4] != b"MFNP" {
                continue;
            }
            let cmd = buf[5];
            let seq = u32::from_be_bytes(buf[6..10].try_into().unwrap());
            match cmd {
                MFNP_CMD_DISCOVER => {
                    let mut resp =
                        encode_header(MFNP_TYPE_RESP, MFNP_CMD_DISCOVER, seq, 0, 16).to_vec();
                    resp.extend_from_slice(&[
                        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x74, 0xc6, 0x3b, 0x8e, 0x2f, 0xfc,
                        127, 0, 0, 1,
                    ]);
                    let _ = mock_udp.send_to(&resp, peer).await;
                }
                MFNP_CMD_BUTTON if n >= 96 => {
                    let subcmd = u16::from_be_bytes(buf[16..18].try_into().unwrap());
                    let req_cookie = u32::from_be_bytes(buf[20..24].try_into().unwrap());
                    let host_end = buf[24..88].iter().position(|&b| b == 0).unwrap_or(64);
                    let host = String::from_utf8_lossy(&buf[24..24 + host_end]).to_string();

                    match subcmd {
                        MFNP_SUBCMD_UNREGISTER => {
                            if req_cookie != 0 {
                                unreg_srv.lock().unwrap().push(req_cookie);
                            }
                            let mut resp =
                                encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 16).to_vec();
                            resp.extend_from_slice(&MFNP_STATUS_OK.to_be_bytes());
                            resp.extend_from_slice(&req_cookie.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        MFNP_SUBCMD_REGISTER => {
                            reg_hosts_srv.lock().unwrap().push(host);
                            let mut resp =
                                encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 16).to_vec();
                            resp.extend_from_slice(&MFNP_STATUS_OK.to_be_bytes());
                            resp.extend_from_slice(&cookie.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        MFNP_SUBCMD_POLL => {
                            poll_idx += 1;
                            let (status, event_type, btn) = match poll_idx {
                                2 => (MFNP_STATUS_BUTTON, MFNP_EVENT_TYPE_SCAN, 2u8),
                                3 => (MFNP_STATUS_BUSY, 0, 0),
                                4 => (MFNP_STATUS_BUTTON, MFNP_EVENT_TYPE_SCAN, 1u8), // unmapped
                                5 => (MFNP_STATUS_BUTTON, MFNP_EVENT_TYPE_SCAN, 4u8),
                                _ => (MFNP_STATUS_OK, 0, 0),
                            };
                            let mut resp =
                                encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 21).to_vec();
                            resp.extend_from_slice(&status.to_be_bytes());
                            resp.extend_from_slice(&cookie.to_be_bytes());
                            resp.extend_from_slice(&5u32.to_be_bytes());
                            resp.extend_from_slice(&event_type.to_be_bytes());
                            resp.extend_from_slice(&[btn, 0, 0, 0, 0]);
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        MFNP_SUBCMD_ACK => {
                            ack_cnt_srv.fetch_add(1, Ordering::Relaxed);
                            let mut resp =
                                encode_header(MFNP_TYPE_RESP, MFNP_CMD_BUTTON, seq, 0, 16).to_vec();
                            resp.extend_from_slice(&MFNP_STATUS_OK.to_be_bytes());
                            resp.extend_from_slice(&cookie.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            let _ = mock_udp.send_to(&resp, peer).await;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    });

    let client = MfnpClient::new(MfnpOptions {
        host: Some("127.0.0.1".to_string()),
        port: mock_port,
        poll_interval: Duration::from_millis(40),
        timeout: Duration::from_millis(500),
        clients: vec![MfnpClientRegistration {
            name: "Canon LCD".to_string(),
            host_name: "TestHost".to_string(),
        }],
    });
    let handler = Arc::new(RecordingHandler::default());
    let cancel = CancellationToken::new();

    let handler_ref = Arc::clone(&handler);
    let cancel_run = cancel.clone();
    let client_task = tokio::spawn(async move { client.run(handler_ref, cancel_run).await });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if handler.events.lock().unwrap().len() == 2 || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let events = handler.events.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].button_code, 2);
    assert_eq!(events[0].client_name, "Canon LCD");
    assert_eq!(events[0].host_name, "TestHost");
    assert_eq!(events[1].button_code, 4);
    // All 3 button presses were ACKed (including unmapped button 1)
    assert_eq!(ack_count.load(Ordering::Relaxed), 3);
    assert_eq!(*registered_hosts.lock().unwrap(), vec!["TestHost".to_string()]);

    cancel.cancel();
    client_task.await.unwrap().unwrap();
    mock_cancel.cancel();
    let _ = mock_task.await;

    assert_eq!(*unregister_cookies.lock().unwrap(), vec![0x0000_fa42]);
}
