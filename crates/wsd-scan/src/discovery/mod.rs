mod dedup;
mod protocol;
mod socket;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, trace, warn};
use uuid::Uuid;

use crate::types::DeviceHandler;
use crate::wsd::discovery as wsd_disco;

use dedup::ActiveRequestTracker;
use protocol::{build_probe_message, build_resolve_message, parse_discovery_message};

pub use dedup::DuplicateDetector;
pub use protocol::DiscoveryEvent;
pub use socket::WsdUdpSocket;

// DPWS Appendix I / SOAP-over-UDP Appendix I retransmission & match constants
const MULTICAST_UDP_REPEAT: usize = 2;
const UDP_MIN_DELAY_MS: u64 = 50;
const UDP_MAX_DELAY_MS: u64 = 250;
const UDP_UPPER_DELAY_MS: u64 = 450;
const MATCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_DISCOVERY_EVENTS: usize = 32;

/// Configuration for WS-Discovery UDP multicast listener and periodic Probe publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryConfig {
    pub ipv6: bool,
    pub multicast_interface: u32,
    pub probe_delay: Duration,
    pub probe_interval: Duration,
    pub probe_count: i32,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            ipv6: false,
            multicast_interface: 0,
            probe_delay: Duration::from_secs(2),
            probe_interval: Duration::from_secs(30),
            probe_count: 5,
        }
    }
}

fn random_delay_ms(min_ms: u64, max_ms: u64) -> u64 {
    let span = max_ms.saturating_sub(min_ms).saturating_add(1);
    let rand_byte = u64::from(Uuid::new_v4().as_bytes()[0]);
    min_ms + (rand_byte % span)
}

fn is_valid_source(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    !ip.is_unspecified() && !ip.is_multicast()
}

/// Runs the WS-Discovery listener, message processor, and periodic Probe publisher until `cancel` is triggered.
pub async fn run_discovery(
    config: DiscoveryConfig,
    device_handler: Arc<dyn DeviceHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let multicast_socket = Arc::new(WsdUdpSocket::bind(config.ipv6, config.multicast_interface)?);
    let probe_socket = Arc::new(WsdUdpSocket::bind_ephemeral(
        config.ipv6,
        config.multicast_interface,
    )?);
    let active_requests = Arc::new(ActiveRequestTracker::new(MATCH_TIMEOUT));
    let (tx, mut rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(256);

    // 1. UDP listener task (multicast :3702 for Hello/Bye + ephemeral socket for unicast ProbeMatches)
    let listen_mcast = Arc::clone(&multicast_socket);
    let listen_probe = Arc::clone(&probe_socket);
    let listen_cancel = cancel.clone();
    let listener_handle = tokio::spawn(async move {
        let mut mcast_buf = vec![0u8; 65_535];
        let mut probe_buf = vec![0u8; 65_535];
        loop {
            tokio::select! {
                _ = listen_cancel.cancelled() => break,
                res = listen_mcast.recv(&mut mcast_buf) => {
                    match res {
                        Ok((len, remote)) => {
                            if !is_valid_source(remote) {
                                debug!(%remote, "Ignoring discovery datagram from invalid source address");
                                continue;
                            }
                            if tx.try_send((mcast_buf[..len].to_vec(), remote)).is_err() {
                                warn!(%remote, "Discovery queue full; dropping UDP packet");
                            }
                        }
                        Err(err) => error!(error = %err, "Error receiving multicast discovery packet"),
                    }
                }
                res = listen_probe.recv(&mut probe_buf) => {
                    match res {
                        Ok((len, remote)) => {
                            if !is_valid_source(remote) {
                                debug!(%remote, "Ignoring probe response from invalid source address");
                                continue;
                            }
                            if tx.try_send((probe_buf[..len].to_vec(), remote)).is_err() {
                                warn!(%remote, "Discovery queue full; dropping UDP packet");
                            }
                        }
                        Err(err) => error!(error = %err, "Error receiving unicast probe response"),
                    }
                }
            }
        }
    });

    // 2. Message processor task (RelatesTo/MATCH_TIMEOUT + dedup + bounded non-blocking dispatch)
    let proc_cancel = cancel.clone();
    let proc_requests = Arc::clone(&active_requests);
    let proc_probe_socket = Arc::clone(&probe_socket);
    let prefer_ipv6 = config.ipv6;
    let processor_handle = tokio::spawn(async move {
        let mut dedup = DuplicateDetector::<String>::new(2048);
        let event_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_DISCOVERY_EVENTS));
        let mut event_tasks = JoinSet::new();
        loop {
            while event_tasks.try_join_next().is_some() {}
            tokio::select! {
                _ = proc_cancel.cancelled() => break,
                maybe_msg = rx.recv() => {
                    let Some((payload, remote)) = maybe_msg else {
                        break;
                    };
                    match parse_discovery_message(&payload, prefer_ipv6) {
                        Ok(Some(msg)) => {
                            if msg.action == wsd_disco::ACTION_PROBE
                                || msg.action == wsd_disco::ACTION_RESOLVE
                            {
                                continue;
                            }
                            if (msg.action == wsd_disco::ACTION_PROBE_MATCHES
                                || msg.action == wsd_disco::ACTION_RESOLVE_MATCHES)
                                && !proc_requests.is_valid_match(msg.relates_to.as_deref())
                            {
                                debug!(
                                    %remote,
                                    action = %msg.action,
                                    relates_to = ?msg.relates_to,
                                    "Ignoring unsolicited or expired discovery match"
                                );
                                continue;
                            }
                            if !dedup.add_if_not_duplicate(msg.message_id.clone()) {
                                debug!(message_id = %msg.message_id, "Duplicate discovery message detected");
                                continue;
                            }
                            trace!(%remote, action = %msg.action, xml = %String::from_utf8_lossy(&payload), "Received discovery message");
                            for event in msg.events {
                                let Ok(permit) = Arc::clone(&event_permits).try_acquire_owned() else {
                                    warn!(%remote, "Discovery event handler concurrency limit reached; dropping event");
                                    continue;
                                };
                                let handler = Arc::clone(&device_handler);
                                let resolve_socket = Arc::clone(&proc_probe_socket);
                                let resolve_requests = Arc::clone(&proc_requests);
                                let resolve_cancel = proc_cancel.clone();
                                event_tasks.spawn(async move {
                                    let _permit = permit;
                                    let result = match event {
                                        DiscoveryEvent::AddDevice {
                                            device_id,
                                            mex_addresses,
                                            device_type,
                                            app_sequence,
                                            metadata_version,
                                        } => {
                                            handler
                                                .add_device(
                                                    device_id,
                                                    mex_addresses,
                                                    device_type,
                                                    app_sequence,
                                                    metadata_version,
                                                )
                                                .await
                                        }
                                        DiscoveryEvent::ResolveDevice { device_id } => {
                                            send_multicast_with_retransmit(
                                                &resolve_socket,
                                                &resolve_requests,
                                                &resolve_cancel,
                                                &format!("urn:uuid:{}", Uuid::new_v4()),
                                                |mid| build_resolve_message(mid, &device_id),
                                                "Resolve",
                                            )
                                            .await;
                                            Ok(())
                                        }
                                        DiscoveryEvent::RemoveDevice {
                                            device_id,
                                            app_sequence,
                                        } => handler.remove_device(device_id, app_sequence).await,
                                    };
                                    if let Err(err) = result {
                                        error!(error = %err, "Failed to handle discovery event");
                                    }
                                });
                            }
                        }
                        Ok(None) => warn!(%remote, "Discovery message missing MessageID or Action"),
                        Err(err) => error!(%remote, error = %err, "Failed to parse discovery message"),
                    }
                }
            }
        }
        event_tasks.abort_all();
        while event_tasks.join_next().await.is_some() {}
    });

    // 3. Periodic Probe publisher task (fresh MessageID per probe + DPWS/SOAP-over-UDP Appendix I retry)
    let pub_socket = Arc::clone(&probe_socket);
    let pub_requests = Arc::clone(&active_requests);
    let pub_cancel = cancel.clone();
    let publisher_handle = tokio::spawn(async move {
        if !config.probe_delay.is_zero() {
            tokio::select! {
                _ = pub_cancel.cancelled() => return,
                _ = tokio::time::sleep(config.probe_delay) => {}
            }
        }

        let infinite = config.probe_count < 0;
        let mut remaining = config.probe_count;

        while !pub_cancel.is_cancelled() && (infinite || remaining > 0) {
            let probe_msg_id = format!("urn:uuid:{}", Uuid::new_v4());
            send_multicast_with_retransmit(
                &pub_socket,
                &pub_requests,
                &pub_cancel,
                &probe_msg_id,
                build_probe_message,
                "Probe",
            )
            .await;

            if !infinite {
                remaining -= 1;
            }

            tokio::select! {
                _ = pub_cancel.cancelled() => break,
                _ = tokio::time::sleep(config.probe_interval) => {}
            }
        }
    });

    cancel.cancelled().await;
    let _ = tokio::join!(listener_handle, processor_handle, publisher_handle);
    Ok(())
}

async fn send_multicast_with_retransmit(
    socket: &WsdUdpSocket,
    active_requests: &ActiveRequestTracker,
    cancel: &CancellationToken,
    message_id: &str,
    build_xml: impl FnOnce(&str) -> String,
    kind: &str,
) {
    let payload = build_xml(message_id);
    let mut delay_ms = random_delay_ms(UDP_MIN_DELAY_MS, UDP_MAX_DELAY_MS);

    for attempt in 0..MULTICAST_UDP_REPEAT {
        active_requests.record(message_id.to_string());
        if let Err(err) = socket.send(payload.as_bytes()).await {
            error!(kind, error = %err, "Failed to send WS-Discovery message");
            break;
        }
        if attempt == 0 {
            debug!(message_id, "Sent WS-Discovery {kind} message");
        } else {
            trace!(
                message_id,
                attempt = attempt + 1,
                "Retransmitted WS-Discovery {kind} message"
            );
        }

        if attempt + 1 < MULTICAST_UDP_REPEAT {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            }
            delay_ms = (delay_ms * 2).min(UDP_UPPER_DELAY_MS);
        }
    }
}
