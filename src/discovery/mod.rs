use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, trace, warn};
use url::{Host, Url};
use uuid::Uuid;

use crate::config::DiscoveryConfig;
use crate::models::{AppSequence, DeviceHandler};
use crate::soap::mtom::decode_xml_bytes;
use crate::soap::{
    body_element, child_text, find_child, header_action, header_element, header_message_id,
    header_relates_to, xml_escape,
};
use crate::wsd::{devprof, discovery as wsd_disco, scan, soap, wsa};

// DPWS Appendix I / SOAP-over-UDP Appendix I retransmission & match constants
const MULTICAST_UDP_REPEAT: usize = 2;
const UDP_MIN_DELAY_MS: u64 = 50;
const UDP_MAX_DELAY_MS: u64 = 250;
const UDP_UPPER_DELAY_MS: u64 = 450;
const MATCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_DISCOVERY_EVENTS: usize = 32;

/// Bounded FIFO duplicate detector matching WsdScanService.Discovery.Utils.DuplicateDetector.
#[derive(Debug)]
pub struct DuplicateDetector<T> {
    capacity: usize,
    queue: VecDeque<T>,
    set: HashSet<T>,
}

impl<T: Eq + Hash + Clone> DuplicateDetector<T> {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "capacity must be positive");
        Self {
            capacity,
            queue: VecDeque::with_capacity(capacity),
            set: HashSet::with_capacity(capacity),
        }
    }

    pub fn add_if_not_duplicate(&mut self, value: T) -> bool {
        if self.set.contains(&value) {
            return false;
        }
        if self.set.len() == self.capacity
            && let Some(oldest) = self.queue.pop_back()
        {
            self.set.remove(&oldest);
        }
        self.queue.push_front(value.clone());
        self.set.insert(value);
        true
    }

    pub fn remove(&mut self, value: &T) -> bool {
        if self.set.remove(value) {
            if let Some(pos) = self.queue.iter().position(|x| x == value) {
                self.queue.remove(pos);
            }
            true
        } else {
            false
        }
    }

    pub fn clear(&mut self) {
        self.queue.clear();
        self.set.clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    AddDevice {
        device_id: String,
        mex_addresses: Vec<String>,
        device_type: String,
        app_sequence: AppSequence,
        metadata_version: u32,
    },
    ResolveDevice {
        device_id: String,
    },
    RemoveDevice {
        device_id: String,
        app_sequence: AppSequence,
    },
}

struct ParsedDiscoveryMessage {
    message_id: String,
    action: String,
    relates_to: Option<String>,
    events: Vec<DiscoveryEvent>,
}

/// Tracks outbound Probe/Resolve MessageIDs and their last transmission timestamp to enforce
/// DPWS R4065/R4066 (`MATCH_TIMEOUT`) and `wsa:RelatesTo` correlation.
struct ActiveRequestTracker {
    timeout: Duration,
    sent: Mutex<HashMap<String, Instant>>,
}

impl ActiveRequestTracker {
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            sent: Mutex::new(HashMap::new()),
        }
    }

    fn record_at(&self, message_id: String, now: Instant) {
        let mut guard = self.sent.lock().expect("active requests lock poisoned");
        guard.retain(|_, ts| now.saturating_duration_since(*ts) < self.timeout);
        guard.insert(message_id, now);
    }

    fn record(&self, message_id: String) {
        self.record_at(message_id, Instant::now());
    }

    fn is_valid_match_at(&self, relates_to: Option<&str>, now: Instant) -> bool {
        let Some(rel) = relates_to else {
            return false;
        };
        let mut guard = self.sent.lock().expect("active requests lock poisoned");
        guard.retain(|_, ts| now.saturating_duration_since(*ts) < self.timeout);
        guard.contains_key(rel)
    }

    fn is_valid_match(&self, relates_to: Option<&str>) -> bool {
        self.is_valid_match_at(relates_to, Instant::now())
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

fn build_probe_message(message_id: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="{soap_ns}" xmlns:wsa="{wsa_ns}" xmlns:wsdisco="{disco_ns}" xmlns:devprof="{devprof_ns}"><soap:Header><wsa:Action>{action}</wsa:Action><wsa:MessageID>{msg_id}</wsa:MessageID><wsa:To>{to}</wsa:To></soap:Header><soap:Body><wsdisco:Probe><wsdisco:Types>devprof:Device</wsdisco:Types></wsdisco:Probe></soap:Body></soap:Envelope>"#,
        soap_ns = soap::NS,
        wsa_ns = wsa::NS,
        disco_ns = wsd_disco::NS,
        devprof_ns = devprof::NS,
        action = wsd_disco::ACTION_PROBE,
        msg_id = xml_escape(message_id),
        to = wsd_disco::TO_DISCOVERY,
    )
}

fn build_resolve_message(message_id: &str, device_id: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="{soap_ns}" xmlns:wsa="{wsa_ns}" xmlns:wsdisco="{disco_ns}"><soap:Header><wsa:Action>{action}</wsa:Action><wsa:MessageID>{msg_id}</wsa:MessageID><wsa:To>{to}</wsa:To></soap:Header><soap:Body><wsdisco:Resolve><wsa:EndpointReference><wsa:Address>{device_id}</wsa:Address></wsa:EndpointReference></wsdisco:Resolve></soap:Body></soap:Envelope>"#,
        soap_ns = soap::NS,
        wsa_ns = wsa::NS,
        disco_ns = wsd_disco::NS,
        action = wsd_disco::ACTION_RESOLVE,
        msg_id = xml_escape(message_id),
        to = wsd_disco::TO_DISCOVERY,
        device_id = xml_escape(device_id),
    )
}

fn parse_discovery_message(
    raw: &[u8],
    prefer_ipv6: bool,
) -> Result<Option<ParsedDiscoveryMessage>> {
    let xml = decode_xml_bytes(raw)?;
    let doc = roxmltree::Document::parse(&xml).context("Invalid discovery XML")?;

    let Some(message_id) = header_message_id(&doc) else {
        return Ok(None);
    };
    let Some(action) = header_action(&doc) else {
        return Ok(None);
    };
    let relates_to = header_relates_to(&doc);

    let app_sequence = header_element(&doc)
        .and_then(|h| find_child(h, wsd_disco::NS, "AppSequence"))
        .and_then(|app| {
            let instance_id = app.attribute("InstanceId")?.parse::<u32>().ok()?;
            let message_number = app.attribute("MessageNumber")?.parse::<u32>().ok()?;
            let sequence_id = app
                .attribute("SequenceId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Some(AppSequence {
                instance_id,
                sequence_id,
                message_number,
            })
        });

    let Some(app_sequence) = app_sequence else {
        return Ok(Some(ParsedDiscoveryMessage {
            message_id,
            action,
            relates_to,
            events: Vec::new(),
        }));
    };

    let body = body_element(&doc)?;
    let mut events = Vec::new();

    match action.as_str() {
        wsd_disco::ACTION_HELLO => {
            if let Some(hello) = find_child(body, wsd_disco::NS, "Hello") {
                extract_scanner_match(hello, &app_sequence, true, prefer_ipv6, &mut events);
            }
        }
        wsd_disco::ACTION_BYE => {
            if let Some(bye) = find_child(body, wsd_disco::NS, "Bye")
                && let Some(device_id) = extract_epr_address(bye)
            {
                events.push(DiscoveryEvent::RemoveDevice {
                    device_id,
                    app_sequence,
                });
            }
        }
        wsd_disco::ACTION_PROBE_MATCHES => {
            if let Some(matches) = find_child(body, wsd_disco::NS, "ProbeMatches") {
                for m in matches
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "ProbeMatch" && n.tag_name().namespace() == Some(wsd_disco::NS))
                {
                    extract_scanner_match(m, &app_sequence, true, prefer_ipv6, &mut events);
                }
            }
        }
        wsd_disco::ACTION_RESOLVE_MATCHES => {
            if let Some(matches) = find_child(body, wsd_disco::NS, "ResolveMatches")
                && let Some(m) = find_child(matches, wsd_disco::NS, "ResolveMatch")
            {
                extract_scanner_match(m, &app_sequence, false, prefer_ipv6, &mut events);
            }
        }
        _ => {}
    }

    Ok(Some(ParsedDiscoveryMessage {
        message_id,
        action,
        relates_to,
        events,
    }))
}

fn extract_epr_address(parent: roxmltree::Node<'_, '_>) -> Option<String> {
    find_child(parent, wsa::NS, "EndpointReference")
        .and_then(|epr| child_text(epr, wsa::NS, "Address"))
}

fn extract_scanner_match(
    node: roxmltree::Node<'_, '_>,
    app_sequence: &AppSequence,
    require_types: bool,
    prefer_ipv6: bool,
    out: &mut Vec<DiscoveryEvent>,
) {
    if let Some(types_node) = find_child(node, wsd_disco::NS, "Types") {
        let Some(types_text) = types_node.text() else {
            return;
        };

        let has_scan_device = types_text.split_whitespace().any(|token| {
            let (prefix, local) = match token.split_once(':') {
                Some((p, l)) => (Some(p), l),
                None => (None, token),
            };
            local == scan::DEVICE_TYPE && types_node.lookup_namespace_uri(prefix) == Some(scan::NS)
        });

        if !has_scan_device {
            return;
        }
    } else if require_types {
        return;
    }

    let Some(device_id) = extract_epr_address(node) else {
        return;
    };

    let mut mex_addresses: Vec<String> = child_text(node, wsd_disco::NS, "XAddrs")
        .map(|raw| {
            raw.split_whitespace()
                .filter(|u| {
                    Url::parse(u)
                        .map(|parsed| matches!(parsed.scheme(), "http" | "https"))
                        .unwrap_or(false)
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if mex_addresses.is_empty() {
        if require_types {
            out.push(DiscoveryEvent::ResolveDevice { device_id });
        }
        return;
    }

    mex_addresses.sort_by_key(|u| xaddr_priority(u, prefer_ipv6));

    let metadata_version = child_text(node, wsd_disco::NS, "MetadataVersion")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);

    out.push(DiscoveryEvent::AddDevice {
        device_id,
        mex_addresses,
        device_type: scan::DEVICE_TYPE.to_string(),
        app_sequence: app_sequence.clone(),
        metadata_version,
    });
}

fn xaddr_priority(addr: &str, prefer_ipv6: bool) -> (u8, u8) {
    let Ok(url) = Url::parse(addr) else {
        return (9, 9);
    };
    let scheme_rank = match url.scheme() {
        "http" => 0,
        "https" => 1,
        _ => 2,
    };
    let family_rank = match url.host() {
        Some(Host::Ipv4(_)) => {
            if prefer_ipv6 {
                1
            } else {
                0
            }
        }
        Some(Host::Ipv6(v6)) => {
            if v6.is_unicast_link_local() {
                3
            } else if prefer_ipv6 {
                0
            } else {
                2
            }
        }
        Some(Host::Domain(_)) => 1,
        None => 4,
    };
    (family_rank, scheme_rank)
}

/// Manages the WS-Discovery multicast UDP socket and guarantees multicast leave + close on drop.
pub struct WsdUdpSocket {
    socket: UdpSocket,
    multicast_addr: SocketAddr,
    multicast_interface: u32,
    joined: bool,
}

impl WsdUdpSocket {
    pub fn bind(ipv6: bool, multicast_interface: u32) -> Result<Self> {
        let (domain, bind_addr, multicast_addr) = if ipv6 {
            (
                Domain::IPV6,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), wsd_disco::MULTICAST_PORT),
                SocketAddr::new(IpAddr::V6(wsd_disco::MULTICAST_IPV6), wsd_disco::MULTICAST_PORT),
            )
        } else {
            (
                Domain::IPV4,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), wsd_disco::MULTICAST_PORT),
                SocketAddr::new(IpAddr::V4(wsd_disco::MULTICAST_IPV4), wsd_disco::MULTICAST_PORT),
            )
        };

        let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .context("Failed to create WS-Discovery UDP socket")?;
        raw.set_reuse_address(true)
            .context("Failed to set SO_REUSEADDR on UDP socket")?;
        if ipv6 {
            raw.set_only_v6(true)
                .context("Failed to set IPV6_V6ONLY on UDP socket")?;
            raw.set_multicast_hops_v6(1)
                .context("Failed to set IPv6 multicast hop limit")?;
            if multicast_interface != 0 {
                raw.set_multicast_if_v6(multicast_interface)
                    .context("Failed to set IPv6 multicast interface")?;
            }
        } else {
            raw.set_multicast_ttl_v4(1)
                .context("Failed to set IPv4 multicast TTL")?;
        }
        raw.set_nonblocking(true)
            .context("Failed to set UDP socket nonblocking")?;
        raw.bind(&bind_addr.into())
            .with_context(|| format!("Failed to bind WS-Discovery UDP socket on {bind_addr}"))?;

        let std_sock: std::net::UdpSocket = raw.into();
        let socket = UdpSocket::from_std(std_sock)?;

        match multicast_addr.ip() {
            IpAddr::V4(v4) => socket
                .join_multicast_v4(v4, Ipv4Addr::UNSPECIFIED)
                .with_context(|| format!("Failed to join IPv4 multicast group {v4}"))?,
            IpAddr::V6(v6) => socket
                .join_multicast_v6(&v6, multicast_interface)
                .with_context(|| {
                    format!(
                        "Failed to join IPv6 multicast group {v6} on interface {multicast_interface}"
                    )
                })?,
        }

        info!(
            ip = %multicast_addr.ip(),
            port = multicast_addr.port(),
            "Started announcing and listening on WS-Discovery multicast"
        );

        Ok(Self {
            socket,
            multicast_addr,
            multicast_interface,
            joined: true,
        })
    }

    /// Binds an ephemeral UDP socket for sending multicast `Probe`/`Resolve` requests and
    /// receiving unicast `ProbeMatches`/`ResolveMatches` without competing for port 3702.
    pub fn bind_ephemeral(ipv6: bool, multicast_interface: u32) -> Result<Self> {
        let (domain, bind_addr, multicast_addr) = if ipv6 {
            (
                Domain::IPV6,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                SocketAddr::new(IpAddr::V6(wsd_disco::MULTICAST_IPV6), wsd_disco::MULTICAST_PORT),
            )
        } else {
            (
                Domain::IPV4,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::new(IpAddr::V4(wsd_disco::MULTICAST_IPV4), wsd_disco::MULTICAST_PORT),
            )
        };

        let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .context("Failed to create WS-Discovery probe UDP socket")?;
        if ipv6 {
            raw.set_only_v6(true)
                .context("Failed to set IPV6_V6ONLY on probe UDP socket")?;
            raw.set_multicast_hops_v6(1)
                .context("Failed to set IPv6 multicast hop limit on probe socket")?;
            if multicast_interface != 0 {
                raw.set_multicast_if_v6(multicast_interface)
                    .context("Failed to set IPv6 multicast interface on probe socket")?;
            }
        } else {
            raw.set_multicast_ttl_v4(1)
                .context("Failed to set IPv4 multicast TTL on probe socket")?;
        }
        raw.set_nonblocking(true)
            .context("Failed to set probe UDP socket nonblocking")?;
        raw.bind(&bind_addr.into())
            .with_context(|| format!("Failed to bind WS-Discovery probe socket on {bind_addr}"))?;

        let std_sock: std::net::UdpSocket = raw.into();
        let socket = UdpSocket::from_std(std_sock)?;

        Ok(Self {
            socket,
            multicast_addr,
            multicast_interface,
            joined: false,
        })
    }

    pub fn from_socket(socket: UdpSocket, multicast_addr: SocketAddr) -> Self {
        Self {
            socket,
            multicast_addr,
            multicast_interface: 0,
            joined: false,
        }
    }

    pub async fn send(&self, data: &[u8]) -> Result<usize> {
        self.socket
            .send_to(data, self.multicast_addr)
            .await
            .context("Failed to send WS-Discovery UDP packet")
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.socket
            .recv_from(buf)
            .await
            .context("Failed to receive WS-Discovery UDP packet")
    }
}

impl Drop for WsdUdpSocket {
    fn drop(&mut self) {
        if self.joined {
            let res = match self.multicast_addr.ip() {
                IpAddr::V4(v4) => self.socket.leave_multicast_v4(v4, Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(v6) => self.socket.leave_multicast_v6(&v6, self.multicast_interface),
            };
            if let Err(err) = res {
                debug!(error = %err, "Failed to leave multicast group during socket drop");
            }
        }
    }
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
        if config.probe_delay > 0 {
            tokio::select! {
                _ = pub_cancel.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(config.probe_delay)) => {}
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
                _ = tokio::time::sleep(Duration::from_secs(config.probe_interval)) => {}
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
            trace!(message_id, attempt = attempt + 1, "Retransmitted WS-Discovery {kind} message");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_detector_evicts_fifo_and_supports_remove_clear() {
        let mut det = DuplicateDetector::new(2);

        assert!(det.add_if_not_duplicate("msg-1".to_string()));
        assert!(!det.add_if_not_duplicate("msg-1".to_string()));
        assert!(det.add_if_not_duplicate("msg-2".to_string()));
        assert!(det.add_if_not_duplicate("msg-3".to_string())); // evicts msg-1

        assert!(!det.add_if_not_duplicate("msg-2".to_string()));
        assert!(!det.add_if_not_duplicate("msg-3".to_string()));
        assert!(det.add_if_not_duplicate("msg-1".to_string())); // re-added

        assert!(det.remove(&"msg-1".to_string()));
        assert!(!det.remove(&"msg-1".to_string()));
        assert!(det.add_if_not_duplicate("msg-1".to_string()));

        det.clear();
        assert!(det.add_if_not_duplicate("msg-1".to_string()));
        assert!(det.add_if_not_duplicate("msg-3".to_string()));
    }

    #[test]
    fn parse_hello_extracts_scan_device_and_ignores_printer_only() {
        let hello_scanner = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:dp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:11111111-1111-1111-1111-111111111111</wsa:MessageID>
                <wsd:AppSequence InstanceId="42" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-1</wsa:Address></wsa:EndpointReference>
                  <wsd:Types>dp:Device wscn:ScanDeviceType</wsd:Types>
                  <wsd:XAddrs>http://192.168.1.50:80/wsd/mex http://192.168.1.50:80/alt</wsd:XAddrs>
                  <wsd:MetadataVersion>7</wsd:MetadataVersion>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
        "#;

        let parsed = parse_discovery_message(hello_scanner.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.message_id, "urn:uuid:11111111-1111-1111-1111-111111111111");
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::AddDevice {
                device_id: "urn:uuid:scanner-1".to_string(),
                mex_addresses: vec![
                    "http://192.168.1.50:80/wsd/mex".to_string(),
                    "http://192.168.1.50:80/alt".to_string(),
                ],
                device_type: "ScanDeviceType".to_string(),
                app_sequence: AppSequence {
                    instance_id: 42,
                    sequence_id: None,
                    message_number: 1,
                },
                metadata_version: 7,
            }]
        );

        // Default-namespace QName + missing XAddrs emits ResolveDevice
        let hello_no_xaddrs = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:no-xaddrs</wsa:MessageID>
                <wsd:AppSequence InstanceId="77" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-resolve</wsa:Address></wsa:EndpointReference>
                  <wsd:Types xmlns="http://schemas.microsoft.com/windows/2006/08/wdp/scan">ScanDeviceType</wsd:Types>
                  <wsd:MetadataVersion>1</wsd:MetadataVersion>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(hello_no_xaddrs.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::ResolveDevice {
                device_id: "urn:uuid:scanner-resolve".to_string(),
            }]
        );

        let hello_printer = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:22222222-2222-2222-2222-222222222222</wsa:MessageID>
                <wsd:AppSequence InstanceId="10" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:printer-only</wsa:Address></wsa:EndpointReference>
                  <wsd:Types>nprt:PrintDeviceType</wsd:Types>
                  <wsd:XAddrs>http://192.168.1.60:80/wsd/mex</wsd:XAddrs>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(hello_printer.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert!(parsed.events.is_empty());
    }

    #[test]
    fn parse_bye_probe_matches_and_resolve_matches() {
        let bye = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Bye</wsa:Action>
                <wsa:MessageID>urn:uuid:bye-1</wsa:MessageID>
                <wsd:AppSequence InstanceId="99" MessageNumber="2" />
              </env:Header>
              <env:Body>
                <wsd:Bye>
                  <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-1</wsa:Address></wsa:EndpointReference>
                </wsd:Bye>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(bye.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::RemoveDevice {
                device_id: "urn:uuid:scanner-1".to_string(),
                app_sequence: AppSequence {
                    instance_id: 99,
                    sequence_id: None,
                    message_number: 2,
                },
            }]
        );

        let probe_matches = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                          xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
                <wsa:MessageID>urn:uuid:pm-1</wsa:MessageID>
                <wsa:RelatesTo>urn:uuid:probe-req-1</wsa:RelatesTo>
                <wsd:AppSequence InstanceId="5" SequenceId="urn:seq:1" MessageNumber="3" />
              </env:Header>
              <env:Body>
                <wsd:ProbeMatches>
                  <wsd:ProbeMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:printer-1</wsa:Address></wsa:EndpointReference>
                    <wsd:Types>nprt:PrintDeviceType</wsd:Types>
                    <wsd:XAddrs>http://192.168.1.10/mex</wsd:XAddrs>
                  </wsd:ProbeMatch>
                  <wsd:ProbeMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-2</wsa:Address></wsa:EndpointReference>
                    <wsd:Types>wscn:ScanDeviceType</wsd:Types>
                    <wsd:XAddrs>http://[fe80::1]/mex http://192.168.1.20/mex</wsd:XAddrs>
                    <wsd:MetadataVersion>3</wsd:MetadataVersion>
                  </wsd:ProbeMatch>
                </wsd:ProbeMatches>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(probe_matches.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.relates_to.as_deref(), Some("urn:uuid:probe-req-1"));
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::AddDevice {
                device_id: "urn:uuid:scanner-2".to_string(),
                mex_addresses: vec![
                    "http://192.168.1.20/mex".to_string(),
                    "http://[fe80::1]/mex".to_string(),
                ],
                device_type: "ScanDeviceType".to_string(),
                app_sequence: AppSequence {
                    instance_id: 5,
                    sequence_id: Some("urn:seq:1".to_string()),
                    message_number: 3,
                },
                metadata_version: 3,
            }]
        );

        // ResolveMatch without optional d:Types still extracts the resolved XAddrs
        let resolve_matches = r#"
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ResolveMatches</wsa:Action>
                <wsa:MessageID>urn:uuid:rm-1</wsa:MessageID>
                <wsd:AppSequence InstanceId="12" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:ResolveMatches>
                  <wsd:ResolveMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-3</wsa:Address></wsa:EndpointReference>
                    <wsd:XAddrs>http://192.168.1.30/mex</wsd:XAddrs>
                    <wsd:MetadataVersion>9</wsd:MetadataVersion>
                  </wsd:ResolveMatch>
                </wsd:ResolveMatches>
              </env:Body>
            </env:Envelope>
        "#;
        let parsed = parse_discovery_message(resolve_matches.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            parsed.events,
            vec![DiscoveryEvent::AddDevice {
                device_id: "urn:uuid:scanner-3".to_string(),
                mex_addresses: vec!["http://192.168.1.30/mex".to_string()],
                device_type: "ScanDeviceType".to_string(),
                app_sequence: AppSequence {
                    instance_id: 12,
                    sequence_id: None,
                    message_number: 1,
                },
                metadata_version: 9,
            }]
        );
    }

    #[test]
    fn build_probe_and_resolve_messages_contain_expected_fields() {
        let xml = build_probe_message("urn:uuid:probe-1");
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let header = header_element(&doc).unwrap();
        assert_eq!(header_action(&doc).as_deref(), Some(wsd_disco::ACTION_PROBE));
        assert_eq!(header_message_id(&doc).as_deref(), Some("urn:uuid:probe-1"));
        assert_eq!(
            child_text(header, wsa::NS, "To").as_deref(),
            Some(wsd_disco::TO_DISCOVERY)
        );
        assert!(find_child(header, wsd_disco::NS, "AppSequence").is_none());
        assert!(xml.contains("devprof:Device"));

        let res_xml = build_resolve_message("urn:uuid:res-1", "urn:uuid:scanner-9");
        let res_doc = roxmltree::Document::parse(&res_xml).unwrap();
        let res_header = header_element(&res_doc).unwrap();
        assert_eq!(
            header_action(&res_doc).as_deref(),
            Some(wsd_disco::ACTION_RESOLVE)
        );
        assert_eq!(
            child_text(res_header, wsa::NS, "To").as_deref(),
            Some(wsd_disco::TO_DISCOVERY)
        );
        let resolve = find_child(body_element(&res_doc).unwrap(), wsd_disco::NS, "Resolve").unwrap();
        assert_eq!(
            extract_epr_address(resolve).as_deref(),
            Some("urn:uuid:scanner-9")
        );
    }

    #[test]
    fn active_request_tracker_validates_relates_to_and_expiry() {
        let tracker = ActiveRequestTracker::new(Duration::from_secs(10));
        let t0 = Instant::now();
        tracker.record_at("urn:uuid:probe-1".to_string(), t0);

        assert!(tracker.is_valid_match_at(Some("urn:uuid:probe-1"), t0 + Duration::from_secs(5)));
        assert!(!tracker.is_valid_match_at(Some("urn:uuid:unknown"), t0 + Duration::from_secs(5)));
        assert!(!tracker.is_valid_match_at(None, t0 + Duration::from_secs(5)));
        assert!(!tracker.is_valid_match_at(Some("urn:uuid:probe-1"), t0 + Duration::from_secs(10)));
    }
}
