pub mod protocol;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Local;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

pub use protocol::{
    ButtonResponse, DiscoverResponse, MFNP_CMD_BUTTON, MFNP_CMD_DISCOVER, MFNP_EVENT_TYPE_SCAN,
    MFNP_HEADER_LEN, MFNP_MAGIC, MFNP_STATUS_BUSY, MFNP_STATUS_BUTTON, MFNP_STATUS_OK,
    MFNP_SUBCMD_ACK, MFNP_SUBCMD_POLL, MFNP_SUBCMD_REGISTER, MFNP_SUBCMD_UNREGISTER,
    MFNP_TYPE_REQ, MFNP_TYPE_RESP, decode_button_response, decode_discover_response,
    encode_button_ack, encode_button_poll, encode_button_register, encode_button_reset,
    encode_discover, encode_header,
};

pub const DEFAULT_MFNP_PORT: u16 = 8610;
pub const DEFAULT_MFNP_POLL_INTERVAL_MS: u64 = 4_000;
pub const DEFAULT_MFNP_TIMEOUT_MS: u64 = 3_000;
pub const MFNP_MAX_NAME_LEN: usize = 63;

const MAX_CONSECUTIVE_TIMEOUTS: u32 = 3;
const CONTROL_CMD_MAX_ATTEMPTS: usize = 3;
const POST_ACK_SETTLE_DELAY: Duration = Duration::from_millis(250);
const ACTIVE_SCAN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(6);

/// Virtual client entry registered on a Canon scanner's LCD push-scan menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfnpClientRegistration {
    /// Display label sent in `sub=0x0001` extra[195] (shown on Canon LCD, max 63 bytes).
    pub name: String,
    /// Protocol hostname sent in `host[64]` (matched by Canon against `sane-pixma` `cmd=0x10`).
    pub host_name: String,
}

/// Runtime options for [`MfnpClient`] / [`run_mfnp`].
#[derive(Debug, Clone)]
pub struct MfnpOptions {
    /// Canon scanner IP or hostname. If `None`, auto-discovers via UDP broadcast on `port`.
    pub host: Option<String>,
    pub port: u16,
    pub poll_interval: Duration,
    pub timeout: Duration,
    pub clients: Vec<MfnpClientRegistration>,
}

/// Button press event acknowledged from a Canon MFNP scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfnpButtonEvent {
    pub scanner_addr: SocketAddr,
    pub client_name: String,
    pub host_name: String,
    pub button_code: u8,
    pub event_type: u32,
}

/// Handler notified when a push-scan button is pressed on a registered Canon MFNP client.
pub trait ButtonEventHandler: Send + Sync {
    /// Returns whether this handler has an action mapped to `(client_name, button_code)`.
    /// Returning `false` skips the post-ACK settle delay and resumes polling immediately.
    fn handles_button(&self, _client_name: &str, _button_code: u8) -> bool {
        true
    }

    /// Invoked after the button press has been acknowledged and settled.
    /// Return `Some(done_rx)` so the MFNP loop sends `sub=0x0002` active-scan keepalives
    /// until `done_rx` completes.
    fn on_button_pressed(&self, event: MfnpButtonEvent) -> Option<oneshot::Receiver<()>>;
}

/// Returns a human-readable label for well-known Canon MFNP push-scan button codes.
pub fn button_label(code: u8) -> &'static str {
    match code {
        1 => "Color Scan",
        2 => "B&W Scan",
        3 => "Custom 1",
        4 => "Custom 2",
        _ => "Button",
    }
}

/// High-level Canon MFNP push-scan client wrapper around [`run_mfnp`].
#[derive(Debug, Clone)]
pub struct MfnpClient {
    options: MfnpOptions,
}

impl MfnpClient {
    pub fn new(options: MfnpOptions) -> Self {
        Self { options }
    }

    pub async fn run(
        &self,
        handler: Arc<dyn ButtonEventHandler>,
        cancel: CancellationToken,
    ) -> Result<()> {
        run_mfnp(self.options.clone(), handler, cancel).await
    }
}

pub async fn run_mfnp(
    options: MfnpOptions,
    handler: Arc<dyn ButtonEventHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    if options.clients.is_empty() {
        bail!("At least one MFNP client registration is required");
    }

    let poll_interval = options.poll_interval;
    let timeout = options.timeout;

    info!(
        host = options.host.as_deref().unwrap_or("<broadcast>"),
        port = options.port,
        clients = options.clients.len(),
        poll_interval_ms = poll_interval.as_millis() as u64,
        "Starting Canon MFNP push-scan service"
    );

    let Some(scanner_addr) =
        resolve_or_discover_scanner(&options, timeout, poll_interval, &cancel).await?
    else {
        return Ok(());
    };

    let mut handles = Vec::with_capacity(options.clients.len());
    for (idx, client) in options.clients.into_iter().enumerate() {
        let handler = Arc::clone(&handler);
        let token = cancel.clone();
        let initial_delay = Duration::from_millis((idx as u64) * 150);
        handles.push(tokio::spawn(async move {
            if !initial_delay.is_zero() && sleep_or_cancel(initial_delay, &token).await {
                return;
            }
            match MfnpClientSession::bind(
                scanner_addr,
                client,
                poll_interval,
                timeout,
                handler,
                token,
            )
            .await
            {
                Ok(mut session) => {
                    if let Err(err) = session.run().await {
                        warn!(error = %err, "Canon MFNP client loop exited with error");
                    }
                }
                Err(err) => warn!(error = %err, "Failed to initialize Canon MFNP client"),
            }
        }));
    }

    for handle in handles {
        let _ = handle.await;
    }

    info!("Canon MFNP push-scan service stopped");
    Ok(())
}

struct MfnpClientSession {
    socket: UdpSocket,
    scanner_addr: SocketAddr,
    client: MfnpClientRegistration,
    poll_interval: Duration,
    timeout: Duration,
    handler: Arc<dyn ButtonEventHandler>,
    cancel: CancellationToken,
    seq: u32,
    cookie: Option<u32>,
    consecutive_timeouts: u32,
}

enum PollStep {
    WaitInterval,
    ContinueImmediately,
    Stop,
}

impl MfnpClientSession {
    async fn bind(
        scanner_addr: SocketAddr,
        client: MfnpClientRegistration,
        poll_interval: Duration,
        timeout: Duration,
        handler: Arc<dyn ButtonEventHandler>,
        cancel: CancellationToken,
    ) -> Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .context("Failed to bind UDP socket for Canon MFNP client")?;
        Ok(Self {
            socket,
            scanner_addr,
            client,
            poll_interval,
            timeout,
            handler,
            cancel,
            seq: 0,
            cookie: None,
            consecutive_timeouts: 0,
        })
    }

    fn next_seq(&mut self) -> u32 {
        let current = self.seq;
        self.seq = self.seq.wrapping_add(1);
        current
    }

    async fn run(&mut self) -> Result<()> {
        while !self.cancel.is_cancelled() {
            let step = match self.cookie {
                None => self.register_once().await?,
                Some(active_cookie) => self.poll_once(active_cookie).await?,
            };

            match step {
                PollStep::Stop => break,
                PollStep::ContinueImmediately => continue,
                PollStep::WaitInterval => {
                    if sleep_or_cancel(self.poll_interval, &self.cancel).await {
                        break;
                    }
                }
            }
        }

        self.unregister().await;
        Ok(())
    }

    /// Ping the scanner (`cmd=0x01`), reset any stale registration (`sub=0x0000`),
    /// and register this client (`sub=0x0001`) to obtain an active session `cookie`.
    async fn register_once(&mut self) -> Result<PollStep> {
        let disc_seq = self.next_seq();
        let disc_pkt = encode_discover(disc_seq);
        let disc_reply = send_and_recv_matching(
            &self.socket,
            self.scanner_addr,
            &disc_pkt,
            MFNP_CMD_DISCOVER,
            disc_seq,
            self.timeout,
            Some(&self.cancel),
        )
        .await?;

        let Some((disc_bytes, _)) = disc_reply else {
            trace!(
                client = %self.client.name,
                scanner = %self.scanner_addr,
                "No MFNP discover reply; retrying"
            );
            return Ok(PollStep::WaitInterval);
        };

        match decode_discover_response(&disc_bytes) {
            Ok(disc) => {
                debug!(
                    client = %self.client.name,
                    scanner = %self.scanner_addr,
                    mac = %disc.mac_string(),
                    "Canon MFNP scanner reachable"
                );
            }
            Err(err) => {
                warn!(client = %self.client.name, error = %err, "Invalid MFNP discover reply");
                return Ok(PollStep::WaitInterval);
            }
        }

        let host_name = self.client.host_name.clone();
        let display_name = self.client.name.clone();

        let _ = self
            .send_button_with_retries(|s| encode_button_reset(s, 0, &host_name))
            .await?;
        if self.cancel.is_cancelled() {
            return Ok(PollStep::Stop);
        }

        let reg_reply = self
            .send_button_with_retries(|s| encode_button_register(s, &host_name, &display_name))
            .await?;

        if let Some((reg_bytes, _)) = reg_reply {
            match decode_button_response(&reg_bytes) {
                Ok(resp) if resp.status == MFNP_STATUS_OK && resp.cookie != 0 => {
                    self.cookie = Some(resp.cookie);
                    self.consecutive_timeouts = 0;
                    info!(
                        client = %self.client.name,
                        host_name = %self.client.host_name,
                        scanner = %self.scanner_addr,
                        cookie = format_args!("0x{:08x}", resp.cookie),
                        "Registered Canon MFNP push-scan client"
                    );
                }
                Ok(resp) => {
                    warn!(
                        client = %self.client.name,
                        status = format_args!("0x{:08x}", resp.status),
                        cookie = format_args!("0x{:08x}", resp.cookie),
                        "Canon MFNP registration rejected"
                    );
                }
                Err(err) => {
                    warn!(client = %self.client.name, error = %err, "Invalid MFNP registration response");
                }
            }
        } else {
            warn!(
                client = %self.client.name,
                scanner = %self.scanner_addr,
                "Timed out waiting for MFNP registration reply"
            );
        }

        Ok(PollStep::WaitInterval)
    }

    async fn poll_once(&mut self, active_cookie: u32) -> Result<PollStep> {
        let poll_seq = self.next_seq();
        let timestamp = Local::now().format("%Y%m%d%H%M%S").to_string();
        let poll_pkt = encode_button_poll(poll_seq, active_cookie, &self.client.host_name, &timestamp);

        let poll_reply = send_and_recv_matching(
            &self.socket,
            self.scanner_addr,
            &poll_pkt,
            MFNP_CMD_BUTTON,
            poll_seq,
            self.timeout,
            Some(&self.cancel),
        )
        .await?;

        let Some((poll_bytes, _)) = poll_reply else {
            if self.cancel.is_cancelled() {
                return Ok(PollStep::Stop);
            }
            self.consecutive_timeouts += 1;
            debug!(
                client = %self.client.name,
                timeouts = self.consecutive_timeouts,
                "MFNP poll timed out"
            );
            if self.consecutive_timeouts >= MAX_CONSECUTIVE_TIMEOUTS {
                warn!(
                    client = %self.client.name,
                    scanner = %self.scanner_addr,
                    "Canon MFNP scanner stopped responding; resetting registration"
                );
                self.cookie = None;
                self.consecutive_timeouts = 0;
            }
            return Ok(PollStep::WaitInterval);
        };

        self.consecutive_timeouts = 0;

        match decode_button_response(&poll_bytes) {
            Ok(resp) if resp.status == MFNP_STATUS_OK => {
                trace!(client = %self.client.name, seq = poll_seq, "MFNP poll idle");
                Ok(PollStep::WaitInterval)
            }
            Ok(resp) if resp.status == MFNP_STATUS_BUSY => {
                debug!(
                    client = %self.client.name,
                    status = format_args!("0x{:08x}", resp.status),
                    "Canon MFNP scanner is busy"
                );
                Ok(PollStep::WaitInterval)
            }
            Ok(resp) if resp.status == MFNP_STATUS_BUTTON => {
                self.handle_button_event(active_cookie, resp).await
            }
            Ok(resp) => {
                info!(
                    client = %self.client.name,
                    status = format_args!("0x{:08x}", resp.status),
                    "Canon MFNP registration expired or reset; re-registering"
                );
                self.cookie = None;
                Ok(PollStep::ContinueImmediately)
            }
            Err(err) => {
                warn!(client = %self.client.name, error = %err, "Failed to decode MFNP poll response");
                Ok(PollStep::WaitInterval)
            }
        }
    }

    async fn handle_button_event(
        &mut self,
        active_cookie: u32,
        resp: ButtonResponse,
    ) -> Result<PollStep> {
        let host_name = self.client.host_name.clone();
        let ack_reply = self
            .send_button_with_retries(|s| encode_button_ack(s, active_cookie, &host_name))
            .await;

        match ack_reply {
            Ok(Some(_)) => {
                debug!(client = %self.client.name, "Acknowledged Canon MFNP button event");
            }
            Ok(None) => {
                warn!(
                    client = %self.client.name,
                    attempts = CONTROL_CMD_MAX_ATTEMPTS,
                    "Failed to acknowledge Canon MFNP button event after retries; skipping scan launch"
                );
                return Ok(PollStep::WaitInterval);
            }
            Err(err) => {
                warn!(client = %self.client.name, error = %err, "Failed to send Canon MFNP button ACK");
                return Ok(PollStep::WaitInterval);
            }
        }

        let Some(btn) = resp.button_code else {
            warn!(
                client = %self.client.name,
                status = format_args!("0x{:08x}", resp.status),
                "MFNP button status received without a valid button code"
            );
            return Ok(PollStep::WaitInterval);
        };

        if resp.event_type != MFNP_EVENT_TYPE_SCAN {
            debug!(
                client = %self.client.name,
                event_type = format_args!("0x{:08x}", resp.event_type),
                button = btn,
                "Unexpected MFNP button event_type"
            );
        }

        if !self.handler.handles_button(&self.client.name, btn) {
            warn!(
                client = %self.client.name,
                button = btn,
                label = button_label(btn),
                "Canon MFNP button pressed, but no action is bound to this button"
            );
            return Ok(PollStep::WaitInterval);
        }

        if sleep_or_cancel(POST_ACK_SETTLE_DELAY, &self.cancel).await {
            return Ok(PollStep::Stop);
        }

        let event = MfnpButtonEvent {
            scanner_addr: self.scanner_addr,
            client_name: self.client.name.clone(),
            host_name: self.client.host_name.clone(),
            button_code: btn,
            event_type: resp.event_type,
        };

        let Some(job_done) = self.handler.on_button_pressed(event) else {
            return Ok(PollStep::WaitInterval);
        };

        if self
            .wait_for_scan_with_keepalive(active_cookie, job_done)
            .await
        {
            Ok(PollStep::Stop)
        } else {
            Ok(PollStep::ContinueImmediately)
        }
    }

    /// Sends `sub=0x0002` keepalive packets every 6s while scanning streams
    /// (matching Canon MF Toolbox) so MF220's ~30s push-scan watchdog does not TCP-RST
    /// long scans, without ever resetting/re-registering mid-scan.
    /// Returns `true` if cancelled during the scan.
    async fn wait_for_scan_with_keepalive(
        &mut self,
        active_cookie: u32,
        mut job_done: oneshot::Receiver<()>,
    ) -> bool {
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return true,
                _ = &mut job_done => {
                    debug!(
                        client = %self.client.name,
                        "Button handler job finished; resuming normal Canon MFNP polling"
                    );
                    return false;
                }
                _ = tokio::time::sleep(ACTIVE_SCAN_KEEPALIVE_INTERVAL) => {
                    self.send_keepalive_once(active_cookie).await;
                }
            }
        }
    }

    async fn send_keepalive_once(&mut self, active_cookie: u32) {
        let ka_seq = self.next_seq();
        let ka_ts = Local::now().format("%Y%m%d%H%M%S").to_string();
        let ka_pkt = encode_button_poll(ka_seq, active_cookie, &self.client.host_name, &ka_ts);

        match send_and_recv_matching(
            &self.socket,
            self.scanner_addr,
            &ka_pkt,
            MFNP_CMD_BUTTON,
            ka_seq,
            self.timeout,
            Some(&self.cancel),
        )
        .await
        {
            Ok(Some((ka_bytes, _))) => {
                if let Ok(ka_resp) = decode_button_response(&ka_bytes) {
                    debug!(
                        client = %self.client.name,
                        status = format_args!("0x{:08x}", ka_resp.status),
                        "Canon MFNP active-scan keepalive reply"
                    );
                }
            }
            Ok(None) => {
                debug!(
                    client = %self.client.name,
                    "Canon MFNP active-scan keepalive timed out"
                );
            }
            Err(err) => {
                debug!(
                    client = %self.client.name,
                    error = %err,
                    "Canon MFNP active-scan keepalive failed"
                );
            }
        }
    }

    async fn unregister(&mut self) {
        let Some(active_cookie) = self.cookie.take() else {
            return;
        };
        let unreg_seq = self.next_seq();
        let unreg_pkt = encode_button_reset(unreg_seq, active_cookie, &self.client.host_name);
        let unreg_timeout = self.timeout.min(Duration::from_secs(1));
        let _ = send_and_recv_matching(
            &self.socket,
            self.scanner_addr,
            &unreg_pkt,
            MFNP_CMD_BUTTON,
            unreg_seq,
            unreg_timeout,
            None,
        )
        .await;
        info!(client = %self.client.name, "Unregistered Canon MFNP push-scan client");
    }

    async fn send_button_with_retries<F>(
        &mut self,
        build_pkt: F,
    ) -> Result<Option<(Vec<u8>, SocketAddr)>>
    where
        F: Fn(u32) -> Vec<u8>,
    {
        for attempt in 0..CONTROL_CMD_MAX_ATTEMPTS {
            let current_seq = self.next_seq();
            let pkt = build_pkt(current_seq);
            if let Some(reply) = send_and_recv_matching(
                &self.socket,
                self.scanner_addr,
                &pkt,
                MFNP_CMD_BUTTON,
                current_seq,
                self.timeout,
                Some(&self.cancel),
            )
            .await?
            {
                return Ok(Some(reply));
            }
            if self.cancel.is_cancelled() {
                return Ok(None);
            }
            if attempt + 1 < CONTROL_CMD_MAX_ATTEMPTS {
                debug!(attempt = attempt + 1, "Retrying MFNP button control packet");
            }
        }
        Ok(None)
    }
}

async fn resolve_or_discover_scanner(
    options: &MfnpOptions,
    timeout: Duration,
    retry_interval: Duration,
    cancel: &CancellationToken,
) -> Result<Option<SocketAddr>> {
    if let Some(host) = &options.host {
        let host = host.trim();
        loop {
            match tokio::net::lookup_host((host, options.port)).await {
                Ok(mut addrs) => {
                    let chosen = addrs.find(SocketAddr::is_ipv4).or_else(|| {
                        host.parse::<IpAddr>()
                            .ok()
                            .map(|ip| SocketAddr::new(ip, options.port))
                    });
                    if let Some(addr) = chosen {
                        return Ok(Some(addr));
                    }
                    warn!(host, port = options.port, "No IPv4 address resolved for mfnp.host");
                }
                Err(err) => {
                    warn!(host, port = options.port, error = %err, "Failed to resolve mfnp.host; retrying");
                }
            }

            if sleep_or_cancel(retry_interval, cancel).await {
                return Ok(None);
            }
        }
    }

    // Broadcast discovery on UDP 255.255.255.255:<port>
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("Failed to bind UDP socket for MFNP broadcast discovery")?;
    socket
        .set_broadcast(true)
        .context("Failed to enable SO_BROADCAST on MFNP discovery socket")?;
    let broadcast_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), options.port);
    let mut seq: u32 = 0;

    loop {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let pkt = encode_discover(seq);
        debug!(target = %broadcast_target, seq, "Sending Canon MFNP broadcast discovery");
        if let Some((resp_bytes, from)) = send_and_recv_matching(
            &socket,
            broadcast_target,
            &pkt,
            MFNP_CMD_DISCOVER,
            seq,
            timeout,
            Some(cancel),
        )
        .await?
        {
            match decode_discover_response(&resp_bytes) {
                Ok(disc) => {
                    let ip = if disc.ip.is_unspecified() {
                        from.ip()
                    } else {
                        IpAddr::V4(disc.ip)
                    };
                    let addr = SocketAddr::new(ip, options.port);
                    info!(
                        scanner = %addr,
                        mac = %disc.mac_string(),
                        "Discovered Canon MFNP scanner"
                    );
                    return Ok(Some(addr));
                }
                Err(err) => {
                    debug!(from = %from, error = %err, "Ignoring invalid MFNP discovery response");
                }
            }
        }
        seq = seq.wrapping_add(1);

        if sleep_or_cancel(retry_interval, cancel).await {
            return Ok(None);
        }
    }
}

async fn sleep_or_cancel(duration: Duration, cancel: &CancellationToken) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(duration) => false,
    }
}

async fn send_and_recv_matching(
    socket: &UdpSocket,
    target: SocketAddr,
    packet: &[u8],
    expected_cmd: u8,
    expected_seq: u32,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<Option<(Vec<u8>, SocketAddr)>> {
    socket
        .send_to(packet, target)
        .await
        .with_context(|| format!("Failed to send MFNP packet to {target}"))?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1024];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        let remaining = deadline - now;

        let recv_result = match cancel {
            Some(tok) => {
                tokio::select! {
                    _ = tok.cancelled() => return Ok(None),
                    res = tokio::time::timeout(remaining, socket.recv_from(&mut buf)) => res,
                }
            }
            None => tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await,
        };

        let Ok(io_res) = recv_result else {
            return Ok(None);
        };
        let (n, from) = io_res.context("Failed to receive MFNP UDP packet")?;
        let data = &buf[..n];
        if data.len() < MFNP_HEADER_LEN || data[0..4] != MFNP_MAGIC {
            continue;
        }
        if data[4] != MFNP_TYPE_RESP || data[5] != expected_cmd {
            continue;
        }
        if protocol::read_be_u32(data, 6) != expected_seq {
            continue;
        }
        return Ok(Some((data.to_vec(), from)));
    }
}
