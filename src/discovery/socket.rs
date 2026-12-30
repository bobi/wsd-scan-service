use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tracing::{debug, info};

use crate::wsd::discovery as wsd_disco;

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
        configure_multicast_options(&raw, ipv6, multicast_interface)?;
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
        configure_multicast_options(&raw, ipv6, multicast_interface)?;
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

fn configure_multicast_options(raw: &Socket, ipv6: bool, multicast_interface: u32) -> Result<()> {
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
    Ok(())
}
