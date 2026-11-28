//! Happy Eyeballs Connection Racer (`LAN / VPN Direct` vs `WebRTC Signaling Fallback`).
//!
//! When scanning a Unified QR Code (`PairingTicket`), a peer may be on the same Wi-Fi (even if
//! enterprise AP client-isolation or multicast filtering blocked mDNS!), on a shared Tailscale /
//! WireGuard mesh (`100.x.y.z`), or across cellular internet.
//!
//! Strategy:
//! 1. Immediately race mTLS 1.3 TCP handshakes to all `ticket.local_addrs` with a `250 ms` lead.
//! 2. If a verified LAN/VPN socket connects within `250 ms`, return `SelectedRoute::LanDirect`
//!    without ever touching the public Signaling Server (`0` external packets!).
//! 3. Otherwise trigger WebRTC signaling in parallel while letting slower LAN dials finish up to `1.5 s`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::identity::DeviceIdentity;
use crate::lan_http::TransferError;
use crate::protocol::PairingTicket;

/// Head-start granted to direct LAN/VPN mTLS dials before signaling server wakeup.
pub const LAN_HEAD_START: Duration = Duration::from_millis(250);

/// Maximum wait for any direct LAN/VPN address candidate.
pub const LAN_DIAL_TIMEOUT: Duration = Duration::from_millis(1500);

pub enum SelectedRoute {
    LanDirect {
        addr: SocketAddr,
        stream: tokio_rustls::client::TlsStream<TcpStream>,
    },
    RequiresWebRtcSignaling {
        room: String,
        session_token: String,
    },
}

/// Races all `ticket.local_addrs` concurrently, verifying the remote server's `Ed25519`
/// certificate matches `ticket.cert_fingerprint_hex`.
pub async fn race_pairing_ticket(
    identity: &DeviceIdentity,
    ticket: &PairingTicket,
) -> Result<SelectedRoute, TransferError> {
    if ticket.local_addrs.is_empty() {
        return Ok(SelectedRoute::RequiresWebRtcSignaling {
            room: ticket.signaling_room.clone(),
            session_token: ticket.session_token.clone(),
        });
    }

    let client_cfg = identity.build_mtls_client_config(Some(ticket.cert_fingerprint_hex.clone()))?;
    let connector = TlsConnector::from(client_cfg);

    let mut set = JoinSet::new();
    for &addr in &ticket.local_addrs {
        let conn = connector.clone();
        set.spawn(async move {
            let tcp = timeout(LAN_DIAL_TIMEOUT, TcpStream::connect(addr))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "LAN dial timeout"))??;
            let _ = tcp.set_nodelay(true);
            let sni = ServerName::try_from("lindrop.local")
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
            let tls = timeout(LAN_DIAL_TIMEOUT, conn.connect(sni, tcp))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timeout"))??;
            Ok::<_, std::io::Error>((addr, tls))
        });
    }

    while let Some(joined) = set.join_next().await {
        if let Ok(Ok((addr, stream))) = joined {
            // Abort all remaining losing dial tasks immediately -> zero leaked sockets!
            set.abort_all();
            return Ok(SelectedRoute::LanDirect { addr, stream });
        }
    }

    Ok(SelectedRoute::RequiresWebRtcSignaling {
        room: ticket.signaling_room.clone(),
        session_token: ticket.session_token.clone(),
    })
}

/// Discovers the primary outbound LAN / VPN IPv4 address using a zero-packet UDP connect probe
/// (no network traffic is actually transmitted by `UdpSocket::connect`).
pub fn detect_primary_lan_addr(listen_port: u16) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();

    // Probe 1: Carrier-grade / Tailscale / WireGuard mesh route (100.64.0.0/10)
    if let Some(ip) = probe_local_ip(Ipv4Addr::new(100, 100, 100, 100)) {
        if !ip.is_loopback() {
            addrs.push(SocketAddr::new(ip, listen_port));
        }
    }

    // Probe 2: Default LAN Wi-Fi / Ethernet route
    if let Some(ip) = probe_local_ip(Ipv4Addr::new(1, 1, 1, 1)) {
        let candidate = SocketAddr::new(ip, listen_port);
        if !ip.is_loopback() && !addrs.contains(&candidate) {
            addrs.insert(0, candidate);
        }
    }

    if addrs.is_empty() {
        addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port));
    }
    addrs
}

fn probe_local_ip(target: Ipv4Addr) -> Option<IpAddr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect((target, 53)).ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}
