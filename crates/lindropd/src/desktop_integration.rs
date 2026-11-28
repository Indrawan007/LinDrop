//! Zero-GTK Linux Desktop Integration for `lindropd`:
//! - Desktop notifications (`org.freedesktop.Notifications` via `notify-send` / `gdbus`)
//! - Native Wayland (`wl-copy`) & X11 (`xclip`) clipboard delivery
//! - Conflict-free mDNS service registration & browsing via system `avahi-daemon`

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

use lindrop_core::ipc::DiscoveredPeerSummary;
use lindrop_core::protocol::Platform;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::RwLock;
use tracing::{debug, info};

/// Sends a lightweight freedesktop notification without linking GTK or X11 into `lindropd`.
pub fn send_desktop_notification(summary: &str, body: &str) {
    let _ = Command::new("notify-send")
        .args([
            "--app-name=LinDrop",
            "--icon=folder-publicshare",
            summary,
            body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Copies incoming text from Android directly into the user's Wayland (`wl-copy`) or X11 (`xclip`) clipboard.
pub fn copy_to_linux_clipboard(text: &str) {
    // 1. Prefer Wayland native `wl-copy` when WAYLAND_DISPLAY is active
    if std::env::var_os("WAYLAND_DISPLAY").is_some() && pipe_to_cmd("wl-copy", &[], text) {
        return;
    }
    // 2. Fallback to X11 `xclip` or `xsel`
    if !pipe_to_cmd("xclip", &["-selection", "clipboard"], text) {
        let _ = pipe_to_cmd("xsel", &["--clipboard", "--input"], text);
    }
}

fn pipe_to_cmd(program: &str, args: &[&str], input: &str) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

/// Publishes `_lindrop._tcp` via system `avahi-daemon` so `lindropd` never collides on UDP 5353.
pub fn spawn_avahi_publisher(device_name: String, port: u16, fp_hex: String) {
    tokio::spawn(async move {
        let fp_short = &fp_hex[..fp_hex.len().min(16)];
        let status = TokioCommand::new("avahi-publish-service")
            .args([
                &device_name,
                "_lindrop._tcp",
                &port.to_string(),
                "v=1",
                "plat=linux",
                &format!("name={device_name}"),
                &format!("fp={fp_short}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status()
            .await;

        debug!(?status, "avahi-publish-service exited or not installed");
    });
}

/// Passively listens to `avahi-browse -prk _lindrop._tcp` events when available on the Linux host.
pub fn spawn_avahi_browser(peers: Arc<RwLock<HashMap<String, DiscoveredPeerSummary>>>) {
    tokio::spawn(async move {
        let Ok(mut child) = TokioCommand::new("avahi-browse")
            .args(["-p", "-r", "-k", "_lindrop._tcp"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        else {
            debug!("avahi-browse not installed; relying on QR Happy Eyeballs & direct LAN");
            return;
        };

        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            // Parseable avahi-browse format: =;wlan0;IPv4;Pixel-8;_lindrop._tcp;local;host.local;192.168.1.50;53317;"plat=android"
            let fields: Vec<&str> = line.split(';').collect();
            if fields.first() == Some(&"=") && fields.len() >= 9 {
                let name = fields[3].to_string();
                let addr = fields[7];
                let port = fields[8];
                let endpoint = format!("{addr}:{port}");
                let summary = DiscoveredPeerSummary {
                    peer_id: name.clone(),
                    display_name: name.clone(),
                    platform: if line.contains("plat=linux") {
                        Platform::Linux
                    } else {
                        Platform::Android
                    },
                    trusted: false,
                    via_lan: true,
                    endpoint: Some(endpoint.clone()),
                };
                info!(peer = %name, %endpoint, "Discovered LAN peer via Avahi");
                peers.write().await.insert(name, summary);
            } else if fields.first() == Some(&"-") && fields.len() >= 4 {
                peers.write().await.remove(fields[3]);
            }
        }
    });
}
