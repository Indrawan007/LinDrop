//! `lindrop-gtk` — On-Demand GTK4 + Libadwaita Window for LinDrop.
//!
//! Resource design:
//! - Launches in < 80 ms when invoked from Desktop launcher or System Tray.
//! - Supports native Wayland (`wl_data_device`) & X11 Drag-and-Drop via `gtk::DropTarget`.
//! - Polls daemon progress events at max 10 Hz (`100 ms`) for zero UI/CPU jank.
//! - Exits process completely (`0 MB` UI/GPU RAM) as soon as the window closes;
//!   `lindropd` remains active in the background (~5 MB RAM) to receive incoming files.

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use adw::prelude::*;
use gtk::{gdk, gio, glib};
use lindrop_core::ipc::{
    default_unix_socket_path, IpcRequest, IpcResponse, TransferControlAction,
};
use lindrop_core::progress::{ProgressSnapshot, TransferState};

const APP_ID: &str = "io.github.indrawan007.LinDrop";

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(build_ui);
    app.run()
}

fn build_ui(app: &adw::Application) {
    let header = adw::HeaderBar::new();
    let active_session_id: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));

    let peer_entry = gtk::Entry::builder()
        .placeholder_text("Target Android Peer or IP:53317 (e.g. 192.168.1.50:53317)")
        .margin_start(16)
        .margin_end(16)
        .build();

    if let Some(first_peer) = query_first_discovered_peer() {
        peer_entry.set_text(&first_peer);
    }

    let status_subtitle = query_daemon_subtitle();
    let status_page = adw::StatusPage::builder()
        .icon_name("folder-publicshare-symbolic")
        .title("Drop Files or Folders Here")
        .description(&status_subtitle)
        .vexpand(true)
        .build();

    let pair_btn = gtk::Button::builder()
        .label("Pair via QR / 6-Digit PIN")
        .css_classes(["suggested-action", "pill"])
        .halign(gtk::Align::Center)
        .build();

    status_page.set_child(Some(&pair_btn));

    let progress_bar = gtk::ProgressBar::builder()
        .show_text(true)
        .visible(false)
        .margin_start(16)
        .margin_end(16)
        .build();

    let action_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .halign(gtk::Align::Center)
        .visible(false)
        .build();
    let pause_btn = gtk::Button::with_label("Pause");
    let resume_btn = gtk::Button::with_label("Resume");
    let cancel_btn = gtk::Button::builder()
        .label("Cancel")
        .css_classes(["destructive-action"])
        .build();
    action_row.append(&pause_btn);
    action_row.append(&resume_btn);
    action_row.append(&cancel_btn);

    let feedback_label = gtk::Label::builder()
        .label("Wayland & X11 Zero-Temp Streaming Ready")
        .css_classes(["dim-label"])
        .selectable(true)
        .margin_top(6)
        .margin_bottom(16)
        .margin_start(12)
        .margin_end(12)
        .wrap(true)
        .build();

    // Pair button handler
    let fb_for_pair = feedback_label.clone();
    pair_btn.connect_clicked(move |_| match send_daemon_request(&IpcRequest::StartPairing) {
        Ok(IpcResponse::PairingReady { ticket }) => {
            fb_for_pair.set_label(&format!(
                "6-Digit PIN: {}  |  {}",
                ticket.signaling_room,
                ticket.to_uri()
            ));
        }
        Ok(IpcResponse::Error { message }) => {
            fb_for_pair.set_label(&format!("Daemon error: {message}"));
        }
        Err(err) => {
            fb_for_pair.set_label(&format!("lindropd offline ({err})"));
        }
        _ => {}
    });

    // Pause / Resume / Cancel handlers
    wire_control_btn(&pause_btn, &active_session_id, TransferControlAction::Pause);
    wire_control_btn(&resume_btn, &active_session_id, TransferControlAction::Resume);
    wire_control_btn(&cancel_btn, &active_session_id, TransferControlAction::Cancel);

    // Native Wayland / X11 File Manager Drag-and-Drop (Nautilus, Dolphin, Thunar, Nemo)
    let drop_target = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    let fb_for_drop = feedback_label.clone();
    let peer_for_drop = peer_entry.clone();
    let sess_for_drop = Rc::clone(&active_session_id);
    let pb_for_drop = progress_bar.clone();
    let row_for_drop = action_row.clone();

    drop_target.connect_drop(move |_target, value, _x, _y| {
        if let Ok(file_list) = value.get::<gdk::FileList>() {
            let paths: Vec<PathBuf> = file_list
                .files()
                .into_iter()
                .filter_map(|f: gio::File| f.path())
                .collect();

            if !paths.is_empty() {
                let target_peer = {
                    let txt = peer_for_drop.text();
                    if txt.trim().is_empty() {
                        "default-trusted".to_string()
                    } else {
                        txt.trim().to_string()
                    }
                };

                let req = IpcRequest::SendFiles {
                    peer_id: target_peer,
                    paths,
                };
                match send_daemon_request(&req) {
                    Ok(IpcResponse::TransferQueued {
                        session_id,
                        file_count,
                        total_bytes,
                    }) => {
                        *sess_for_drop.borrow_mut() = Some(session_id);
                        pb_for_drop.set_fraction(0.0);
                        pb_for_drop.set_visible(true);
                        row_for_drop.set_visible(true);
                        fb_for_drop.set_label(&format!(
                            "Streaming {file_count} item(s) ({:.2} MiB)...",
                            (total_bytes as f64) / (1024.0 * 1024.0)
                        ));
                    }
                    Ok(IpcResponse::Error { message }) => {
                        fb_for_drop.set_label(&format!("Error: {message}"));
                    }
                    Err(err) => {
                        fb_for_drop.set_label(&format!("lindropd unreachable: {err}"));
                    }
                    _ => {}
                }
                return true;
            }
        }
        false
    });

    // Subscribe to 10 Hz live progress events from `lindropd`
    let rx = spawn_event_subscriber();
    let pb_poll = progress_bar.clone();
    let row_poll = action_row.clone();
    let fb_poll = feedback_label.clone();
    glib::timeout_add_local(Duration::from_millis(100), move || {
        while let Ok(snap) = rx.try_recv() {
            let frac = if snap.total_bytes > 0 {
                (snap.transferred_bytes as f64 / snap.total_bytes as f64).clamp(0.0, 1.0)
            } else {
                1.0
            };
            let mbps = (snap.speed_bytes_per_sec as f64) / (1024.0 * 1024.0);
            pb_poll.set_visible(true);
            pb_poll.set_fraction(frac);
            pb_poll.set_text(Some(&format!("{:.1}% • {mbps:.1} MiB/s", frac * 100.0)));

            if matches!(
                snap.state,
                TransferState::Completed | TransferState::Cancelled | TransferState::Failed
            ) {
                row_poll.set_visible(false);
                fb_poll.set_label(&format!("Transfer {:?} ({})", snap.state, snap.session_id));
            }
        }
        glib::ControlFlow::Continue
    });

    let content_box = gtk::Box::new(gtk::Orientation::Vertical, 8);
    content_box.append(&header);
    content_box.append(&peer_entry);
    content_box.append(&status_page);
    content_box.append(&progress_bar);
    content_box.append(&action_row);
    content_box.append(&feedback_label);
    content_box.add_controller(drop_target);

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("LinDrop")
        .default_width(480)
        .default_height(480)
        .content(&content_box)
        // Do NOT hide-on-close: let the GTK process terminate so idle GUI RAM = 0 MB!
        .hide_on_close(false)
        .build();

    window.present();
}

fn wire_control_btn(
    btn: &gtk::Button,
    session_ref: &Rc<RefCell<Option<String>>>,
    action: TransferControlAction,
) {
    let sess = Rc::clone(session_ref);
    btn.connect_clicked(move |_| {
        if let Some(session_id) = sess.borrow().clone() {
            let _ = send_daemon_request(&IpcRequest::TransferAction { session_id, action });
        }
    });
}

fn spawn_event_subscriber() -> mpsc::Receiver<ProgressSnapshot> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let Ok(mut stream) = UnixStream::connect(default_unix_socket_path()) else {
            return;
        };
        let Ok(mut req) = serde_json::to_vec(&IpcRequest::SubscribeEvents) else {
            return;
        };
        req.push(b'\n');
        if stream.write_all(&req).is_err() {
            return;
        }
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(IpcResponse::Event { progress }) = serde_json::from_str(&line) {
                if tx.send(progress).is_err() {
                    break;
                }
            }
        }
    });
    rx
}

fn query_first_discovered_peer() -> Option<String> {
    match send_daemon_request(&IpcRequest::ListPeers).ok()? {
        IpcResponse::Peers { peers } => peers.into_iter().next().map(|p| p.peer_id),
        _ => None,
    }
}

fn query_daemon_subtitle() -> String {
    match send_daemon_request(&IpcRequest::Status) {
        Ok(IpcResponse::Status {
            device_name,
            listen_port,
            trusted_count,
            ..
        }) => format!(
            "Visible as \"{device_name}\" on port {listen_port} (mTLS 1.3 • {trusted_count} trusted)"
        ),
        _ => "Background daemon (lindropd) is not running — start via systemctl --user".into(),
    }
}

fn send_daemon_request(req: &IpcRequest) -> std::io::Result<IpcResponse> {
    let mut stream = UnixStream::connect(default_unix_socket_path())?;
    let mut bytes = serde_json::to_vec(req)?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    serde_json::from_str(&line)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}
