//! `lindrop-gtk` — On-Demand GTK4 + Libadwaita Window for LinDrop.
//!
//! Resource & UX design:
//! - Launches in `< 80 ms` and automatically triggers `SyncOffline` on startup (`manual_open_only`),
//!   pulling & `BLAKE3`-verifying any E2EE files sent while this PC was powered OFF!
//! - Displays a crisp native QR Code (`PermanentPairQr` v2) so Android pairs forever in 1 scan.
//! - Supports Wayland & X11 Drag-and-Drop whether the paired Android device is ON (LAN P2P)
//!   or completely powered OFF (E2EE Cloudflare R2 Mailbox / Disk Outbox).
//! - Exits process completely (`0 MB` UI/GPU RAM) as soon as the window closes.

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
use lindrop_core::outbox::SmartDeliveryMode;
use lindrop_core::progress::{ProgressSnapshot, TransferState};
use lindrop_core::qr::render_qr_png;

const APP_ID: &str = "io.github.indrawan007.LinDrop";

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(build_ui);
    app.run()
}

fn build_ui(app: &adw::Application) {
    let header = adw::HeaderBar::new();
    let sync_btn = gtk::Button::builder()
        .label("Sinkronkan")
        .tooltip_text("Tarik file offline dari Kotak Surat E2EE & kirim antrean Outbox")
        .build();
    header.pack_end(&sync_btn);

    let active_session_id: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));

    let peer_entry = gtk::Entry::builder()
        .placeholder_text("Nama HP Terhubung (tetap terkirim walau HP mati) atau IP:53317")
        .margin_start(16)
        .margin_end(16)
        .build();

    if let Some(first_peer) = query_first_peer_name_or_id() {
        peer_entry.set_text(&first_peer);
    }

    let mailbox_entry = gtk::Entry::builder()
        .placeholder_text("URL Cloud Mailbox Gratis (opsional, mis: https://lindrop.workers.dev)")
        .hexpand(true)
        .build();
    if let Some(existing_mbx) = query_default_mailbox_url() {
        mailbox_entry.set_text(&existing_mbx);
    }
    let save_mbx_btn = gtk::Button::with_label("Simpan Cloud");
    let mbx_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(6)
        .margin_start(16)
        .margin_end(16)
        .build();
    mbx_row.append(&mailbox_entry);
    mbx_row.append(&save_mbx_btn);

    let status_subtitle = query_daemon_subtitle();
    let status_page = adw::StatusPage::builder()
        .icon_name("folder-publicshare-symbolic")
        .title("Seret & Lepas Berkas ke Sini")
        .description(&status_subtitle)
        .vexpand(true)
        .build();

    let qr_picture = gtk::Picture::builder()
        .visible(false)
        .can_shrink(false)
        .halign(gtk::Align::Center)
        .margin_top(6)
        .margin_bottom(6)
        .build();
    qr_picture.set_size_request(220, 220);

    let qr_btn = gtk::Button::builder()
        .label("Tampilkan Kode QR (Hubungkan Selamanya)")
        .css_classes(["suggested-action", "pill"])
        .halign(gtk::Align::Center)
        .build();

    let center_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .halign(gtk::Align::Center)
        .build();
    center_box.append(&qr_picture);
    center_box.append(&qr_btn);
    status_page.set_child(Some(&center_box));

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
    let pause_btn = gtk::Button::with_label("Jeda");
    let resume_btn = gtk::Button::with_label("Lanjutkan");
    let cancel_btn = gtk::Button::builder()
        .label("Batal")
        .css_classes(["destructive-action"])
        .build();
    action_row.append(&pause_btn);
    action_row.append(&resume_btn);
    action_row.append(&cancel_btn);

    let feedback_label = gtk::Label::builder()
        .label("Memeriksa kotak surat terenkripsi & antrean offline...")
        .css_classes(["dim-label"])
        .selectable(true)
        .margin_top(6)
        .margin_bottom(16)
        .margin_start(12)
        .margin_end(12)
        .wrap(true)
        .build();

    // Save Cloudflare R2 Mailbox URL handler
    let fb_for_mbx = feedback_label.clone();
    let mbx_entry_clone = mailbox_entry.clone();
    save_mbx_btn.connect_clicked(move |_| {
        let txt = mbx_entry_clone.text().trim().to_string();
        let url_opt = if txt.is_empty() { None } else { Some(txt) };
        match send_daemon_request(&IpcRequest::SetMailboxUrl { url: url_opt }) {
            Ok(IpcResponse::Ack) => {
                fb_for_mbx.set_label(
                    "URL Cloud Mailbox E2EE tersimpan! Scan ulang QR sekali jika ingin menyertakannya otomatis ke HP.",
                );
            }
            Ok(IpcResponse::Error { message }) => fb_for_mbx.set_label(&message),
            Err(e) => fb_for_mbx.set_label(&format!("Daemon belum aktif: {e}")),
            _ => {}
        }
    });

    // Generate & display crisp Permanent QR Code (`v=2`)
    let fb_for_qr = feedback_label.clone();
    let pic_for_qr = qr_picture.clone();
    qr_btn.connect_clicked(move |_| {
        match send_daemon_request(&IpcRequest::GeneratePermanentQr) {
            Ok(IpcResponse::PermanentQrReady { uri, .. }) => {
                if let Ok(png_bytes) = render_qr_png(&uri, 5, 3) {
                    let gbytes = glib::Bytes::from(&png_bytes);
                    if let Ok(tex) = gdk::Texture::from_bytes(&gbytes) {
                        pic_for_qr.set_paintable(Some(&tex));
                        pic_for_qr.set_visible(true);
                    }
                }
                fb_for_qr.set_label(
                    "Scan QR ini sekali saja dari kamera aplikasi LinDrop di HP — kedua perangkat terhubung selamanya!",
                );
            }
            Ok(IpcResponse::Error { message }) => {
                fb_for_qr.set_label(&format!("Error daemon: {message}"));
            }
            Err(err) => {
                fb_for_qr.set_label(&format!("lindropd belum berjalan ({err})"));
            }
            _ => {}
        }
    });

    // Manual & Startup Sync (`manual_open_only` zero-idle-drain mode!)
    let (sync_tx, sync_rx) = mpsc::channel::<String>();
    trigger_background_sync(sync_tx.clone());

    let sync_tx_btn = sync_tx.clone();
    let fb_sync_click = feedback_label.clone();
    sync_btn.connect_clicked(move |_| {
        fb_sync_click.set_label("Menyinkronkan kotak surat terenkripsi & antrean Outbox...");
        trigger_background_sync(sync_tx_btn.clone());
    });

    wire_control_btn(&pause_btn, &active_session_id, TransferControlAction::Pause);
    wire_control_btn(&resume_btn, &active_session_id, TransferControlAction::Resume);
    wire_control_btn(&cancel_btn, &active_session_id, TransferControlAction::Cancel);

    // Native Wayland / X11 Drag-and-Drop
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
                        delivery_mode,
                    }) => {
                        *sess_for_drop.borrow_mut() = Some(session_id);
                        pb_for_drop.set_fraction(0.0);
                        pb_for_drop.set_visible(true);
                        row_for_drop.set_visible(true);
                        let mode_desc = match delivery_mode {
                            Some(SmartDeliveryMode::DirectLanP2p) => "Langsung P2P Wi-Fi/LAN",
                            Some(SmartDeliveryMode::EncryptedCloudMailbox) => {
                                "HP sedang mati -> Titip E2EE Cloud (masuk otomatis saat dibuka)"
                            }
                            Some(SmartDeliveryMode::LocalDiskOutbox) => {
                                "HP sedang mati -> Masuk Antrean Kirim Otomatis"
                            }
                            None => "Mengirim...",
                        };
                        fb_for_drop.set_label(&format!(
                            "{file_count} berkas ({:.2} MiB) • {mode_desc}",
                            (total_bytes as f64) / (1024.0 * 1024.0)
                        ));
                    }
                    Ok(IpcResponse::Error { message }) => {
                        fb_for_drop.set_label(&format!("Error: {message}"));
                    }
                    Err(err) => {
                        fb_for_drop.set_label(&format!("lindropd tidak terjangkau: {err}"));
                    }
                    _ => {}
                }
                return true;
            }
        }
        false
    });

    // Poll 10 Hz live progress + sync completion notifications
    let rx = spawn_event_subscriber();
    let pb_poll = progress_bar.clone();
    let row_poll = action_row.clone();
    let fb_poll = feedback_label.clone();
    let peer_poll = peer_entry.clone();
    let status_poll = status_page.clone();
    glib::timeout_add_local(Duration::from_millis(100), move || {
        while let Ok(sync_msg) = sync_rx.try_recv() {
            fb_poll.set_label(&sync_msg);
            status_poll.set_description(Some(&query_daemon_subtitle()));
            if peer_poll.text().trim().is_empty() {
                if let Some(p) = query_first_peer_name_or_id() {
                    peer_poll.set_text(&p);
                }
            }
        }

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
                fb_poll.set_label(&format!("Status transfer: {:?} ({})", snap.state, snap.session_id));
            }
        }
        glib::ControlFlow::Continue
    });

    let content_box = gtk::Box::new(gtk::Orientation::Vertical, 8);
    content_box.append(&header);
    content_box.append(&peer_entry);
    content_box.append(&mbx_row);
    content_box.append(&status_page);
    content_box.append(&progress_bar);
    content_box.append(&action_row);
    content_box.append(&feedback_label);
    content_box.add_controller(drop_target);

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("LinDrop")
        .default_width(500)
        .default_height(560)
        .content(&content_box)
        .hide_on_close(false)
        .build();

    window.present();
}

fn trigger_background_sync(tx: mpsc::Sender<String>) {
    thread::spawn(move || {
        let msg = match send_daemon_request(&IpcRequest::SyncOffline) {
            Ok(IpcResponse::SyncResult {
                downloaded_files,
                received_clipboards,
                newly_paired,
                flushed_outbox_jobs,
                pending_outbox_jobs,
            }) => {
                if downloaded_files.is_empty()
                    && received_clipboards == 0
                    && newly_paired.is_empty()
                    && flushed_outbox_jobs == 0
                {
                    if pending_outbox_jobs > 0 {
                        format!(
                            "Siap • {pending_outbox_jobs} berkas di antrean menunggu perangkat tujuan aktif."
                        )
                    } else {
                        "Siap kirim kapan saja (P2P Wi-Fi langsung atau Titip Terenkripsi E2EE saat perangkat mati).".into()
                    }
                } else {
                    format!(
                        "Sinkron otomatis selesai: {} file offline masuk, {} clipboard, {} pasangan baru, {} antrean terkirim!",
                        downloaded_files.len(),
                        received_clipboards,
                        newly_paired.len(),
                        flushed_outbox_jobs
                    )
                }
            }
            _ => "Siap menerima & mengirim berkas.".into(),
        };
        let _ = tx.send(msg);
    });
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

fn query_first_peer_name_or_id() -> Option<String> {
    match send_daemon_request(&IpcRequest::ListPeers).ok()? {
        IpcResponse::Peers { peers } => peers.into_iter().next().map(|p| p.display_name),
        _ => None,
    }
}

fn query_default_mailbox_url() -> Option<String> {
    match send_daemon_request(&IpcRequest::Status).ok()? {
        IpcResponse::Status {
            default_mailbox_url,
            ..
        } => default_mailbox_url,
        _ => None,
    }
}

fn query_daemon_subtitle() -> String {
    match send_daemon_request(&IpcRequest::Status) {
        Ok(IpcResponse::Status {
            device_name,
            listen_port,
            trusted_count,
            outbox_pending,
            ..
        }) => format!(
            "\"{device_name}\" • Port {listen_port} • {trusted_count} Perangkat Terhubung Selamanya • {outbox_pending} Antrean"
        ),
        _ => "Daemon latar belakang (lindropd) belum aktif".into(),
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
