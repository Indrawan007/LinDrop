//! `lindrop` — Zero-async-runtime CLI client (`< 2 ms` cold start).
//! Communicates synchronously with `lindropd` over `$XDG_RUNTIME_DIR/lindrop.sock`.

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;

use lindrop_core::ipc::{
    default_unix_socket_path, IpcRequest, IpcResponse, TransferControlAction,
};
use lindrop_core::outbox::SmartDeliveryMode;
use lindrop_core::progress::TransferState;
use lindrop_core::qr::render_qr_unicode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    if args[0] == "watch" {
        return watch_live_events();
    }

    let follow_send = args[0] == "send";
    let request = match parse_args(&args) {
        Ok(req) => req,
        Err(msg) => {
            eprintln!("error: {msg}\n");
            print_usage();
            return ExitCode::from(2);
        }
    };

    match send_ipc(&request) {
        Ok(IpcResponse::TransferQueued {
            session_id,
            file_count,
            total_bytes,
            delivery_mode,
        }) if follow_send => {
            let mode_label = match delivery_mode {
                Some(SmartDeliveryMode::DirectLanP2p) => "Langsung P2P Wi-Fi/LAN (Kecepatan Penuh)",
                Some(SmartDeliveryMode::EncryptedCloudMailbox) => {
                    "Kotak Surat E2EE Offline (Otomatis masuk saat penerima dibuka)"
                }
                Some(SmartDeliveryMode::LocalDiskOutbox) => {
                    "Antrean Kirim Otomatis (Akan terkirim saat perangkat terhubung)"
                }
                None => "Transfer Aktif",
            };
            println!(
                "Mengirim {file_count} item ({:.2} MiB) [{mode_label}] (sesi: {session_id})",
                (total_bytes as f64) / (1024.0 * 1024.0)
            );
            follow_session_progress(&session_id)
        }
        Ok(resp) => render_response(resp),
        Err(err) => {
            eprintln!(
                "error: gagal terhubung ke lindropd ({}): {err}\n\
                 tips: jalankan .AppImage atau `lindropd &` terlebih dahulu",
                default_unix_socket_path().display()
            );
            ExitCode::FAILURE
        }
    }
}

fn parse_args(args: &[String]) -> Result<IpcRequest, String> {
    match args[0].as_str() {
        "status" => Ok(IpcRequest::Status),
        "devices" | "peers" => Ok(IpcRequest::ListPeers),
        "pair" | "pair-qr" => Ok(IpcRequest::GeneratePermanentQr),
        "pair-pin" => Ok(IpcRequest::StartPairing),
        "pair-accept" => {
            if args.len() < 2 {
                return Err("usage: lindrop pair-accept <lindrop://pair?v=2&...>".into());
            }
            Ok(IpcRequest::AcceptPermanentQr {
                uri: args[1].clone(),
            })
        }
        "mailbox" => {
            if args.len() < 2 {
                return Err("usage: lindrop mailbox <https://worker-url | clear>".into());
            }
            let url = if args[1] == "clear" {
                None
            } else {
                Some(args[1].clone())
            };
            Ok(IpcRequest::SetMailboxUrl { url })
        }
        "sync" => Ok(IpcRequest::SyncOffline),
        "outbox" => Ok(IpcRequest::OutboxList),
        "send" => {
            if args.len() < 4 || args[1] != "--to" {
                return Err(
                    "usage: lindrop send --to <nama_perangkat|id|ip:port> <path1> [path2...]"
                        .into(),
                );
            }
            let peer_id = args[2].clone();
            let paths: Vec<PathBuf> = args[3..].iter().map(PathBuf::from).collect();
            Ok(IpcRequest::SendFiles { peer_id, paths })
        }
        "clip" => {
            if args.len() < 3 || args[1] != "--to" {
                return Err(
                    "usage: lindrop clip --to <nama_perangkat|id|ip:port> [text]".into(),
                );
            }
            let peer_id = args[2].clone();
            let text = if args.len() >= 4 {
                args[3..].join(" ")
            } else {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed reading stdin: {e}"))?;
                buf
            };
            Ok(IpcRequest::SendClipboard { peer_id, text })
        }
        "pause" | "resume" | "cancel" => {
            if args.len() < 2 {
                return Err(format!("usage: lindrop {} <session_id>", args[0]));
            }
            let action = match args[0].as_str() {
                "pause" => TransferControlAction::Pause,
                "resume" => TransferControlAction::Resume,
                _ => TransferControlAction::Cancel,
            };
            Ok(IpcRequest::TransferAction {
                session_id: args[1].clone(),
                action,
            })
        }
        "trust" => {
            if args.len() < 2 {
                return Err("usage: lindrop trust <list | add <fp> <name> | remove <fp>>".into());
            }
            match args[1].as_str() {
                "list" => Ok(IpcRequest::TrustList),
                "add" => {
                    if args.len() < 4 {
                        return Err("usage: lindrop trust add <sha256_fp_hex> <name>".into());
                    }
                    Ok(IpcRequest::TrustAdd {
                        fingerprint_hex: args[2].clone(),
                        display_name: args[3..].join(" "),
                        auto_accept_files: true,
                    })
                }
                "remove" => {
                    if args.len() < 3 {
                        return Err("usage: lindrop trust remove <sha256_fp_hex>".into());
                    }
                    Ok(IpcRequest::TrustRemove {
                        fingerprint_hex: args[2].clone(),
                    })
                }
                other => Err(format!("unknown trust command '{other}'")),
            }
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn send_ipc(req: &IpcRequest) -> std::io::Result<IpcResponse> {
    let mut stream = UnixStream::connect(default_unix_socket_path())?;
    let mut payload = serde_json::to_vec(req)?;
    payload.push(b'\n');
    stream.write_all(&payload)?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    serde_json::from_str(&line)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

fn follow_session_progress(target_session_id: &str) -> ExitCode {
    let Ok(mut stream) = UnixStream::connect(default_unix_socket_path()) else {
        return ExitCode::SUCCESS;
    };
    let mut sub = serde_json::to_vec(&IpcRequest::SubscribeEvents).unwrap_or_default();
    sub.push(b'\n');
    if stream.write_all(&sub).is_err() {
        return ExitCode::SUCCESS;
    }

    let reader = BufReader::new(stream);
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(IpcResponse::Event { progress }) = serde_json::from_str(&line) {
            if progress.session_id != target_session_id {
                continue;
            }
            let pct = if progress.total_bytes > 0 {
                (progress.transferred_bytes as f64 * 100.0) / (progress.total_bytes as f64)
            } else {
                100.0
            };
            let mbps = (progress.speed_bytes_per_sec as f64) / (1024.0 * 1024.0);
            print!("\r  [{pct:6.2}%] {mbps:6.2} MiB/s   ");
            let _ = std::io::stdout().flush();

            match progress.state {
                TransferState::Completed => {
                    println!("\nSelesai (terverifikasi BLAKE3 / tersimpan aman).");
                    return ExitCode::SUCCESS;
                }
                TransferState::Failed | TransferState::Cancelled => {
                    eprintln!("\nTransfer {:?}.", progress.state);
                    return ExitCode::FAILURE;
                }
                _ => {}
            }
        }
    }
    ExitCode::SUCCESS
}

fn watch_live_events() -> ExitCode {
    let Ok(mut stream) = UnixStream::connect(default_unix_socket_path()) else {
        eprintln!("error: lindropd is not running");
        return ExitCode::FAILURE;
    };
    let mut sub = serde_json::to_vec(&IpcRequest::SubscribeEvents).unwrap_or_default();
    sub.push(b'\n');
    let _ = stream.write_all(&sub);
    let reader = BufReader::new(stream);
    for line in reader.lines().map_while(Result::ok) {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

fn render_response(resp: IpcResponse) -> ExitCode {
    match resp {
        IpcResponse::Status {
            daemon_version,
            device_name,
            cert_fingerprint_hex,
            listen_port,
            download_dir,
            active_transfers,
            trusted_count,
            outbox_pending,
            default_mailbox_url,
        } => {
            println!("LinDrop Daemon v{daemon_version}");
            println!("  Nama Perangkat : {device_name}");
            println!("  Ed25519 SHA256 : {cert_fingerprint_hex}");
            println!("  Port LAN       : {listen_port} (mTLS 1.3)");
            println!("  Folder Unduhan : {}", download_dir.display());
            println!("  Terhubung Tetap: {trusted_count} perangkat");
            println!("  Antrean Outbox : {outbox_pending} tugas");
            println!(
                "  Cloud Mailbox  : {}",
                default_mailbox_url.unwrap_or_else(|| "(belum diatur — mode LAN + Outbox)".into())
            );
            println!("  Transfer Aktif : {active_transfers}");
            ExitCode::SUCCESS
        }
        IpcResponse::Peers { peers } => {
            if peers.is_empty() {
                println!("Belum ada perangkat ditemukan. Jalankan `lindrop pair-qr` untuk memasangkan selamanya!");
            } else {
                for p in peers {
                    let status = if p.via_lan {
                        "ONLINE (LAN)"
                    } else {
                        "TERPASANG (Bisa Kirim Saat Mati)"
                    };
                    println!(
                        "{:<22} {:<10} {:<32} {}",
                        p.display_name,
                        format!("{:?}", p.platform),
                        status,
                        p.endpoint.unwrap_or_default()
                    );
                }
            }
            ExitCode::SUCCESS
        }
        IpcResponse::TrustedPeers { peers } => {
            if peers.is_empty() {
                println!("Belum ada perangkat terhubung permanen.");
            } else {
                for p in peers {
                    println!(
                        "{:<22} E2EE={} mbx={} fp={}",
                        p.display_name,
                        p.shared_secret_hex.is_some(),
                        p.mailbox_url.as_deref().unwrap_or("-"),
                        &p.cert_fingerprint_hex[..16]
                    );
                }
            }
            ExitCode::SUCCESS
        }
        IpcResponse::OutboxJobs { jobs } => {
            if jobs.is_empty() {
                println!("Antrean Outbox kosong.");
            } else {
                for j in jobs {
                    println!(
                        "[{}] -> {} ({:.2} MiB, {} item)",
                        j.job_id,
                        j.target_peer_name,
                        (j.total_bytes as f64) / (1024.0 * 1024.0),
                        j.paths.len()
                    );
                }
            }
            ExitCode::SUCCESS
        }
        IpcResponse::PermanentQrReady { uri, .. } => {
            println!("Scan Kode QR ini sekali dari aplikasi LinDrop di Android (Terhubung Selamanya):\n");
            if let Ok(qr_art) = render_qr_unicode(&uri) {
                println!("{qr_art}");
            }
            println!("URI Pasangan: {uri}");
            ExitCode::SUCCESS
        }
        IpcResponse::PairAccepted {
            peer,
            completed_lan,
            queued_cloud_ack,
        } => {
            println!(
                "Berhasil terhubung permanen dengan '{}' (LAN={} | CloudAck={})!",
                peer.display_name, completed_lan, queued_cloud_ack
            );
            ExitCode::SUCCESS
        }
        IpcResponse::SyncResult {
            downloaded_files,
            received_clipboards,
            newly_paired,
            flushed_outbox_jobs,
            pending_outbox_jobs,
        } => {
            println!(
                "Sinkronisasi selesai: {} file masuk, {} clipboard, {} pasangan baru, {} antrean terkirim ({} menunggu).",
                downloaded_files.len(),
                received_clipboards,
                newly_paired.len(),
                flushed_outbox_jobs,
                pending_outbox_jobs
            );
            for f in downloaded_files {
                println!("  + {}", f.display());
            }
            ExitCode::SUCCESS
        }
        IpcResponse::PairingReady { ticket } => {
            println!("6-Digit Pairing PIN : {}", ticket.signaling_room);
            println!("Unified QR URI      : {}", ticket.to_uri());
            ExitCode::SUCCESS
        }
        IpcResponse::TransferQueued {
            session_id,
            file_count,
            total_bytes,
            ..
        } => {
            println!("Transfer dijadwalkan {session_id}: {file_count} file, {total_bytes} byte");
            ExitCode::SUCCESS
        }
        IpcResponse::Ack => {
            println!("OK");
            ExitCode::SUCCESS
        }
        IpcResponse::Event { progress } => {
            println!("{progress:?}");
            ExitCode::SUCCESS
        }
        IpcResponse::Error { message } => {
            eprintln!("daemon error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "lindrop — Transfer File & Clipboard Cepat Linux ↔ Android (P2P + Offline E2EE)\n\n\
         PENGGUNAAN:\n\
         \x20 lindrop pair-qr                             Tampilkan Kode QR Pasangan Permanen di terminal\n\
         \x20 lindrop pair-accept <lindrop://pair?v=2..>  Terima URI QR dari perangkat lain\n\
         \x20 lindrop sync                                Tarik file offline dari Cloud E2EE & kirim Outbox\n\
         \x20 lindrop send --to <nama|id|ip> <berkas...>  Kirim berkas/folder (otomatis P2P atau Offline E2EE)\n\
         \x20 lindrop clip --to <nama|id|ip> [teks]       Kirim teks clipboard (mendukung mode offline)\n\
         \x20 lindrop mailbox <https://worker-url|clear>  Atur URL Cloudflare R2 Encrypted Mailbox\n\
         \x20 lindrop devices                             Daftar perangkat LAN & perangkat terhubung tetap\n\
         \x20 lindrop outbox                              Lihat antrean berkas tertunda\n\
         \x20 lindrop status                              Info daemon, identitas Ed25519 & kuota\n\
         \x20 lindrop trust list|remove ...               Kelola perangkat terpercaya"
    );
}
