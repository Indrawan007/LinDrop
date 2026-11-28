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
use lindrop_core::progress::TransferState;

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
        }) if follow_send => {
            println!(
                "Streaming {file_count} item(s) ({:.2} MiB) [session: {session_id}]",
                (total_bytes as f64) / (1024.0 * 1024.0)
            );
            follow_session_progress(&session_id)
        }
        Ok(resp) => render_response(resp),
        Err(err) => {
            eprintln!(
                "error: failed to connect to lindropd ({}): {err}\n\
                 hint: start the background daemon with `systemctl --user start lindropd`",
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
        "pair" => Ok(IpcRequest::StartPairing),
        "send" => {
            if args.len() < 4 || args[1] != "--to" {
                return Err("usage: lindrop send --to <peer_or_ip:port> <path1> [path2...]".into());
            }
            let peer_id = args[2].clone();
            let paths: Vec<PathBuf> = args[3..].iter().map(PathBuf::from).collect();
            Ok(IpcRequest::SendFiles { peer_id, paths })
        }
        "clip" => {
            if args.len() < 3 || args[1] != "--to" {
                return Err(
                    "usage: lindrop clip --to <peer_or_ip:port> [text] (reads stdin if omitted)"
                        .into(),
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
                    println!("\nTransfer complete (BLAKE3 verified).");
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
        } => {
            println!("LinDrop Daemon v{daemon_version}");
            println!("  Device Name   : {device_name}");
            println!("  Ed25519 SHA256: {cert_fingerprint_hex}");
            println!("  LAN Port      : {listen_port} (mTLS 1.3)");
            println!("  Downloads     : {}", download_dir.display());
            println!("  Trusted Peers : {trusted_count}");
            println!("  Active Jobs   : {active_transfers}");
            ExitCode::SUCCESS
        }
        IpcResponse::Peers { peers } => {
            if peers.is_empty() {
                println!("No peers currently discovered on LAN.");
            } else {
                for p in peers {
                    println!(
                        "{:<22} {:<10} {}",
                        p.display_name,
                        format!("{:?}", p.platform),
                        p.endpoint.unwrap_or_default()
                    );
                }
            }
            ExitCode::SUCCESS
        }
        IpcResponse::TrustedPeers { peers } => {
            if peers.is_empty() {
                println!("Trust store is empty.");
            } else {
                for p in peers {
                    println!(
                        "{:<22} auto_accept={:<5} fp={}",
                        p.display_name, p.auto_accept_files, p.cert_fingerprint_hex
                    );
                }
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
        } => {
            println!("Queued transfer {session_id}: {file_count} file(s), {total_bytes} bytes");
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
        "lindrop — Fast Linux-Android Direct File & Clipboard Transfer\n\n\
         USAGE:\n\
         \x20 lindrop status                              Show daemon, Ed25519 identity & resource info\n\
         \x20 lindrop devices                             List discovered LAN peers\n\
         \x20 lindrop pair                                Generate 6-digit PIN & Unified QR URI\n\
         \x20 lindrop send --to <peer|ip:port> <paths...> Stream files/folders with live progress\n\
         \x20 lindrop clip --to <peer|ip:port> [text]     Send text or piped stdin to Android\n\
         \x20 lindrop pause|resume|cancel <session_id>    Control an active transfer\n\
         \x20 lindrop trust list|add|remove ...           Manage Ed25519 trusted devices\n\
         \x20 lindrop watch                               Stream live 10 Hz NDJSON events"
    );
}
