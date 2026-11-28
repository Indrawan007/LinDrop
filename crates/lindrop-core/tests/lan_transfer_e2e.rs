use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lindrop_core::identity::DeviceIdentity;
use lindrop_core::lan_http::{
    ClipboardPayload, LanTransferClient, LanTransferServer, SessionHooks, TransferControlHandle,
};
use lindrop_core::progress::ProgressSnapshot;
use lindrop_core::protocol::{Platform, TransferSessionOffer};
use tokio::net::TcpListener;

struct TestHooks {
    received_clips: Mutex<Vec<String>>,
}

impl SessionHooks for TestHooks {
    fn approve_session(&self, _peer_fingerprint_hex: &str, _offer: &TransferSessionOffer) -> bool {
        true
    }

    fn on_progress(&self, _snapshot: ProgressSnapshot) {}

    fn on_clipboard(&self, _peer_fingerprint_hex: &str, payload: ClipboardPayload) {
        self.received_clips.lock().unwrap().push(payload.text);
    }
}

#[tokio::test]
async fn mtls13_zero_temp_resume_and_blake3_e2e() {
    let base_tmp = std::env::temp_dir().join(format!(
        "lindrop-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base_tmp);
    let src_dir = base_tmp.join("src");
    let dst_dir = base_tmp.join("dst");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();

    // Prepare 1.5 MiB test file AND pre-seed 512 KiB `.lindrop.part` on receiver to test Resume!
    let payload: Vec<u8> = (0..(1536 * 1024)).map(|i| (i % 251) as u8).collect();
    let src_file = src_dir.join("linux-kernel-notes.bin");
    fs::write(&src_file, &payload).unwrap();

    let part_file = dst_dir.join("linux-kernel-notes.bin.lindrop.part");
    fs::write(&part_file, &payload[..(512 * 1024)]).unwrap();

    // Pick ephemeral localhost port
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let server_id = DeviceIdentity::generate("Ubuntu-Server").unwrap();
    let server_fp = server_id.fingerprint_hex().to_string();
    let hooks = Arc::new(TestHooks {
        received_clips: Mutex::new(Vec::new()),
    });

    let server = Arc::new(LanTransferServer::new(
        server_id,
        dst_dir.clone(),
        Arc::clone(&hooks) as Arc<dyn SessionHooks>,
    ));
    let srv_task = tokio::spawn(async move {
        let _ = server.serve(addr).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client_id = DeviceIdentity::generate("Pixel-8").unwrap();
    let client = LanTransferClient::new(client_id, "Pixel-8", Platform::Android);
    let control = TransferControlHandle::new();

    // 1. Test resumed file stream + full BLAKE3 commit
    client
        .send_paths(
            addr,
            Some(server_fp.clone()),
            "sess-resume-01".into(),
            &[PathBuf::from(&src_file)],
            &control,
            |_snap| {},
        )
        .await
        .unwrap();

    let final_dst = dst_dir.join("linux-kernel-notes.bin");
    assert!(final_dst.exists(), "final verified file must exist");
    assert!(!part_file.exists(), ".lindrop.part must be atomically renamed");
    assert_eq!(fs::read(&final_dst).unwrap(), payload);

    // 2. Test mTLS clipboard delivery
    client
        .send_clipboard(addr, Some(server_fp), "https://kernel.org".into())
        .await
        .unwrap();
    assert_eq!(
        hooks.received_clips.lock().unwrap().as_slice(),
        &["https://kernel.org"]
    );

    srv_task.abort();
    let _ = fs::remove_dir_all(&base_tmp);
}
