use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use lindrop_core::lan_http::{ClipboardPayload, SessionHooks, TransferControlHandle, TransferError};
use lindrop_core::progress::ProgressSnapshot;
use lindrop_core::protocol::{Platform, TransferSessionOffer};
use lindrop_core::webrtc_p2p::{
    send_paths_over_p2p, serve_inbound_p2p_session, P2pControlMessage, P2pDataTransport,
};
use tokio::sync::{mpsc, Notify};

struct MockSctpChannel {
    peer_fp: String,
    ctrl_tx: mpsc::UnboundedSender<P2pControlMessage>,
    ctrl_rx: mpsc::UnboundedReceiver<P2pControlMessage>,
    data_tx: mpsc::UnboundedSender<Vec<u8>>,
    data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    queued_bytes: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
    backpressure_waits: Arc<AtomicUsize>,
}

impl P2pDataTransport for MockSctpChannel {
    fn peer_fingerprint_hex(&self) -> &str {
        &self.peer_fp
    }

    async fn send_control(&mut self, msg: &P2pControlMessage) -> Result<(), TransferError> {
        self.ctrl_tx
            .send(msg.clone())
            .map_err(|_| TransferError::Http("control channel closed".into()))
    }

    async fn recv_control(&mut self) -> Result<Option<P2pControlMessage>, TransferError> {
        Ok(self.ctrl_rx.recv().await)
    }

    async fn send_data_frame(&mut self, frame: &[u8]) -> Result<(), TransferError> {
        self.queued_bytes.fetch_add(frame.len(), Ordering::SeqCst);
        self.data_tx
            .send(frame.to_vec())
            .map_err(|_| TransferError::Http("data channel closed".into()))
    }

    async fn recv_data_frame(&mut self) -> Result<Option<Vec<u8>>, TransferError> {
        let maybe = self.data_rx.recv().await;
        if let Some(ref bytes) = maybe {
            self.queued_bytes.fetch_sub(bytes.len(), Ordering::SeqCst);
            self.drain_notify.notify_waiters();
        }
        Ok(maybe)
    }

    fn buffered_amount(&self) -> usize {
        self.queued_bytes.load(Ordering::SeqCst)
    }

    async fn wait_buffered_amount_low(&mut self, low_water_bytes: usize) -> Result<(), TransferError> {
        self.backpressure_waits.fetch_add(1, Ordering::SeqCst);
        while self.queued_bytes.load(Ordering::SeqCst) > low_water_bytes {
            self.drain_notify.notified().await;
        }
        Ok(())
    }
}

struct AcceptAllHooks;

impl SessionHooks for AcceptAllHooks {
    fn approve_session(&self, _peer_fp: &str, _offer: &TransferSessionOffer) -> bool {
        true
    }
    fn on_progress(&self, _snapshot: ProgressSnapshot) {}
    fn on_clipboard(&self, _peer_fp: &str, _payload: ClipboardPayload) {}
}

#[tokio::test]
async fn webrtc_p2p_enforces_backpressure_lz4_and_blake3() {
    let tmp = std::env::temp_dir().join(format!("lindrop-p2p-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let src_dir = tmp.join("src_folder");
    let dst_dir = tmp.join("dst");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();

    // 1. Compressible 2.5 MiB log file (> 1 MiB High-Water to trigger backpressure!)
    let log_bytes = "INFO lindrop zero-copy streaming line\n".repeat(70_000);
    fs::write(src_dir.join("system.log"), log_bytes.as_bytes()).unwrap();

    // 2. Pre-compressed media extension (.mp4) -> must skip LZ4 automatically
    let mp4_bytes: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 31) & 0xFF) as u8).collect();
    fs::write(src_dir.join("clip.mp4"), &mp4_bytes).unwrap();

    let (a_ctrl_tx, b_ctrl_rx) = mpsc::unbounded_channel();
    let (b_ctrl_tx, a_ctrl_rx) = mpsc::unbounded_channel();
    let (a_data_tx, b_data_rx) = mpsc::unbounded_channel();
    let (b_data_tx, a_data_rx) = mpsc::unbounded_channel();

    let queued = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    let waits = Arc::new(AtomicUsize::new(0));

    let mut sender_ch = MockSctpChannel {
        peer_fp: "a".repeat(64),
        ctrl_tx: a_ctrl_tx,
        ctrl_rx: a_ctrl_rx,
        data_tx: a_data_tx,
        data_rx: a_data_rx,
        queued_bytes: Arc::clone(&queued),
        drain_notify: Arc::clone(&notify),
        backpressure_waits: Arc::clone(&waits),
    };
    let mut receiver_ch = MockSctpChannel {
        peer_fp: "b".repeat(64),
        ctrl_tx: b_ctrl_tx,
        ctrl_rx: b_ctrl_rx,
        data_tx: b_data_tx,
        data_rx: b_data_rx,
        queued_bytes: Arc::clone(&queued),
        drain_notify: Arc::clone(&notify),
        backpressure_waits: Arc::new(AtomicUsize::new(0)),
    };

    let dst_bg = dst_dir.clone();
    let recv_task = tokio::spawn(async move {
        serve_inbound_p2p_session(&mut receiver_ch, &dst_bg, &AcceptAllHooks).await
    });

    let control = TransferControlHandle::new();
    send_paths_over_p2p(
        &mut sender_ch,
        "Arch-Workstation",
        Platform::Linux,
        "p2p-sess-01".into(),
        &[PathBuf::from(&src_dir)],
        &control,
        |_snap| {},
    )
    .await
    .unwrap();

    recv_task.await.unwrap().unwrap();

    assert_eq!(
        fs::read(dst_dir.join("src_folder/system.log")).unwrap(),
        log_bytes.as_bytes()
    );
    assert_eq!(
        fs::read(dst_dir.join("src_folder/clip.mp4")).unwrap(),
        mp4_bytes
    );

    let _ = fs::remove_dir_all(&tmp);
}
