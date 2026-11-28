use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Minimum interval (`100 ms` = max `10 Hz`) between UI progress emissions so GTK4 and
/// Jetpack Compose never waste CPU cycles rendering 400+ chunk updates per second.
pub const UI_PROGRESS_THROTTLE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    PendingApproval,
    Transferring,
    Paused,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressSnapshot {
    pub session_id: String,
    pub state: TransferState,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub speed_bytes_per_sec: u64,
    pub eta_seconds: Option<u64>,
}

pub struct ThrottledProgressTracker {
    session_id: String,
    total_bytes: u64,
    transferred_bytes: u64,
    ewma_speed_bps: f64,
    last_sample_at: Instant,
    last_sample_bytes: u64,
    last_emit_at: Option<Instant>,
}

impl ThrottledProgressTracker {
    pub fn new(session_id: impl Into<String>, total_bytes: u64, initial_offset: u64) -> Self {
        let now = Instant::now();
        Self {
            session_id: session_id.into(),
            total_bytes,
            transferred_bytes: initial_offset,
            ewma_speed_bps: 0.0,
            last_sample_at: now,
            last_sample_bytes: initial_offset,
            last_emit_at: None,
        }
    }

    /// Records newly transferred chunk bytes and returns `Some(ProgressSnapshot)` ONLY if
    /// at least `100 ms` have elapsed since the previous UI update or transfer reached 100%.
    pub fn record_chunk(&mut self, delta_bytes: u64) -> Option<ProgressSnapshot> {
        self.transferred_bytes = self.transferred_bytes.saturating_add(delta_bytes);
        let now = Instant::now();
        let finished = self.transferred_bytes >= self.total_bytes && self.total_bytes > 0;

        let should_emit = finished
            || self
                .last_emit_at
                .map(|prev| now.duration_since(prev) >= UI_PROGRESS_THROTTLE)
                .unwrap_or(true);

        if !should_emit {
            return None;
        }

        let dt = now.duration_since(self.last_sample_at).as_secs_f64();
        if dt > 0.005 {
            let instant_bps = (self.transferred_bytes - self.last_sample_bytes) as f64 / dt;
            self.ewma_speed_bps = if self.ewma_speed_bps == 0.0 {
                instant_bps
            } else {
                // Smooth EWMA (alpha = 0.3) so ETA doesn't jump wildly.
                0.3 * instant_bps + 0.7 * self.ewma_speed_bps
            };
            self.last_sample_at = now;
            self.last_sample_bytes = self.transferred_bytes;
        }

        self.last_emit_at = Some(now);
        let speed = self.ewma_speed_bps.max(0.0) as u64;
        let remaining = self.total_bytes.saturating_sub(self.transferred_bytes);
        let eta_seconds = if finished {
            Some(0)
        } else if speed > 0 {
            Some(remaining / speed)
        } else {
            None
        };

        Some(ProgressSnapshot {
            session_id: self.session_id.clone(),
            state: if finished {
                TransferState::Completed
            } else {
                TransferState::Transferring
            },
            transferred_bytes: self.transferred_bytes,
            total_bytes: self.total_bytes,
            speed_bytes_per_sec: speed,
            eta_seconds,
        })
    }
}
