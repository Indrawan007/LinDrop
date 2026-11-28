//! Deterministic SCTP / Socket Backpressure Controller.
//!
//! Prevents Out-Of-Memory (OOM) crashes when local NVMe/UFS read speed (500–4000 MB/s)
//! vastly exceeds network upload throughput (e.g., 5–50 MB/s over WebRTC or Wi-Fi).

/// Pause disk reads when queued socket/SCTP bytes reach `1 MiB`.
pub const DEFAULT_HIGH_WATER_BYTES: usize = 1024 * 1024;

/// Resume disk reads only after queued bytes drain down to `256 KiB` (hysteresis prevents thrashing).
pub const DEFAULT_LOW_WATER_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDecision {
    /// Safe to read next chunk from disk / Android FileDescriptor.
    ContinueReading,
    /// Outbound queue saturated; suspend file reader until `on_buffered_amount_low`.
    PauseDiskRead,
}

#[derive(Debug, Clone)]
pub struct BackpressureController {
    high_water: usize,
    low_water: usize,
    paused: bool,
}

impl Default for BackpressureController {
    fn default() -> Self {
        Self::new(DEFAULT_HIGH_WATER_BYTES, DEFAULT_LOW_WATER_BYTES)
    }
}

impl BackpressureController {
    pub fn new(high_water: usize, low_water: usize) -> Self {
        assert!(
            low_water < high_water,
            "low_water ({low_water}) must be strictly less than high_water ({high_water})"
        );
        Self {
            high_water,
            low_water,
            paused: false,
        }
    }

    pub fn low_water_threshold(&self) -> usize {
        self.low_water
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// Evaluates current `buffered_amount` reported by WebRTC DataChannel or socket send buffer.
    pub fn observe_buffered_bytes(&mut self, buffered_bytes: usize) -> FlowDecision {
        if self.paused {
            if buffered_bytes <= self.low_water {
                self.paused = false;
                FlowDecision::ContinueReading
            } else {
                FlowDecision::PauseDiskRead
            }
        } else if buffered_bytes >= self.high_water {
            self.paused = true;
            FlowDecision::PauseDiskRead
        } else {
            FlowDecision::ContinueReading
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteresis_prevents_oscillation() {
        let mut ctrl = BackpressureController::default();
        assert_eq!(ctrl.observe_buffered_bytes(512 * 1024), FlowDecision::ContinueReading);
        assert_eq!(ctrl.observe_buffered_bytes(1024 * 1024), FlowDecision::PauseDiskRead);
        // Still above 256 KiB -> stay paused
        assert_eq!(ctrl.observe_buffered_bytes(500 * 1024), FlowDecision::PauseDiskRead);
        // Drained to 256 KiB -> resume!
        assert_eq!(ctrl.observe_buffered_bytes(256 * 1024), FlowDecision::ContinueReading);
    }
}
