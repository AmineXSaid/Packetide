//! Benchmark percentile & summary statistics (min, median, p95, p99, max)
//! plus dual-gate (Gate 2A CPU prep vs Gate 2B swapchain) evaluation.

use std::fmt;

pub const TARGET_120FPS_BUDGET_MS: f64 = 8.33;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameStats {
    pub count: usize,
    pub min_ms: f64,
    pub median_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
}

impl FrameStats {
    pub fn from_nanos(samples_ns: &[u64]) -> Option<Self> {
        if samples_ns.is_empty() {
            return None;
        }
        let mut sorted: Vec<u64> = samples_ns.to_vec();
        sorted.sort_unstable();

        let n = sorted.len();
        let sum_ns: u128 = sorted.iter().map(|&v| v as u128).sum();
        let to_ms = |ns: u64| (ns as f64) / 1_000_000.0;

        let median_ns = if n % 2 == 1 {
            sorted[n / 2]
        } else {
            ((sorted[n / 2 - 1] as u128 + sorted[n / 2] as u128) / 2) as u64
        };

        let p95_idx = ((n - 1) * 95).div_ceil(100);
        let p99_idx = ((n - 1) * 99).div_ceil(100);

        Some(Self {
            count: n,
            min_ms: to_ms(sorted[0]),
            median_ms: to_ms(median_ns),
            p95_ms: to_ms(sorted[p95_idx]),
            p99_ms: to_ms(sorted[p99_idx]),
            max_ms: to_ms(sorted[n - 1]),
            mean_ms: (sum_ns as f64) / (n as f64) / 1_000_000.0,
        })
    }
}

impl fmt::Display for FrameStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "n={} min={:.3}ms median={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms (mean={:.3}ms)",
            self.count,
            self.min_ms,
            self.median_ms,
            self.p95_ms,
            self.p99_ms,
            self.max_ms,
            self.mean_ms
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate2bStatus {
    Pass,
    Fail,
    DeferredToNativeWindowsGpu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate2Evaluation {
    pub gate_2a_pass: bool,
    pub gate_2b_status: Gate2bStatus,
    pub overall_pass: bool,
}

/// Evaluates Gate 2A (CPU `render + layout + prepaint + paint` < 8.33 ms median & p95)
/// and Gate 2B (Hardware Swapchain `on_next_frame` < 8.33 ms median & p95).
pub fn evaluate_gate2(
    cpu: &FrameStats,
    full: &FrameStats,
    require_hw_vsync: bool,
    is_windows: bool,
) -> Gate2Evaluation {
    let gate_2a_pass =
        cpu.median_ms < TARGET_120FPS_BUDGET_MS && cpu.p95_ms < TARGET_120FPS_BUDGET_MS;
    let full_under_budget =
        full.median_ms < TARGET_120FPS_BUDGET_MS && full.p95_ms < TARGET_120FPS_BUDGET_MS;
    let enforce_2b = is_windows || require_hw_vsync;

    let gate_2b_status = if full_under_budget {
        Gate2bStatus::Pass
    } else if enforce_2b {
        Gate2bStatus::Fail
    } else {
        Gate2bStatus::DeferredToNativeWindowsGpu
    };

    let overall_pass = gate_2a_pass && gate_2b_status != Gate2bStatus::Fail;

    Gate2Evaluation {
        gate_2a_pass,
        gate_2b_status,
        overall_pass,
    }
}
