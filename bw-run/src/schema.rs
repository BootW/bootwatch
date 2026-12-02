use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "bootwatch-run-v1";
pub const MAX_TIMESERIES_POINTS: usize = 300;
pub const FRAME_GEN_RATIO_THRESHOLD: f64 = 1.45;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootwatchRunV1 {
    pub schema_version: String,
    pub run_id: String,
    pub captured_at: String,
    pub runner: RunnerMeta,
    pub project: ProjectMeta,
    pub hardware: HardwareMeta,
    pub execution: ExecutionMeta,
    pub performance: PerformanceMeta,
    pub memory: MemoryMeta,
    pub timeseries_1hz: Vec<Timeseries1HzPoint>,
    pub frames: Vec<CapturedFrameMeta>,
    pub submission: SubmissionMeta,
    /// Why the numbers look the way they do (frame source, capture backend health). No paths,
    /// names or other identifying data: codes and counts only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<RunDiagnostics>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunDiagnostics {
    /// presentmon | wgc | mixed | none
    pub frame_source: String,
    /// ok | not_found | signature_rejected | spawn_failed | access_denied | exited_early |
    /// no_header | no_present_events | no_target_frames
    pub presentmon_state: String,
    pub presentmon_rows: u64,
    pub presentmon_target_frames: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presentmon_events_lost: Option<u64>,
    /// Count of other processes PresentMon saw presenting (names are never uploaded).
    pub other_presenters: u32,
    /// attached | no_window | failed | not_needed
    pub wgc_state: String,
    pub wgc_frames: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerMeta {
    pub version: String,
    pub os_family: String,
    pub os_version: String,
    pub telemetry_backend: String,
    pub presentmon_signed: bool,
    pub launch_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    pub visibility: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_canonical: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    pub git_dirty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_label: Option<String>,
    pub console_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareMeta {
    pub gpu_name: String,
    pub gpu_vendor: String,
    pub vram_total_mb: u32,
    pub ram_total_mb: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_threads: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionMeta {
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crash_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graphics_api: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub present_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_warmup_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_duration_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_duration_sec: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PerformanceMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps_native_avg: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps_native_p50: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps_native_1pct_low: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps_native_01pct_low: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps_displayed_avg: Option<f64>,
    pub frame_gen_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frametime_ms_avg: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frametime_ms_p99: Option<f64>,
    pub stutter_events_100ms: u32,
    pub total_frames_counted: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vram_peak_mb: Option<u32>,
    pub vram_budget_exceeded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_peak_mb: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Timeseries1HzPoint {
    pub t: u32,
    pub fps: f64,
    pub ft_p99: f64,
    pub vram_mb: u32,
    pub ram_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedFrameMeta {
    pub index: u8,
    pub active_sec: f64,
    pub width: u32,
    pub height: u32,
    pub sha256: String,
    pub entropy: f64,
    pub dominant_color_ratio: f64,
    pub blank_flagged: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staging_object_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubmissionMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tester_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage_claimed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_code: Option<String>,
    pub promote_to_proof_review: bool,
}

pub fn new_run_id() -> String {
    Uuid::now_v7().to_string()
}

pub fn now_iso8601() -> String {
    let dt: DateTime<Utc> = Utc::now();
    dt.to_rfc3339()
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let clamped = p.clamp(0.0, 1.0);
    let idx = ((sorted.len() - 1) as f64 * clamped).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Computes native FPS metrics (Avg, P50, 1% Low, 0.1% Low, P99 frametime, stutters > 100ms)
/// and detects Frame Generation when rolling displayed FPS exceeds native FPS by > 1.45x across >= 50% of samples.
pub fn compute_performance_metrics(
    native_frametimes_ms: &[f64],
    display_frametimes_ms: &[Option<f64>],
) -> PerformanceMeta {
    let valid_native: Vec<f64> = native_frametimes_ms
        .iter()
        .copied()
        .filter(|ms| ms.is_finite() && *ms > 0.05)
        .collect();

    if valid_native.is_empty() {
        return PerformanceMeta::default();
    }

    let total_frames = valid_native.len() as u32;
    let sum_ms: f64 = valid_native.iter().sum();
    let ft_avg = sum_ms / valid_native.len() as f64;
    let fps_avg = 1000.0 / ft_avg;

    let mut sorted_ft = valid_native.clone();
    sorted_ft.sort_by(|a, b| a.total_cmp(b));

    let ft_p50 = percentile_sorted(&sorted_ft, 0.50);
    let ft_p99 = percentile_sorted(&sorted_ft, 0.99);
    let ft_p999 = percentile_sorted(&sorted_ft, 0.999);

    let fps_p50 = 1000.0 / ft_p50;
    let fps_1pct_low = (1000.0 / ft_p99).min(fps_avg);
    let fps_01pct_low = (1000.0 / ft_p999).min(fps_1pct_low);

    let stutters = valid_native.iter().filter(|ms| **ms > 100.0).count() as u32;

    // Frame Generation detection: displayed FPS > native FPS * 1.45 in >= 50% of paired samples
    let mut paired_count = 0usize;
    let mut fg_hits = 0usize;
    let mut valid_display_ms = Vec::new();

    for (native_ms, disp_opt) in native_frametimes_ms.iter().zip(display_frametimes_ms.iter()) {
        if let Some(disp_ms) = disp_opt {
            if native_ms.is_finite() && *native_ms > 0.05 && disp_ms.is_finite() && *disp_ms > 0.05 {
                let native_fps = 1000.0 / *native_ms;
                let display_fps = 1000.0 / *disp_ms;
                paired_count += 1;
                valid_display_ms.push(*disp_ms);
                if display_fps > native_fps * FRAME_GEN_RATIO_THRESHOLD {
                    fg_hits += 1;
                }
            }
        }
    }

    let fps_displayed_avg = if !valid_display_ms.is_empty() {
        let disp_avg_ms = valid_display_ms.iter().sum::<f64>() / valid_display_ms.len() as f64;
        Some(round2(1000.0 / disp_avg_ms))
    } else {
        None
    };

    let frame_gen_detected = paired_count >= 10 && (fg_hits as f64 / paired_count as f64) >= 0.50;

    PerformanceMeta {
        fps_native_avg: Some(round2(fps_avg)),
        fps_native_p50: Some(round2(fps_p50)),
        fps_native_1pct_low: Some(round2(fps_1pct_low)),
        fps_native_01pct_low: Some(round2(fps_01pct_low)),
        fps_displayed_avg,
        frame_gen_detected,
        frametime_ms_avg: Some(round2(ft_avg)),
        frametime_ms_p99: Some(round2(ft_p99.max(ft_avg))),
        stutter_events_100ms: stutters,
        total_frames_counted: total_frames,
    }
}

/// Caps `timeseries_1hz` to at most 300 strictly increasing points by uniform downsampling.
pub fn downsample_timeseries(points: &[Timeseries1HzPoint]) -> Vec<Timeseries1HzPoint> {
    if points.len() <= MAX_TIMESERIES_POINTS {
        return points.to_vec();
    }
    let step = points.len() as f64 / MAX_TIMESERIES_POINTS as f64;
    let mut out = Vec::with_capacity(MAX_TIMESERIES_POINTS);
    let mut last_t: Option<u32> = None;
    for i in 0..MAX_TIMESERIES_POINTS {
        let idx = ((i as f64) * step).floor() as usize;
        let p = &points[idx.min(points.len() - 1)];
        if last_t.map(|lt| p.t > lt).unwrap_or(true) {
            last_t = Some(p.t);
            out.push(p.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_percentiles_and_enforces_monotonic_ordering() {
        // 990 frames at 16.67ms (~60 FPS), 9 frames at 50ms (20 FPS), 1 spike at 125ms (8 FPS)
        let mut fts = vec![16.67; 990];
        fts.extend(vec![50.0; 9]);
        fts.push(125.0);
        let disp: Vec<Option<f64>> = fts.iter().map(|v| Some(*v)).collect();

        let perf = compute_performance_metrics(&fts, &disp);
        assert_eq!(perf.total_frames_counted, 1000);
        assert_eq!(perf.stutter_events_100ms, 1);
        assert!(!perf.frame_gen_detected);

        let avg = perf.fps_native_avg.unwrap();
        let p50 = perf.fps_native_p50.unwrap();
        let low1 = perf.fps_native_1pct_low.unwrap();
        let low01 = perf.fps_native_01pct_low.unwrap();
        assert!(avg > 55.0 && avg < 61.0);
        assert!((p50 - 60.0).abs() < 0.5);
        assert!(low01 <= low1 && low1 <= avg);
        assert!(perf.frametime_ms_p99.unwrap() >= perf.frametime_ms_avg.unwrap());
    }

    #[test]
    fn detects_frame_generation_above_1_45x_threshold() {
        // Native 30 FPS (33.33ms), Displayed 60 FPS (16.67ms) -> 2.0x ratio (> 1.45x)
        let native = vec![33.33; 60];
        let displayed: Vec<Option<f64>> = vec![Some(16.67); 60];
        let perf = compute_performance_metrics(&native, &displayed);
        assert!(perf.frame_gen_detected);
        assert!((perf.fps_native_avg.unwrap() - 30.0).abs() < 0.2);
        assert!((perf.fps_displayed_avg.unwrap() - 60.0).abs() < 0.2);

        // Native 30 FPS, Displayed 36 FPS (1.2x < 1.45x) -> NOT flagged
        let mild_disp: Vec<Option<f64>> = vec![Some(27.77); 60];
        let perf2 = compute_performance_metrics(&native, &mild_disp);
        assert!(!perf2.frame_gen_detected);
    }

    #[test]
    fn downsamples_timeseries_to_max_300_strictly_increasing() {
        let pts: Vec<Timeseries1HzPoint> = (0..650)
            .map(|t| Timeseries1HzPoint {
                t,
                fps: 42.0,
                ft_p99: 28.0,
                vram_mb: 7000,
                ram_mb: 16000,
            })
            .collect();
        let out = downsample_timeseries(&pts);
        assert!(out.len() <= MAX_TIMESERIES_POINTS);
        for pair in out.windows(2) {
            assert!(pair[1].t > pair[0].t);
        }
    }
}
