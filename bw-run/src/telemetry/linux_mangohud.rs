use crate::telemetry::{FrameSample, TelemetryAdapter};

/// v0.2 Linux adapter implementing `TelemetryAdapter` via MangoHud CSV logs + `/proc/meminfo`.
pub struct MangoHudAdapter;

impl TelemetryAdapter for MangoHudAdapter {
    fn backend_name(&self) -> String {
        "mangohud-csv".to_string()
    }

    fn is_binary_signed(&self) -> bool {
        false
    }

    fn parse_sample_line(&self, header: &[String], line: &str) -> Option<FrameSample> {
        let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        let ft_idx = header.iter().position(|h| h.eq_ignore_ascii_case("frametime"))?;
        let ms = cols.get(ft_idx)?.parse::<f64>().ok()?;
        if !ms.is_finite() || ms <= 0.0 {
            return None;
        }
        Some(FrameSample {
            pid: 0,
            application: None,
            runtime: Some("Vulkan".to_string()),
            present_mode: None,
            ms_between_presents: ms,
            ms_between_display_change: None,
        })
    }
}
