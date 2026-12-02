use crate::telemetry::{FrameSample, TelemetryAdapter};

/// v0.2 macOS adapter stub implementing `TelemetryAdapter` for Metal HUD (`MTL_HUD_ENABLED=1`).
pub struct MetalHudAdapter;

impl TelemetryAdapter for MetalHudAdapter {
    fn backend_name(&self) -> String {
        "metal-hud".to_string()
    }

    fn is_binary_signed(&self) -> bool {
        true
    }

    fn parse_sample_line(&self, _header: &[String], _line: &str) -> Option<FrameSample> {
        None
    }
}
