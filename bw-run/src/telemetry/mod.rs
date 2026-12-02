pub mod line_decoder;
pub mod linux_mangohud;
pub mod macos_metal;
pub mod win_presentmon;
pub mod wgc_frames;
pub mod win_resources;

#[derive(Debug, Clone)]
pub struct FrameSample {
    pub pid: u32,
    /// PresentMon `Application` column (process image name); used only for local matching and
    /// diagnostics, never serialized or uploaded.
    pub application: Option<String>,
    pub runtime: Option<String>,
    pub present_mode: Option<String>,
    pub ms_between_presents: f64,
    pub ms_between_display_change: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct ResourceSnapshot {
    pub vram_used_mb: u32,
    pub vram_total_mb: u32,
    pub ram_used_mb: u32,
    pub ram_total_mb: u32,
}

#[derive(Debug, Clone)]
pub struct HardwareInventory {
    pub gpu_name: String,
    pub gpu_vendor: String,
    pub vram_total_mb: u32,
    pub ram_total_mb: u32,
    pub driver_version: Option<String>,
    pub cpu_name: Option<String>,
    pub cpu_threads: u32,
}

/// Cross-platform OS-level telemetry backend contract (zero DLL injection).
pub trait TelemetryAdapter: Send + Sync {
    fn backend_name(&self) -> String;
    fn is_binary_signed(&self) -> bool;
    fn parse_sample_line(&self, header: &[String], line: &str) -> Option<FrameSample>;
}
