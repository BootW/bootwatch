use crate::telemetry::{HardwareInventory, ResourceSnapshot};

pub fn detect_gpu_vendor(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("nvidia") || lower.contains("geforce") || lower.contains("rtx") || lower.contains("gtx") {
        "nvidia"
    } else if lower.contains("amd") || lower.contains("radeon") {
        "amd"
    } else if lower.contains("intel") || lower.contains("arc") {
        "intel"
    } else if lower.contains("apple") {
        "apple"
    } else {
        "other"
    }
}

/// Queries GPU name, dedicated VRAM total, system RAM total, and CPU thread count via
/// DXGI (`CreateDXGIFactory1`) + `GlobalMemoryStatusEx` (zero PII, zero HWIDs/MACs).
#[cfg(windows)]
pub fn query_hardware_inventory() -> HardwareInventory {
    use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1};
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut ram_total_mb: u32 = 16_384;
    unsafe {
        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut mem).is_ok() {
            ram_total_mb = (mem.ullTotalPhys / (1024 * 1024)).min(u32::MAX as u64) as u32;
        }
    }

    let mut best_gpu_name = "Unknown GPU".to_string();
    let mut best_vram_mb: u32 = 8_192;

    unsafe {
        if let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() {
            let mut idx = 0u32;
            let mut highest_vram = 0u64;
            while let Ok(adapter) = factory.EnumAdapters1(idx) {
                idx += 1;
                if let Ok(desc) = adapter.GetDesc1() {
                    // Skip software/WARP adapters (flag bit 2)
                    if (desc.Flags & 2) != 0 {
                        continue;
                    }
                    let vram_bytes = desc.DedicatedVideoMemory as u64;
                    if vram_bytes >= highest_vram {
                        highest_vram = vram_bytes;
                        let nul_pos = desc
                            .Description
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(desc.Description.len());
                        best_gpu_name = String::from_utf16_lossy(&desc.Description[..nul_pos])
                            .trim()
                            .to_string();
                        best_vram_mb = (vram_bytes / (1024 * 1024)).max(512) as u32;
                    }
                }
            }
        }
    }

    let cpu_threads = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8);
    let gpu_vendor = detect_gpu_vendor(&best_gpu_name).to_string();

    HardwareInventory {
        gpu_name: best_gpu_name,
        gpu_vendor,
        vram_total_mb: best_vram_mb,
        ram_total_mb,
        driver_version: None,
        cpu_name: None,
        cpu_threads,
    }
}

#[cfg(windows)]
pub fn sample_resources(vram_total_mb: u32, ram_total_mb: u32) -> ResourceSnapshot {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut ram_used_mb: u32 = 0;
    unsafe {
        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut mem).is_ok() {
            let used_bytes = mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys);
            ram_used_mb = (used_bytes / (1024 * 1024)).min(u32::MAX as u64) as u32;
        }
    }

    ResourceSnapshot {
        vram_used_mb: 0,
        vram_total_mb,
        ram_used_mb,
        ram_total_mb,
    }
}

#[cfg(not(windows))]
pub fn query_hardware_inventory() -> HardwareInventory {
    let cpu_threads = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8);
    HardwareInventory {
        gpu_name: "Unknown GPU".to_string(),
        gpu_vendor: "other".to_string(),
        vram_total_mb: 8_192,
        ram_total_mb: 16_384,
        driver_version: None,
        cpu_name: None,
        cpu_threads,
    }
}

#[cfg(not(windows))]
pub fn sample_resources(vram_total_mb: u32, ram_total_mb: u32) -> ResourceSnapshot {
    ResourceSnapshot {
        vram_used_mb: 0,
        vram_total_mb,
        ram_used_mb: 0,
        ram_total_mb,
    }
}
