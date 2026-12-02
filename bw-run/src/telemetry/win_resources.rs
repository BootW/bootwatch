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

/// Samples system-wide dedicated GPU VRAM usage (MiB) via standard Windows PDH
/// (`\GPU Adapter Memory(*)\Dedicated Usage`) — zero DLL injection, no elevation required.
#[cfg(windows)]
fn sample_dedicated_vram_mb() -> u32 {
    use windows::core::PCWSTR;
    use windows::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_LARGE, PDH_MORE_DATA,
    };

    unsafe {
        let mut query = 0isize;
        if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != 0 {
            return 0;
        }

        let path_utf16: Vec<u16> = "\\GPU Adapter Memory(*)\\Dedicated Usage\0"
            .encode_utf16()
            .collect();
        let mut counter = 0isize;
        if PdhAddEnglishCounterW(query, PCWSTR(path_utf16.as_ptr()), 0, &mut counter) != 0 {
            let _ = PdhCloseQuery(query);
            return 0;
        }

        if PdhCollectQueryData(query) != 0 {
            let _ = PdhCloseQuery(query);
            return 0;
        }

        let mut buf_size: u32 = 0;
        let mut item_count: u32 = 0;
        let status = PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_LARGE,
            &mut buf_size,
            &mut item_count,
            None,
        );

        let mut max_bytes: u64 = 0;
        if (status == PDH_MORE_DATA || status == 0) && buf_size > 0 && item_count > 0 {
            let mut raw = vec![0u8; buf_size as usize];
            let items_ptr = raw.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
            if PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_LARGE,
                &mut buf_size,
                &mut item_count,
                Some(items_ptr),
            ) == 0
            {
                let items = std::slice::from_raw_parts(items_ptr, item_count as usize);
                for item in items {
                    if item.FmtValue.CStatus == 0 {
                        let val = item.FmtValue.Anonymous.largeValue;
                        if val > 0 {
                            max_bytes = max_bytes.max(val as u64);
                        }
                    }
                }
            }
        }

        let _ = PdhCloseQuery(query);
        (max_bytes / (1024 * 1024)).min(u32::MAX as u64) as u32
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

    let vram_used_mb = sample_dedicated_vram_mb();

    ResourceSnapshot {
        vram_used_mb,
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
