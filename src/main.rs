//! bootwatch-probe — 100% offline, zero-network Windows hardware probe for bootwatch.fun.
//!
//! Security & Privacy Guarantees:
//! - ZERO network stack (never links ws2_32, winhttp, wininet, or any socket/HTTP library).
//! - ZERO PII collection (never reads usernames, hostnames, MACs, IPs, disk serials, UUIDs,
//!   Steam/Rockstar directories, or running processes).
//! - Strictly read-only Win32 hardware APIs:
//!     * DXGI (`CreateDXGIFactory1` / `EnumAdapters1` / `GetDesc1`) -> GPU model, PCI VID/DID, VRAM
//!     * `GlobalMemoryStatusEx` -> total physical RAM
//!     * `__cpuid` (0x80000002..=0x80000004) + `GetSystemInfo` -> CPU brand & logical core count
//!     * `RtlGetVersion` (`ntdll.dll`) -> Windows 10 / Windows 11 & build number
//!     * `ShellExecuteW` (`shell32.dll`) -> opens the printed bootwatch.fun URL only with consent

use std::env;
use std::io::{self, Write};

const BASE_URL: &str = "https://bootwatch.fun/hardware?probe=";

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbePayload {
    v: u32,
    gpu: String,
    vid: String,
    did: String,
    vram_gb: u32,
    ram_gb: u32,
    cpu: String,
    cores: u32,
    os: String,
    os_build: String,
}

impl ProbePayload {
    fn to_compact_json(&self) -> String {
        format!(
            concat!(
                "{{\"v\":{},\"gpu\":\"{}\",\"vid\":\"{}\",\"did\":\"{}\",",
                "\"vram_gb\":{},\"ram_gb\":{},\"cpu\":\"{}\",\"cores\":{},",
                "\"os\":\"{}\",\"os_build\":\"{}\"}}"
            ),
            self.v,
            escape_json(&self.gpu),
            escape_json(&self.vid),
            escape_json(&self.did),
            self.vram_gb,
            self.ram_gb,
            escape_json(&self.cpu),
            self.cores,
            escape_json(&self.os),
            escape_json(&self.os_build),
        )
    }

    fn to_pretty_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"v\": {},\n",
                "  \"gpu\": \"{}\",\n",
                "  \"vid\": \"{}\",\n",
                "  \"did\": \"{}\",\n",
                "  \"vram_gb\": {},\n",
                "  \"ram_gb\": {},\n",
                "  \"cpu\": \"{}\",\n",
                "  \"cores\": {},\n",
                "  \"os\": \"{}\",\n",
                "  \"os_build\": \"{}\"\n",
                "}}"
            ),
            self.v,
            escape_json(&self.gpu),
            escape_json(&self.vid),
            escape_json(&self.did),
            self.vram_gb,
            self.ram_gb,
            escape_json(&self.cpu),
            self.cores,
            escape_json(&self.os),
            escape_json(&self.os_build),
        )
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// RFC 4648 URL-safe Base64 encoding without padding.
fn base64url_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4 + 2) / 3);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

/// Rounds total physical RAM bytes to the nearest standard PC RAM size (e.g., 31.8 GiB -> 32 GB).
fn round_standard_ram_gb(total_bytes: u64) -> u32 {
    const STANDARD: &[u32] = &[4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 1024];
    let gib = (total_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let rounded = gib.round().max(4.0) as u32;
    let mut best = rounded;
    let mut best_diff = f64::MAX;
    for &std_gb in STANDARD {
        let diff = (gib - (std_gb as f64)).abs();
        if diff < best_diff && diff <= (std_gb as f64) * 0.14 {
            best_diff = diff;
            best = std_gb;
        }
    }
    best
}

fn round_vram_gb(dedicated_bytes: u64) -> u32 {
    let gib = (dedicated_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    if gib < 1.0 {
        1
    } else {
        gib.round().min(256.0) as u32
    }
}

fn collapse_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(target_os = "windows")]
mod win_hw {
    use super::{collapse_whitespace, round_standard_ram_gb, round_vram_gb, ProbePayload};
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};

    // ---- Win32 FFI Definitions (Zero Network Libraries Linked) ----
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const IID_IDXGIFACTORY1: Guid = Guid {
        data1: 0x770aae78,
        data2: 0xf26f,
        data3: 0x4dba,
        data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
    };

    const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
    const MICROSOFT_BASIC_RENDER_VID: u32 = 0x1414;

    #[repr(C)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    struct DxgiAdapterDesc1 {
        description: [u16; 128],
        vendor_id: u32,
        device_id: u32,
        sub_sys_id: u32,
        revision: u32,
        dedicated_video_memory: usize,
        dedicated_system_memory: usize,
        shared_system_memory: usize,
        adapter_luid: Luid,
        flags: u32,
    }

    #[repr(C)]
    struct ComObject {
        vtbl: *const *const c_void,
    }

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct SystemInfo {
        dw_oem_id: u32,
        dw_page_size: u32,
        lp_min_app_addr: *mut c_void,
        lp_max_app_addr: *mut c_void,
        dw_active_processor_mask: usize,
        dw_number_of_processors: u32,
        dw_processor_type: u32,
        dw_allocation_granularity: u32,
        w_processor_level: u16,
        w_processor_revision: u16,
    }

    #[repr(C)]
    struct RtlOsVersionInfoW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
    }

    #[link(name = "dxgi")]
    extern "system" {
        fn CreateDXGIFactory1(riid: *const Guid, pp_factory: *mut *mut ComObject) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn GetSystemInfo(lp_system_info: *mut SystemInfo);
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn RtlGetVersion(lp_version_information: *mut RtlOsVersionInfoW) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    unsafe fn com_release(obj: *mut ComObject) {
        if obj.is_null() {
            return;
        }
        let release_fn: extern "system" fn(*mut ComObject) -> u32 =
            std::mem::transmute(*(*obj).vtbl.add(2));
        release_fn(obj);
    }

    fn utf16_cstr_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        collapse_whitespace(&String::from_utf16_lossy(&buf[..len]))
    }

    fn detect_primary_gpu() -> (String, String, String, u32) {
        let mut best: Option<(String, String, String, u64)> = None;
        unsafe {
            let mut factory: *mut ComObject = null_mut();
            if CreateDXGIFactory1(&IID_IDXGIFACTORY1, &mut factory) < 0 || factory.is_null() {
                return ("Unknown GPU".into(), "0000".into(), "0000".into(), 1);
            }

            // IDXGIFactory1::EnumAdapters1 is at vtable index 12
            let enum_adapters1: extern "system" fn(
                *mut ComObject,
                u32,
                *mut *mut ComObject,
            ) -> i32 = std::mem::transmute(*(*factory).vtbl.add(12));

            let mut idx: u32 = 0;
            loop {
                let mut adapter: *mut ComObject = null_mut();
                let hr = enum_adapters1(factory, idx, &mut adapter);
                if hr < 0 || adapter.is_null() {
                    break;
                }

                // IDXGIAdapter1::GetDesc1 is at vtable index 10
                let get_desc1: extern "system" fn(*mut ComObject, *mut DxgiAdapterDesc1) -> i32 =
                    std::mem::transmute(*(*adapter).vtbl.add(10));

                let mut desc: DxgiAdapterDesc1 = zeroed();
                if get_desc1(adapter, &mut desc) >= 0 {
                    let is_software = (desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0
                        || desc.vendor_id == MICROSOFT_BASIC_RENDER_VID;
                    if !is_software {
                        let name = utf16_cstr_to_string(&desc.description);
                        let vid = format!("{:04x}", desc.vendor_id & 0xffff);
                        let did = format!("{:04x}", desc.device_id & 0xffff);
                        let vram = desc.dedicated_video_memory as u64;
                        let should_replace = match &best {
                            None => true,
                            Some((_, _, _, best_vram)) => vram > *best_vram,
                        };
                        if should_replace {
                            best = Some((name, vid, did, vram));
                        }
                    }
                }

                com_release(adapter);
                idx += 1;
            }
            com_release(factory);
        }

        match best {
            Some((name, vid, did, vram)) => (name, vid, did, round_vram_gb(vram)),
            None => ("Unknown GPU".into(), "0000".into(), "0000".into(), 1),
        }
    }

    fn detect_ram_gb() -> u32 {
        unsafe {
            let mut status: MemoryStatusEx = zeroed();
            status.dw_length = size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut status) != 0 {
                round_standard_ram_gb(status.ull_total_phys)
            } else {
                16
            }
        }
    }

    fn detect_cpu() -> (String, u32) {
        let cores = unsafe {
            let mut info: SystemInfo = zeroed();
            GetSystemInfo(&mut info);
            info.dw_number_of_processors.max(1)
        };

        #[cfg(target_arch = "x86_64")]
        let brand = {
            use std::arch::x86_64::__cpuid;
            let max_ext = __cpuid(0x8000_0000).eax;
            if max_ext >= 0x8000_0004 {
                let mut raw = [0u8; 48];
                for (i, leaf) in [0x8000_0002u32, 0x8000_0003u32, 0x8000_0004u32]
                    .iter()
                    .enumerate()
                {
                    let res = __cpuid(*leaf);
                    let offset = i * 16;
                    raw[offset..offset + 4].copy_from_slice(&res.eax.to_le_bytes());
                    raw[offset + 4..offset + 8].copy_from_slice(&res.ebx.to_le_bytes());
                    raw[offset + 8..offset + 12].copy_from_slice(&res.ecx.to_le_bytes());
                    raw[offset + 12..offset + 16].copy_from_slice(&res.edx.to_le_bytes());
                }
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                collapse_whitespace(&String::from_utf8_lossy(&raw[..end]))
            } else {
                "Unknown x86_64 CPU".to_string()
            }
        };

        #[cfg(not(target_arch = "x86_64"))]
        let brand = "Windows ARM64 CPU".to_string();

        (brand, cores)
    }

    fn detect_os() -> (String, String) {
        unsafe {
            let mut ver: RtlOsVersionInfoW = zeroed();
            ver.dw_os_version_info_size = size_of::<RtlOsVersionInfoW>() as u32;
            if RtlGetVersion(&mut ver) == 0 {
                let label = if ver.dw_build_number >= 22000 {
                    "Windows 11"
                } else {
                    "Windows 10"
                };
                (label.to_string(), ver.dw_build_number.to_string())
            } else {
                ("Windows 11".to_string(), "0".to_string())
            }
        }
    }

    pub fn collect_hardware() -> ProbePayload {
        let (gpu, vid, did, vram_gb) = detect_primary_gpu();
        let ram_gb = detect_ram_gb();
        let (cpu, cores) = detect_cpu();
        let (os, os_build) = detect_os();
        ProbePayload {
            v: 1,
            gpu,
            vid,
            did,
            vram_gb,
            ram_gb,
            cpu,
            cores,
            os,
            os_build,
        }
    }

    pub fn open_browser_url(url: &str) -> bool {
        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        let ret = unsafe {
            ShellExecuteW(
                null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                1, // SW_SHOWNORMAL
            )
        };
        ret > 32
    }
}

#[cfg(not(target_os = "windows"))]
mod win_hw {
    use super::ProbePayload;
    pub fn collect_hardware() -> ProbePayload {
        ProbePayload {
            v: 1,
            gpu: "Unsupported OS (Windows Only)".into(),
            vid: "0000".into(),
            did: "0000".into(),
            vram_gb: 1,
            ram_gb: 16,
            cpu: "Unknown CPU".into(),
            cores: 1,
            os: "Other".into(),
            os_build: "0".into(),
        }
    }
    pub fn open_browser_url(_url: &str) -> bool {
        false
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let json_only = args.iter().any(|a| a == "--json-only");
    let no_pause = args.iter().any(|a| a == "--no-pause");
    let auto_open = args.iter().any(|a| a == "--open");

    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("bootwatch-probe v0.1.0 — 100% offline, zero-network hardware probe");
        println!("Usage: bootwatch-probe.exe [--json-only] [--open] [--no-pause]");
        return;
    }

    let payload = win_hw::collect_hardware();
    let compact_json = payload.to_compact_json();

    if json_only {
        println!("{}", payload.to_pretty_json());
        return;
    }

    let encoded = base64url_encode(compact_json.as_bytes());
    let target_url = format!("{}{}", BASE_URL, encoded);

    println!("==================================================================");
    println!("  bootwatch-probe v0.1.0 (100% Offline · Zero Network Calls)");
    println!("==================================================================\n");
    println!("Detected Hardware JSON (verify nothing private is included):\n");
    println!("{}\n", payload.to_pretty_json());
    println!("Bootwatch Check URL:\n  {}\n", target_url);

    let should_open = if auto_open {
        true
    } else {
        print!("Open this URL in your default browser to check your PC? [Y/n]: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let trimmed = line.trim().to_ascii_lowercase();
            trimmed.is_empty() || trimmed == "y" || trimmed == "yes"
        } else {
            false
        }
    };

    if should_open {
        if win_hw::open_browser_url(&target_url) {
            println!("Opened in your default browser.");
        } else {
            println!("Could not auto-launch browser. Copy and paste the URL above.");
        }
    } else {
        println!("Skipped launching browser. You can copy the URL above anytime.");
    }

    if !no_pause && !auto_open {
        print!("\nPress Enter to close...");
        let _ = io::stdout().flush();
        let mut dummy = String::new();
        let _ = io::stdin().read_line(&mut dummy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_base64url_without_padding() {
        assert_eq!(base64url_encode(b"{\"v\":1}"), "eyJ2IjoxfQ");
        assert!(!base64url_encode(b"hello world!").contains('='));
    }

    #[test]
    fn rounds_ram_to_standard_pc_tiers() {
        // 31.8 GiB reported by Windows -> 32 GB
        let bytes_32 = (31.82 * 1024.0 * 1024.0 * 1024.0) as u64;
        assert_eq!(round_standard_ram_gb(bytes_32), 32);
        let bytes_16 = (15.88 * 1024.0 * 1024.0 * 1024.0) as u64;
        assert_eq!(round_standard_ram_gb(bytes_16), 16);
        let bytes_64 = (63.75 * 1024.0 * 1024.0 * 1024.0) as u64;
        assert_eq!(round_standard_ram_gb(bytes_64), 64);
    }

    #[test]
    fn escapes_json_strings_safely() {
        assert_eq!(escape_json("GPU \"Pro\" \\ Test"), "GPU \\\"Pro\\\" \\\\ Test");
    }
}
