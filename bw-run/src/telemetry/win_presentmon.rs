use std::path::{Path, PathBuf};
use sha2::{Digest, Sha256};
use crate::telemetry::{FrameSample, TelemetryAdapter};

pub const PRESENTMON_BACKEND_LABEL: &str = "presentmon-2.6.0";

#[derive(Debug, Clone)]
pub struct PresentMonVerification {
    pub path: PathBuf,
    pub sha256: String,
    pub authenticode_valid: bool,
}

pub struct PresentMonAdapter {
    pub signed: bool,
}

impl PresentMonAdapter {
    pub fn new(signed: bool) -> Self {
        Self { signed }
    }
}

impl TelemetryAdapter for PresentMonAdapter {
    fn backend_name(&self) -> String {
        PRESENTMON_BACKEND_LABEL.to_string()
    }

    fn is_binary_signed(&self) -> bool {
        self.signed
    }

    fn parse_sample_line(&self, header: &[String], line: &str) -> Option<FrameSample> {
        parse_presentmon_csv_row(header, line)
    }
}

/// Locates `PresentMon.exe` via `BW_PRESENTMON_PATH` or next to the `bw-run` executable.
pub fn locate_presentmon_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("BW_PRESENTMON_PATH") {
        let candidate = PathBuf::from(p.trim());
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["PresentMon.exe", "PresentMon-2.6.0-x64.exe"] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Verifies BOTH SHA-256 checksum (when `expected_sha256` is provided or pinned via
/// `BW_PRESENTMON_SHA256`) AND Windows Authenticode signature via `WinVerifyTrust`
/// (`WINTRUST_ACTION_GENERIC_VERIFY_V2`). Refuses unsigned or tampered binaries.
pub fn verify_presentmon_binary(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<PresentMonVerification, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Failed to read PresentMon binary: {}", e))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual_sha256 = hex::encode(hasher.finalize());

    let pinned = expected_sha256
        .map(|s| s.to_string())
        .or_else(|| std::env::var("BW_PRESENTMON_SHA256").ok());

    if let Some(exp) = pinned {
        let clean = exp.trim().to_ascii_lowercase();
        if !clean.is_empty() && actual_sha256 != clean {
            return Err(format!(
                "PresentMon SHA-256 mismatch: expected {}, got {}. Refusing to spawn tampered binary.",
                clean, actual_sha256
            ));
        }
    }

    let authenticode_valid = verify_authenticode_signature(path)?;
    if !authenticode_valid {
        return Err(
            "PresentMon Authenticode signature failed WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2). Refusing to spawn unsigned binary."
                .to_string(),
        );
    }

    Ok(PresentMonVerification {
        path: path.to_path_buf(),
        sha256: actual_sha256,
        authenticode_valid,
    })
}

#[cfg(windows)]
fn verify_authenticode_signature(path: &Path) -> Result<bool, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        ..Default::default()
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };

    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action_guid,
            &mut trust_data as *mut WINTRUST_DATA as *mut _,
        )
    };

    // Release state handle cleanly
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action_guid,
            &mut trust_data as *mut WINTRUST_DATA as *mut _,
        );
    }

    Ok(status == 0)
}

#[cfg(not(windows))]
fn verify_authenticode_signature(_path: &Path) -> Result<bool, String> {
    Ok(false)
}

pub fn parse_presentmon_header(line: &str) -> Vec<String> {
    line.split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .collect()
}

/// Parses a single Intel PresentMon 2.6 CSV output line into a `FrameSample`.
pub fn parse_presentmon_csv_row(header: &[String], line: &str) -> Option<FrameSample> {
    let cols: Vec<&str> = line.split(',').map(|s| s.trim().trim_matches('"')).collect();
    if cols.len() < 4 {
        return None;
    }

    let col = |names: &[&str]| -> Option<&str> {
        for name in names {
            if let Some(idx) = header.iter().position(|h| h.eq_ignore_ascii_case(name)) {
                if let Some(val) = cols.get(idx) {
                    return Some(*val);
                }
            }
        }
        None
    };

    let pid = col(&["ProcessID", "ProcessId"])?.parse::<u32>().ok()?;
    let ms_between_presents = col(&["MsBetweenPresents", "FrameTime"])?.parse::<f64>().ok()?;
    if !ms_between_presents.is_finite() || ms_between_presents <= 0.0 {
        return None;
    }

    let ms_between_display_change = col(&["MsBetweenDisplayChange"])
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0);

    let runtime = col(&["Runtime"])
        .filter(|v| !v.is_empty() && *v != "NA")
        .map(|v| v.to_string());
    let present_mode = col(&["PresentMode"])
        .filter(|v| !v.is_empty() && *v != "NA")
        .map(|v| v.to_string());

    Some(FrameSample {
        pid,
        runtime,
        present_mode,
        ms_between_presents,
        ms_between_display_change,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_presentmon_2_6_csv_row() {
        let header = parse_presentmon_header(
            "Application,ProcessID,SwapChainAddress,Runtime,SyncInterval,PresentFlags,PresentMode,MsBetweenPresents,MsBetweenDisplayChange",
        );
        let row = "xcl.exe,4420,0x000001,D3D12,0,0,Hardware: Independent Flip,28.50,14.25";
        let sample = parse_presentmon_csv_row(&header, row).expect("must parse valid PresentMon row");
        assert_eq!(sample.pid, 4420);
        assert_eq!(sample.runtime.as_deref(), Some("D3D12"));
        assert_eq!(sample.present_mode.as_deref(), Some("Hardware: Independent Flip"));
        assert!((sample.ms_between_presents - 28.5).abs() < 0.001);
        assert!((sample.ms_between_display_change.unwrap() - 14.25).abs() < 0.001);
    }
}
