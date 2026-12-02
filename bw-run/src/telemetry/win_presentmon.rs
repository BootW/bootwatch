use std::path::{Path, PathBuf};
use sha2::{Digest, Sha256};
use crate::telemetry::{FrameSample, TelemetryAdapter};

pub const PRESENTMON_BACKEND_LABEL: &str = "presentmon-2.6.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresentMonStartupError {
    EtwAccessDenied {
        exit_code: Option<i32>,
        stderr: String,
    },
    ExitedPrematurely {
        exit_code: Option<i32>,
        stderr: String,
    },
}

impl PresentMonStartupError {
    pub fn error_code(&self) -> &'static str {
        match self {
            PresentMonStartupError::EtwAccessDenied { .. } => "presentmon_etw_access_denied",
            PresentMonStartupError::ExitedPrematurely { .. } => "presentmon_startup_failed",
        }
    }

    pub fn actionable_message(&self) -> String {
        match self {
            PresentMonStartupError::EtwAccessDenied { stderr, .. } => {
                let trimmed = stderr.trim();
                let detail = if trimmed.is_empty() {
                    "access denied".to_string()
                } else {
                    trimmed.to_string()
                };
                format!(
                    "PresentMon failed to start ETW trace session ({}). PresentMon requires Administrator privileges or membership in the Windows \"Performance Log Users\" group (run elevated, or execute `net localgroup \"Performance Log Users\" %USERNAME% /add` as Administrator and sign out/in).",
                    detail
                )
            }
            PresentMonStartupError::ExitedPrematurely { exit_code, stderr } => {
                let code_label = exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                let trimmed = stderr.trim();
                if trimmed.is_empty() {
                    format!(
                        "PresentMon exited prematurely before capturing frames (exit code {}). Verify Intel PresentMon 2.6 works standalone in this shell.",
                        code_label
                    )
                } else {
                    format!(
                        "PresentMon exited prematurely (exit code {}): {}",
                        code_label, trimmed
                    )
                }
            }
        }
    }
}

/// Classifies a premature PresentMon exit from its captured stderr/stdout output.
pub fn classify_presentmon_startup_error(
    diagnostic_output: &str,
    exit_code: Option<i32>,
) -> PresentMonStartupError {
    let lower = diagnostic_output.to_ascii_lowercase();
    let is_etw_denied = lower.contains("access denied")
        || lower.contains("failed to start trace session")
        || lower.contains("performance log users")
        || lower.contains("administrator")
        || lower.contains("insufficient privilege")
        || lower.contains("0x00000005")
        || lower.contains("error 5");

    if is_etw_denied {
        PresentMonStartupError::EtwAccessDenied {
            exit_code,
            stderr: diagnostic_output.trim().to_string(),
        }
    } else {
        PresentMonStartupError::ExitedPrematurely {
            exit_code,
            stderr: diagnostic_output.trim().to_string(),
        }
    }
}

/// Per-frame interval columns across PresentMon CSV flavours: 1.x / `--v1_metrics`
/// (`MsBetweenPresents`), 2.x default `--v2_metrics` (`FrameTime`), and 2.x app-timing
/// (`MsBetweenAppStart`).
pub const FRAME_INTERVAL_COLUMNS: &[&str] = &["MsBetweenPresents", "FrameTime", "MsBetweenAppStart"];

/// Displayed-interval columns (1.x and 2.x names).
pub const DISPLAY_INTERVAL_COLUMNS: &[&str] = &["DisplayedTime", "MsBetweenDisplayChange"];

/// Returns true only when a stdout line is a genuine PresentMon CSV header (not an error/banner).
pub fn is_presentmon_csv_header(line: &str) -> bool {
    let cols = parse_presentmon_header(line);
    let has = |name: &str| cols.iter().any(|c| c.eq_ignore_ascii_case(name));
    let has_pid = has("ProcessID");
    let has_ft = FRAME_INTERVAL_COLUMNS.iter().any(|n| has(n));
    has_pid && has_ft
}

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
    let ms_between_presents = col(FRAME_INTERVAL_COLUMNS)?.parse::<f64>().ok()?;
    if !ms_between_presents.is_finite() || ms_between_presents <= 0.0 {
        return None;
    }

    let ms_between_display_change = col(DISPLAY_INTERVAL_COLUMNS)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0);

    let runtime = col(&["PresentRuntime", "Runtime"])
        .filter(|v| !v.is_empty() && *v != "NA")
        .map(|v| v.to_string());
    let present_mode = col(&["PresentMode"])
        .filter(|v| !v.is_empty() && *v != "NA")
        .map(|v| v.to_string());

    let application = col(&["Application", "ProcessName"])
        .filter(|v| !v.is_empty() && *v != "NA" && *v != "<unknown>")
        .map(|v| v.to_string());

    Some(FrameSample {
        pid,
        application,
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
        // PresentMon 1.x column names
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

        // PresentMon 2.6.0 default v2_metrics column names
        let v2_header = parse_presentmon_header(
            "Application,ProcessID,SwapChainAddress,PresentRuntime,SyncInterval,PresentFlags,AllowsTearing,PresentMode,CPUStartTime,FrameTime,DisplayedTime",
        );
        let v2_row = "xcl.exe,9912,0x000002,D3D12,1,0,0,Composed: Flip,12.0,33.33,33.33";
        let v2_sample = parse_presentmon_csv_row(&v2_header, v2_row).expect("must parse v2 PresentMon row");
        assert_eq!(v2_sample.pid, 9912);
        assert_eq!(v2_sample.runtime.as_deref(), Some("D3D12"));
        assert!((v2_sample.ms_between_presents - 33.33).abs() < 0.001);
        assert!((v2_sample.ms_between_display_change.unwrap() - 33.33).abs() < 0.001);
    }

    #[test]
    fn classifies_etw_access_denied_and_rejects_error_text_as_csv_header() {
        let stderr = "error: failed to start trace session: access denied";
        let err = classify_presentmon_startup_error(stderr, Some(1));
        assert_eq!(err.error_code(), "presentmon_etw_access_denied");
        let msg = err.actionable_message();
        assert!(msg.contains("Administrator"));
        assert!(msg.contains("Performance Log Users"));

        assert!(!is_presentmon_csv_header(stderr));
        assert!(is_presentmon_csv_header(
            "Application,ProcessID,SwapChainAddress,Runtime,MsBetweenPresents,MsBetweenDisplayChange"
        ));
    }

    /// Regression for bw-run <= 0.1.3 recording zero frames: PresentMon 2.6 pipes UTF-16LE (with
    /// a BOM) on stdout. The bytes must survive decoding, header detection, and row parsing.
    #[test]
    fn parses_real_presentmon_2_6_utf16le_stdout() {
        use crate::telemetry::line_decoder::StreamLineDecoder;
        let text = "Application,ProcessID,SwapChainAddress,PresentRuntime,SyncInterval,PresentFlags,AllowsTearing,PresentMode,FrameType,CPUStartTime,FrameTime,CPUBusy,CPUWait,GPULatency,GPUTime,GPUBusy,GPUWait,DisplayLatency,DisplayedTime,AnimationError,AnimationTime,MsFlipDelay\r\n\
xcl.exe,9912,0x0000020F1A2B3C40,DXGI,1,0,0,Composed: Flip,Application,1234.5678,33.3412,30.1,3.2,1.0,12.5,12.0,0.5,40.2,33.3300,0.0,1200.1,NA\r\n\
xcl.exe,9912,0x0000020F1A2B3C40,DXGI,1,0,0,Composed: Flip,Application,1267.9090,33.3500,30.0,3.3,1.0,12.4,12.1,0.4,NA,NA,NA,NA,NA\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }

        let mut decoder = StreamLineDecoder::new();
        let mut header: Option<Vec<String>> = None;
        let mut samples = Vec::new();
        for chunk in bytes.chunks(5) {
            for line in decoder.push(chunk) {
                match header {
                    None => {
                        assert!(is_presentmon_csv_header(&line), "header not recognised: {line}");
                        header = Some(parse_presentmon_header(&line));
                    }
                    Some(ref h) => samples.extend(parse_presentmon_csv_row(h, &line)),
                }
            }
        }
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].pid, 9912);
        assert_eq!(samples[0].application.as_deref(), Some("xcl.exe"));
        assert!((samples[0].ms_between_presents - 33.3412).abs() < 1e-6);
        assert!((samples[0].ms_between_display_change.unwrap() - 33.33).abs() < 1e-6);
        // Dropped frame: still counted for native FPS, no displayed interval.
        assert!(samples[1].ms_between_display_change.is_none());

        // Raw UTF-16 bytes are NOT valid UTF-8 lines; this is what 0.1.3 choked on.
        assert!(std::str::from_utf8(&bytes).is_err());
    }

    #[test]
    fn accepts_app_timing_header_alias() {
        assert!(is_presentmon_csv_header("Application,ProcessID,MsBetweenAppStart,MsCPUBusy"));
    }

    #[test]
    fn classifies_generic_premature_exit() {
        let err = classify_presentmon_startup_error("fatal: invalid argument", Some(2));
        assert_eq!(err.error_code(), "presentmon_startup_failed");
        assert!(err.actionable_message().contains("invalid argument"));
    }
}
