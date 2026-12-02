mod capture;
mod identity;
mod process;
mod schema;
mod scrub;
mod state_machine;
mod telemetry;
mod upload;

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use clap::Parser;

use crate::capture::win_wgc::capture_target_window_client_rect;
use crate::identity::{resolve_project_identity, IdentityFlags};
use crate::process::pid_match::{
    choose_fallback_presenter, parse_etw_events_lost, program_image_name, zero_frame_diagnosis,
    UnmatchedPresenter, FALLBACK_GRACE_SEC,
};
use crate::process::watch::WatchSession;
use crate::process::win_job::{process_is_elevated, process_started_after, ManagedProcess};
use crate::telemetry::line_decoder::StreamLineDecoder;
use crate::schema::{
    compute_performance_metrics, downsample_timeseries, new_run_id, now_iso8601, BootwatchRunV1,
    CapturedFrameMeta, ExecutionMeta, HardwareMeta, MemoryMeta, RunDiagnostics, RunnerMeta, SubmissionMeta,
    Timeseries1HzPoint, SCHEMA_VERSION,
};
use crate::scrub::{assert_no_leaks, scrub_payload};
use crate::state_machine::{classify_crash, RunPhase, RunStateMachine};
use crate::telemetry::win_presentmon::{
    classify_presentmon_startup_error, is_presentmon_csv_header, locate_presentmon_binary,
    parse_presentmon_csv_row, parse_presentmon_header, verify_presentmon_binary,
    PRESENTMON_BACKEND_LABEL,
};
use crate::telemetry::wgc_frames::{find_presenting_window, window_pid, WgcFrameCounter};
use crate::telemetry::win_resources::{query_hardware_inventory, sample_resources};
use crate::telemetry::FrameSample;
use crate::upload::{
    check_latest_runner, confirm_human_upload, is_newer_version, print_human_summary, upload_run,
    write_local_bundle,
};

#[derive(Parser, Debug)]
#[command(
    name = "bw-run",
    version,
    about = "Bootwatch non-invasive OS-level telemetry flight recorder (zero DLL injection)"
)]
struct Cli {
    /// Passively watch for a newly spawned 3D-presenting process (for GUI launchers / IDE F5)
    #[arg(long)]
    watch: bool,

    /// Agent/CI mode: zero prompts, single compact JSON line on stdout, deterministic exit codes (0/10/11/12/13)
    #[arg(long)]
    agent: bool,

    /// Target Bootwatch project slug (e.g. shadps4)
    #[arg(long)]
    project: Option<String>,

    /// Mark build as private / off-GitHub
    #[arg(long)]
    private: bool,

    /// Optional build label (e.g. "vk-bvh-v4")
    #[arg(long)]
    build: Option<String>,

    /// Target console profile: xsx | xss | ps5 | ps5_pro
    #[arg(long, default_value = "ps5")]
    console: String,

    /// Optional claimed stage (opens | menus | loads_map | playable | smooth_60)
    #[arg(long)]
    stage: Option<String>,

    /// Optional tester handle
    #[arg(long)]
    handle: Option<String>,

    /// Optional Bootwatch live verification code (BW-XXXX)
    #[arg(long)]
    live_code: Option<String>,

    /// Also enqueue completed run + frames for official human proof review
    #[arg(long)]
    promote_proof: bool,

    /// Active measurement window once warmup finishes (e.g. 60s, 2m)
    #[arg(long, default_value = "60s")]
    active_duration: String,

    /// Maximum total runtime including shader warmup (e.g. 15m)
    #[arg(long, default_value = "15m")]
    max_total: String,

    /// Upload sanitized telemetry automatically without interactive prompt
    #[arg(long)]
    upload: bool,

    /// Bootwatch API base URL
    #[arg(long, env = "BOOTWATCH_API_URL", default_value = "https://bootwatch.fun")]
    api_url: String,

    /// Optional Bootwatch agent/project API key
    #[arg(long, env = "BOOTWATCH_AGENT_KEY")]
    api_key: Option<String>,

    /// Explicitly check if a newer bw-run release is available (opt-in; never runs automatically)
    #[arg(long)]
    check_update: bool,

    /// Wrapped command and arguments (wrap/agent mode): `-- <command> [args...]`
    #[arg(last = true)]
    command: Vec<String>,
}

fn parse_duration_arg(raw: &str, default_secs: u64) -> Duration {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(m) = s.strip_suffix('m') {
        if let Ok(n) = m.parse::<u64>() {
            return Duration::from_secs(n.saturating_mul(60).max(5));
        }
    }
    if let Some(sec) = s.strip_suffix('s') {
        if let Ok(n) = sec.parse::<u64>() {
            return Duration::from_secs(n.max(5));
        }
    }
    if let Ok(n) = s.parse::<u64>() {
        return Duration::from_secs(n.max(5));
    }
    Duration::from_secs(default_secs)
}

fn os_family_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

fn fail_preflight(agent: bool, error_code: &str, message: &str) -> ! {
    eprintln!("[bw-run] {}", message);
    if agent {
        let summary = serde_json::json!({
            "schema_version": SCHEMA_VERSION,
            "outcome": "preflight_error",
            "error_code": error_code,
            "error_message": message,
            "exit_code": 2,
            "run_url": serde_json::Value::Null,
        });
        println!("{}", summary);
    }
    std::process::exit(2);
}

fn collect_diag_text(diag_buf: &Arc<Mutex<Vec<String>>>) -> String {
    diag_buf
        .lock()
        .map(|g| g.join(" | "))
        .unwrap_or_default()
}

fn push_diag(diag_buf: &Arc<Mutex<Vec<String>>>, line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut d) = diag_buf.lock() {
        if d.len() < 16 {
            d.push(trimmed.to_string());
        }
    }
}

/// Reads a child pipe on a background thread and hands over complete lines, whatever the
/// encoding (PresentMon 2.x pipes UTF-16LE). A decode problem never ends the stream early.
fn spawn_line_reader<R, F>(mut src: R, mut on_line: F)
where
    R: Read + Send + 'static,
    F: FnMut(String) + Send + 'static,
{
    std::thread::spawn(move || {
        let mut decoder = StreamLineDecoder::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => decoder.push(&buf[..n]).into_iter().for_each(&mut on_line),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        decoder.finish().into_iter().for_each(&mut on_line);
    });
}

/// Stops PresentMon and its ETW session. Killing the process alone leaves the real-time session
/// running in the kernel (orphaned), so ask PresentMon to terminate the named session first.
fn stop_presentmon(pm: &mut std::process::Child, binary: Option<&std::path::Path>, session: &str) {
    if let Some(bin) = binary {
        if let Ok(mut stopper) = Command::new(bin)
            .args(["--terminate_existing_session", "--session_name", session])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if matches!(stopper.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = stopper.kill();
        }
        // Give the capture process a moment to notice its session ended and exit by itself.
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            if matches!(pm.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = pm.kill();
    let _ = pm.wait();
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if cli.check_update {
        let current = env!("CARGO_PKG_VERSION");
        match check_latest_runner(&cli.api_url).await {
            Ok(info) => {
                let update_available = is_newer_version(current, &info.latest_version);
                if cli.agent {
                    println!(
                        "{}",
                        serde_json::json!({
                            "current_version": current,
                            "latest_version": info.latest_version,
                            "release_tag": info.release_tag,
                            "update_available": update_available,
                            "release_url": info.release_url,
                        })
                    );
                } else if update_available {
                    println!(
                        "Update available: bw-run v{} -> v{}",
                        current, info.latest_version
                    );
                    println!("Release:  {}", info.release_url);
                    println!("Upgrade:  winget upgrade Bootwatch.bw-run  OR  scoop update bw-run");
                } else {
                    println!("bw-run v{} is up to date (latest: v{}).", current, info.latest_version);
                }
                std::process::exit(0);
            }
            Err(err) => {
                fail_preflight(cli.agent, "update_check_failed", &err);
            }
        }
    }

    let launch_mode = if cli.agent {
        "agent"
    } else if cli.watch {
        "watch"
    } else {
        "wrap"
    };

    if !cli.watch && cli.command.is_empty() {
        eprintln!("Usage: bw-run [flags] -- <command> [args...]  OR  bw-run --watch [flags]");
        std::process::exit(2);
    }

    let active_limit = parse_duration_arg(&cli.active_duration, 60);
    let max_total_limit = parse_duration_arg(&cli.max_total, 900);

    let project = resolve_project_identity(&IdentityFlags {
        project: cli.project.clone(),
        private: cli.private,
        build: cli.build.clone(),
        console: Some(cli.console.clone()),
        interactive: !cli.agent,
        api_url: cli.api_url.clone(),
    })
    .await;

    let hw = query_hardware_inventory();

    // Locate & strictly verify signed Intel PresentMon 2.6 before spawning (Windows)
    let mut presentmon_signed = false;
    let mut presentmon_child: Option<std::process::Child> = None;
    let samples_buf: Arc<Mutex<Vec<FrameSample>>> = Arc::new(Mutex::new(Vec::new()));
    let pm_diag_buf: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let pm_header_seen = Arc::new(AtomicBool::new(false));
    let pm_rows_parsed = Arc::new(AtomicU64::new(0));
    // Private ETW session per run: `--stop_existing_session` then only ever stops our own
    // (possibly orphaned) session, never another tool's PresentMon capture.
    let pm_session_name = format!("bw-run-{}", std::process::id());
    let mut pm_binary: Option<std::path::PathBuf> = None;

    // PresentMon is the preferred frame source but never a hard requirement any more: when it is
    // missing, rejected, not permitted (no admin / Performance Log Users) or delivers nothing, the
    // run continues on Windows.Graphics.Capture frame pacing and says so in `diagnostics`.
    let mut pm_state: &'static str = if cfg!(windows) { "ok" } else { "not_applicable" };
    if cfg!(windows) {
        let verified = match locate_presentmon_binary() {
            None => {
                pm_state = "not_found";
                eprintln!("[bw-run] Intel PresentMon 2.6 not found next to bw-run.exe (or BW_PRESENTMON_PATH); measuring frames with Windows.Graphics.Capture instead.");
                None
            }
            Some(path) => match verify_presentmon_binary(&path, None) {
                Ok(ver) => Some(ver),
                Err(err) => {
                    pm_state = "signature_rejected";
                    eprintln!("[bw-run] PresentMon security gate rejected binary ({}); it will not be run. Measuring frames with Windows.Graphics.Capture instead.", err);
                    None
                }
            },
        };

        if let Some(ver) = verified {
            presentmon_signed = ver.authenticode_valid;
            pm_binary = Some(ver.path.clone());
            match Command::new(&ver.path)
                .args([
                    "--output_stdout",
                    "--stop_existing_session",
                    "--no_console_stats",
                    "--session_name",
                    pm_session_name.as_str(),
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Err(err) => {
                    pm_state = "spawn_failed";
                    eprintln!("[bw-run] Failed to launch PresentMon ({}); measuring frames with Windows.Graphics.Capture instead.", err);
                }
                Ok(mut pm) => {
                    if let Some(stdout) = pm.stdout.take() {
                        let sink = Arc::clone(&samples_buf);
                        let diag = Arc::clone(&pm_diag_buf);
                        let seen = Arc::clone(&pm_header_seen);
                        let rows = Arc::clone(&pm_rows_parsed);
                        let mut header: Option<Vec<String>> = None;
                        spawn_line_reader(stdout, move |line| {
                            if header.is_none() {
                                if is_presentmon_csv_header(&line) {
                                    header = Some(parse_presentmon_header(&line));
                                    seen.store(true, Ordering::SeqCst);
                                } else {
                                    push_diag(&diag, &line);
                                }
                                return;
                            }
                            if let Some(ref h) = header {
                                if let Some(sample) = parse_presentmon_csv_row(h, &line) {
                                    rows.fetch_add(1, Ordering::Relaxed);
                                    if let Ok(mut guard) = sink.lock() {
                                        guard.push(sample);
                                    }
                                }
                            }
                        });
                    }
                    if let Some(stderr) = pm.stderr.take() {
                        let diag = Arc::clone(&pm_diag_buf);
                        spawn_line_reader(stderr, move |line| push_diag(&diag, &line));
                    }

                    // Give the ETW session a moment to start (or to fail) before launching the target.
                    let preflight_deadline = Instant::now() + Duration::from_millis(1500);
                    let mut exited = None;
                    while Instant::now() < preflight_deadline {
                        if pm_header_seen.load(Ordering::SeqCst) {
                            break;
                        }
                        if let Ok(Some(status)) = pm.try_wait() {
                            exited = Some(status);
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    if exited.is_none() {
                        if let Ok(Some(status)) = pm.try_wait() {
                            exited = Some(status);
                        }
                    }
                    match exited {
                        Some(status) => {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            let diag = collect_diag_text(&pm_diag_buf);
                            let err = classify_presentmon_startup_error(&diag, status.code());
                            pm_state = if err.error_code() == "presentmon_etw_access_denied" { "access_denied" } else { "exited_early" };
                            eprintln!("[bw-run] {} Measuring frames with Windows.Graphics.Capture instead.", err.actionable_message());
                        }
                        None => presentmon_child = Some(pm),
                    }
                }
            }
        }
    }

    let mut managed: Option<ManagedProcess> = None;
    let spawn_wall = SystemTime::now();
    let program_image = cli.command.first().and_then(|p| program_image_name(p));
    if !cli.watch {
        let prog = &cli.command[0];
        let args = &cli.command[1..];
        match ManagedProcess::spawn(prog, args) {
            Ok(proc) => managed = Some(proc),
            Err(err) => {
                eprintln!("[bw-run] {}", err);
                std::process::exit(10);
            }
        }
    }

    let mut watch_session = WatchSession::new(Vec::<u32>::new());
    let mut sm = RunStateMachine::new();
    sm.on_process_spawned();

    let started = Instant::now();
    let mut active_started: Option<Instant> = None;
    let mut timed_out = false;
    let mut exit_code: Option<i64> = None;

    let mut all_native_ms: Vec<f64> = Vec::new();
    let mut all_display_ms: Vec<Option<f64>> = Vec::new();
    let mut observed_native_ms: Vec<f64> = Vec::new();
    let mut observed_display_ms: Vec<Option<f64>> = Vec::new();
    let mut graphics_api: Option<String> = None;
    let mut present_mode: Option<String> = None;
    let mut resolution: Option<String> = None;
    let mut timeseries: Vec<Timeseries1HzPoint> = Vec::new();
    let mut observed_timeseries: Vec<Timeseries1HzPoint> = Vec::new();
    let mut vram_peak_mb: u32 = 0;
    let mut ram_peak_mb: u32 = 0;
    let mut last_ram_pct: f64 = 0.0;
    let mut last_vram_pct: f64 = 0.0;

    let mut frame_metas: Vec<CapturedFrameMeta> = Vec::new();
    let mut frame_buffers: Vec<Vec<u8>> = Vec::new();
    let mut captured_milestones = [false; 3]; // t+15s, midpoint, end

    let mut locked_presenting_pid: Option<u32> = managed.as_ref().map(|m| m.root_pid);
    let mut unmatched_presenters: HashMap<u32, UnmatchedPresenter> = HashMap::new();
    let mut fallback_pid: Option<u32> = None;
    let mut last_tracked: Vec<u32> = Vec::new();

    let mut pm_target_frames: u64 = 0;
    let mut wgc: Option<WgcFrameCounter> = None;
    let mut wgc_state: &'static str = "no_window";
    let mut wgc_next_try = Duration::ZERO;
    let mut wgc_error_logged = false;
    let mut wgc_pending: Vec<f64> = Vec::new();
    let mut wgc_frames_total: u64 = 0;
    let mut secs_presentmon: u32 = 0;
    let mut secs_wgc: u32 = 0;

    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let elapsed = started.elapsed();

        let tracked_pids: HashSet<u32> = managed
            .as_ref()
            .map(|m| m.tracked_pids().into_iter().collect())
            .unwrap_or_default();
        if !tracked_pids.is_empty() {
            last_tracked = tracked_pids.iter().copied().collect();
            last_tracked.sort_unstable();
        }

        // Drain 1 second of PresentMon samples
        let drained: Vec<FrameSample> = samples_buf
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();

        let mut pm_sec: Vec<(f64, Option<f64>)> = Vec::new();
        for s in drained {
            let matches_target = if cli.watch {
                watch_session.observe_presenting_pid(s.pid).is_some()
            } else {
                tracked_pids.contains(&s.pid) || fallback_pid == Some(s.pid)
            };
            if !matches_target {
                let entry = unmatched_presenters.entry(s.pid).or_default();
                entry.frames += 1;
                if entry.application.is_none() {
                    entry.application = s.application.clone();
                }
                continue;
            }
            locked_presenting_pid = Some(s.pid);
            if graphics_api.is_none() && s.runtime.is_some() {
                graphics_api = s.runtime.clone();
            }
            if present_mode.is_none() && s.present_mode.is_some() {
                present_mode = s.present_mode.clone();
            }
            pm_sec.push((s.ms_between_presents, s.ms_between_display_change));
        }
        pm_target_frames += pm_sec.len() as u64;

        // The wrapped tree never presented (launcher hand-off, broker process, job breakaway):
        // follow the busiest presenter that is the same image or was born after our launch.
        if !cli.watch
            && fallback_pid.is_none()
            && pm_target_frames == 0
            && elapsed.as_secs_f64() >= FALLBACK_GRACE_SEC
        {
            if let Some(pid) = choose_fallback_presenter(
                &unmatched_presenters,
                program_image.as_deref(),
                |pid| process_started_after(pid, spawn_wall),
            ) {
                let app = unmatched_presenters
                    .get(&pid)
                    .and_then(|p| p.application.clone())
                    .unwrap_or_else(|| "<unknown>".into());
                eprintln!(
                    "[bw-run] target process tree presented no frames after {:.0}s; following presenter {} (pid {})",
                    elapsed.as_secs_f64(),
                    app,
                    pid
                );
                fallback_pid = Some(pid);
                locked_presenting_pid = Some(pid);
            }
        }

        // Windows.Graphics.Capture frame pacing on the target's visible window: independent of
        // ETW, so it still measures when PresentMon is unavailable or records nothing.
        let wgc_pids: Vec<u32> = if let Some(pid) = fallback_pid.or(if cli.watch { locked_presenting_pid } else { None }) {
            vec![pid]
        } else {
            let mut v: Vec<u32> = tracked_pids.iter().copied().collect();
            v.sort_unstable();
            v
        };
        let reselect = match wgc.as_ref() {
            None => wgc_next_try <= elapsed,
            Some(c) => !c.is_alive() || (elapsed.as_secs() % 3 == 0 && find_presenting_window(&wgc_pids).map_or(false, |h| h != c.hwnd)),
        };
        if reselect {
            if let Some(c) = wgc.as_mut() {
                // Keep the frames counted so far before switching windows.
                wgc_pending.extend(c.drain_intervals_ms());
                wgc_frames_total += c.frames;
            }
            wgc = None;
            match find_presenting_window(&wgc_pids) {
                None => {
                    if wgc_state != "attached" {
                        wgc_state = "no_window";
                    }
                }
                Some(hwnd) => match WgcFrameCounter::start(hwnd) {
                    Ok(c) => {
                        wgc_state = "attached";
                        wgc = Some(c);
                    }
                    Err(err) => {
                        if wgc_state != "attached" {
                            wgc_state = "failed";
                        }
                        if !wgc_error_logged {
                            eprintln!("[bw-run] Windows.Graphics.Capture unavailable for the target window: {}", err);
                            wgc_error_logged = true;
                        }
                        wgc_next_try = elapsed + Duration::from_secs(5);
                    }
                },
            }
        }
        let mut wgc_sec: Vec<f64> = std::mem::take(&mut wgc_pending);
        if let Some(c) = wgc.as_mut() {
            wgc_sec.extend(c.drain_intervals_ms());
        }

        // Per second, PresentMon wins when it saw the target; otherwise use WGC.
        let mut sec_native: Vec<f64> = Vec::new();
        let mut sec_display: Vec<Option<f64>> = Vec::new();
        if !pm_sec.is_empty() {
            secs_presentmon += 1;
            for (n, d) in pm_sec {
                sec_native.push(n);
                sec_display.push(d);
            }
        } else if !wgc_sec.is_empty() {
            secs_wgc += 1;
            if locked_presenting_pid.is_none() {
                locked_presenting_pid = wgc.as_ref().and_then(|c| window_pid(c.hwnd));
            }
            for ms in wgc_sec {
                sec_native.push(ms);
                sec_display.push(Some(ms));
            }
        }
        for (n, d) in sec_native.iter().zip(sec_display.iter()) {
            observed_native_ms.push(*n);
            observed_display_ms.push(*d);
            if sm.phase() == RunPhase::Active {
                all_native_ms.push(*n);
                all_display_ms.push(*d);
            }
        }

        let res_snap = sample_resources(hw.vram_total_mb, hw.ram_total_mb);
        vram_peak_mb = vram_peak_mb.max(res_snap.vram_used_mb);
        ram_peak_mb = ram_peak_mb.max(res_snap.ram_used_mb);
        if res_snap.ram_total_mb > 0 {
            last_ram_pct = (res_snap.ram_used_mb as f64 / res_snap.ram_total_mb as f64) * 100.0;
        }
        if res_snap.vram_total_mb > 0 {
            last_vram_pct = (res_snap.vram_used_mb as f64 / res_snap.vram_total_mb as f64) * 100.0;
        }

        let sec_fps = if sec_native.is_empty() {
            0.0
        } else {
            let avg_ms = sec_native.iter().sum::<f64>() / sec_native.len() as f64;
            1000.0 / avg_ms.max(0.1)
        };

        let mut initial_capture_non_blank: Option<bool> = None;
        if sm.phase() == RunPhase::Warmup && sec_fps >= 2.0 {
            if let Some(pid) = locked_presenting_pid {
                if let Ok(cap) = capture_target_window_client_rect(pid) {
                    resolution = Some(format!("{}x{}", cap.analysis.width, cap.analysis.height));
                    let non_blank = !cap.analysis.blank_flagged;
                    initial_capture_non_blank = Some(non_blank);
                    if frame_metas.len() < 3 {
                        let idx = frame_metas.len() as u8;
                        frame_metas.push(CapturedFrameMeta {
                            index: idx,
                            active_sec: 0.0,
                            width: cap.analysis.width,
                            height: cap.analysis.height,
                            sha256: cap.analysis.sha256,
                            entropy: cap.analysis.entropy,
                            dominant_color_ratio: cap.analysis.dominant_color_ratio,
                            blank_flagged: cap.analysis.blank_flagged,
                            staging_object_key: None,
                        });
                        frame_buffers.push(cap.webp_bytes);
                    }
                }
            }
        }

        let prev_phase = sm.phase();
        sm.on_second_tick(elapsed.as_secs_f64(), sec_fps, initial_capture_non_blank);
        if prev_phase == RunPhase::Warmup && sm.phase() == RunPhase::Active {
            active_started = Some(Instant::now());
        }

        let mut sorted_sec = sec_native.clone();
        sorted_sec.sort_by(|a, b| a.total_cmp(b));
        let ft_p99 = crate::schema::percentile_sorted(&sorted_sec, 0.99);
        let obs_t = (elapsed.as_secs_f64().round() as u32)
            .max(observed_timeseries.last().map(|p| p.t + 1).unwrap_or(1));
        observed_timeseries.push(Timeseries1HzPoint {
            t: obs_t,
            fps: (sec_fps * 10.0).round() / 10.0,
            ft_p99: (ft_p99 * 100.0).round() / 100.0,
            vram_mb: res_snap.vram_used_mb,
            ram_mb: res_snap.ram_used_mb,
        });

        if let Some(act_start) = active_started {
            let act_sec = act_start.elapsed().as_secs_f64();
            let act_t = (act_sec.round() as u32)
                .max(timeseries.last().map(|p| p.t + 1).unwrap_or(1));
            timeseries.push(Timeseries1HzPoint {
                t: act_t,
                fps: (sec_fps * 10.0).round() / 10.0,
                ft_p99: (ft_p99 * 100.0).round() / 100.0,
                vram_mb: res_snap.vram_used_mb,
                ram_mb: res_snap.ram_used_mb,
            });

            // Capture up to 3 client-cropped frames at t+15s, midpoint, and end of active window
            let targets = [
                15.0_f64.min(active_limit.as_secs_f64() * 0.25),
                active_limit.as_secs_f64() * 0.5,
                (active_limit.as_secs_f64() - 2.0).max(5.0),
            ];
            for (slot_i, target_t) in targets.iter().enumerate() {
                if !captured_milestones[slot_i] && act_sec >= *target_t && frame_metas.len() < 3 {
                    captured_milestones[slot_i] = true;
                    if let Some(pid) = locked_presenting_pid {
                        if let Ok(cap) = capture_target_window_client_rect(pid) {
                            sm.record_frame_capture(!cap.analysis.blank_flagged);
                            let idx = frame_metas.len() as u8;
                            frame_metas.push(CapturedFrameMeta {
                                index: idx,
                                active_sec: (act_sec * 10.0).round() / 10.0,
                                width: cap.analysis.width,
                                height: cap.analysis.height,
                                sha256: cap.analysis.sha256,
                                entropy: cap.analysis.entropy,
                                dominant_color_ratio: cap.analysis.dominant_color_ratio,
                                blank_flagged: cap.analysis.blank_flagged,
                                staging_object_key: None,
                            });
                            frame_buffers.push(cap.webp_bytes);
                        }
                    }
                }
            }

            if act_start.elapsed() >= active_limit {
                timed_out = true;
                sm.on_timeout();
                break;
            }
        }

        // Check if wrapped process exited
        if let Some(ref mut proc) = managed {
            if let Ok(Some(status)) = proc.child.try_wait() {
                exit_code = status.code().map(|c| c as i64);
                sm.on_process_exit(exit_code);
                break;
            }
        }

        if elapsed >= max_total_limit {
            timed_out = true;
            sm.on_timeout();
            break;
        }

        // Mid-run PresentMon watchdog: if PresentMon dies, keep measuring with WGC and record why.
        let mut pm_died = false;
        if let Some(ref mut pm) = presentmon_child {
            if let Ok(Some(status)) = pm.try_wait() {
                pm_died = true;
                tokio::time::sleep(Duration::from_millis(60)).await;
                let diag = collect_diag_text(&pm_diag_buf);
                let err = classify_presentmon_startup_error(&diag, status.code());
                if pm_target_frames == 0 {
                    pm_state = if err.error_code() == "presentmon_etw_access_denied" { "access_denied" } else { "exited_early" };
                }
                eprintln!("[bw-run] PresentMon stopped mid-run: {} Continuing with Windows.Graphics.Capture.", err.actionable_message());
            }
        }
        if pm_died {
            presentmon_child = None;
        }
    }

    if let Some(mut pm) = presentmon_child {
        stop_presentmon(&mut pm, pm_binary.as_deref(), &pm_session_name);
    }
    if let Some(c) = wgc.take() {
        let mut c = c;
        let _ = c.drain_intervals_ms();
        wgc_frames_total += c.frames;
    }
    if let Some(mut proc) = managed {
        let _ = proc.child.kill();
    }

    let pm_rows = pm_rows_parsed.load(Ordering::Relaxed);
    let pm_header = pm_header_seen.load(Ordering::SeqCst);
    let pm_diag_text = collect_diag_text(&pm_diag_buf);
    if pm_state == "ok" && pm_target_frames == 0 {
        pm_state = if !pm_header {
            "no_header"
        } else if pm_rows == 0 {
            "no_present_events"
        } else {
            "no_target_frames"
        };
    }
    let frame_source = match (secs_presentmon > 0, secs_wgc > 0) {
        (true, true) => "mixed",
        (true, false) => "presentmon",
        (false, true) => "wgc",
        (false, false) => "none",
    };
    if pm_state != "ok" && secs_wgc > 0 {
        eprintln!("[bw-run] PresentMon recorded no frames for the target ({}); frame times come from Windows.Graphics.Capture (displayed frames, capped at the display refresh rate).", pm_state);
    }
    let diagnostics = RunDiagnostics {
        frame_source: frame_source.to_string(),
        presentmon_state: pm_state.to_string(),
        presentmon_rows: pm_rows,
        presentmon_target_frames: pm_target_frames,
        presentmon_events_lost: parse_etw_events_lost(&pm_diag_text),
        other_presenters: unmatched_presenters.len().min(u32::MAX as usize) as u32,
        wgc_state: if secs_presentmon > 0 && secs_wgc == 0 && wgc_state != "attached" { "not_needed".to_string() } else { wgc_state.to_string() },
        wgc_frames: wgc_frames_total,
        elevated: process_is_elevated(),
    };
    let telemetry_backend = match frame_source {
        "wgc" => "wgc-window-capture".to_string(),
        "mixed" => format!("{}+wgc", PRESENTMON_BACKEND_LABEL),
        _ => PRESENTMON_BACKEND_LABEL.to_string(),
    };

    if cfg!(windows) && observed_native_ms.is_empty() {
        eprintln!(
            "[bw-run] no frames captured: {}",
            zero_frame_diagnosis(
                pm_rows_parsed.load(Ordering::Relaxed),
                pm_header_seen.load(Ordering::SeqCst),
                &last_tracked,
                &unmatched_presenters,
            )
        );
        if !pm_diag_text.trim().is_empty() {
            eprintln!("[bw-run] PresentMon output: {}", pm_diag_text.trim());
        }
    }

    let total_duration_sec = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    let active_duration_sec = active_started.map(|a| (a.elapsed().as_secs_f64() * 10.0).round() / 10.0);
    let (final_native_ms, final_display_ms) = if !all_native_ms.is_empty() {
        (&all_native_ms, &all_display_ms)
    } else {
        (&observed_native_ms, &observed_display_ms)
    };
    let final_timeseries = if !timeseries.is_empty() {
        &timeseries
    } else {
        &observed_timeseries
    };
    let perf = compute_performance_metrics(final_native_ms, final_display_ms);
    let crash_class = classify_crash(exit_code, timed_out, last_ram_pct, last_vram_pct);
    let vram_budget_exceeded = hw.vram_total_mb > 0 && vram_peak_mb >= ((hw.vram_total_mb as f64) * 0.96) as u32;

    let mut run = BootwatchRunV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: new_run_id(),
        captured_at: now_iso8601(),
        runner: RunnerMeta {
            version: env!("CARGO_PKG_VERSION").to_string(),
            os_family: os_family_name().to_string(),
            os_version: std::env::consts::OS.to_string(),
            telemetry_backend,
            // Only claim the signed-PresentMon backing when PresentMon actually measured frames.
            presentmon_signed: presentmon_signed && secs_presentmon > 0,
            launch_mode: launch_mode.to_string(),
        },
        project,
        hardware: HardwareMeta {
            gpu_name: hw.gpu_name,
            gpu_vendor: hw.gpu_vendor,
            vram_total_mb: hw.vram_total_mb,
            ram_total_mb: hw.ram_total_mb,
            driver_version: hw.driver_version,
            cpu_name: hw.cpu_name,
            cpu_threads: Some(hw.cpu_threads),
        },
        execution: ExecutionMeta {
            outcome: sm.phase().as_outcome_str().to_string(),
            exit_code,
            crash_class: Some(crash_class.to_string()),
            graphics_api,
            resolution,
            present_mode,
            shader_warmup_sec: sm.shader_warmup_sec(),
            active_duration_sec,
            total_duration_sec: Some(total_duration_sec),
        },
        performance: perf,
        memory: MemoryMeta {
            vram_peak_mb: if vram_peak_mb > 0 { Some(vram_peak_mb) } else { None },
            vram_budget_exceeded,
            ram_peak_mb: if ram_peak_mb > 0 { Some(ram_peak_mb) } else { None },
        },
        timeseries_1hz: downsample_timeseries(final_timeseries),
        frames: frame_metas,
        submission: SubmissionMeta {
            tester_handle: cli.handle,
            stage_claimed: cli.stage,
            live_code: cli.live_code,
            promote_to_proof_review: cli.promote_proof,
        },
        diagnostics: Some(diagnostics),
    };

    scrub_payload(&mut run);
    if let Ok(serialized) = serde_json::to_string(&run) {
        if let Err(err) = assert_no_leaks(&serialized) {
            eprintln!("[bw-run] {}", err);
            std::process::exit(2);
        }
    }

    let saved_dir = match write_local_bundle(&run, &frame_buffers) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[bw-run] {}", err);
            std::process::exit(2);
        }
    };

    let should_upload = if cli.upload {
        true
    } else if cli.agent {
        false
    } else {
        print_human_summary(&run, &saved_dir);
        confirm_human_upload(frame_buffers.len(), &cli.api_url)
    };

    let mut uploaded_url: Option<String> = None;
    let mut latest_runner_version: Option<String> = None;
    let mut update_available = false;
    if should_upload {
        match upload_run(&cli.api_url, cli.api_key.as_deref(), &mut run, &frame_buffers).await {
            Ok(resp) => {
                uploaded_url = Some(resp.run_url.clone());
                if !cli.agent {
                    println!("Uploaded:     {}", resp.run_url);
                }
                let current_ver = env!("CARGO_PKG_VERSION");
                let has_update = resp.update_available
                    || resp
                        .latest_runner_version
                        .as_deref()
                        .map(|lat| is_newer_version(current_ver, lat))
                        .unwrap_or(false);
                latest_runner_version = resp.latest_runner_version.clone();
                update_available = has_update;
                if has_update {
                    let latest_label = resp
                        .latest_runner_version
                        .as_deref()
                        .unwrap_or("newer");
                    let url = resp
                        .update_url
                        .as_deref()
                        .unwrap_or("https://github.com/BootW/bootwatch/releases");
                    eprintln!(
                        "[bw-run] Update available: v{} -> v{} ({}) — or run: winget upgrade Bootwatch.bw-run / scoop update bw-run",
                        current_ver, latest_label, url
                    );
                }
            }
            Err(err) => {
                eprintln!("[bw-run] Upload failed (local bundle preserved): {}", err);
            }
        }
    }

    if cli.agent {
        let summary = serde_json::json!({
            "schema_version": SCHEMA_VERSION,
            "run_id": run.run_id,
            "outcome": run.execution.outcome,
            "exit_code": sm.phase().agent_exit_code(),
            "fps_native_avg": run.performance.fps_native_avg,
            "fps_native_1pct_low": run.performance.fps_native_1pct_low,
            "shader_warmup_sec": run.execution.shader_warmup_sec,
            "vram_peak_mb": run.memory.vram_peak_mb,
            "frame_gen_detected": run.performance.frame_gen_detected,
            "saved_dir": saved_dir.to_string_lossy(),
            "run_url": uploaded_url,
            "update_available": update_available,
            "latest_runner_version": latest_runner_version,
        });
        println!("{}", summary);
    }

    std::process::exit(sm.phase().agent_exit_code());
}
