use std::collections::HashMap;

/// Per-process PresentMon frame tally for frames that did NOT come from the tracked target tree.
#[derive(Debug, Clone, Default)]
pub struct UnmatchedPresenter {
    pub frames: u64,
    pub application: Option<String>,
}

/// System / tooling processes that present frames but are never the title under test.
const NEVER_TARGET: &[&str] = &[
    "dwm.exe",
    "explorer.exe",
    "bw-run.exe",
    "presentmon.exe",
    "presentmon-2.6.0-x64.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "applicationframehost.exe",
    "gamebar.exe",
    "gamebarftserver.exe",
    "nvidia overlay.exe",
    "nvcontainer.exe",
    "steamwebhelper.exe",
    "msedgewebview2.exe",
];

/// Minimum frames a fallback presenter must show before we lock onto it.
pub const FALLBACK_MIN_FRAMES: u64 = 10;

/// Seconds the tracked process tree may present nothing before the fallback is considered.
pub const FALLBACK_GRACE_SEC: f64 = 5.0;

pub fn is_never_target(application: Option<&str>) -> bool {
    application
        .map(|a| {
            let lower = a.trim().to_ascii_lowercase();
            NEVER_TARGET.iter().any(|n| *n == lower)
        })
        .unwrap_or(false)
}

/// Lower-cased file name of the wrapped program (`C:\x\xcl.exe` -> `xcl.exe`).
pub fn program_image_name(program: &str) -> Option<String> {
    let name = program.rsplit(['\\', '/']).next()?.trim().to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    Some(if name.contains('.') { name } else { format!("{name}.exe") })
}

/// Picks the process to follow when the wrapped command's own process tree never presents
/// (launcher hand-offs, broker processes, a job the title escaped from).
///
/// A candidate must not be a known system/tooling presenter, must have presented at least
/// `FALLBACK_MIN_FRAMES` frames, and must either share the wrapped program's image name or have
/// been created after the target was launched (`is_new_process`). The busiest candidate wins.
pub fn choose_fallback_presenter(
    unmatched: &HashMap<u32, UnmatchedPresenter>,
    program_image: Option<&str>,
    is_new_process: impl Fn(u32) -> bool,
) -> Option<u32> {
    unmatched
        .iter()
        .filter(|(pid, p)| {
            **pid > 4
                && p.frames >= FALLBACK_MIN_FRAMES
                && !is_never_target(p.application.as_deref())
                && (program_image
                    .zip(p.application.as_deref())
                    .map(|(img, app)| app.eq_ignore_ascii_case(img))
                    .unwrap_or(false)
                    || is_new_process(**pid))
        })
        .max_by_key(|(pid, p)| (p.frames, std::cmp::Reverse(**pid)))
        .map(|(pid, _)| *pid)
}

/// Human-readable reason printed when a run ends with zero target frames.
pub fn zero_frame_diagnosis(
    rows_parsed: u64,
    header_seen: bool,
    tracked: &[u32],
    unmatched: &HashMap<u32, UnmatchedPresenter>,
) -> String {
    if !header_seen {
        return "PresentMon never emitted a CSV header (ETW session did not start or was stopped by another PresentMon instance).".into();
    }
    if rows_parsed == 0 {
        return "PresentMon's ETW session produced no present events at all (session stopped externally, or no process presented through DXGI/D3D9/Vulkan).".into();
    }
    let mut others: Vec<(&u32, &UnmatchedPresenter)> = unmatched.iter().collect();
    others.sort_by(|a, b| b.1.frames.cmp(&a.1.frames));
    let listed: Vec<String> = others
        .iter()
        .take(5)
        .map(|(pid, p)| format!("{} (pid {}, {} frames)", p.application.as_deref().unwrap_or("<unknown>"), pid, p.frames))
        .collect();
    format!(
        "PresentMon saw {} frames, none from the target process tree {:?}. Presenting processes: {}. If the title runs in a separate process, wrap it directly or use --watch.",
        rows_parsed,
        tracked,
        if listed.is_empty() { "none".to_string() } else { listed.join(", ") }
    )
}

/// Parses PresentMon's exit warning "warning: N ETW events were lost." (summed if repeated).
pub fn parse_etw_events_lost(diag: &str) -> Option<u64> {
    let mut total: Option<u64> = None;
    for line in diag.lines() {
        if let Some(idx) = line.find(" ETW events were lost") {
            let digits: String = line[..idx].chars().rev().take_while(|c| c.is_ascii_digit()).collect::<Vec<_>>().into_iter().rev().collect();
            if let Ok(n) = digits.parse::<u64>() {
                total = Some(total.unwrap_or(0) + n);
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_presentmon_lost_event_warning() {
        assert_eq!(parse_etw_events_lost("warning: 28146 ETW events were lost."), Some(28146));
        assert_eq!(parse_etw_events_lost("PresentMon-2.6.0-x64.exe : warning: 12 ETW events were lost.
warning: 3 ETW events were lost."), Some(15));
        assert_eq!(parse_etw_events_lost("all good"), None);
    }

    fn stats(entries: &[(u32, u64, &str)]) -> HashMap<u32, UnmatchedPresenter> {
        entries
            .iter()
            .map(|(pid, frames, app)| (*pid, UnmatchedPresenter { frames: *frames, application: Some((*app).to_string()) }))
            .collect()
    }

    #[test]
    fn picks_same_image_name_even_if_not_new() {
        let s = stats(&[(100, 500, "dwm.exe"), (200, 40, "xcl.exe"), (300, 900, "chrome.exe")]);
        assert_eq!(choose_fallback_presenter(&s, Some("xcl.exe"), |_| false), Some(200));
    }

    #[test]
    fn picks_busiest_new_process_and_ignores_system_presenters() {
        let s = stats(&[(100, 5000, "dwm.exe"), (200, 30, "game.exe"), (300, 300, "host.exe"), (400, 900, "chrome.exe")]);
        let new = |pid: u32| pid == 200 || pid == 300 || pid == 100;
        assert_eq!(choose_fallback_presenter(&s, Some("launcher.exe"), new), Some(300));
    }

    #[test]
    fn refuses_pre_existing_unrelated_or_tiny_presenters() {
        let s = stats(&[(400, 900, "chrome.exe"), (500, 3, "game.exe")]);
        assert_eq!(choose_fallback_presenter(&s, Some("xcl.exe"), |pid| pid == 500), None);
    }

    #[test]
    fn image_name_from_paths() {
        assert_eq!(program_image_name(r"C:\tools\xcl\xcl.exe").as_deref(), Some("xcl.exe"));
        assert_eq!(program_image_name("./build/emu").as_deref(), Some("emu.exe"));
    }

    #[test]
    fn diagnosis_names_the_presenters() {
        let s = stats(&[(4242, 1200, "xcl.exe")]);
        let msg = zero_frame_diagnosis(1200, true, &[10, 11], &s);
        assert!(msg.contains("xcl.exe (pid 4242, 1200 frames)"));
        assert!(zero_frame_diagnosis(0, false, &[], &HashMap::new()).contains("never emitted a CSV header"));
    }
}
