use std::collections::VecDeque;

/// Warmup-aware execution state machine for `bw-run`.
/// Transitions: INIT -> WARMUP -> ACTIVE -> COMPLETED / CRASH_WARMUP / CRASH_ACTIVE / TIMEOUT_WARMUP / BLANK_SWAPCHAIN.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunPhase {
    Init,
    Warmup,
    Active,
    Completed,
    CrashWarmup,
    CrashActive,
    TimeoutWarmup,
    BlankSwapchain,
}

impl RunPhase {
    pub fn as_outcome_str(&self) -> &'static str {
        match self {
            RunPhase::Completed => "completed",
            RunPhase::CrashWarmup => "crash_warmup",
            RunPhase::CrashActive => "crash_active",
            RunPhase::TimeoutWarmup => "timeout_warmup",
            RunPhase::BlankSwapchain => "blank_swapchain",
            RunPhase::Init | RunPhase::Warmup => "timeout_warmup",
            RunPhase::Active => "completed",
        }
    }

    /// Deterministic machine-readable agent exit codes:
    /// 0: completed + >= 1 non-blank frame
    /// 10: crash_warmup
    /// 11: blank_swapchain
    /// 12: timeout_warmup
    /// 13: crash_active
    pub fn agent_exit_code(&self) -> i32 {
        match self {
            RunPhase::Completed => 0,
            RunPhase::CrashWarmup => 10,
            RunPhase::BlankSwapchain => 11,
            RunPhase::TimeoutWarmup => 12,
            RunPhase::CrashActive => 13,
            RunPhase::Init | RunPhase::Warmup => 12,
            RunPhase::Active => 0,
        }
    }
}

/// Classifies Windows NTSTATUS/HRESULT exit codes and memory exhaustion near crash.
pub fn classify_crash(
    exit_code: Option<i64>,
    timed_out: bool,
    ram_pct_near_crash: f64,
    vram_pct_near_crash: f64,
) -> &'static str {
    if timed_out {
        return "timeout_stopped";
    }
    let code_u32 = exit_code.map(|c| c as u32);
    if code_u32 == Some(0x0000_0000) {
        return "clean_exit";
    }
    if ram_pct_near_crash > 97.0 || vram_pct_near_crash > 98.0 {
        return "oom_suspected";
    }
    match code_u32 {
        Some(0xC000_0005) => "access_violation",
        Some(0xC000_00FD) | Some(0xC000_0409) => "stack_overflow",
        Some(0x887A_0005) | Some(0x887A_0006) => "dxgi_device_hung_or_removed",
        Some(0xE043_4352) => "clr_managed_exception",
        _ => "unknown",
    }
}

pub struct RunStateMachine {
    phase: RunPhase,
    rolling_5s_fps: VecDeque<(f64, f64)>, // (elapsed_sec, native_fps)
    warmup_completed_at_sec: Option<f64>,
    saw_swapchain_presents: bool,
    sustained_presenting_secs: u32,
    non_blank_frames_captured: usize,
    total_frames_captured: usize,
}

impl RunStateMachine {
    pub fn new() -> Self {
        Self {
            phase: RunPhase::Init,
            rolling_5s_fps: VecDeque::new(),
            warmup_completed_at_sec: None,
            saw_swapchain_presents: false,
            sustained_presenting_secs: 0,
            non_blank_frames_captured: 0,
            total_frames_captured: 0,
        }
    }

    pub fn phase(&self) -> RunPhase {
        self.phase
    }

    pub fn shader_warmup_sec(&self) -> Option<f64> {
        self.warmup_completed_at_sec
    }

    pub fn on_process_spawned(&mut self) {
        if self.phase == RunPhase::Init {
            self.phase = RunPhase::Warmup;
        }
    }

    /// Feeds a 1 Hz sample into the state machine.
    /// `WARMUP -> ACTIVE` only when rolling 5-second native FPS >= 2.0 AND `initial_capture_non_blank == true`.
    pub fn on_second_tick(
        &mut self,
        elapsed_sec: f64,
        native_fps: f64,
        initial_capture_non_blank: Option<bool>,
    ) {
        if native_fps > 0.0 {
            self.saw_swapchain_presents = true;
        }
        self.rolling_5s_fps.push_back((elapsed_sec, native_fps));
        while let Some(&(t, _)) = self.rolling_5s_fps.front() {
            if elapsed_sec - t > 5.0 {
                self.rolling_5s_fps.pop_front();
            } else {
                break;
            }
        }

        if self.phase == RunPhase::Warmup {
            let rolling_avg = if self.rolling_5s_fps.is_empty() {
                0.0
            } else {
                self.rolling_5s_fps.iter().map(|(_, f)| *f).sum::<f64>()
                    / self.rolling_5s_fps.len() as f64
            };
            if rolling_avg >= 2.0 {
                self.sustained_presenting_secs = self.sustained_presenting_secs.saturating_add(1);
                if let Some(non_blank) = initial_capture_non_blank {
                    self.total_frames_captured += 1;
                    if non_blank {
                        self.non_blank_frames_captured += 1;
                        self.warmup_completed_at_sec = Some((elapsed_sec * 10.0).round() / 10.0);
                        self.phase = RunPhase::Active;
                    }
                } else if self.sustained_presenting_secs >= 3 && self.total_frames_captured == 0 {
                    // Window capture unavailable (e.g. cloaked/headless DX12 swapchain), but PresentMon confirms
                    // sustained >= 2.0 FPS presentation: enter Active so FPS/VRAM/timeseries telemetry are recorded.
                    self.warmup_completed_at_sec = Some((elapsed_sec * 10.0).round() / 10.0);
                    self.phase = RunPhase::Active;
                }
            } else {
                self.sustained_presenting_secs = 0;
            }
        }
    }

    pub fn record_frame_capture(&mut self, non_blank: bool) {
        self.total_frames_captured += 1;
        if non_blank {
            self.non_blank_frames_captured += 1;
        }
    }

    pub fn on_process_exit(&mut self, exit_code: Option<i64>) -> RunPhase {
        let clean = exit_code == Some(0);
        self.phase = match self.phase {
            RunPhase::Init | RunPhase::Warmup => {
                if self.saw_swapchain_presents
                    && self.total_frames_captured > 0
                    && self.non_blank_frames_captured == 0
                {
                    RunPhase::BlankSwapchain
                } else {
                    RunPhase::CrashWarmup
                }
            }
            RunPhase::Active => {
                if self.total_frames_captured > 0 && self.non_blank_frames_captured == 0 {
                    RunPhase::BlankSwapchain
                } else if clean {
                    RunPhase::Completed
                } else {
                    RunPhase::CrashActive
                }
            }
            other => other,
        };
        self.phase
    }

    pub fn on_timeout(&mut self) -> RunPhase {
        self.phase = match self.phase {
            RunPhase::Init | RunPhase::Warmup => {
                if self.saw_swapchain_presents
                    && self.total_frames_captured > 0
                    && self.non_blank_frames_captured == 0
                {
                    RunPhase::BlankSwapchain
                } else {
                    RunPhase::TimeoutWarmup
                }
            }
            RunPhase::Active => {
                if self.total_frames_captured > 0 && self.non_blank_frames_captured == 0 {
                    RunPhase::BlankSwapchain
                } else {
                    RunPhase::Completed
                }
            }
            other => other,
        };
        self.phase
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions_warmup_to_active_and_returns_exit_code_0() {
        let mut sm = RunStateMachine::new();
        assert_eq!(sm.phase(), RunPhase::Init);
        sm.on_process_spawned();
        assert_eq!(sm.phase(), RunPhase::Warmup);

        // Low FPS during shader compilation stays in Warmup
        sm.on_second_tick(1.0, 0.5, None);
        sm.on_second_tick(2.0, 1.0, None);
        assert_eq!(sm.phase(), RunPhase::Warmup);

        // Active FPS >= 2.0 + non-blank frame enters Active and locks shader_warmup_sec
        sm.on_second_tick(8.0, 32.0, Some(true));
        assert_eq!(sm.phase(), RunPhase::Active);
        assert_eq!(sm.shader_warmup_sec(), Some(8.0));

        let final_phase = sm.on_timeout();
        assert_eq!(final_phase, RunPhase::Completed);
        assert_eq!(final_phase.agent_exit_code(), 0);
    }

    #[test]
    fn emits_exact_agent_exit_codes_10_11_12_13() {
        // 10: Crash during warmup
        let mut s10 = RunStateMachine::new();
        s10.on_process_spawned();
        assert_eq!(s10.on_process_exit(Some(0xC000_0005u32 as i64)).agent_exit_code(), 10);

        // 11: Swapchain presented frames but all captures failed blank entropy guard
        let mut s11 = RunStateMachine::new();
        s11.on_process_spawned();
        s11.on_second_tick(6.0, 30.0, Some(false));
        assert_eq!(s11.on_timeout().agent_exit_code(), 11);

        // 12: Timeout during warmup
        let mut s12 = RunStateMachine::new();
        s12.on_process_spawned();
        s12.on_second_tick(10.0, 0.2, None);
        assert_eq!(s12.on_timeout().agent_exit_code(), 12);

        // 13: Crash during active gameplay
        let mut s13 = RunStateMachine::new();
        s13.on_process_spawned();
        s13.on_second_tick(7.0, 45.0, Some(true));
        assert_eq!(s13.on_process_exit(Some(0x887A_0005u32 as i64)).agent_exit_code(), 13);

        // Cloaked/headless swapchain with sustained >= 2.0 FPS transitions to Active after 3s even without GDI capture
        let mut cloaked = RunStateMachine::new();
        cloaked.on_process_spawned();
        cloaked.on_second_tick(8.0, 29.5, None);
        cloaked.on_second_tick(9.0, 30.1, None);
        assert_eq!(cloaked.phase(), RunPhase::Warmup);
        cloaked.on_second_tick(10.0, 30.0, None);
        assert_eq!(cloaked.phase(), RunPhase::Active);
        assert_eq!(cloaked.shader_warmup_sec(), Some(10.0));
        assert_eq!(cloaked.on_process_exit(Some(0xC000_0409u32 as i64)).agent_exit_code(), 13);
    }

    #[test]
    fn classifies_windows_crash_codes_and_oom() {
        assert_eq!(classify_crash(Some(0), false, 50.0, 50.0), "clean_exit");
        assert_eq!(classify_crash(None, true, 50.0, 50.0), "timeout_stopped");
        assert_eq!(classify_crash(Some(0xC000_0005u32 as i64), false, 50.0, 50.0), "access_violation");
        assert_eq!(classify_crash(Some(0xC000_00FDu32 as i64), false, 50.0, 50.0), "stack_overflow");
        assert_eq!(classify_crash(Some(0x887A_0005u32 as i64), false, 50.0, 50.0), "dxgi_device_hung_or_removed");
        assert_eq!(classify_crash(Some(0xE043_4352u32 as i64), false, 50.0, 50.0), "clr_managed_exception");
        assert_eq!(classify_crash(Some(1), false, 98.5, 60.0), "oom_suspected");
        assert_eq!(classify_crash(Some(1), false, 40.0, 99.0), "oom_suspected");
    }
}
