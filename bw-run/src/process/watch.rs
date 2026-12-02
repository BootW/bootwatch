use std::collections::HashSet;

/// Passive `--watch` mode helper: detects newly spawned 3D-presenting processes
/// observed in the PresentMon ETW stream that did not exist prior to `--watch` start.
pub struct WatchSession {
    baseline_pids: HashSet<u32>,
    locked_pid: Option<u32>,
}

impl WatchSession {
    pub fn new(baseline_pids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            baseline_pids: baseline_pids.into_iter().collect(),
            locked_pid: None,
        }
    }

    pub fn locked_pid(&self) -> Option<u32> {
        self.locked_pid
    }

    /// Locks onto the first newly spawned PID presenting DX11/DX12/Vulkan frames.
    pub fn observe_presenting_pid(&mut self, pid: u32) -> Option<u32> {
        if let Some(existing) = self.locked_pid {
            return if existing == pid { Some(pid) } else { None };
        }
        if !self.baseline_pids.contains(&pid) && pid > 4 {
            self.locked_pid = Some(pid);
            return Some(pid);
        }
        None
    }
}
