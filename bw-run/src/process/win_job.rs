use std::process::{Child, Command, Stdio};

/// Launches a target command inside a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
/// so all child/grandchild processes are tracked and cleanly terminated when `bw-run` exits.
pub struct ManagedProcess {
    pub child: Child,
    pub root_pid: u32,
    #[cfg(windows)]
    job_handle: Option<windows::Win32::Foundation::HANDLE>,
}

impl ManagedProcess {
    pub fn spawn(program: &str, args: &[String]) -> Result<Self, String> {
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("Failed to spawn target executable: {}", e))?;

        let root_pid = child.id();

        #[cfg(windows)]
        let job_handle = attach_win32_job_object(&child).ok();

        Ok(Self {
            child,
            root_pid,
            #[cfg(windows)]
            job_handle,
        })
    }

    /// Returns all active PIDs belonging to this process tree (Win32 Job Object + ToolHelp descendant walk).
    pub fn tracked_pids(&self) -> Vec<u32> {
        let mut out: Vec<u32> = vec![self.root_pid];
        #[cfg(windows)]
        {
            if let Some(job) = self.job_handle {
                if let Ok(pids) = query_job_pids(job) {
                    for pid in pids {
                        if !out.contains(&pid) {
                            out.push(pid);
                        }
                    }
                }
            }
            for pid in query_descendant_pids(self.root_pid) {
                if !out.contains(&pid) {
                    out.push(pid);
                }
            }
        }
        out
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(job) = self.job_handle.take() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(job);
            }
        }
    }
}

#[cfg(windows)]
fn attach_win32_job_object(child: &Child) -> Result<windows::Win32::Foundation::HANDLE, String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(None, None)
            .map_err(|e| format!("CreateJobObjectW failed: {}", e))?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(|e| format!("SetInformationJobObject failed: {}", e))?;

        let proc_handle = HANDLE(child.as_raw_handle() as *mut _);
        AssignProcessToJobObject(job, proc_handle)
            .map_err(|e| format!("AssignProcessToJobObject failed: {}", e))?;
        Ok(job)
    }
}

#[cfg(windows)]
fn query_job_pids(job: windows::Win32::Foundation::HANDLE) -> Result<Vec<u32>, String> {
    use windows::Win32::System::JobObjects::{
        JobObjectBasicProcessIdList, QueryInformationJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    };

    // Room for up to 64 child PIDs in the process tree
    let mut buf = vec![0u8; std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() + 64 * std::mem::size_of::<usize>()];
    unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicProcessIdList,
            buf.as_mut_ptr() as *mut _,
            buf.len() as u32,
            None,
        )
        .map_err(|e| format!("QueryInformationJobObject failed: {}", e))?;

        let list = &*(buf.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST);
        let count = list.NumberOfProcessIdsInList.min(64) as usize;
        let ptr = list.ProcessIdList.as_ptr();
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            out.push(*ptr.add(i) as u32);
        }
        Ok(out)
    }
}

#[cfg(windows)]
fn query_descendant_pids(root_pid: u32) -> Vec<u32> {
    use std::collections::{HashMap, VecDeque};
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return Vec::new();
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                children_by_parent
                    .entry(entry.th32ParentProcessID)
                    .or_default()
                    .push(entry.th32ProcessID);
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }

    let mut visited = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_pid);
    while let Some(pid) = queue.pop_front() {
        if let Some(kids) = children_by_parent.get(&pid) {
            for &kid in kids {
                if !visited.contains(&kid) && kid != root_pid {
                    visited.push(kid);
                    queue.push_back(kid);
                }
            }
        }
    }
    visited
}

/// True when `pid` was created at or after `since` (used to tell a freshly launched title apart
/// from presenters that were already running). Unknown/inaccessible processes return false.
#[cfg(windows)]
pub fn process_started_after(pid: u32, since: std::time::SystemTime) -> bool {
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    let Ok(since_unix) = since.duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let (mut created, mut exited, mut kernel, mut user) =
            (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user).is_ok();
        let _ = CloseHandle(handle);
        if !ok {
            return false;
        }
        // FILETIME: 100 ns ticks since 1601-01-01.
        let ticks = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
        const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
        let created_unix_secs = (ticks / 10_000_000).saturating_sub(EPOCH_DIFF_SECS);
        // 2s slack for clock granularity between spawn and process creation.
        created_unix_secs + 2 >= since_unix.as_secs()
    }
}

#[cfg(not(windows))]
pub fn process_started_after(_pid: u32, _since: std::time::SystemTime) -> bool {
    false
}

/// Whether bw-run itself runs elevated (PresentMon's ETW session needs it, or membership in
/// "Performance Log Users"). `None` when it cannot be determined.
#[cfg(windows)]
pub fn process_is_elevated() -> Option<bool> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok.then_some(elevation.TokenIsElevated != 0)
    }
}

#[cfg(not(windows))]
pub fn process_is_elevated() -> Option<bool> {
    None
}
