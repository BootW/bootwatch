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

    /// Returns all active PIDs belonging to this Job Object process tree (root + children).
    pub fn tracked_pids(&self) -> Vec<u32> {
        #[cfg(windows)]
        if let Some(job) = self.job_handle {
            if let Ok(pids) = query_job_pids(job) {
                if !pids.is_empty() {
                    return pids;
                }
            }
        }
        vec![self.root_pid]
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
