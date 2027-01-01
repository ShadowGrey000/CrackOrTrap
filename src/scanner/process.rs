//! Finds and runs bundled tools so that none of their processes outlives a scan.

use super::*;

/// Locate a bundled standalone tool (`capa.exe`, `floss.exe`, `die/diec.exe`, `die/die.exe`) in `tools/` next to our binary or in `PATH`.
pub fn find_bundled_tool(tool_name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p1 = dir.join("tools").join(tool_name);
            if p1.is_file() {
                return Some(p1);
            }
            let p2 = dir.join(tool_name);
            if p2.is_file() {
                return Some(p2);
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let p3 = cwd.join("tools").join(tool_name);
        if p3.is_file() {
            return Some(p3);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join(tool_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::ptr;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[allow(dead_code)]
    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[allow(dead_code)]
    #[repr(C)]
    pub(super) struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    pub(super) struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    /// Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    /// Assigning a spawned scanner (including PyInstaller `--onefile` tools like
    /// `capa.exe` and `floss.exe`) ensures every child and grandchild process in
    /// the tree is terminated when the job drops or if CrackOrTrap exits.
    pub(super) struct ProcessJob(*mut c_void);

    unsafe impl Send for ProcessJob {}

    impl ProcessJob {
        pub(super) fn new() -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(ptr::null(), ptr::null());
                if job.is_null() {
                    return None;
                }
                let mut info: JobObjectExtendedLimitInformation = zeroed();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_info = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok_info == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(Self(job))
            }
        }

        pub(super) fn assign(&self, child: &Child) -> bool {
            if self.0.is_null() {
                return false;
            }
            unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle()) != 0 }
        }

        pub(super) fn terminate(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.0, 1);
                    let _ = CloseHandle(self.0);
                }
                self.0 = ptr::null_mut();
            }
        }
    }

    impl Drop for ProcessJob {
        fn drop(&mut self) {
            self.terminate();
        }
    }

    /// Fallback tree killer if Job Object assignment was unavailable.
    pub(super) fn taskkill_tree(pid: u32) {
        let mut cmd = Command::new("taskkill.exe");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();
    }
}

pub(crate) struct ScannerChild {
    pub(crate) child: Child,
    #[cfg(windows)]
    job: Option<win_job::ProcessJob>,
}

impl ScannerChild {
    pub(crate) fn spawn(mut cmd: Command, exe: &Path) -> Result<Self> {
        #[cfg(windows)]
        let job = win_job::ProcessJob::new();

        let child = cmd
            .spawn()
            .with_context(|| format!("Failed launching {}", exe.display()))?;

        #[cfg(windows)]
        let job = job.filter(|j| j.assign(&child));

        Ok(Self {
            child,
            #[cfg(windows)]
            job,
        })
    }
}

impl Drop for ScannerChild {
    fn drop(&mut self) {
        #[cfg(windows)]
        let had_job = if let Some(mut job) = self.job.take() {
            // Always terminate the entire job tree (kills PyInstaller child/grandchild processes too).
            job.terminate();
            true
        } else {
            false
        };

        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            #[cfg(windows)]
            if !had_job {
                win_job::taskkill_tree(self.child.id());
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Keep the child (and its entire Windows process tree) owned by the scanner future
/// so finishing, timing out, skipping, cancelling, or closing the app stops every process cleanly.
pub(super) async fn run_silent_tool(
    exe: PathBuf,
    args: impl IntoIterator<Item = String>,
    timeout_secs: Option<u64>,
) -> Result<(Option<i32>, String, String, bool)> {
    let mut cmd = Command::new(&exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = ScannerChild::spawn(cmd, &exe)?;

    fn read_pipe(mut pipe: impl Read + Send + 'static) -> tokio::task::JoinHandle<Vec<u8>> {
        tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    }
    let stdout = read_pipe(child.child.stdout.take().context("Missing scanner stdout")?);
    let stderr = read_pipe(child.child.stderr.take().context("Missing scanner stderr")?);

    let started = Instant::now();
    let exit_code = loop {
        if let Some(status) = child.child.try_wait()? {
            break status.code();
        }
        if timeout_secs.is_some_and(|secs| started.elapsed() >= Duration::from_secs(secs)) {
            drop(child);
            return Ok((None, String::new(), String::new(), true));
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let (out_bytes, err_bytes) = tokio::try_join!(stdout, stderr)?;
    drop(child);
    Ok((
        exit_code,
        String::from_utf8_lossy(&out_bytes).to_string(),
        String::from_utf8_lossy(&err_bytes).to_string(),
        false,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_job_object_struct_sizes_match_win32_abi() {
        use std::mem::size_of;
        if cfg!(target_pointer_width = "64") {
            assert_eq!(size_of::<win_job::JobObjectBasicLimitInformation>(), 64);
            assert_eq!(size_of::<win_job::JobObjectExtendedLimitInformation>(), 144);
        } else {
            assert_eq!(size_of::<win_job::JobObjectBasicLimitInformation>(), 48);
            assert_eq!(size_of::<win_job::JobObjectExtendedLimitInformation>(), 112);
        }
    }
}
