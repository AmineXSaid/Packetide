//! Starting a worker process that can't outlive the app.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub struct WorkerProc {
    pub child: Child,
    pub stdin: ChildStdin,
    #[cfg(windows)]
    _job: Job,
}

/// Finds the worker: `PACKETIDE_WORKER`, else `worker/packetide-worker[.exe]` next to the app.
pub fn find_worker() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PACKETIDE_WORKER") {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let name = if cfg!(windows) {
        "packetide-worker.exe"
    } else {
        "packetide-worker"
    };
    let p = exe.parent()?.join("worker").join(name);
    p.is_file().then_some(p)
}

/// How a worker that closed its output ended. It has normally exited by then, or is about
/// to (a core dump can take a moment); one that hasn't is stopped rather than waited for.
pub fn reap(child: &mut Child) -> io::Result<ExitStatus> {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(5) {
        if let Some(s) = child.try_wait()? {
            return Ok(s);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = child.kill();
    child.wait()
}

/// True if the worker died of a crash (a fault or an abort), as opposed to exiting or
/// being stopped from outside (killed by the OS for memory, Task Manager, `kill`).
pub fn is_crash(status: &std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        // SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV
        matches!(status.signal(), Some(4 | 5 | 6 | 7 | 8 | 11))
    }
    #[cfg(windows)]
    {
        // NTSTATUS errors (access violation, stack overflow, heap corruption, fail-fast),
        // STATUS_FATAL_APP_EXIT, and the worker's own exit code after abort()
        // (PI_EXIT_ABORT: it replaces abort()'s 3, which is also WS_EXIT_INVALID_FILE).
        status
            .code()
            .is_some_and(|c| (c as u32) >= 0xC000_0000 || c as u32 == 0x4000_0015 || c == 134)
    }
}

/// True if the worker exited by itself with an error code (bad option, unreadable file).
/// Unix only: on Windows a kill from outside also sets a code, so the worker marks its
/// deliberate exits in the breadcrumb instead.
pub fn is_deliberate_exit(status: &std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    {
        status.code().is_some_and(|c| c != 0)
    }
    #[cfg(windows)]
    {
        let _ = status;
        false
    }
}

pub fn spawn(
    worker: &Path,
    args: &[OsString],
    log: &Path,
) -> io::Result<(WorkerProc, BufReader<ChildStdout>)> {
    let mut cmd = Command::new(worker);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(
            File::create(log)
                .map(Stdio::from)
                .unwrap_or_else(|_| Stdio::null()),
        );
    if let Some(dir) = worker.parent() {
        cmd.current_dir(dir);
    }
    // No PR_SET_PDEATHSIG on Linux: it fires when the spawning *thread* exits, and
    // workers are respawned from reader threads. The worker stops on stdin EOF instead,
    // which also happens when the app is killed.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    #[cfg(windows)]
    let job = match Job::assign(&child) {
        Ok(j) => j,
        Err(e) => {
            // Without the job the worker could outlive the app: don't keep it.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = BufReader::with_capacity(1 << 20, child.stdout.take().expect("piped stdout"));
    Ok((
        WorkerProc {
            child,
            stdin,
            #[cfg(windows)]
            _job: job,
        },
        stdout,
    ))
}

/// A kill-on-close Job Object: closing it (app exit, crash) kills the worker.
#[cfg(windows)]
struct Job(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for Job {}

#[cfg(windows)]
impl Job {
    fn assign(child: &Child) -> io::Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::*;
        // SAFETY: plain Win32 calls on handles we own; the struct is zero-initialised.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
                || AssignProcessToJobObject(job, child.as_raw_handle() as _) == 0
            {
                let e = io::Error::last_os_error();
                windows_sys::Win32::Foundation::CloseHandle(job);
                return Err(e);
            }
            Ok(Job(job))
        }
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}
