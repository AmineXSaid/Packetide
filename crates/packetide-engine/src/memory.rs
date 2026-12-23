//! How much memory a worker uses and the computer has left.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// What the worker has allocated, swapped out or not.
    pub worker: u64,
    pub available: u64,
    pub total: u64,
}

/// What is left for the rest of the computer when a worker is stopped from growing.
pub fn reserve(total: u64) -> u64 {
    (total / 8).min(1 << 30)
}

impl Sample {
    /// The computer is about to run out, and the worker is a good part of why.
    pub fn critical(&self) -> bool {
        self.available < reserve(self.total) && self.worker > self.total / 8
    }

    /// What the worker can grow to.
    pub fn room(&self) -> u64 {
        (self.worker + self.available).saturating_sub(reserve(self.total))
    }
}

/// `limit` stands in for the computer's memory (tests).
pub fn sample(child: &std::process::Child, limit: Option<u64>) -> Option<Sample> {
    let worker = worker_memory(child)?;
    let (total, available) = match limit {
        Some(l) => (l, l.saturating_sub(worker)),
        None => system()?,
    };
    Some(Sample {
        worker,
        available,
        total,
    })
}

/// The value in kB after `key` in a /proc file, in bytes.
#[cfg(target_os = "linux")]
fn proc_value(text: &str, key: &str) -> Option<u64> {
    let v = text.lines().find_map(|l| l.strip_prefix(key))?;
    let kb: u64 = v.trim().trim_end_matches(" kB").trim().parse().ok()?;
    Some(kb * 1024)
}

#[cfg(target_os = "linux")]
fn worker_memory(child: &std::process::Child) -> Option<u64> {
    let t = std::fs::read_to_string(format!("/proc/{}/status", child.id())).ok()?;
    Some(proc_value(&t, "VmRSS:")? + proc_value(&t, "VmSwap:").unwrap_or(0))
}

#[cfg(target_os = "linux")]
fn system() -> Option<(u64, u64)> {
    let t = std::fs::read_to_string("/proc/meminfo").ok()?;
    Some((
        proc_value(&t, "MemTotal:")?,
        proc_value(&t, "MemAvailable:")?,
    ))
}

#[cfg(windows)]
fn worker_memory(child: &std::process::Child) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::ProcessStatus::*;
    // SAFETY: a plain query on a process handle we own; the struct says how large it is.
    unsafe {
        let mut c: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        let size = std::mem::size_of_val(&c) as u32;
        c.cb = size;
        let ok = GetProcessMemoryInfo(child.as_raw_handle() as _, &mut c as *mut _ as *mut _, size);
        // Wine leaves PrivateUsage at 0.
        (ok != 0).then_some(c.PrivateUsage.max(c.WorkingSetSize) as u64)
    }
}

#[cfg(windows)]
fn system() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::SystemInformation::*;
    // SAFETY: as above.
    unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = std::mem::size_of_val(&m) as u32;
        // Allocations fail once the commit limit is reached, however much RAM is free.
        (GlobalMemoryStatusEx(&mut m) != 0)
            .then_some((m.ullTotalPhys, m.ullAvailPhys.min(m.ullAvailPageFile)))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn worker_memory(_: &std::process::Child) -> Option<u64> {
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
fn system() -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1 << 30;

    #[test]
    fn critical_only_when_the_worker_is_to_blame() {
        let s = |worker, available, total| Sample {
            worker: worker * GB,
            available,
            total: total * GB,
        };
        assert!(!s(9, 4 * GB, 16).critical());
        assert!(s(9, GB / 2, 16).critical());
        // Something else fills the memory: stopping the worker wouldn't help.
        assert!(!s(1, GB / 2, 16).critical());
        assert_eq!(s(4, 3 * GB, 8).room(), 6 * GB);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn a_child_process_can_be_measured() {
        let mut c = std::process::Command::new(if cfg!(windows) { "cmd" } else { "cat" })
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let s = sample(&c, None).unwrap();
        assert!(s.worker > 0 && s.worker < GB, "{s:?}");
        assert!(s.available > 0 && s.available <= s.total, "{s:?}");
        let _ = c.kill();
        let _ = c.wait();
    }
}
