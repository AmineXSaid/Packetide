use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const SLAB_SIZE: usize = 64 * 1024;
pub const DEFAULT_MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

#[cfg(unix)]
mod platform {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::fs::FileExt;
    use std::path::Path;

    pub struct PositionalReader {
        file: File,
    }

    impl PositionalReader {
        pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
            let file = OpenOptions::new().read(true).open(path)?;
            Ok(Self { file })
        }

        pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            offset.checked_add(buf.len() as u64).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "positional read offset overflow",
                )
            })?;
            let mut total = 0usize;
            while total < buf.len() {
                let cur_offset = offset.checked_add(total as u64).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "positional read offset overflow",
                    )
                })?;
                match self.file.read_at(&mut buf[total..], cur_offset) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(total)
        }

        pub fn file_len(&self) -> io::Result<u64> {
            Ok(self.file.metadata()?.len())
        }

        pub fn set_io_priority_low(&self) -> io::Result<()> {
            // Unix equivalent: advisory hint (best-effort) or no-op across platforms.
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::io::AsRawFd;
                unsafe {
                    let _ =
                        libc::posix_fadvise(self.file.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM);
                }
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, ERROR_IO_PENDING, GENERIC_READ, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_FLAG_RANDOM_ACCESS, FILE_IO_PRIORITY_HINT_INFO,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIoPriorityHintInfo,
        GetFileSizeEx, IoPriorityHintLow, OPEN_EXISTING, ReadFile, SetFileInformationByHandle,
    };
    use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::CreateEventW;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub struct PositionalReader {
        handle: HANDLE,
    }

    // Safety: PositionalReader uses stateless OVERLAPPED I/O with per-call stack OVERLAPPED
    // structs and per-call event handles, never mutating a shared file pointer.
    unsafe impl Send for PositionalReader {}
    unsafe impl Sync for PositionalReader {}

    impl Drop for PositionalReader {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    impl PositionalReader {
        pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
            let normalized = super::normalize_windows_open_path(path.as_ref());
            let mut wide: Vec<u16> = normalized.as_os_str().encode_wide().collect();
            wide.push(0);

            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS,
                    std::ptr::null_mut(),
                )
            };

            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(io::Error::last_os_error());
            }

            Ok(Self { handle })
        }

        pub fn set_io_priority_low(&self) -> io::Result<()> {
            let info = FILE_IO_PRIORITY_HINT_INFO {
                PriorityHint: IoPriorityHintLow,
            };
            let ok = unsafe {
                SetFileInformationByHandle(
                    self.handle,
                    FileIoPriorityHintInfo,
                    &info as *const FILE_IO_PRIORITY_HINT_INFO as *const c_void,
                    std::mem::size_of::<FILE_IO_PRIORITY_HINT_INFO>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn file_len(&self) -> io::Result<u64> {
            let mut size: i64 = 0;
            let ok = unsafe { GetFileSizeEx(self.handle, &mut size) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(size.max(0) as u64)
        }

        pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            offset.checked_add(buf.len() as u64).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "positional read offset overflow",
                )
            })?;

            let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _event_guard = HandleGuard(event);

            let mut total = 0usize;
            while total < buf.len() {
                let cur_offset = offset.checked_add(total as u64).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "positional read offset overflow",
                    )
                })?;
                let chunk_len = (buf.len() - total).min(u32::MAX as usize) as u32;

                let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
                overlapped.Anonymous.Anonymous.Offset = cur_offset as u32;
                overlapped.Anonymous.Anonymous.OffsetHigh = (cur_offset >> 32) as u32;
                overlapped.hEvent = event;

                let mut bytes_read: u32 = 0;
                let ok = unsafe {
                    ReadFile(
                        self.handle,
                        buf[total..].as_mut_ptr(),
                        chunk_len,
                        &mut bytes_read,
                        &mut overlapped,
                    )
                };

                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_IO_PENDING {
                        let wait_ok = unsafe {
                            GetOverlappedResult(self.handle, &overlapped, &mut bytes_read, 1)
                        };
                        if wait_ok == 0 {
                            let wait_err = unsafe { GetLastError() };
                            if wait_err == ERROR_HANDLE_EOF {
                                break;
                            }
                            return Err(io::Error::from_raw_os_error(wait_err as i32));
                        }
                    } else if err == ERROR_HANDLE_EOF {
                        break;
                    } else {
                        return Err(io::Error::from_raw_os_error(err as i32));
                    }
                }

                if bytes_read == 0 {
                    break;
                }
                total += bytes_read as usize;
            }

            Ok(total)
        }
    }
}

pub use platform::PositionalReader;

#[cfg(any(windows, test))]
fn lexical_clean_win_tail(tail: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("\\")
}

#[cfg(any(windows, test))]
fn normalize_windows_path_str(raw: &str, force_prefix: bool) -> String {
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return raw.to_string();
    }

    let replaced = raw.replace('/', "\\");
    if let Some(unc_rest) = replaced.strip_prefix(r"\\") {
        let mut iter = unc_rest.splitn(3, '\\');
        let server = iter.next().unwrap_or("");
        let share = iter.next().unwrap_or("");
        let tail = iter.next().unwrap_or("");
        if !server.is_empty() && !share.is_empty() {
            let cleaned_tail = lexical_clean_win_tail(tail);
            if cleaned_tail.is_empty() {
                return format!(r"\\?\UNC\{server}\{share}");
            }
            return format!(r"\\?\UNC\{server}\{share}\{cleaned_tail}");
        }
        return format!(r"\\?\UNC\{unc_rest}");
    }

    let bytes = replaced.as_bytes();
    let is_drive_abs =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';

    if is_drive_abs && (force_prefix || replaced.len() >= 248) {
        let drive = &replaced[..2];
        let cleaned_tail = lexical_clean_win_tail(&replaced[3..]);
        if cleaned_tail.is_empty() {
            return format!(r"\\?\{drive}\");
        }
        return format!(r"\\?\{drive}\{cleaned_tail}");
    }

    replaced
}

/// Opens `path` for one front-to-back pass with a sequential read-ahead hint and low I/O
/// priority (Windows: `FILE_FLAG_SEQUENTIAL_SCAN` + `IoPriorityHintLow`; Linux:
/// `POSIX_FADV_SEQUENTIAL` + idle I/O class for the calling thread). Hints are best-effort.
pub fn open_sequential_low(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_SEQUENTIAL_SCAN, FILE_IO_PRIORITY_HINT_INFO, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, FileIoPriorityHintInfo, IoPriorityHintLow,
            OPEN_EXISTING, SetFileInformationByHandle,
        };
        let normalized = normalize_windows_open_path(path);
        let mut wide: Vec<u16> = normalized.as_os_str().encode_wide().collect();
        wide.push(0);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let info = FILE_IO_PRIORITY_HINT_INFO {
            PriorityHint: IoPriorityHintLow,
        };
        unsafe {
            SetFileInformationByHandle(
                handle,
                FileIoPriorityHintInfo,
                &info as *const FILE_IO_PRIORITY_HINT_INFO as *const std::ffi::c_void,
                std::mem::size_of::<FILE_IO_PRIORITY_HINT_INFO>() as u32,
            );
            Ok(std::fs::File::from_raw_handle(handle as _))
        }
    }
    #[cfg(not(windows))]
    {
        let file = std::fs::File::open(path)?;
        #[cfg(target_os = "linux")]
        unsafe {
            use std::os::unix::io::AsRawFd;
            let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
            // ioprio_set(IOPRIO_WHO_PROCESS, 0 = calling thread, IOPRIO_CLASS_IDLE << 13).
            let _ = libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13);
        }
        Ok(file)
    }
}

#[cfg(windows)]
fn normalize_windows_open_path(path: &Path) -> std::path::PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path.to_path_buf();
    }

    if let Ok(canon) = std::fs::canonicalize(path) {
        let canon_str = canon.to_string_lossy();
        let norm = normalize_windows_path_str(&canon_str, true);
        return std::path::PathBuf::from(norm);
    }

    let candidate = if path.is_relative() && raw.len() >= 248 {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let cand_str = candidate.to_string_lossy();
    let force_prefix = cand_str.len() >= 248;
    std::path::PathBuf::from(normalize_windows_path_str(&cand_str, force_prefix))
}

impl PositionalReader {
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let n = self.read_at(offset, buf)?;
        if n < buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "short positional read at offset {offset}: expected {} bytes, got {n}",
                    buf.len()
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    pub cached_slabs: usize,
    pub cached_bytes: usize,
    pub max_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

struct LruNode {
    slab_idx: u64,
    data: Box<[u8; SLAB_SIZE]>,
    valid_len: usize,
    active: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

struct SlabCacheInner {
    max_slabs: usize,
    map: HashMap<u64, usize>,
    nodes: Vec<LruNode>,
    free_list: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    evictions: u64,
    invalidation_epoch: u64,
}

impl SlabCacheInner {
    fn new(max_slabs: usize) -> Self {
        Self {
            max_slabs: max_slabs.max(1),
            map: HashMap::with_capacity(max_slabs.min(1024)),
            nodes: Vec::with_capacity(max_slabs.min(1024)),
            free_list: Vec::new(),
            head: None,
            tail: None,
            evictions: 0,
            invalidation_epoch: 0,
        }
    }

    fn unlink(&mut self, idx: usize) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;

        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else {
            self.head = next;
        }

        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            self.tail = prev;
        }

        self.nodes[idx].prev = None;
        self.nodes[idx].next = None;
    }

    fn push_front(&mut self, idx: usize) {
        self.nodes[idx].prev = None;
        self.nodes[idx].next = self.head;
        if let Some(old_head) = self.head {
            self.nodes[old_head].prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn touch(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn insert_or_update(&mut self, slab_idx: u64, buf: &[u8], valid_len: usize) {
        debug_assert!(valid_len <= SLAB_SIZE);
        if let Some(&node_idx) = self.map.get(&slab_idx) {
            self.nodes[node_idx].data[..valid_len].copy_from_slice(&buf[..valid_len]);
            self.nodes[node_idx].valid_len = valid_len;
            self.nodes[node_idx].active = true;
            self.touch(node_idx);
        } else if let Some(reuse_idx) = self.free_list.pop() {
            self.nodes[reuse_idx].slab_idx = slab_idx;
            self.nodes[reuse_idx].data[..valid_len].copy_from_slice(&buf[..valid_len]);
            self.nodes[reuse_idx].valid_len = valid_len;
            self.nodes[reuse_idx].active = true;
            self.push_front(reuse_idx);
            self.map.insert(slab_idx, reuse_idx);
        } else if self.nodes.len() < self.max_slabs {
            let mut data = vec![0u8; SLAB_SIZE].into_boxed_slice();
            data[..valid_len].copy_from_slice(&buf[..valid_len]);
            let data: Box<[u8; SLAB_SIZE]> =
                data.try_into().expect("slice length matches SLAB_SIZE");
            let idx = self.nodes.len();
            self.nodes.push(LruNode {
                slab_idx,
                data,
                valid_len,
                active: true,
                prev: None,
                next: None,
            });
            self.push_front(idx);
            self.map.insert(slab_idx, idx);
        } else if let Some(evict_idx) = self.tail {
            assert!(self.nodes[evict_idx].active);
            let old_slab = self.nodes[evict_idx].slab_idx;
            self.map.remove(&old_slab);
            self.unlink(evict_idx);
            self.evictions += 1;

            self.nodes[evict_idx].slab_idx = slab_idx;
            self.nodes[evict_idx].data[..valid_len].copy_from_slice(&buf[..valid_len]);
            self.nodes[evict_idx].valid_len = valid_len;
            self.nodes[evict_idx].active = true;
            self.push_front(evict_idx);
            self.map.insert(slab_idx, evict_idx);
        }

        debug_assert!(self.nodes.len() <= self.max_slabs);
        debug_assert_eq!(self.map.len() + self.free_list.len(), self.nodes.len());
    }

    fn invalidate_from(&mut self, offset: u64) {
        self.invalidation_epoch = self.invalidation_epoch.wrapping_add(1);
        let start_slab = offset / SLAB_SIZE as u64;
        if !self.map.keys().any(|&k| k >= start_slab) {
            return;
        }
        let to_remove: Vec<(u64, usize)> = self
            .map
            .iter()
            .filter(|&(&slab_idx, _)| slab_idx >= start_slab)
            .map(|(&slab_idx, &node_idx)| (slab_idx, node_idx))
            .collect();

        for (slab_idx, node_idx) in to_remove {
            self.map.remove(&slab_idx);
            self.unlink(node_idx);
            self.nodes[node_idx].valid_len = 0;
            self.nodes[node_idx].active = false;
            self.free_list.push(node_idx);
        }

        debug_assert_eq!(self.map.len() + self.free_list.len(), self.nodes.len());
    }

    fn invalidate_all(&mut self) {
        self.invalidation_epoch = self.invalidation_epoch.wrapping_add(1);
        self.map.clear();
        self.nodes.clear();
        self.free_list.clear();
        self.head = None;
        self.tail = None;
    }
}

pub struct SlabCacheReader {
    reader: Arc<PositionalReader>,
    /// When set, `file_len` reports at most this many bytes (Pass 0 lets the indexer see only
    /// what the sequential reader has already pulled into the OS cache).
    len_limit: Option<Arc<AtomicU64>>,
    cache: Mutex<SlabCacheInner>,
    scratch_pool: Mutex<Vec<Box<[u8; SLAB_SIZE]>>>,
    max_bytes: usize,
    hits: AtomicU64,
    misses: AtomicU64,
    invalidation_epoch: AtomicU64,
}

struct ScratchGuard<'a> {
    pool: &'a Mutex<Vec<Box<[u8; SLAB_SIZE]>>>,
    buf: Option<Box<[u8; SLAB_SIZE]>>,
}

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take()
            && let Ok(mut pool) = self.pool.lock()
            && pool.len() < 16
        {
            pool.push(buf);
        }
    }
}

impl SlabCacheReader {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let reader = Arc::new(PositionalReader::open(path)?);
        Ok(Self::new(reader))
    }

    pub fn new(reader: Arc<PositionalReader>) -> Self {
        Self::with_max_bytes(reader, DEFAULT_MAX_CACHE_BYTES)
    }

    pub fn with_max_bytes(reader: Arc<PositionalReader>, max_bytes: usize) -> Self {
        let max_slabs = (max_bytes / SLAB_SIZE).max(1);
        Self {
            reader,
            len_limit: None,
            cache: Mutex::new(SlabCacheInner::new(max_slabs)),
            scratch_pool: Mutex::new(Vec::new()),
            max_bytes: max_slabs * SLAB_SIZE,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            invalidation_epoch: AtomicU64::new(0),
        }
    }

    fn acquire_scratch(&self) -> ScratchGuard<'_> {
        let existing = self
            .scratch_pool
            .lock()
            .ok()
            .and_then(|mut pool| pool.pop());
        let buf = existing.unwrap_or_else(|| {
            vec![0u8; SLAB_SIZE]
                .into_boxed_slice()
                .try_into()
                .expect("slice length matches SLAB_SIZE")
        });
        ScratchGuard {
            pool: &self.scratch_pool,
            buf: Some(buf),
        }
    }

    pub fn positional(&self) -> &PositionalReader {
        &self.reader
    }

    pub fn file_len(&self) -> io::Result<u64> {
        let len = self.reader.file_len()?;
        Ok(match &self.len_limit {
            Some(l) => len.min(l.load(Ordering::Acquire)),
            None => len,
        })
    }

    /// Caps what [`Self::file_len`] reports to the value of `limit`.
    pub fn with_len_limit(mut self, limit: Arc<AtomicU64>) -> Self {
        self.len_limit = Some(limit);
        self
    }

    pub fn set_io_priority_low(&self) -> io::Result<()> {
        self.reader.set_io_priority_low()
    }

    pub fn allocated_node_count(&self) -> usize {
        let inner = self.cache.lock().expect("slab cache mutex poisoned");
        inner.nodes.len()
    }

    /// Invalidates cached slabs from `offset` onward (used when tailing a growing or overwritten tail).
    pub fn invalidate_from(&self, offset: u64) {
        let mut inner = self.cache.lock().expect("slab cache mutex poisoned");
        inner.invalidate_from(offset);
        self.invalidation_epoch
            .store(inner.invalidation_epoch, Ordering::Release);
    }

    pub fn invalidate_all(&self) {
        let mut inner = self.cache.lock().expect("slab cache mutex poisoned");
        inner.invalidate_all();
        self.invalidation_epoch
            .store(inner.invalidation_epoch, Ordering::Release);
    }

    pub fn stats(&self) -> CacheStats {
        let inner = self.cache.lock().expect("slab cache mutex poisoned");
        CacheStats {
            cached_slabs: inner.map.len(),
            cached_bytes: inner.map.len() * SLAB_SIZE,
            max_bytes: self.max_bytes,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: inner.evictions,
        }
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        offset.checked_add(buf.len() as u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "slab cache read offset overflow",
            )
        })?;

        let mut total = 0usize;
        while total < buf.len() {
            let cur_off = offset.checked_add(total as u64).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "slab cache read offset overflow",
                )
            })?;
            let slab_idx = cur_off / SLAB_SIZE as u64;
            let in_slab = (cur_off % SLAB_SIZE as u64) as usize;
            let want = (buf.len() - total).min(SLAB_SIZE - in_slab);

            let epoch_before;
            {
                let mut inner = self.cache.lock().expect("slab cache mutex poisoned");
                if let Some(&node_idx) = inner.map.get(&slab_idx) {
                    debug_assert!(inner.nodes[node_idx].active);
                    let valid_len = inner.nodes[node_idx].valid_len;
                    if valid_len == SLAB_SIZE || in_slab + want <= valid_len {
                        let avail = valid_len.saturating_sub(in_slab);
                        let copy = want.min(avail);
                        if copy > 0 {
                            buf[total..total + copy].copy_from_slice(
                                &inner.nodes[node_idx].data[in_slab..in_slab + copy],
                            );
                            inner.touch(node_idx);
                            self.hits.fetch_add(1, Ordering::Relaxed);
                            total += copy;
                            if valid_len < SLAB_SIZE && in_slab + copy == valid_len {
                                break;
                            }
                            continue;
                        }
                    }
                }
                epoch_before = inner.invalidation_epoch;
            }

            // Cache miss or partial EOF slab that may have grown on disk: read outside the lock.
            self.misses.fetch_add(1, Ordering::Relaxed);
            let slab_base = slab_idx * SLAB_SIZE as u64;
            let mut scratch = self.acquire_scratch();
            let tmp = scratch.buf.as_mut().expect("scratch buffer present");
            let read_len = self.reader.read_at(slab_base, &mut tmp[..])?;

            if read_len == 0 {
                break;
            }

            if self.invalidation_epoch.load(Ordering::Acquire) == epoch_before {
                let mut inner = self.cache.lock().expect("slab cache mutex poisoned");
                if inner.invalidation_epoch == epoch_before {
                    inner.insert_or_update(slab_idx, &tmp[..read_len], read_len);
                }
            }

            if in_slab >= read_len {
                break;
            }

            let copy = want.min(read_len - in_slab);
            buf[total..total + copy].copy_from_slice(&tmp[in_slab..in_slab + copy]);
            total += copy;

            if read_len < SLAB_SIZE && in_slab + copy == read_len {
                break;
            }
        }

        Ok(total)
    }

    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let n = self.read_at(offset, buf)?;
        if n < buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "short cached read at offset {offset}: expected {} bytes, got {n}",
                    buf.len()
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("packetide_pos_io_{name}_{nanos}.bin"))
    }

    #[test]
    fn multi_slab_boundary_and_eof_and_lru_eviction() {
        let path = temp_file("lru_boundary");
        // Create 5 slabs + 1234 bytes = 328,914 bytes
        let total_len = SLAB_SIZE * 5 + 1234;
        let data: Vec<u8> = (0..total_len)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&data).unwrap();
            f.sync_all().unwrap();
        }

        let pos = Arc::new(PositionalReader::open(&path).unwrap());
        pos.set_io_priority_low().unwrap();
        // Bound cache to 2 slabs (128 KB)
        let cache = SlabCacheReader::with_max_bytes(pos, SLAB_SIZE * 2);

        // Read across slab 0 -> slab 1 -> slab 2 boundary
        let mut cross = vec![0u8; SLAB_SIZE + 500];
        let n = cache.read_at(SLAB_SIZE as u64 - 200, &mut cross).unwrap();
        assert_eq!(n, cross.len());
        assert_eq!(
            &cross[..],
            &data[SLAB_SIZE - 200..SLAB_SIZE - 200 + cross.len()]
        );

        // Verify LRU bound is strictly respected (<= 2 slabs)
        let st = cache.stats();
        assert!(st.cached_slabs <= 2);
        assert!(st.cached_bytes <= SLAB_SIZE * 2);
        assert!(st.evictions >= 1);

        // Read partial at EOF
        let mut tail = vec![0u8; 4096];
        let tail_off = (SLAB_SIZE * 5 + 1000) as u64;
        let n = cache.read_at(tail_off, &mut tail).unwrap();
        assert_eq!(n, 234);
        assert_eq!(&tail[..234], &data[tail_off as usize..]);

        // Read past EOF returns 0
        let n_eof = cache.read_at(total_len as u64 + 100, &mut tail).unwrap();
        assert_eq!(n_eof, 0);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn default_cache_limit_is_64_mb() {
        let path = temp_file("limit_64mb");
        std::fs::write(&path, b"hello").unwrap();
        let cache = SlabCacheReader::open(&path).unwrap();
        assert_eq!(cache.stats().max_bytes, 64 * 1024 * 1024);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn slab_cache_2000_poll_invalidation_and_live_slab_hit_regression() {
        let path = temp_file("invalidation_2000");
        let total_len = SLAB_SIZE * 3 + 512;
        let data: Vec<u8> = (0..total_len)
            .map(|i| ((i * 19 + 3) & 0xFF) as u8)
            .collect();
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&data).unwrap();
            f.sync_all().unwrap();
        }

        let pos = Arc::new(PositionalReader::open(&path).unwrap());
        let reader = SlabCacheReader::with_max_bytes(pos, SLAB_SIZE * 2);

        // Load slab 1 so it is live in the cache.
        let mut buf = [0u8; 64];
        assert_eq!(
            reader.read_at(SLAB_SIZE as u64 + 100, &mut buf).unwrap(),
            64
        );
        assert_eq!(&buf[..], &data[SLAB_SIZE + 100..SLAB_SIZE + 164]);

        // Poll slab 2 and invalidate from slab 2 2,000 times.
        for _ in 0..2000 {
            let n = reader.read_at((SLAB_SIZE * 2) as u64, &mut buf).unwrap();
            assert_eq!(n, 64);
            assert_eq!(&buf[..], &data[SLAB_SIZE * 2..SLAB_SIZE * 2 + 64]);
            reader.invalidate_from((SLAB_SIZE * 2) as u64);
        }

        assert!(
            reader.allocated_node_count() <= 2,
            "node leak detected: allocated_node_count={}",
            reader.allocated_node_count()
        );

        let before = reader.stats();
        assert_eq!(
            reader.read_at(SLAB_SIZE as u64 + 100, &mut buf).unwrap(),
            64
        );
        let after = reader.stats();
        assert_eq!(
            after.hits - before.hits,
            1,
            "live slab 1 must stay a cache HIT"
        );
        assert_eq!(after.misses - before.misses, 0, "live slab 1 must not miss");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn slab_cache_truncation_shrink_updates_valid_len_and_epoch_skips_stale_insert() {
        let path = temp_file("shrink_epoch");
        let data = vec![0xABu8; SLAB_SIZE];
        std::fs::write(&path, &data).unwrap();

        let pos = Arc::new(PositionalReader::open(&path).unwrap());
        let reader = SlabCacheReader::with_max_bytes(pos, SLAB_SIZE * 2);

        // Populate slab 0 via reader
        let mut buf = [0u8; 16];
        assert_eq!(reader.read_at(0, &mut buf).unwrap(), 16);

        // Directly test insert_or_update shrink handling on SlabCacheInner
        {
            let mut inner = reader.cache.lock().unwrap();
            let smaller = vec![0xCDu8; 128];
            inner.insert_or_update(0, &smaller, 128);
            let &node_idx = inner.map.get(&0).unwrap();
            assert_eq!(inner.nodes[node_idx].valid_len, 128);
        }

        // Verify invalidate_from bumps epoch and clears slab 0
        let ep0 = reader.invalidation_epoch.load(Ordering::Acquire);
        reader.invalidate_from(0);
        let ep1 = reader.invalidation_epoch.load(Ordering::Acquire);
        assert_eq!(ep1, ep0 + 1);
        assert_eq!(reader.stats().cached_slabs, 0);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn offset_overflow_and_scratch_pool_and_windows_long_path_normalization() {
        let path = temp_file("overflow_pool");
        let data = vec![0x5Au8; SLAB_SIZE * 2];
        std::fs::write(&path, &data).unwrap();

        let pos = Arc::new(PositionalReader::open(&path).unwrap());
        let mut small = [0u8; 8];
        let err_pos = pos.read_at(u64::MAX - 3, &mut small).unwrap_err();
        assert_eq!(err_pos.kind(), io::ErrorKind::InvalidInput);

        let reader = SlabCacheReader::with_max_bytes(pos, SLAB_SIZE);
        let err_cache = reader.read_at(u64::MAX - 3, &mut small).unwrap_err();
        assert_eq!(err_cache.kind(), io::ErrorKind::InvalidInput);

        // Trigger multiple misses and confirm scratch_pool retains a pooled buffer without unbounded growth
        assert_eq!(reader.read_at(0, &mut small).unwrap(), 8);
        assert_eq!(reader.read_at(SLAB_SIZE as u64, &mut small).unwrap(), 8);
        assert_eq!(reader.scratch_pool.lock().unwrap().len(), 1);

        // Windows long path and UNC normalization
        let long_tail = "a".repeat(260);
        let long_local = format!("C:/captures/{long_tail}/trace.pcapng");
        assert_eq!(
            normalize_windows_path_str(&long_local, false),
            format!(r"\\?\C:\captures\{long_tail}\trace.pcapng")
        );
        assert_eq!(
            normalize_windows_path_str(r"\\fileserver\share\dir\..\cap.pcapng", false),
            r"\\?\UNC\fileserver\share\cap.pcapng"
        );
        assert_eq!(
            normalize_windows_path_str(r"C:\short\cap.pcapng", true),
            r"\\?\C:\short\cap.pcapng"
        );
        assert_eq!(
            normalize_windows_path_str(r"\\?\C:\already\prefixed.pcapng", true),
            r"\\?\C:\already\prefixed.pcapng"
        );

        let _ = std::fs::remove_file(&path);
    }
}
