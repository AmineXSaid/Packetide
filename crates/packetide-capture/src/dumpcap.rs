use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const SP_FILE: u8 = b'F';
pub const SP_PACKET_COUNT: u8 = b'P';
pub const SP_ERROR_MSG: u8 = b'E';
pub const SP_BAD_FILTER: u8 = b'B';
pub const SP_DROPS: u8 = b'D';
pub const SP_QUIT_CHAR: u8 = b'Q';
pub const SP_QUIT: &[u8; 4] = b"Q\0\0\0";
pub const SP_EXEC_FAILED: u8 = b'X';
pub const SP_WARNING_MSG: u8 = b'W';
pub const SP_LOG_MSG: u8 = b'L';
pub const SP_SUCCESS: u8 = b'S';

pub const SP_MAX_MSG_LEN: usize = 512_000;

pub use packetide_core::sync_msg::SyncPipeMessage;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpcapInterface {
    pub index: u32,
    pub name: String,
    pub description: String,
    pub if_type: String,
    pub addresses: String,
}

pub fn encode_sync_msg(indicator: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > 0x00FF_FFFF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sync_pipe payload exceeds 24-bit length limit",
        ));
    }
    let len = payload.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(indicator);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn write_sync_msg(w: &mut impl Write, indicator: u8, payload: &[u8]) -> io::Result<()> {
    let frame = encode_sync_msg(indicator, payload)?;
    w.write_all(&frame)?;
    w.flush()
}

fn write_nested_pair_msg(
    w: &mut impl Write,
    indicator: u8,
    primary: &str,
    secondary: Option<&str>,
) -> io::Result<()> {
    let mut inner = Vec::new();
    let mut p_bytes = primary.as_bytes().to_vec();
    p_bytes.push(0);
    inner.extend_from_slice(&encode_sync_msg(indicator, &p_bytes)?);
    if let Some(sec) = secondary {
        let mut s_bytes = sec.as_bytes().to_vec();
        s_bytes.push(0);
        inner.extend_from_slice(&encode_sync_msg(indicator, &s_bytes)?);
    }
    write_sync_msg(w, indicator, &inner)
}

pub fn write_nested_error_msg(
    w: &mut impl Write,
    primary: &str,
    secondary: Option<&str>,
) -> io::Result<()> {
    write_nested_pair_msg(w, SP_ERROR_MSG, primary, secondary)
}

pub fn write_nested_warning_msg(
    w: &mut impl Write,
    primary: &str,
    secondary: Option<&str>,
) -> io::Result<()> {
    write_nested_pair_msg(w, SP_WARNING_MSG, primary, secondary)
}

fn payload_to_string(payload: &[u8]) -> String {
    let trimmed = match payload.iter().position(|&b| b == 0) {
        Some(idx) => &payload[..idx],
        None => payload,
    };
    String::from_utf8_lossy(trimmed).into_owned()
}

pub fn detect_npcap_admin_only(primary: &str, secondary: Option<&str>) -> bool {
    let combined = match secondary {
        Some(sec) => format!("{primary}\n{sec}"),
        None => primary.to_string(),
    };
    let lower = combined.to_ascii_lowercase();

    if lower.contains("admin-only")
        || lower.contains("admin only")
        || lower.contains("restricted to administrators")
    {
        return true;
    }

    let mentions_npf = lower.contains("\\device\\npf_") || lower.contains("npf_");
    let mentions_denied = lower.contains("error_access_denied")
        || lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("you don't have permission")
        || lower.contains("error opening adapter") && lower.contains("(5)");

    mentions_npf && mentions_denied
}

fn parse_nested_pair_payload(expected_indicator: u8, payload: &[u8]) -> (String, Option<String>) {
    let mut primary: Option<String> = None;
    let mut secondary: Option<String> = None;

    if payload.len() >= 4 && payload[0] == expected_indicator {
        let mut pos = 0usize;
        let mut parsed_nested = true;
        let mut msgs = Vec::new();
        while pos < payload.len() {
            if pos + 4 > payload.len() {
                parsed_nested = false;
                break;
            }
            let ind = payload[pos];
            let sub_len = ((payload[pos + 1] as usize) << 16)
                | ((payload[pos + 2] as usize) << 8)
                | (payload[pos + 3] as usize);
            pos += 4;
            if ind != expected_indicator || pos + sub_len > payload.len() {
                parsed_nested = false;
                break;
            }
            msgs.push(payload_to_string(&payload[pos..pos + sub_len]));
            pos += sub_len;
        }
        if parsed_nested && !msgs.is_empty() {
            primary = Some(msgs.remove(0));
            if !msgs.is_empty() {
                secondary = Some(msgs.remove(0));
            }
        }
    }

    let primary = primary.unwrap_or_else(|| payload_to_string(payload));
    (primary, secondary)
}

fn parse_error_payload(payload: &[u8]) -> SyncPipeMessage {
    let (primary, secondary) = parse_nested_pair_payload(SP_ERROR_MSG, payload);
    let is_npcap_admin_only = detect_npcap_admin_only(&primary, secondary.as_deref());
    SyncPipeMessage::ErrorMsg {
        primary,
        secondary,
        is_npcap_admin_only,
    }
}

fn parse_warning_payload(payload: &[u8]) -> SyncPipeMessage {
    let (primary, secondary) = parse_nested_pair_payload(SP_WARNING_MSG, payload);
    SyncPipeMessage::WarningMsg { primary, secondary }
}

pub fn read_sync_msg(r: &mut impl Read) -> io::Result<Option<SyncPipeMessage>> {
    let mut hdr = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        match r.read(&mut hdr[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated sync_pipe 4-byte header",
                ));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let indicator = hdr[0];
    let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | (hdr[3] as usize);
    if len > SP_MAX_MSG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sync_pipe payload length {len} exceeds SP_MAX_MSG_LEN ({SP_MAX_MSG_LEN})"),
        ));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }

    let msg = match indicator {
        SP_FILE => SyncPipeMessage::File(payload_to_string(&payload)),
        SP_PACKET_COUNT => {
            let s = payload_to_string(&payload);
            let count = s.trim().parse::<u64>().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid SP_PACKET_COUNT '{s}': {e}"),
                )
            })?;
            SyncPipeMessage::PacketCount(count)
        }
        SP_ERROR_MSG => parse_error_payload(&payload),
        SP_BAD_FILTER => {
            let s = payload_to_string(&payload);
            let (interface_index, message) = match s.split_once(':') {
                Some((idx_str, rest)) => match idx_str.trim().parse::<u32>() {
                    Ok(idx) => (Some(idx), rest.to_string()),
                    Err(_) => (None, s),
                },
                None => (None, s),
            };
            SyncPipeMessage::BadFilter {
                interface_index,
                message,
            }
        }
        SP_DROPS => {
            let s = payload_to_string(&payload);
            let (count_str, interface) = match s.split_once(':') {
                Some((c, i)) => (c.trim(), Some(i.to_string())),
                None => (s.trim(), None),
            };
            let count = count_str.parse::<u64>().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid SP_DROPS '{s}': {e}"),
                )
            })?;
            SyncPipeMessage::Drops { count, interface }
        }
        SP_EXEC_FAILED => SyncPipeMessage::ExecFailed(payload_to_string(&payload)),
        SP_WARNING_MSG => parse_warning_payload(&payload),
        SP_LOG_MSG => SyncPipeMessage::LogMsg(payload_to_string(&payload)),
        SP_SUCCESS => SyncPipeMessage::Success(payload_to_string(&payload)),
        SP_QUIT_CHAR => SyncPipeMessage::Quit,
        _ => SyncPipeMessage::Other { indicator, payload },
    };

    Ok(Some(msg))
}

/// Reads `dumpcap -D -M`: one JSON array since Wireshark 4.4, tab-separated lines before.
pub fn parse_dumpcap_interfaces_machine(output: &str) -> Vec<DumpcapInterface> {
    if output.trim_start().starts_with('[') {
        return parse_interfaces_json(output);
    }
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Machine-readable `dumpcap -D -M` format: `<idx>. <name>\t<vendor>\t<friendly>\t<dlt/flags>\t<addrs>\t<type>`
        let Some((idx_str, rest)) = trimmed.split_once(". ") else {
            continue;
        };
        let Ok(index) = idx_str.trim().parse::<u32>() else {
            continue;
        };
        let cols: Vec<&str> = rest.split('\t').collect();
        let name = cols.first().copied().unwrap_or("").trim().to_string();
        let description = cols
            .get(2)
            .copied()
            .filter(|s| !s.is_empty())
            .or_else(|| cols.get(1).copied())
            .unwrap_or("")
            .trim()
            .to_string();
        let addresses = cols.get(4).copied().unwrap_or("").trim().to_string();
        let if_type = cols.get(5).copied().unwrap_or("").trim().to_string();
        out.push(DumpcapInterface {
            index,
            name,
            description,
            if_type,
            addresses,
        });
    }
    out
}

/// `[{"<name>": {"friendly_name": …, "vendor_description": …, "addrs": […], …}}, …]`
fn parse_interfaces_json(output: &str) -> Vec<DumpcapInterface> {
    let Ok(serde_json::Value::Array(list)) = serde_json::from_str(output.trim()) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|v| v.as_object()?.iter().next())
        .zip(1..)
        .map(|((name, v), index)| {
            let text = |k: &str| v[k].as_str().unwrap_or_default().trim().to_string();
            let description = match text("friendly_name") {
                s if s.is_empty() => text("vendor_description"),
                s => s,
            };
            let addresses: Vec<&str> = v["addrs"]
                .as_array()
                .map(|a| a.iter().filter_map(|a| a.as_str()).collect())
                .unwrap_or_default();
            DumpcapInterface {
                index,
                name: name.clone(),
                description,
                if_type: if v["loopback"] == true {
                    "loopback".into()
                } else {
                    "network".into()
                },
                addresses: addresses.join(","),
            }
        })
        .collect()
}

/// Reads dumpcap's stderr to its end. Versions before 4.4 send their messages there rather
/// than to the pipe `-Z` names; anything else is text that says why it failed.
fn read_stderr(
    mut r: impl Read,
    tx: &mpsc::Sender<io::Result<SyncPipeMessage>>,
    text: &std::sync::Mutex<String>,
) {
    const KEEP: usize = 4096;
    let mut one = |b: &mut u8| loop {
        match r.read(std::slice::from_mut(b)) {
            Ok(n) => return n == 1,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    };
    let mut plain = Vec::new();
    let mut prev = None;
    let mut b = 0u8;
    while one(&mut b) {
        // A message is a letter and a 24-bit length, whose first byte no text contains.
        let Some(kind) = prev.filter(|p: &u8| p.is_ascii_uppercase() && b <= 7) else {
            plain.extend(prev.filter(|_| plain.len() < KEEP));
            prev = Some(b);
            continue;
        };
        prev = None;
        let mut msg = vec![kind, b, 0, 0];
        if !(one(&mut msg[2]) && one(&mut msg[3])) {
            break;
        }
        let len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
        for _ in 0..len.min(SP_MAX_MSG_LEN) {
            let mut c = 0;
            if !one(&mut c) {
                break;
            }
            msg.push(c);
        }
        if let Ok(Some(m)) = read_sync_msg(&mut msg.as_slice()) {
            let _ = tx.send(Ok(m));
        }
    }
    plain.extend(prev);
    *text.lock().unwrap() = String::from_utf8_lossy(&plain).trim().to_string();
}

#[cfg(unix)]
fn normalize_unix_path_str(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let is_abs = trimmed.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.last().is_some_and(|&p| p != "..") {
                parts.pop();
            } else if !is_abs {
                parts.push("..");
            }
        } else {
            parts.push(seg);
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

#[cfg(unix)]
fn is_unix_worker_dll_dir(entry: &str, worker_dll_dir: Option<&Path>) -> bool {
    let Some(worker_dir) = worker_dll_dir else {
        return false;
    };
    let worker_norm = normalize_unix_path_str(&worker_dir.to_string_lossy());
    if worker_norm.is_empty() {
        return false;
    }
    let entry_norm = normalize_unix_path_str(entry);
    if entry_norm == worker_norm {
        return true;
    }
    if worker_norm == "/" {
        return entry_norm.starts_with('/');
    }
    entry_norm.len() > worker_norm.len()
        && entry_norm.starts_with(&worker_norm)
        && entry_norm.as_bytes()[worker_norm.len()] == b'/'
}

#[cfg(unix)]
fn sanitize_unix_path_with_worker(
    existing_path: Option<&str>,
    working_dir: &Path,
    worker_dll_dir: Option<&Path>,
) -> String {
    let default_worker;
    let resolved_worker = match worker_dll_dir {
        Some(p) => Some(p),
        None => {
            default_worker = default_worker_dll_dir();
            default_worker.as_deref()
        }
    };
    let wd_str = working_dir.to_string_lossy();
    let wd_safe = !wd_str.is_empty() && !wd_str.contains([':', '\0', '\r', '\n']);
    let wd_norm = normalize_unix_path_str(&wd_str);
    let mut out = Vec::new();
    if wd_safe {
        out.push(wd_str.into_owned());
    }
    if let Some(existing) = existing_path {
        for entry in existing.split(':') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if is_unix_worker_dll_dir(trimmed, resolved_worker) {
                continue;
            }
            let norm = normalize_unix_path_str(trimmed);
            if wd_safe && !wd_norm.is_empty() && norm == wd_norm {
                continue;
            }
            if !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    out.join(":")
}

#[cfg(unix)]
fn sanitize_unix_path(existing_path: Option<&str>, working_dir: &Path) -> String {
    sanitize_unix_path_with_worker(existing_path, working_dir, None)
}

fn run_dumpcap_command_bounded(
    dumpcap_path: &Path,
    args: &[&str],
    timeout: Duration,
) -> io::Result<std::process::Output> {
    use std::process::{Command, Stdio};

    let working_dir = dumpcap_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut cmd = Command::new(dumpcap_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
        let existing_path = std::env::var("PATH").ok();
        let sanitized = sanitize_windows_path(existing_path.as_deref(), working_dir, None);
        cmd.env("PATH", sanitized);
        cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let existing_path = std::env::var("PATH").ok();
        let sanitized = sanitize_unix_path(existing_path.as_deref(), working_dir);
        cmd.env("PATH", sanitized);
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    #[cfg(unix)]
    let pgid = child.id() as libc::pid_t;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    #[cfg(unix)]
                    unsafe {
                        let _ = libc::killpg(pgid, libc::SIGKILL);
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                    let _ = out_rx.recv_timeout(Duration::from_millis(200));
                    let _ = err_rx.recv_timeout(Duration::from_millis(200));
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("dumpcap {:?} timed out after {:?}", args, timeout),
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    };

    let stdout = out_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default();
    let stderr = err_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

pub fn run_dumpcap_version(dumpcap_path: impl AsRef<Path>) -> io::Result<String> {
    let out = run_dumpcap_command_bounded(dumpcap_path.as_ref(), &["-v"], Duration::from_secs(5))?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "dumpcap -v exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The version in `dumpcap -v`'s first line, such as "Dumpcap (Wireshark) 4.4.2 (…)".
pub fn parse_dumpcap_version(out: &str) -> Option<(u32, u32)> {
    out.lines().next()?.split_whitespace().find_map(|w| {
        let mut n = w.trim_start_matches('v').split('.');
        Some((n.next()?.parse().ok()?, n.next()?.parse().ok()?))
    })
}

/// Why this dumpcap can't capture for the app, if it can't. Before 4.4, dumpcap for Windows
/// can't be stopped or listened to in the way the app does it.
pub fn dumpcap_too_old(dumpcap_path: &Path) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let v = parse_dumpcap_version(&run_dumpcap_version(dumpcap_path).ok()?)?;
    (v < (4, 4)).then(|| {
        format!(
            "Wireshark {}.{} is too old to capture with. Install Wireshark 4.4 or newer.",
            v.0, v.1
        )
    })
}

pub fn run_dumpcap_list_interfaces(
    dumpcap_path: impl AsRef<Path>,
) -> io::Result<Vec<DumpcapInterface>> {
    let out =
        run_dumpcap_command_bounded(dumpcap_path.as_ref(), &["-D", "-M"], Duration::from_secs(5))?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "dumpcap -D -M exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_dumpcap_interfaces_machine(&stdout))
}

/// `dumpcap -S`: packets received so far on every interface, about once a second. Dropping
/// this stops it.
pub struct DumpcapStats {
    child: std::process::Child,
    /// Ends dumpcap with this process, even if it crashes. On Unix the closed pipe does.
    #[cfg(windows)]
    _job: Option<platform::HandleGuard>,
}

impl DumpcapStats {
    /// `on_line` gets each (interface name, packets received) from a reader thread, and
    /// returns false to stop reading.
    pub fn spawn(
        dumpcap_path: &Path,
        mut on_line: impl FnMut(&str, u64) -> bool + Send + 'static,
    ) -> io::Result<Self> {
        use std::io::BufRead as _;
        use std::process::{Command, Stdio};
        let dir = dumpcap_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut cmd = Command::new(dumpcap_path);
        // Machine readable: only then is every line sent as it is printed.
        cmd.args(["-S", "-M"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let path = std::env::var("PATH").ok();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
            cmd.env("PATH", sanitize_windows_path(path.as_deref(), dir, None));
            cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
        }
        #[cfg(unix)]
        cmd.env("PATH", sanitize_unix_path(path.as_deref(), dir));
        let mut child = cmd.spawn()?;
        let out = child.stdout.take().expect("stdout is piped");
        let me = Self {
            #[cfg(windows)]
            _job: platform::kill_with_parent(&child),
            child,
        };
        std::thread::Builder::new()
            .name("dumpcap-stats".into())
            .spawn(move || {
                for line in io::BufReader::new(out).lines() {
                    let Ok(line) = line else { break };
                    if let Some((name, received)) = parse_stats_line(&line)
                        && !on_line(name, received)
                    {
                        break;
                    }
                }
            })?;
        Ok(me)
    }
}

impl Drop for DumpcapStats {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `eth0\t59\t0`: name, received, dropped.
fn parse_stats_line(line: &str) -> Option<(&str, u64)> {
    let mut it = line.trim_end().split('\t');
    let (name, received) = (it.next()?, it.next()?.parse().ok()?);
    it.next()?.parse::<u64>().ok()?;
    Some((name, received))
}

#[derive(Debug, Clone)]
pub struct DumpcapSpawnConfig {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
}

fn default_worker_dll_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("worker")))
}

fn normalize_win_path_str(s: &str) -> String {
    let trimmed = s.trim().trim_matches('"');
    if trimmed.is_empty() {
        return String::new();
    }
    let slashed = trimmed.replace('/', "\\");
    let stripped = if slashed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(r"\\?\unc\"))
    {
        format!(r"\\{}", &slashed[8..])
    } else if let Some(rest) = slashed.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        slashed
    };

    let bytes = stripped.as_bytes();
    let (root, rest, has_root) = if let Some(unc_rest) = stripped.strip_prefix(r"\\") {
        let mut iter = unc_rest.splitn(3, '\\');
        let server = iter.next().unwrap_or("");
        let share = iter.next().unwrap_or("");
        let tail = iter.next().unwrap_or("");
        if !server.is_empty() && !share.is_empty() {
            (format!(r"\\{server}\{share}"), tail, true)
        } else {
            (r"\\".to_string(), unc_rest, true)
        }
    } else if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() >= 3 && bytes[2] == b'\\' {
            (
                format!("{}:\\", stripped[..1].to_ascii_lowercase()),
                &stripped[3..],
                true,
            )
        } else {
            (
                format!("{}:", stripped[..1].to_ascii_lowercase()),
                &stripped[2..],
                false,
            )
        }
    } else if let Some(abs_rest) = stripped.strip_prefix('\\') {
        ("\\".to_string(), abs_rest, true)
    } else {
        (String::new(), stripped.as_str(), false)
    };

    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.last().is_some_and(|&p| p != "..") {
                parts.pop();
            } else if !has_root {
                parts.push("..");
            }
        } else {
            parts.push(seg);
        }
    }

    let joined_tail = parts.join("\\").to_ascii_lowercase();

    if root.is_empty() {
        joined_tail
    } else if joined_tail.is_empty() {
        root.to_ascii_lowercase()
    } else if root.ends_with('\\') || root.ends_with(':') {
        format!("{}{}", root.to_ascii_lowercase(), joined_tail)
    } else {
        format!("{}\\{}", root.to_ascii_lowercase(), joined_tail)
    }
}

fn is_worker_dll_dir(entry: &str, worker_dll_dir: Option<&Path>) -> bool {
    let Some(worker_dir) = worker_dll_dir else {
        return false;
    };
    let worker_norm = normalize_win_path_str(&worker_dir.to_string_lossy());
    if worker_norm.is_empty() {
        return false;
    }
    let entry_norm = normalize_win_path_str(entry);
    if entry_norm == worker_norm {
        return true;
    }
    if worker_norm.ends_with('\\') {
        return entry_norm.starts_with(&worker_norm);
    }
    entry_norm.len() > worker_norm.len()
        && entry_norm.starts_with(&worker_norm)
        && entry_norm.as_bytes()[worker_norm.len()] == b'\\'
}

pub fn sanitize_windows_path(
    existing_path: Option<&str>,
    working_dir: &Path,
    worker_dll_dir: Option<&Path>,
) -> String {
    let default_worker;
    let resolved_worker = match worker_dll_dir {
        Some(p) => Some(p),
        None => {
            default_worker = default_worker_dll_dir();
            default_worker.as_deref()
        }
    };

    let wd_str = working_dir.to_string_lossy().into_owned();
    let wd_safe = !wd_str.is_empty() && !wd_str.contains([';', '\0', '\r', '\n']);
    let wd_norm = normalize_win_path_str(&wd_str);

    let mut out = Vec::new();
    if wd_safe {
        out.push(wd_str);
    }

    if let Some(existing) = existing_path {
        for raw_entry in existing.split(';') {
            let trimmed = raw_entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if is_worker_dll_dir(trimmed, resolved_worker) {
                continue;
            }
            let norm = normalize_win_path_str(trimmed);
            if wd_safe && !wd_norm.is_empty() && norm == wd_norm {
                continue;
            }
            out.push(trimmed.to_string());
        }
    }

    out.join(";")
}

#[inline]
fn win_upcase_u16(cu: u16) -> u16 {
    if cu <= 0x7F {
        return (cu as u8).to_ascii_uppercase() as u16;
    }
    if let Some(ch) = char::from_u32(cu as u32) {
        let mut up = ch.to_uppercase();
        if let Some(first) = up.next()
            && up.next().is_none()
            && (first as u32) <= 0xFFFF
        {
            return first as u16;
        }
    }
    cu
}

fn os_str_to_utf16(s: &std::ffi::OsStr) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().collect()
    }
    #[cfg(not(windows))]
    {
        s.to_string_lossy().encode_utf16().collect()
    }
}

pub fn build_unicode_env_block_utf16<I>(
    vars: I,
    working_dir: &Path,
    worker_dll_dir: Option<&Path>,
) -> Vec<u16>
where
    I: IntoIterator<Item = (Vec<u16>, Vec<u16>)>,
{
    use std::collections::BTreeMap;

    const PATH_UPPER_U16: [u16; 4] = [b'P' as u16, b'A' as u16, b'T' as u16, b'H' as u16];

    let mut map: BTreeMap<Vec<u16>, (Vec<u16>, Vec<u16>)> = BTreeMap::new();
    let mut existing_path: Option<String> = None;

    for (k, v) in vars {
        if k.is_empty() || k.contains(&(b'=' as u16)) || k.contains(&0u16) {
            continue;
        }
        let v_clean: Vec<u16> = match v.iter().position(|&c| c == 0u16) {
            Some(pos) => v[..pos].to_vec(),
            None => v,
        };
        let upper: Vec<u16> = k.iter().copied().map(win_upcase_u16).collect();
        if upper.as_slice() == PATH_UPPER_U16 {
            existing_path = Some(String::from_utf16_lossy(&v_clean));
            continue;
        }
        map.insert(upper, (k, v_clean));
    }

    let sanitized_path =
        sanitize_windows_path(existing_path.as_deref(), working_dir, worker_dll_dir);
    let path_val_u16: Vec<u16> = sanitized_path
        .encode_utf16()
        .filter(|&c| c != 0u16)
        .collect();
    let path_key_u16: Vec<u16> = "Path".encode_utf16().collect();
    map.insert(PATH_UPPER_U16.to_vec(), (path_key_u16, path_val_u16));

    let mut block = Vec::new();
    for (_, (k, v)) in map {
        block.extend_from_slice(&k);
        block.push(b'=' as u16);
        block.extend_from_slice(&v);
        block.push(0);
    }
    block.push(0);
    if block.len() < 2 {
        block.push(0);
    }
    block
}

pub fn build_unicode_env_block_from_pairs<I>(
    vars: I,
    working_dir: &Path,
    worker_dll_dir: Option<&Path>,
) -> Vec<u16>
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    let utf16_vars = vars
        .into_iter()
        .map(|(k, v)| (os_str_to_utf16(&k), os_str_to_utf16(&v)));
    build_unicode_env_block_utf16(utf16_vars, working_dir, worker_dll_dir)
}

pub fn build_unicode_env_block(working_dir: &Path, worker_dll_dir: Option<&Path>) -> Vec<u16> {
    build_unicode_env_block_from_pairs(std::env::vars_os(), working_dir, worker_dll_dir)
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::fs::File;
    use std::os::unix::io::{FromRawFd, RawFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    struct FdGuard(Option<RawFd>);

    impl FdGuard {
        fn disarm(&mut self) -> RawFd {
            self.0.take().expect("fd already taken")
        }
    }

    impl Drop for FdGuard {
        fn drop(&mut self) {
            if let Some(fd) = self.0.take() {
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    pub struct DumpcapController {
        child: Option<Child>,
        stdin: Option<ChildStdin>,
        pgid: libc::pid_t,
        reaped_tx: Option<mpsc::SyncSender<()>>,
        reader_thread: Option<JoinHandle<()>>,
        rx: Receiver<io::Result<SyncPipeMessage>>,
        stderr: Arc<Mutex<String>>,
    }

    impl DumpcapController {
        pub fn spawn(cfg: DumpcapSpawnConfig) -> io::Result<Self> {
            if !cfg.working_dir.as_os_str().is_empty() && !cfg.working_dir.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "working_dir '{}' is not an existing directory",
                        cfg.working_dir.display()
                    ),
                ));
            }

            let mut fds = [0 as RawFd; 2];
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut read_guard = FdGuard(Some(fds[0]));
            let mut write_guard = FdGuard(Some(fds[1]));

            if fds[1] <= 2 {
                let dup_fd = unsafe { libc::fcntl(fds[1], libc::F_DUPFD_CLOEXEC, 3) };
                if dup_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                drop(write_guard);
                write_guard = FdGuard(Some(dup_fd));
            }
            let child_write_fd = write_guard.0.expect("write fd must be present");

            let (tx, rx) = mpsc::channel();
            let (init_tx, init_rx) =
                mpsc::sync_channel::<io::Result<(Child, Option<ChildStdin>, RawFd)>>(1);
            let (reaped_tx, reaped_rx) = mpsc::sync_channel::<()>(1);
            let stderr = Arc::new(Mutex::new(String::new()));
            let stderr_text = Arc::clone(&stderr);

            let reader_thread = std::thread::spawn(move || {
                let effective_wd = if !cfg.working_dir.as_os_str().is_empty() {
                    cfg.working_dir.as_path()
                } else {
                    cfg.executable
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                };
                let existing_path = std::env::var("PATH").ok();
                let sanitized_path = sanitize_unix_path(existing_path.as_deref(), effective_wd);

                let mut cmd = Command::new(&cfg.executable);
                if !cfg.working_dir.as_os_str().is_empty() {
                    cmd.current_dir(&cfg.working_dir);
                }
                cmd.env("PATH", sanitized_path)
                    .arg("-Z")
                    .arg(child_write_fd.to_string())
                    .args(&cfg.args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped());

                unsafe {
                    cmd.pre_exec(move || {
                        if libc::fcntl(child_write_fd, libc::F_SETFD, 0) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if libc::setpgid(0, 0) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        #[cfg(target_os = "linux")]
                        {
                            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                                return Err(io::Error::last_os_error());
                            }
                        }
                        Ok(())
                    });
                }

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                // Close write end in parent so EOF triggers when child closes it.
                drop(write_guard);

                let stdin = child.stdin.take();
                let err_reader = child.stderr.take().map(|r| {
                    let tx = tx.clone();
                    std::thread::spawn(move || {
                        read_stderr(io::BufReader::new(r), &tx, &stderr_text)
                    })
                });
                let read_fd = read_guard.disarm();
                let mut pipe_reader = unsafe { File::from_raw_fd(read_fd) };

                if init_tx.send(Ok((child, stdin, child_write_fd))).is_err() {
                    return;
                }

                loop {
                    match read_sync_msg(&mut pipe_reader) {
                        Ok(Some(msg)) => {
                            if tx.send(Ok(msg)).is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
                drop(tx);
                drop(pipe_reader);
                if let Some(t) = err_reader {
                    let _ = t.join();
                }
                // Keep this thread alive until the child is reaped in stop() so
                // PR_SET_PDEATHSIG(SIGKILL) does not fire while the child is still exiting.
                let _ = reaped_rx.recv();
            });

            let (child, stdin, _write_fd) = match init_rx.recv() {
                Ok(Ok(tuple)) => tuple,
                Ok(Err(e)) => {
                    drop(reaped_tx);
                    let _ = reader_thread.join();
                    return Err(e);
                }
                Err(_) => {
                    drop(reaped_tx);
                    let _ = reader_thread.join();
                    return Err(io::Error::other(
                        "dumpcap supervisor reader_thread exited before spawning child",
                    ));
                }
            };

            let pgid = child.id() as libc::pid_t;

            Ok(Self {
                child: Some(child),
                stdin,
                pgid,
                reaped_tx: Some(reaped_tx),
                reader_thread: Some(reader_thread),
                rx,
                stderr,
            })
        }

        pub fn pid(&self) -> Option<u32> {
            self.child.as_ref().map(|c| c.id())
        }

        /// What dumpcap printed besides its messages. Complete once [`Self::stop`] returns.
        pub fn stderr_text(&self) -> String {
            self.stderr.lock().unwrap().clone()
        }

        pub fn receiver(&self) -> &Receiver<io::Result<SyncPipeMessage>> {
            &self.rx
        }

        /// Probe child exit state via `waitid(..., WEXITED | WNOHANG | WNOWAIT)` so an
        /// exited leader remains an un-reaped zombie, keeping `self.pgid` pinned until
        /// `killpg(self.pgid, SIGKILL)` completes.
        fn child_exited_unreaped(pid: libc::id_t) -> io::Result<bool> {
            loop {
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid,
                        &mut info,
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    )
                };
                if rc == 0 {
                    let exited_pid = unsafe { info.si_pid() };
                    return Ok(exited_pid != 0);
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
        }

        pub fn stop(&mut self) -> io::Result<Option<ExitStatus>> {
            if let Some(mut stdin) = self.stdin.take() {
                let _ = stdin.write_all(SP_QUIT);
                let _ = stdin.flush();
                drop(stdin);
            }

            let Some(mut child) = self.child.take() else {
                drop(self.reaped_tx.take());
                if let Some(jh) = self.reader_thread.take() {
                    let _ = jh.join();
                }
                return Ok(None);
            };

            let pid = child.id() as libc::id_t;
            let mut probe_err: Option<io::Error> = None;
            let mut exited = match Self::child_exited_unreaped(pid) {
                Ok(b) => b,
                Err(e) => {
                    probe_err = Some(e);
                    true
                }
            };
            if !exited {
                // Real Unix dumpcap stops gracefully and writes ISB on SIGINT/SIGTERM
                // (not stdin SP_QUIT), so send SIGINT immediately.
                unsafe {
                    libc::killpg(self.pgid, libc::SIGINT);
                }

                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match Self::child_exited_unreaped(pid) {
                        Ok(b) => {
                            exited = b;
                            if exited || Instant::now() >= deadline {
                                break;
                            }
                        }
                        Err(e) => {
                            probe_err = Some(e);
                            exited = true;
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }

            if !exited {
                unsafe {
                    libc::killpg(self.pgid, libc::SIGTERM);
                }
                let term_deadline = Instant::now() + Duration::from_millis(250);
                while Instant::now() < term_deadline {
                    match Self::child_exited_unreaped(pid) {
                        Ok(b) => {
                            exited = b;
                            if exited {
                                break;
                            }
                        }
                        Err(e) => {
                            probe_err = Some(e);
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }

            // Always killpg(SIGKILL) BEFORE reaping the leader PID via child.wait().
            // Because waitid(WNOWAIT) never reaped the zombie leader, self.pgid remains
            // pinned and cannot be recycled before killpg() finishes.
            unsafe {
                let rc = libc::killpg(self.pgid, libc::SIGKILL);
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        let _ = err;
                    }
                }
            }

            let wait_res = child.wait();

            drop(self.reaped_tx.take());
            if let Some(jh) = self.reader_thread.take() {
                let _ = jh.join();
            }

            let status = wait_res?;
            if let Some(err) = probe_err {
                return Err(err);
            }

            Ok(Some(status))
        }
    }

    impl Drop for DumpcapController {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::{OsStr, c_void};
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
        GetLastError, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_OUTBOUND, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIo, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, CreatePipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateEventW,
        CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
        STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForMultipleObjects,
        WaitForSingleObject,
    };

    static SIGNAL_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    pub(super) struct HandleGuard(HANDLE);

    /// A job that ends `child` when it is closed. None if Windows refuses.
    pub(super) fn kill_with_parent(child: &std::process::Child) -> Option<HandleGuard> {
        use std::os::windows::io::AsRawHandle;
        let job = HandleGuard(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
        if job.0.is_null() {
            return None;
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) != 0
                && AssignProcessToJobObject(job.0, child.as_raw_handle() as HANDLE) != 0
        };
        ok.then_some(job)
    }

    impl HandleGuard {
        fn into_raw(mut self) -> HANDLE {
            let h = self.0;
            self.0 = std::ptr::null_mut();
            h
        }
    }

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct ProcAttrListGuard {
        buf: Vec<u64>,
        initialized: bool,
    }

    impl ProcAttrListGuard {
        fn new(handles: &[HANDLE]) -> io::Result<Self> {
            let mut size: usize = 0;
            unsafe {
                InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
            }
            if size == 0 {
                return Err(io::Error::last_os_error());
            }
            let words = (size + 7) / 8;
            let mut buf = vec![0u64; words];
            let ptr = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;

            let ok = unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut size) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let guard = Self {
                buf,
                initialized: true,
            };

            let update_ok = unsafe {
                UpdateProcThreadAttribute(
                    ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr() as *const c_void,
                    std::mem::size_of_val(handles),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if update_ok == 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(guard)
        }

        fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
        }
    }

    impl Drop for ProcAttrListGuard {
        fn drop(&mut self) {
            if self.initialized {
                unsafe {
                    DeleteProcThreadAttributeList(
                        self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
                    );
                }
            }
        }
    }

    fn to_wide_nul(s: &OsStr) -> Vec<u16> {
        let mut w: Vec<u16> = s.encode_wide().collect();
        w.push(0);
        w
    }

    fn build_sanitized_unicode_env(working_dir: &Path) -> Vec<u16> {
        super::build_unicode_env_block(working_dir, None)
    }

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..backslashes * 2 + 1 {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..backslashes * 2 {
            out.push('\\');
        }
        out.push('"');
        out
    }

    pub struct DumpcapController {
        job: HANDLE,
        process: HANDLE,
        pid: u32,
        signal_pipe: HANDLE,
        reader_thread: Option<JoinHandle<()>>,
        rx: Receiver<io::Result<SyncPipeMessage>>,
        stderr: Arc<Mutex<String>>,
        stopped: bool,
    }

    unsafe impl Send for DumpcapController {}

    impl DumpcapController {
        pub fn spawn(cfg: DumpcapSpawnConfig) -> io::Result<Self> {
            if !cfg.working_dir.as_os_str().is_empty() && !cfg.working_dir.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "working_dir '{}' is not an existing directory",
                        cfg.working_dir.display()
                    ),
                ));
            }

            // 1. Create Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job_guard = HandleGuard(job);

            let mut job_limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
                unsafe { std::mem::zeroed() };
            job_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set_ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &job_limits as *const _ as *const c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if set_ok == 0 {
                return Err(io::Error::last_os_error());
            }

            // 2. Create anonymous sync pipe; only write end is inherited by child.
            let mut sa: SECURITY_ATTRIBUTES = unsafe { std::mem::zeroed() };
            sa.nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
            sa.bInheritHandle = 1;

            let mut sync_read: HANDLE = std::ptr::null_mut();
            let mut sync_write: HANDLE = std::ptr::null_mut();
            if unsafe { CreatePipe(&mut sync_read, &mut sync_write, &sa, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let sync_read_guard = HandleGuard(sync_read);
            let sync_write_guard = HandleGuard(sync_write);

            // Prevent child from inheriting the parent read end.
            if unsafe { SetHandleInformation(sync_read, HANDLE_FLAG_INHERIT, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }

            // Its stderr says why it couldn't start.
            let mut err_read: HANDLE = std::ptr::null_mut();
            let mut err_write: HANDLE = std::ptr::null_mut();
            if unsafe { CreatePipe(&mut err_read, &mut err_write, &sa, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let err_read_guard = HandleGuard(err_read);
            let err_write_guard = HandleGuard(err_write);
            if unsafe { SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }

            // 3. Open inheritable NUL handle for stdin/stdout isolation.
            let nul_wide = to_wide_nul(std::ffi::OsStr::new("NUL"));
            let nul_handle = unsafe {
                CreateFileW(
                    nul_wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &sa,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            if nul_handle == INVALID_HANDLE_VALUE || nul_handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let nul_guard = HandleGuard(nul_handle);

            // 4. Create named signal pipe matching dumpcap's SIGNAL_PIPE_FORMAT:
            //    \\.\pipe\wireshark.<ctrl_id>.signal
            let seq = SIGNAL_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let ctrl_id = format!("packetide.{}.{}.{:016x}", std::process::id(), seq, nanos);
            let signal_pipe_name = format!("\\\\.\\pipe\\wireshark.{ctrl_id}.signal");
            let signal_pipe_wide = to_wide_nul(OsStr::new(&signal_pipe_name));
            let signal_pipe = unsafe {
                CreateNamedPipeW(
                    signal_pipe_wide.as_ptr(),
                    PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    1,
                    4096,
                    4096,
                    0,
                    std::ptr::null(),
                )
            };
            if signal_pipe == INVALID_HANDLE_VALUE || signal_pipe.is_null() {
                return Err(io::Error::last_os_error());
            }
            let signal_pipe_guard = HandleGuard(signal_pipe);

            // 5. Scope inherited handles strictly to these via STARTUPINFOEXW.
            let inherited_handles = [sync_write, nul_handle, err_write];
            let mut attr_list = ProcAttrListGuard::new(&inherited_handles)?;

            let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = nul_handle;
            si.StartupInfo.hStdOutput = nul_handle;
            si.StartupInfo.hStdError = err_write;
            si.lpAttributeList = attr_list.as_ptr();

            let handle_i32 = i32::try_from(sync_write as usize)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "sync_write handle value out of positive i32 range",
                    )
                })?;

            let mut full_args = Vec::with_capacity(cfg.args.len() + 5);
            full_args.push(cfg.executable.to_string_lossy().into_owned());
            full_args.push("-Z".to_string());
            full_args.push(handle_i32.to_string());
            full_args.push("--signal-pipe".to_string());
            full_args.push(ctrl_id);
            full_args.extend(cfg.args.iter().cloned());

            let cmdline = full_args
                .iter()
                .map(|a| quote_win_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            let mut cmdline_wide = to_wide_nul(OsStr::new(&cmdline));
            let exe_wide = to_wide_nul(cfg.executable.as_os_str());
            let cwd_wide = to_wide_nul(cfg.working_dir.as_os_str());
            let cwd_ptr = if cfg.working_dir.as_os_str().is_empty() {
                std::ptr::null()
            } else {
                cwd_wide.as_ptr()
            };
            let env_block = build_sanitized_unicode_env(&cfg.working_dir);

            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            let created = unsafe {
                CreateProcessW(
                    exe_wide.as_ptr(),
                    cmdline_wide.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    CREATE_SUSPENDED
                        | EXTENDED_STARTUPINFO_PRESENT
                        | CREATE_NO_WINDOW
                        | CREATE_UNICODE_ENVIRONMENT,
                    env_block.as_ptr() as *const c_void,
                    cwd_ptr,
                    &si.StartupInfo,
                    &mut pi,
                )
            };
            if created == 0 {
                return Err(io::Error::last_os_error());
            }
            let proc_guard = HandleGuard(pi.hProcess);
            let thread_guard = HandleGuard(pi.hThread);

            // 6. Assign suspended process to Job Object before ResumeThread.
            if unsafe { AssignProcessToJobObject(job, pi.hProcess) } == 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    TerminateProcess(pi.hProcess, 1);
                }
                return Err(err);
            }

            if unsafe { ResumeThread(pi.hThread) } == u32::MAX {
                let err = io::Error::last_os_error();
                unsafe {
                    TerminateProcess(pi.hProcess, 1);
                }
                return Err(err);
            }

            drop(thread_guard);
            // Close child handle copies in parent so sync_read sees EOF on child exit.
            drop(sync_write_guard);
            drop(err_write_guard);
            drop(nul_guard);

            // 7. Overlapped ConnectNamedPipe racing against early child exit (pi.hProcess)
            //    with a bounded timeout so bad filters / Npcap ACL denials never hang spawn().
            let connect_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if connect_event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _connect_event_guard = HandleGuard(connect_event);

            let mut connect_ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            connect_ov.hEvent = connect_event;

            let conn_ok = unsafe { ConnectNamedPipe(signal_pipe, &mut connect_ov) };
            if conn_ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    let wait_handles = [connect_event, pi.hProcess];
                    let wait_res =
                        unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, 15000) };
                    if wait_res == WAIT_OBJECT_0 {
                        let mut dummy: u32 = 0;
                        let _ =
                            unsafe { GetOverlappedResult(signal_pipe, &connect_ov, &mut dummy, 0) };
                    } else if wait_res == WAIT_OBJECT_0 + 1 {
                        // Child exited early: cancel pending overlapped op and
                        // drain completion before stack `connect_ov` is dropped,
                        // keeping handles so caller can read SP_BAD_FILTER / SP_ERROR_MSG.
                        unsafe {
                            let _ = CancelIo(signal_pipe);
                            let mut dummy: u32 = 0;
                            let _ = GetOverlappedResult(signal_pipe, &connect_ov, &mut dummy, 1);
                        }
                    } else {
                        let wait_err = io::Error::last_os_error();
                        unsafe {
                            let _ = CancelIo(signal_pipe);
                            let mut dummy: u32 = 0;
                            let _ = GetOverlappedResult(signal_pipe, &connect_ov, &mut dummy, 1);
                            TerminateProcess(pi.hProcess, 1);
                        }
                        if wait_res == WAIT_TIMEOUT {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out waiting for dumpcap signal pipe connection (15000 ms)",
                            ));
                        }
                        return Err(wait_err);
                    }
                } else if err != ERROR_PIPE_CONNECTED {
                    // Non-fatal if child exited early; keep handle for cleanup.
                }
            }

            let mut pipe_file = unsafe { File::from_raw_handle(sync_read_guard.into_raw() as _) };
            let err_file = unsafe { File::from_raw_handle(err_read_guard.into_raw() as _) };
            let (tx, rx) = mpsc::channel();
            let stderr = Arc::new(Mutex::new(String::new()));
            let (err_tx, stderr_text) = (tx.clone(), Arc::clone(&stderr));
            let err_reader = std::thread::spawn(move || {
                read_stderr(io::BufReader::new(err_file), &err_tx, &stderr_text)
            });
            let reader_thread = std::thread::spawn(move || {
                loop {
                    match read_sync_msg(&mut pipe_file) {
                        Ok(Some(msg)) => {
                            if tx.send(Ok(msg)).is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
                drop(tx);
                let _ = err_reader.join();
            });

            Ok(Self {
                job: job_guard.into_raw(),
                process: proc_guard.into_raw(),
                pid: pi.dwProcessId,
                signal_pipe: signal_pipe_guard.into_raw(),
                reader_thread: Some(reader_thread),
                rx,
                stderr,
                stopped: false,
            })
        }

        pub fn pid(&self) -> Option<u32> {
            if self.stopped { None } else { Some(self.pid) }
        }

        /// What dumpcap printed besides its messages. Complete once [`Self::stop`] returns.
        pub fn stderr_text(&self) -> String {
            self.stderr.lock().unwrap().clone()
        }

        pub fn receiver(&self) -> &Receiver<io::Result<SyncPipeMessage>> {
            &self.rx
        }

        pub fn stop(&mut self) -> io::Result<Option<u32>> {
            if self.stopped {
                return Ok(None);
            }
            self.stopped = true;

            if !self.signal_pipe.is_null() && self.signal_pipe != INVALID_HANDLE_VALUE {
                let write_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
                if !write_event.is_null() {
                    let _ev_guard = HandleGuard(write_event);
                    let mut write_ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                    write_ov.hEvent = write_event;
                    let mut written: u32 = 0;
                    let ok = unsafe {
                        WriteFile(
                            self.signal_pipe,
                            SP_QUIT.as_ptr(),
                            SP_QUIT.len() as u32,
                            &mut written,
                            &mut write_ov,
                        )
                    };
                    if ok == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
                        let w = unsafe { WaitForSingleObject(write_event, 500) };
                        if w == WAIT_OBJECT_0 {
                            let mut dummy: u32 = 0;
                            let _ = unsafe {
                                GetOverlappedResult(self.signal_pipe, &write_ov, &mut dummy, 0)
                            };
                        } else {
                            unsafe {
                                let _ = CancelIo(self.signal_pipe);
                                let mut dummy: u32 = 0;
                                let _ =
                                    GetOverlappedResult(self.signal_pipe, &write_ov, &mut dummy, 1);
                            }
                        }
                    }
                }
                unsafe {
                    CloseHandle(self.signal_pipe);
                }
                self.signal_pipe = std::ptr::null_mut();
            }

            let wait_res = unsafe { WaitForSingleObject(self.process, 2000) };
            if wait_res != WAIT_OBJECT_0 {
                unsafe {
                    TerminateProcess(self.process, 1);
                    WaitForSingleObject(self.process, 2000);
                }
            }

            let mut exit_code: u32 = 0;
            unsafe {
                let _ = GetExitCodeProcess(self.process, &mut exit_code);
                CloseHandle(self.process);
                CloseHandle(self.job);
            }
            self.process = std::ptr::null_mut();
            self.job = std::ptr::null_mut();

            if let Some(jh) = self.reader_thread.take() {
                let _ = jh.join();
            }

            Ok(Some(exit_code))
        }
    }

    impl Drop for DumpcapController {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }
}

pub use platform::DumpcapController;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_lines_parse() {
        assert_eq!(parse_stats_line("eth0\t59\t0"), Some(("eth0", 59)));
        assert_eq!(
            parse_stats_line("\\Device\\NPF_{0A1B}\t4294967295\t4294967295\r"),
            Some(("\\Device\\NPF_{0A1B}", 4_294_967_295))
        );
        assert_eq!(parse_stats_line("Interface  Received  Dropped"), None);
        assert_eq!(parse_stats_line(""), None);
    }

    /// From dumpcap 5.0.1 and 4.2.2 on the same machine (and a Windows adapter's names).
    #[test]
    fn both_interface_lists_parse() {
        let json = r#"[{"eth0":{"friendly_name":null,"vendor_description":null,"type":0,"addrs":["192.0.2.2","fe80::1"],"loopback":false,"extcap":""}},{"lo":{"friendly_name":"Loopback","vendor_description":null,"type":10,"addrs":["127.0.0.1"],"loopback":true,"extcap":""}},{"\\Device\\NPF_{0A}":{"friendly_name":"Wi-Fi","vendor_description":"Intel(R) \"X\"","type":0,"addrs":[],"loopback":false,"extcap":""}}]"#;
        let tabs = "1. eth0\t\t\t0\t192.0.2.2,fe80::1\tnetwork\t\n2. lo\t\tLoopback\t0\t127.0.0.1\tloopback\t\n3. \\Device\\NPF_{0A}\tIntel(R) \"X\"\tWi-Fi\t0\t\tnetwork\t\n";
        let a = parse_dumpcap_interfaces_machine(json);
        assert_eq!(a, parse_dumpcap_interfaces_machine(tabs));
        assert_eq!(a.len(), 3);
        assert_eq!(a[2].name, r"\Device\NPF_{0A}");
        assert_eq!(a[2].description, "Wi-Fi");
        assert!(parse_dumpcap_interfaces_machine("[{\"a\":").is_empty());
        assert!(parse_dumpcap_interfaces_machine("[]").is_empty());
    }

    #[test]
    fn versions_parse() {
        for (s, v) in [
            (
                "Dumpcap (Wireshark) 5.0.1 (Git commit 87e7).\n\nCopyright 1998",
                (5, 0),
            ),
            (
                "Dumpcap (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).",
                (4, 2),
            ),
            ("Dumpcap 4.4.10 (v4.4.10-0-g1234)", (4, 4)),
        ] {
            assert_eq!(parse_dumpcap_version(s), Some(v));
        }
        assert_eq!(parse_dumpcap_version("no version"), None);
    }

    #[test]
    fn stderr_gives_messages_and_text() {
        let mut b = b"cannot open \"x\"\n".to_vec();
        write_sync_msg(&mut b, SP_DROPS, b"7:lo\0").unwrap();
        b.extend(b"A word\n");
        write_nested_error_msg(&mut b, "No such device", Some("Check it.")).unwrap();
        let (tx, rx) = mpsc::channel();
        let text = std::sync::Mutex::default();
        read_stderr(b.as_slice(), &tx, &text);
        drop(tx);
        let got: Vec<_> = rx.into_iter().map(|m| m.unwrap()).collect();
        assert!(matches!(&got[0], SyncPipeMessage::Drops { count: 7, .. }));
        assert!(
            matches!(&got[1], SyncPipeMessage::ErrorMsg { primary, .. } if primary == "No such device")
        );
        assert_eq!(got.len(), 2);
        assert_eq!(*text.lock().unwrap(), "cannot open \"x\"\nA word");
    }

    use std::io::Cursor;

    #[test]
    fn sync_pipe_framing_roundtrip_and_nested_npcap_error() {
        let mut buf = Vec::new();
        write_sync_msg(&mut buf, SP_FILE, b"/tmp/cap_00001.pcapng\0").unwrap();
        write_sync_msg(&mut buf, SP_PACKET_COUNT, b"42\0").unwrap();
        write_sync_msg(&mut buf, SP_DROPS, b"2:eth0\0").unwrap();
        write_sync_msg(&mut buf, SP_DROPS, b"0:\\Device\\NPF_{GUID}\0").unwrap();
        write_sync_msg(&mut buf, SP_DROPS, b"3\0").unwrap();
        write_sync_msg(&mut buf, SP_BAD_FILTER, b"0:syntax error\0").unwrap();
        write_sync_msg(&mut buf, SP_BAD_FILTER, b"syntax error in filter").unwrap();
        write_nested_error_msg(
            &mut buf,
            "The capture session could not be initiated on interface '\\Device\\NPF_{1234}' (Error opening adapter: Access is denied. (5)).",
            Some("Please check that Npcap is not installed in Admin-only mode."),
        )
        .unwrap();
        buf.extend_from_slice(SP_QUIT);

        let mut cur = Cursor::new(buf);
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::File("/tmp/cap_00001.pcapng".into())
        );
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::PacketCount(42)
        );
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::Drops {
                count: 2,
                interface: Some("eth0".into())
            }
        );
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::Drops {
                count: 0,
                interface: Some("\\Device\\NPF_{GUID}".into())
            }
        );
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::Drops {
                count: 3,
                interface: None
            }
        );
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::BadFilter {
                interface_index: Some(0),
                message: "syntax error".into()
            }
        );
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::BadFilter {
                interface_index: None,
                message: "syntax error in filter".into()
            }
        );
        match read_sync_msg(&mut cur).unwrap().unwrap() {
            SyncPipeMessage::ErrorMsg {
                primary,
                secondary,
                is_npcap_admin_only,
            } => {
                assert!(primary.contains("\\Device\\NPF_{1234}"));
                assert!(secondary.unwrap().contains("Admin-only"));
                assert!(is_npcap_admin_only);
            }
            other => panic!("unexpected message: {other:?}"),
        }
        assert_eq!(
            read_sync_msg(&mut cur).unwrap().unwrap(),
            SyncPipeMessage::Quit
        );
        assert_eq!(read_sync_msg(&mut cur).unwrap(), None);
    }

    #[test]
    fn npcap_access_denied_detection() {
        assert!(detect_npcap_admin_only(
            "Error opening \\Device\\NPF_{ABCD}: ERROR_ACCESS_DENIED",
            None
        ));
        assert!(!detect_npcap_admin_only(
            "Capture filter parse error on eth0",
            None
        ));
    }

    #[test]
    fn windows_path_sanitization_and_unicode_env_block() {
        let wd = Path::new("/tmp/wireshark_dir");
        let worker_dir = Path::new("C:\\app\\worker");
        let sanitized = sanitize_windows_path(
            Some(
                "C:\\app\\worker;C:\\Windows\\System32;C:\\app\\Worker\\bin;C:\\Users\\worker\\AppData\\Local\\Npcap;/tmp/wireshark_dir;C:\\Npcap",
            ),
            wd,
            Some(worker_dir),
        );
        let parts: Vec<&str> = sanitized.split(';').collect();
        assert_eq!(parts[0], "/tmp/wireshark_dir");
        assert!(parts.contains(&"C:\\Windows\\System32"));
        assert!(parts.contains(&"C:\\Npcap"));
        assert!(
            parts.contains(&"C:\\Users\\worker\\AppData\\Local\\Npcap"),
            "must preserve non-worker_dll_dir paths containing 'worker': {parts:?}"
        );
        assert!(!parts.contains(&"C:\\app\\worker"));
        assert!(!parts.contains(&"C:\\app\\Worker\\bin"));

        // Guard ';' in working_dir when prepending to PATH
        let evil_wd = Path::new("C:\\dir;C:\\injected");
        let guarded =
            sanitize_windows_path(Some("C:\\Windows\\System32"), evil_wd, Some(worker_dir));
        assert_eq!(guarded, "C:\\Windows\\System32");

        let block = build_unicode_env_block_from_pairs(
            vec![
                (
                    std::ffi::OsString::from("PATH"),
                    std::ffi::OsString::from("C:\\app\\worker;C:\\Windows"),
                ),
                (
                    std::ffi::OsString::from("SYSTEMROOT"),
                    std::ffi::OsString::from("C:\\Windows"),
                ),
            ],
            wd,
            Some(worker_dir),
        );
        // Must end with double UTF-16 NUL.
        assert!(block.ends_with(&[0, 0]));
        let decoded = String::from_utf16_lossy(&block[..block.len() - 1]);
        let entries: Vec<&str> = decoded.split('\0').filter(|s| !s.is_empty()).collect();
        assert!(
            entries
                .iter()
                .any(|e| e.starts_with("Path=/tmp/wireshark_dir;C:\\Windows"))
        );
        assert!(
            !entries
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("c:\\app\\worker"))
        );
    }

    #[test]
    fn unicode_env_block_utf16_surrogate_order_and_invalid_key_stripping() {
        let wd = Path::new("C:\\Wireshark");
        let block = build_unicode_env_block_from_pairs(
            vec![
                (
                    std::ffi::OsString::from("\u{E000}KEY"),
                    std::ffi::OsString::from("pua"),
                ),
                (
                    std::ffi::OsString::from("\u{10000}KEY"),
                    std::ffi::OsString::from("astral"),
                ),
                (
                    std::ffi::OsString::from("BAD=KEY"),
                    std::ffi::OsString::from("drop_me"),
                ),
                (
                    std::ffi::OsString::from("BAD\0KEY"),
                    std::ffi::OsString::from("drop_me_too"),
                ),
            ],
            wd,
            None,
        );
        assert!(block.ends_with(&[0, 0]));
        // Split raw UTF-16 block on 0u16 into entries
        let raw_entries: Vec<&[u16]> = block[..block.len() - 1]
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .collect();
        let pos_astral = raw_entries
            .iter()
            .position(|e| e.starts_with(&[0xD800, 0xDC00]))
            .expect("astral U+10000 key present");
        let pos_pua = raw_entries
            .iter()
            .position(|e| e.starts_with(&[0xE000]))
            .expect("PUA U+E000 key present");
        assert!(
            pos_astral < pos_pua,
            "0xD800 (U+10000) must sort before 0xE000 in Windows UTF-16 order"
        );
        // Invalid keys must be stripped
        assert!(!raw_entries.iter().any(|e| {
            let eq_pos = e.iter().position(|&c| c == b'=' as u16).unwrap_or(0);
            let s = String::from_utf16_lossy(&e[..eq_pos]);
            s.contains("BAD")
        }));

        // Also test unpaired surrogates via build_unicode_env_block_utf16
        let raw_block = build_unicode_env_block_utf16(
            vec![
                (vec![0xD801], vec![b'2' as u16]),
                (vec![0xD800], vec![b'1' as u16]),
                (vec![0xE000], vec![b'3' as u16]),
            ],
            wd,
            None,
        );
        let entries2: Vec<&[u16]> = raw_block[..raw_block.len() - 1]
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .collect();
        let p0 = entries2
            .iter()
            .position(|e| e.starts_with(&[0xD800, b'=' as u16]))
            .unwrap();
        let p1 = entries2
            .iter()
            .position(|e| e.starts_with(&[0xD801, b'=' as u16]))
            .unwrap();
        let p2 = entries2
            .iter()
            .position(|e| e.starts_with(&[0xE000, b'=' as u16]))
            .unwrap();
        assert!(p0 < p1 && p1 < p2);
    }

    #[test]
    fn sync_pipe_rejects_oversized_600kb_message_and_decodes_extra_variants() {
        // 600 KB SP_FILE must be rejected with InvalidData before allocating 600 KB
        let big_len: usize = 600_000;
        let mut hdr = [
            SP_FILE,
            ((big_len >> 16) & 0xFF) as u8,
            ((big_len >> 8) & 0xFF) as u8,
            (big_len & 0xFF) as u8,
        ]
        .to_vec();
        hdr.extend_from_slice(&[b'A'; 16]);
        let mut cur = Cursor::new(hdr);
        let err = read_sync_msg(&mut cur).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let mut buf = Vec::new();
        write_sync_msg(&mut buf, SP_EXEC_FAILED, b"exec failed\0").unwrap();
        write_sync_msg(&mut buf, SP_WARNING_MSG, b"promiscuous warning\0").unwrap();
        write_nested_warning_msg(
            &mut buf,
            "Primary promiscuous warning",
            Some("Secondary adapter detail"),
        )
        .unwrap();
        // Exact sync_pipe_write_warnmsgs_to_parent wire layout (two SP_WARNING_MSG subframes)
        let sub1 = encode_sync_msg(SP_WARNING_MSG, b"Primary wire warn\0").unwrap();
        let sub2 = encode_sync_msg(SP_WARNING_MSG, b"Secondary wire warn\0").unwrap();
        let mut combined_warn = Vec::with_capacity(sub1.len() + sub2.len());
        combined_warn.extend_from_slice(&sub1);
        combined_warn.extend_from_slice(&sub2);
        write_sync_msg(&mut buf, SP_WARNING_MSG, &combined_warn).unwrap();

        write_sync_msg(&mut buf, SP_LOG_MSG, b"debug log\0").unwrap();
        write_sync_msg(&mut buf, SP_SUCCESS, b"ok\0").unwrap();
        let mut cur2 = Cursor::new(buf);
        assert_eq!(
            read_sync_msg(&mut cur2).unwrap().unwrap(),
            SyncPipeMessage::ExecFailed("exec failed".into())
        );
        assert_eq!(
            read_sync_msg(&mut cur2).unwrap().unwrap(),
            SyncPipeMessage::WarningMsg {
                primary: "promiscuous warning".into(),
                secondary: None
            }
        );
        assert_eq!(
            read_sync_msg(&mut cur2).unwrap().unwrap(),
            SyncPipeMessage::WarningMsg {
                primary: "Primary promiscuous warning".into(),
                secondary: Some("Secondary adapter detail".into())
            }
        );
        assert_eq!(
            read_sync_msg(&mut cur2).unwrap().unwrap(),
            SyncPipeMessage::WarningMsg {
                primary: "Primary wire warn".into(),
                secondary: Some("Secondary wire warn".into())
            }
        );
        assert_eq!(
            read_sync_msg(&mut cur2).unwrap().unwrap(),
            SyncPipeMessage::LogMsg("debug log".into())
        );
        assert_eq!(
            read_sync_msg(&mut cur2).unwrap().unwrap(),
            SyncPipeMessage::Success("ok".into())
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_command_timeout_does_not_hang_on_grandchild_pipes() {
        let start = Instant::now();
        let err = run_dumpcap_command_bounded(
            Path::new("/bin/sh"),
            &["-c", "sleep 5 & sleep 5"],
            Duration::from_millis(80),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timed out command hung on grandchild pipes: {:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn controller_stop_kills_stray_grandchild_holding_sync_pipe() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "packetide_grandchild_stop_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("spawn_grandchild.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 5 &\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let mut ctrl = DumpcapController::spawn(DumpcapSpawnConfig {
            executable: script.clone(),
            args: Vec::new(),
            working_dir: dir.clone(),
        })
        .unwrap();

        // Give the leader time to spawn `sleep 5 &` and exit so child.try_wait() returns Some(_).
        std::thread::sleep(Duration::from_millis(80));

        let start = Instant::now();
        let status = ctrl.stop().unwrap().expect("leader should have exited");
        assert!(status.success());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "stop() hung on grandchild holding child_write_fd: {:?}",
            start.elapsed()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l3_is_worker_dll_dir_collapses_dot_segments_and_unc_prefix() {
        let worker = Path::new(r"C:\app\worker");
        assert!(is_worker_dll_dir(r"C:\app\foo\..\worker", Some(worker)));
        assert!(is_worker_dll_dir(r"C:\app\worker\.\bin", Some(worker)));
        assert!(is_worker_dll_dir(r"\\?\C:\app\worker\sub\..", Some(worker)));
        assert!(!is_worker_dll_dir(r"C:\app\worker\..\other", Some(worker)));
        assert!(!is_worker_dll_dir(r"C:\app\worker_other", Some(worker)));

        let unc_worker = Path::new(r"\\filesrv\share\worker");
        assert!(is_worker_dll_dir(
            r"\\?\UNC\filesrv\share\sub\..\worker\bin",
            Some(unc_worker)
        ));
        assert!(is_worker_dll_dir(
            r"\\?\unc\FILESRV\Share\worker",
            Some(unc_worker)
        ));
        assert!(!is_worker_dll_dir(
            r"\\?\UNC\filesrv\share\worker\..\other",
            Some(unc_worker)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn h3_unix_stop_pins_pgid_until_killpg_and_leaves_zero_orphans() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("packetide_h3_pgid_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("leader_exits_with_grandchild.sh");
        let gc_pid_file = dir.join("grandchild.pid");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nsleep 30 &\necho $! > \"{}\"\nexit 0\n",
                gc_pid_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let mut ctrl = DumpcapController::spawn(DumpcapSpawnConfig {
            executable: script.clone(),
            args: Vec::new(),
            working_dir: dir.clone(),
        })
        .unwrap();
        let pgid = ctrl.pid().unwrap() as libc::pid_t;

        // Wait until grandchild PID file is written and leader has exited into zombie state.
        let wait_start = Instant::now();
        while !gc_pid_file.exists() && wait_start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(40));

        let gc_pid: libc::pid_t = std::fs::read_to_string(&gc_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // Before stop(), process group must still exist.
        assert_eq!(unsafe { libc::killpg(pgid, 0) }, 0);

        // stop() probes via waitid(WNOWAIT), kills the whole process group, then reaps leader.
        let status = ctrl.stop().unwrap().expect("leader exit status");
        assert!(status.success(), "expected leader exit 0, got {status:?}");

        // Wait briefly for kernel process teardown, then confirm 0 members in pgid and grandchild dead.
        // A killed grandchild is reparented to PID 1. Where PID 1 is not a reaping init (some
        // containers), it lingers as a zombie: dead, but still counted by killpg/kill(pid, 0).
        let is_zombie = |pid: libc::pid_t| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| {
                    s.rsplit_once(')')
                        .map(|(_, rest)| rest.trim_start().starts_with('Z'))
                })
                .unwrap_or(false)
        };
        let mut group_gone = false;
        for _ in 0..50 {
            let rc = unsafe { libc::killpg(pgid, 0) };
            if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                group_gone = true;
                break;
            }
            if is_zombie(gc_pid) {
                group_gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(group_gone, "process group {pgid} still has live members");
        let gc_rc = unsafe { libc::kill(gc_pid, 0) };
        assert!(
            gc_rc != 0 || is_zombie(gc_pid),
            "grandchild {gc_pid} survived stop()"
        );

        // Verify source ordering: child_exited_unreaped (waitid WNOWAIT) -> killpg -> child.wait()
        let src = include_str!("dumpcap.rs");
        let helper_start = src.find("fn child_exited_unreaped(").unwrap();
        let fn_start = src[helper_start..].find("pub fn stop(&mut self)").unwrap() + helper_start;
        let fn_end = src[fn_start..]
            .find("impl Drop for DumpcapController")
            .unwrap()
            + fn_start;
        let helper_body = &src[helper_start..fn_start];
        assert!(helper_body.contains("libc::waitid("));
        assert!(helper_body.contains("libc::WNOWAIT"));
        let stop_body = &src[fn_start..fn_end];
        let pos_probe = stop_body.find("Self::child_exited_unreaped(pid)").unwrap();
        let pos_killpg = stop_body
            .find("libc::killpg(self.pgid, libc::SIGKILL)")
            .unwrap();
        let pos_wait = stop_body.find("let wait_res = child.wait();").unwrap();
        assert!(pos_probe < pos_killpg && pos_killpg < pos_wait);
        assert!(
            !stop_body.contains("child.try_wait("),
            "stop() must not reap via child.try_wait() before killpg"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l2_windows_drive_relative_preserves_dotdot_and_does_not_match_rooted() {
        let drive_rel_worker = Path::new("C:worker");
        assert!(
            !is_worker_dll_dir(r"C:..\worker", Some(drive_rel_worker)),
            "C:..\\worker must NOT be stripped when worker_dir = C:worker"
        );
        assert!(
            !is_worker_dll_dir(r"C:worker", Some(Path::new(r"C:\worker"))),
            "drive-relative C:worker must NOT match rooted C:\\worker"
        );
        assert!(
            !is_worker_dll_dir(r"C:\worker", Some(drive_rel_worker)),
            "rooted C:\\worker must NOT match drive-relative C:worker"
        );
        assert!(is_worker_dll_dir(r"C:worker\bin", Some(drive_rel_worker)));

        let sanitized = sanitize_windows_path(
            Some(r"C:..\worker;C:worker;C:\worker;C:\Windows"),
            Path::new(r"C:\Wireshark"),
            Some(drive_rel_worker),
        );
        let parts: Vec<&str> = sanitized.split(';').collect();
        assert!(parts.contains(&r"C:..\worker"));
        assert!(parts.contains(&r"C:\worker"));
        assert!(parts.contains(&r"C:\Windows"));
        assert!(!parts.contains(&r"C:worker"));
    }

    #[cfg(unix)]
    #[test]
    fn l3_unix_sanitize_path_is_case_sensitive_and_collapses_dot_segments() {
        let worker_dir = Path::new("/tmp/app/worker");
        let wd = Path::new("/tmp/wireshark");
        let sanitized = sanitize_unix_path_with_worker(
            Some(
                "/tmp/app/worker:/tmp/app/Worker:/tmp/app/foo/../worker/bin:/tmp/app/worker/:/tmp/app/worker_other:/usr/bin",
            ),
            wd,
            Some(worker_dir),
        );
        let parts: Vec<&str> = sanitized.split(':').collect();
        assert_eq!(parts[0], "/tmp/wireshark");
        assert!(
            parts.contains(&"/tmp/app/Worker"),
            "Unix PATH sanitization must be case-sensitive and preserve /tmp/app/Worker: {parts:?}"
        );
        assert!(parts.contains(&"/tmp/app/worker_other"));
        assert!(parts.contains(&"/usr/bin"));
        assert!(!parts.contains(&"/tmp/app/worker"));
        assert!(!parts.contains(&"/tmp/app/worker/"));
        assert!(!parts.contains(&"/tmp/app/foo/../worker/bin"));
    }
}
