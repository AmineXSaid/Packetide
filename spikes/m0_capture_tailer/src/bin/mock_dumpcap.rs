use m0_capture_tailer::dumpcap_ctrl::{
    write_nested_error_msg, write_sync_msg, SP_BAD_FILTER, SP_DROPS, SP_FILE, SP_PACKET_COUNT,
    SP_QUIT,
};
use m0_capture_tailer::pcapng_tailer::{
    BLOCK_TYPE_EPB, BLOCK_TYPE_IDB, BLOCK_TYPE_ISB, BLOCK_TYPE_SHB, SHB_BYTE_ORDER_MAGIC,
};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // Do not set SA_RESTART so blocking syscalls wake cleanly
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

#[cfg(unix)]
fn open_sync_pipe_writer(fd_str: &str) -> io::Result<File> {
    use std::os::unix::io::{FromRawFd, RawFd};
    let fd: RawFd = fd_str.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid -Z fd '{fd_str}': {e}"),
        )
    })?;
    if fd < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative -Z fd"));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(windows)]
fn open_sync_pipe_writer(handle_str: &str) -> io::Result<File> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    let val: isize = handle_str.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid -Z handle '{handle_str}': {e}"),
        )
    })?;
    if val == 0 || val == -1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid -Z handle value",
        ));
    }
    Ok(unsafe { File::from_raw_handle(val as RawHandle) })
}

fn spawn_stdin_quit_watcher() {
    std::thread::spawn(|| {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 4];
        loop {
            match stdin.read_exact(&mut buf) {
                Ok(()) => {
                    if &buf == SP_QUIT || buf[0] == b'Q' {
                        STOP_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

#[cfg(windows)]
fn spawn_win_signal_pipe_watcher(ctrl_id: String) {
    std::thread::spawn(move || {
        let pipe_path = format!("\\\\.\\pipe\\wireshark.{ctrl_id}.signal");
        for _ in 0..50 {
            if let Ok(mut f) = OpenOptions::new().read(true).open(&pipe_path) {
                let mut buf = [0u8; 4];
                if f.read_exact(&mut buf).is_ok() && (&buf == SP_QUIT || buf[0] == b'Q') {
                    STOP_REQUESTED.store(true, Ordering::SeqCst);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
}

struct CliConfig {
    sync_fd: Option<String>,
    iface: String,
    output_path: PathBuf,
    ring_filesize_kb: Option<u64>,
    ring_files: Option<usize>,
    signal_pipe_id: Option<String>,
    max_packets: Option<u64>,
    wait_stop: bool,
    payload_size: usize,
    interval_us: u64,
    batch_notify: u64,
    drops: u64,
    bad_filter: Option<String>,
    npcap_error: bool,
}

fn parse_args() -> Result<CliConfig, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = CliConfig {
        sync_fd: None,
        iface: "mock0".to_string(),
        output_path: PathBuf::new(),
        ring_filesize_kb: None,
        ring_files: None,
        signal_pipe_id: None,
        max_packets: None,
        wait_stop: false,
        payload_size: 64,
        interval_us: 0,
        batch_notify: 5,
        drops: 0,
        bad_filter: None,
        npcap_error: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-Z" => {
                i += 1;
                cfg.sync_fd = Some(args.get(i).ok_or("-Z requires value")?.clone());
            }
            "-i" => {
                i += 1;
                cfg.iface = args.get(i).ok_or("-i requires value")?.clone();
            }
            "-w" => {
                i += 1;
                cfg.output_path = PathBuf::from(args.get(i).ok_or("-w requires value")?);
            }
            "-b" => {
                i += 1;
                let spec = args.get(i).ok_or("-b requires value")?;
                if let Some(kb_str) = spec.strip_prefix("filesize:") {
                    cfg.ring_filesize_kb = Some(
                        kb_str
                            .parse()
                            .map_err(|e| format!("invalid -b filesize:{kb_str}: {e}"))?,
                    );
                } else if let Some(files_str) = spec.strip_prefix("files:") {
                    cfg.ring_files = Some(
                        files_str
                            .parse()
                            .map_err(|e| format!("invalid -b files:{files_str}: {e}"))?,
                    );
                } else {
                    return Err(format!("unsupported -b option: {spec}"));
                }
            }
            "--signal-pipe" => {
                i += 1;
                cfg.signal_pipe_id = Some(args.get(i).ok_or("--signal-pipe requires value")?.clone());
            }
            "--packets" => {
                i += 1;
                let n = args
                    .get(i)
                    .ok_or("--packets requires value")?
                    .parse()
                    .map_err(|e| format!("invalid --packets: {e}"))?;
                cfg.max_packets = Some(n);
            }
            "--wait-stop" => {
                cfg.wait_stop = true;
            }
            "--payload-size" => {
                i += 1;
                cfg.payload_size = args
                    .get(i)
                    .ok_or("--payload-size requires value")?
                    .parse()
                    .map_err(|e| format!("invalid --payload-size: {e}"))?;
            }
            "--interval-us" => {
                i += 1;
                cfg.interval_us = args
                    .get(i)
                    .ok_or("--interval-us requires value")?
                    .parse()
                    .map_err(|e| format!("invalid --interval-us: {e}"))?;
            }
            "--batch-notify" => {
                i += 1;
                cfg.batch_notify = args
                    .get(i)
                    .ok_or("--batch-notify requires value")?
                    .parse()
                    .map_err(|e| format!("invalid --batch-notify: {e}"))?;
            }
            "--drops" => {
                i += 1;
                cfg.drops = args
                    .get(i)
                    .ok_or("--drops requires value")?
                    .parse()
                    .map_err(|e| format!("invalid --drops: {e}"))?;
            }
            "--bad-filter" => {
                i += 1;
                cfg.bad_filter = Some(args.get(i).ok_or("--bad-filter requires value")?.clone());
            }
            "--npcap-error" => {
                cfg.npcap_error = true;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
        i += 1;
    }

    if cfg.output_path.as_os_str().is_empty() && cfg.bad_filter.is_none() && !cfg.npcap_error {
        return Err("-w <path> is required".to_string());
    }

    Ok(cfg)
}

fn ring_file_path(base: &Path, seq: u64) -> PathBuf {
    let parent = base.parent().unwrap_or_else(|| Path::new(""));
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("capture");
    let ext = base.extension().and_then(|e| e.to_str());
    let name = match ext {
        Some(ext) => format!("{stem}_{seq:05}.{ext}"),
        None => format!("{stem}_{seq:05}"),
    };
    parent.join(name)
}

fn build_shb() -> Vec<u8> {
    let mut b = Vec::with_capacity(28);
    b.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
    b.extend_from_slice(&28u32.to_le_bytes());
    b.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(-1i64).to_le_bytes());
    b.extend_from_slice(&28u32.to_le_bytes());
    b
}

fn build_idb(iface_name: &str, snaplen: u32) -> Vec<u8> {
    let name_bytes = iface_name.as_bytes();
    let name_padded = (name_bytes.len() + 3) & !3;
    // option 2 (if_name): 4 + name_padded, option 9 (if_tsresol=6): 8, endofopt: 4
    let opts_len = 4 + name_padded + 8 + 4;
    let total_len = (20 + opts_len) as u32;

    let mut b = Vec::with_capacity(total_len as usize);
    b.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
    b.extend_from_slice(&total_len.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes()); // LINKTYPE_ETHERNET
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&snaplen.to_le_bytes());

    // opt 2: if_name
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    b.extend_from_slice(name_bytes);
    b.resize(b.len() + (name_padded - name_bytes.len()), 0);

    // opt 9: if_tsresol = 6 (10^-6)
    b.extend_from_slice(&9u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.push(6u8);
    b.extend_from_slice(&[0u8; 3]);

    // opt 0: endofopt
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());

    b.extend_from_slice(&total_len.to_le_bytes());
    b
}

fn build_isb(if_recv: u64, if_drop: u64) -> Vec<u8> {
    // 20B fixed + opt 4 (isb_ifrecv: 4+8=12) + opt 5 (isb_ifdrop: 4+8=12) + endofopt (4) + 4B trailer = 52B
    let total_len = 52u32;
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64;
    let ts_high = (now_us >> 32) as u32;
    let ts_low = now_us as u32;

    let mut b = Vec::with_capacity(total_len as usize);
    b.extend_from_slice(&BLOCK_TYPE_ISB.to_le_bytes());
    b.extend_from_slice(&total_len.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // interface_id = 0
    b.extend_from_slice(&ts_high.to_le_bytes());
    b.extend_from_slice(&ts_low.to_le_bytes());

    // isb_ifrecv (code 4)
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&8u16.to_le_bytes());
    b.extend_from_slice(&if_recv.to_le_bytes());

    // isb_ifdrop (code 5)
    b.extend_from_slice(&5u16.to_le_bytes());
    b.extend_from_slice(&8u16.to_le_bytes());
    b.extend_from_slice(&if_drop.to_le_bytes());

    // endofopt
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());

    b.extend_from_slice(&total_len.to_le_bytes());
    b
}

/// Writes an EPB in 4 realistic fragmented write() calls:
/// header (28B) -> payload -> padding (0..3B) -> trailing length (4B).
fn write_fragmented_epb(
    file: &mut File,
    seq: u64,
    ts_us: u64,
    payload: &[u8],
) -> io::Result<usize> {
    let cap_len = payload.len() as u32;
    let pad_len = ((4 - (payload.len() & 3)) & 3) as usize;
    let total_len = 28 + payload.len() as u32 + pad_len as u32 + 4;

    let ts_high = (ts_us >> 32) as u32;
    let ts_low = ts_us as u32;

    let mut hdr = [0u8; 28];
    hdr[0..4].copy_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
    hdr[4..8].copy_from_slice(&total_len.to_le_bytes());
    hdr[8..12].copy_from_slice(&0u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&ts_high.to_le_bytes());
    hdr[16..20].copy_from_slice(&ts_low.to_le_bytes());
    hdr[20..24].copy_from_slice(&cap_len.to_le_bytes());
    hdr[24..28].copy_from_slice(&cap_len.to_le_bytes());

    let _ = seq;
    // Fragment 1: 28-byte EPB header
    file.write_all(&hdr)?;
    file.flush()?;

    // Fragment 2: payload
    file.write_all(payload)?;
    file.flush()?;

    // Fragment 3: alignment padding (if needed)
    if pad_len > 0 {
        let zeros = [0u8; 3];
        file.write_all(&zeros[..pad_len])?;
        file.flush()?;
    }

    // Fragment 4: trailing block_total_length
    file.write_all(&total_len.to_le_bytes())?;
    file.flush()?;

    Ok(total_len as usize)
}

fn open_capture_file(
    cfg: &CliConfig,
    ring_seq: u64,
    active_ring_paths: &mut VecDeque<PathBuf>,
) -> io::Result<(PathBuf, File, usize)> {
    let path = if cfg.ring_filesize_kb.is_some() {
        ring_file_path(&cfg.output_path, ring_seq)
    } else {
        cfg.output_path.clone()
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    if let Some(max_files) = cfg.ring_files {
        while active_ring_paths.len() >= max_files {
            if let Some(old_path) = active_ring_paths.pop_front() {
                let _ = std::fs::remove_file(old_path);
            }
        }
        active_ring_paths.push_back(path.clone());
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)?;
    let shb = build_shb();
    let idb = build_idb(&cfg.iface, 65535);
    file.write_all(&shb)?;
    file.write_all(&idb)?;
    file.flush()?;

    Ok((path, file, shb.len() + idb.len()))
}

fn send_sp_file(sync_pipe: &mut Option<File>, path: &Path) -> io::Result<()> {
    if let Some(pipe) = sync_pipe.as_mut() {
        let mut payload = path.to_string_lossy().as_bytes().to_vec();
        payload.push(0);
        write_sync_msg(pipe, SP_FILE, &payload)?;
    }
    Ok(())
}

fn send_sp_count(sync_pipe: &mut Option<File>, count: u64) -> io::Result<()> {
    if count == 0 {
        return Ok(());
    }
    if let Some(pipe) = sync_pipe.as_mut() {
        let mut payload = count.to_string().into_bytes();
        payload.push(0);
        write_sync_msg(pipe, SP_PACKET_COUNT, &payload)?;
    }
    Ok(())
}

fn send_sp_drops(sync_pipe: &mut Option<File>, drops: u64, iface: &str) -> io::Result<()> {
    if let Some(pipe) = sync_pipe.as_mut() {
        let mut payload = format!("{drops}:{iface}").into_bytes();
        payload.push(0);
        write_sync_msg(pipe, SP_DROPS, &payload)?;
    }
    Ok(())
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("mock_dumpcap error: {e}");
            std::process::exit(2);
        }
    };

    install_signal_handlers();
    spawn_stdin_quit_watcher();

    #[cfg(windows)]
    if let Some(ctrl_id) = cfg.signal_pipe_id.clone() {
        spawn_win_signal_pipe_watcher(ctrl_id);
    }
    #[cfg(not(windows))]
    let _ = &cfg.signal_pipe_id;

    let mut sync_pipe: Option<File> = cfg
        .sync_fd
        .as_deref()
        .and_then(|s| open_sync_pipe_writer(s).ok());

    if let Some(ref msg) = cfg.bad_filter {
        if let Some(pipe) = sync_pipe.as_mut() {
            let mut payload = format!("0:{msg}").into_bytes();
            payload.push(0);
            let _ = write_sync_msg(pipe, SP_BAD_FILTER, &payload);
        }
        std::process::exit(1);
    }

    if cfg.npcap_error {
        if let Some(pipe) = sync_pipe.as_mut() {
            let _ = write_nested_error_msg(
                pipe,
                "The capture session could not be initiated on interface '\\Device\\NPF_{MOCK}' (Error opening adapter: Access is denied. (5)).",
                Some("Please check that Npcap is not installed in Admin-only mode."),
            );
        }
        std::process::exit(1);
    }

    let mut ring_seq = 1u64;
    let mut active_ring_paths = VecDeque::new();
    let (mut cur_path, mut cur_file, mut cur_file_bytes) =
        open_capture_file(&cfg, ring_seq, &mut active_ring_paths)
            .expect("failed to open initial mock capture file");
    let _ = send_sp_file(&mut sync_pipe, &cur_path);

    let mut emitted_total = 0u64;
    let mut emitted_in_file = 0u64;
    let mut unnotified_packets = 0u64;
    let base_ts_us = 1_700_000_000_000_000u64;

    let ring_limit_bytes = cfg.ring_filesize_kb.map(|kb| (kb as usize) * 1024);

    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        if let Some(max_p) = cfg.max_packets {
            if emitted_total >= max_p {
                if cfg.wait_stop {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                break;
            }
        }

        // Rotate if ring file size limit reached.
        if let Some(limit) = ring_limit_bytes {
            if cur_file_bytes >= limit && emitted_in_file > 0 {
                let _ = send_sp_count(&mut sync_pipe, unnotified_packets);
                unnotified_packets = 0;

                let isb = build_isb(emitted_in_file, cfg.drops);
                let _ = cur_file.write_all(&isb);
                let _ = cur_file.flush();
                let _ = cur_file.sync_all();
                drop(cur_file);

                ring_seq += 1;
                let (next_path, next_file, hdr_bytes) =
                    open_capture_file(&cfg, ring_seq, &mut active_ring_paths)
                        .expect("failed to rotate ring capture file");
                cur_path = next_path;
                cur_file = next_file;
                cur_file_bytes = hdr_bytes;
                emitted_in_file = 0;

                let _ = send_sp_file(&mut sync_pipe, &cur_path);
            }
        }

        let payload_len = cfg.payload_size.max(4);
        let mut payload = vec![0u8; payload_len];
        for (idx, b) in payload.iter_mut().enumerate() {
            *b = ((emitted_total as usize + idx * 17 + 3) & 0xFF) as u8;
        }
        payload[0..4].copy_from_slice(&(emitted_total as u32).to_le_bytes());

        let written = write_fragmented_epb(
            &mut cur_file,
            emitted_total,
            base_ts_us + emitted_total * 1000,
            &payload,
        )
        .expect("failed to write fragmented EPB");

        cur_file_bytes += written;
        emitted_total += 1;
        emitted_in_file += 1;
        unnotified_packets += 1;

        if cfg.batch_notify > 0 && unnotified_packets >= cfg.batch_notify {
            let _ = send_sp_count(&mut sync_pipe, unnotified_packets);
            unnotified_packets = 0;
        }

        if cfg.interval_us > 0 {
            std::thread::sleep(Duration::from_micros(cfg.interval_us));
        }
    }

    // Graceful shutdown: flush remaining count, drops, and trailing ISB.
    // Upstream dumpcap.c never sends SP_QUIT parent-ward on sync_pipe_fd.
    let _ = send_sp_count(&mut sync_pipe, unnotified_packets);
    if cfg.drops > 0 {
        let _ = send_sp_drops(&mut sync_pipe, cfg.drops, &cfg.iface);
    }

    let isb = build_isb(emitted_in_file, cfg.drops);
    let _ = cur_file.write_all(&isb);
    let _ = cur_file.flush();
    let _ = cur_file.sync_all();
    let _ = Arc::new(cur_path);
}
