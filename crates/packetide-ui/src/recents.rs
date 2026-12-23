//! Recent files, kept as a small JSON file next to the index cache.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const MAX: usize = 12;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Recent {
    pub path: PathBuf,
    pub size: u64,
    pub frames: u64,
    pub opened_unix: u64,
}

fn store_path() -> PathBuf {
    packetide_core::cache::default_cache_root().with_file_name("recent.json")
}

pub fn load() -> Vec<Recent> {
    std::fs::read(store_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save(list: &[Recent]) {
    let p = store_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // JSON can't hold a name that isn't Unicode: leave that file out, not all of them.
    let list: Vec<&Recent> = list.iter().filter(|r| r.path.to_str().is_some()).collect();
    if let Ok(json) = serde_json::to_vec_pretty(&list) {
        let tmp = p.with_extension("json.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = packetide_core::cache::replace_file(&tmp, &p);
        }
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Moves `path` to the front (most recent first).
pub fn touch(list: &mut Vec<Recent>, path: &Path, size: u64, frames: u64) {
    list.retain(|r| r.path != path);
    list.insert(
        0,
        Recent {
            path: path.to_path_buf(),
            size,
            frames,
            opened_unix: now_unix(),
        },
    );
    list.truncate(MAX);
}

pub fn human_size(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

pub fn human_ago(then: u64, now: u64) -> String {
    let d = now.saturating_sub(then);
    match d {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", d / 60),
        3600..86_400 => format!("{} h ago", d / 3600),
        86_400..172_800 => "yesterday".into(),
        _ => format!("{} days ago", d / 86_400),
    }
}

/// "1 packet", "2,000 packets".
pub fn packets(n: u64) -> String {
    format!("{} packet{}", thousands(n), if n == 1 { "" } else { "s" })
}

/// `1234567` → `1,234,567`.
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_moves_to_front_and_caps() {
        let mut l = Vec::new();
        for i in 0..20 {
            touch(&mut l, Path::new(&format!("/c/{i}")), 1, 1);
        }
        assert_eq!(l.len(), MAX);
        touch(&mut l, Path::new("/c/15"), 2, 3);
        assert_eq!(l[0].path, Path::new("/c/15"));
        assert_eq!(l.len(), MAX);
        assert_eq!(l.iter().filter(|r| r.path == Path::new("/c/15")).count(), 1);
    }

    #[test]
    fn formatting() {
        assert_eq!(packets(1), "1 packet");
        assert_eq!(packets(2000), "2,000 packets");
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(human_size(2_147_483_648), "2.0 GB");
        assert_eq!(human_size(12), "12 B");
        assert_eq!(human_ago(100, 100 + 7200), "2 h ago");
    }
}
