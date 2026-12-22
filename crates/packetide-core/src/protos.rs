//! `protos.roarchunk` + `protos.roaridx`: which frames contain which protocol (plan.md §4).
//!
//! Frames are partitioned into chunks of [`CHUNK_FRAMES`] (`chunk = frame >> 16`, 0-based
//! frames). Each sealed chunk is one immutable payload: for every protocol present, its
//! canonical filter name (`"dns"`, `"smb2"`, immune to `proto_id` shifts) and a Roaring
//! bitmap of in-chunk offsets. Payload first, then a 16-byte index entry
//! (`u64 offset, u32 len, u32 chunk_id`), so a torn write loses only that chunk.

use roaring::RoaringBitmap;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const CHUNK_FRAMES: u64 = 1 << 16;
const IDX_ENTRY: usize = 16;

pub fn paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("protos.roarchunk"), dir.join("protos.roaridx"))
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

/// Protocol name -> frames (in-chunk offsets) for one chunk.
pub type Chunk = BTreeMap<String, RoaringBitmap>;

fn encode(chunk: &Chunk, frames: u32) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&frames.to_le_bytes());
    out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    for (name, bm) in chunk {
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        let mut b = Vec::with_capacity(bm.serialized_size());
        bm.serialize_into(&mut b)?;
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(&b);
    }
    out.extend_from_slice(&blake3::hash(&out).as_bytes()[..4]);
    Ok(out)
}

/// Returns the number of frames the chunk covers and its bitmaps.
fn decode(b: &[u8]) -> io::Result<(u32, Chunk)> {
    if b.len() < 8 || blake3::hash(&b[..b.len() - 4]).as_bytes()[..4] != b[b.len() - 4..] {
        return Err(bad("protocol chunk checksum mismatch"));
    }
    let mut c = &b[..b.len() - 4];
    let mut take = |n: usize| -> io::Result<&[u8]> {
        if c.len() < n {
            return Err(bad("truncated protocol chunk"));
        }
        let (h, t) = c.split_at(n);
        c = t;
        Ok(h)
    };
    let frames = u32::from_le_bytes(take(4)?.try_into().unwrap());
    let n = u32::from_le_bytes(take(4)?.try_into().unwrap());
    let mut out = Chunk::new();
    for _ in 0..n {
        let l = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
        let name = String::from_utf8_lossy(take(l)?).into_owned();
        let bl = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        let bm = RoaringBitmap::deserialize_from(take(bl)?)?;
        out.insert(name, bm);
    }
    Ok((frames, out))
}

#[derive(Clone, Copy, Debug)]
struct IdxEntry {
    off: u64,
    len: u32,
    chunk: u32,
}

fn load_index(dir: &Path) -> Vec<IdxEntry> {
    let (data, idx) = paths(dir);
    let data_len = std::fs::metadata(data).map(|m| m.len()).unwrap_or(0);
    let raw = std::fs::read(idx).unwrap_or_default();
    let mut out = Vec::new();
    let mut expect = 0u64;
    for e in raw.as_chunks::<IDX_ENTRY>().0 {
        let e = IdxEntry {
            off: u64::from_le_bytes(e[..8].try_into().unwrap()),
            len: u32::from_le_bytes(e[8..12].try_into().unwrap()),
            chunk: u32::from_le_bytes(e[12..16].try_into().unwrap()),
        };
        if e.off != expect || e.off + e.len as u64 > data_len || e.chunk as usize != out.len() {
            break;
        }
        expect = e.off + e.len as u64;
        out.push(e);
    }
    out
}

/// Builds chunks as Pass 1 rows arrive, sealing each when full.
pub struct ProtosWriter {
    data: File,
    idx: File,
    entries: Vec<IdxEntry>,
    end: u64,
    /// The open chunk (private to the writer, never shared while mutable).
    current: Chunk,
    frames: u64,
}

impl ProtosWriter {
    /// Opens for appending after the last complete sealed chunk. Returns the writer and
    /// the number of frames covered by sealed chunks (Pass 1 resumes from there).
    pub fn open(dir: &Path) -> io::Result<(Self, u64)> {
        std::fs::create_dir_all(dir)?;
        let mut entries = load_index(dir);
        // Only full chunks are kept on reopen; a final short chunk is rebuilt.
        let full = |e: &IdxEntry, dir: &Path| -> bool {
            read_entry(dir, e).is_ok_and(|(n, _)| n as u64 == CHUNK_FRAMES)
        };
        while let Some(last) = entries.last() {
            if full(last, dir) {
                break;
            }
            entries.pop();
        }
        let end = entries.last().map_or(0, |e| e.off + e.len as u64);
        let (dp, ip) = paths(dir);
        let data = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dp)?;
        let idx = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(ip)?;
        data.set_len(end)?;
        idx.set_len((entries.len() * IDX_ENTRY) as u64)?;
        let frames = entries.len() as u64 * CHUNK_FRAMES;
        Ok((
            ProtosWriter {
                data,
                idx,
                entries,
                end,
                current: Chunk::new(),
                frames,
            },
            frames,
        ))
    }

    /// Frames recorded (sealed + open chunk).
    pub fn frames(&self) -> u64 {
        self.frames
    }

    /// Records the next frame's protocols (canonical filter names).
    pub fn push<'a>(&mut self, protos: impl IntoIterator<Item = &'a str>) -> io::Result<()> {
        let off = (self.frames % CHUNK_FRAMES) as u32;
        for p in protos {
            if let Some(bm) = self.current.get_mut(p) {
                bm.insert(off);
            } else {
                let mut bm = RoaringBitmap::new();
                bm.insert(off);
                self.current.insert(p.to_string(), bm);
            }
        }
        self.frames += 1;
        if self.frames.is_multiple_of(CHUNK_FRAMES) {
            self.seal()?;
        }
        Ok(())
    }

    /// Seals the open (short) chunk. Call when Pass 1 ends.
    pub fn finish(&mut self) -> io::Result<()> {
        if !self.frames.is_multiple_of(CHUNK_FRAMES) {
            self.seal()?;
        }
        self.data.sync_data()?;
        self.idx.sync_data()
    }

    fn seal(&mut self) -> io::Result<()> {
        let in_chunk = self.frames - self.entries.len() as u64 * CHUNK_FRAMES;
        let payload = encode(&self.current, in_chunk as u32)?;
        let chunk = self.entries.len() as u32;
        let e = IdxEntry {
            off: self.end,
            len: payload.len() as u32,
            chunk,
        };
        // Payload first, made durable, then the index entry (as in cols.rs).
        self.data.seek(SeekFrom::Start(self.end))?;
        self.data.write_all(&payload)?;
        self.data.sync_data()?;
        let mut b = [0u8; IDX_ENTRY];
        b[..8].copy_from_slice(&e.off.to_le_bytes());
        b[8..12].copy_from_slice(&e.len.to_le_bytes());
        b[12..16].copy_from_slice(&e.chunk.to_le_bytes());
        self.idx
            .seek(SeekFrom::Start(chunk as u64 * IDX_ENTRY as u64))?;
        self.idx.write_all(&b)?;
        self.end += payload.len() as u64;
        self.entries.push(e);
        self.current.clear();
        Ok(())
    }

    /// Drops everything from `frames` on, rounded down to a chunk (crash recovery).
    pub fn truncate_to(&mut self, frames: u64) -> io::Result<u64> {
        let keep = (frames / CHUNK_FRAMES) as usize;
        if keep < self.entries.len() {
            self.end = self.entries[keep].off;
            self.entries.truncate(keep);
            self.data.set_len(self.end)?;
            self.idx.set_len((keep * IDX_ENTRY) as u64)?;
        }
        self.current.clear();
        self.frames = keep as u64 * CHUNK_FRAMES;
        Ok(self.frames)
    }
}

fn read_entry(dir: &Path, e: &IdxEntry) -> io::Result<(u32, Chunk)> {
    let mut f = File::open(paths(dir).0)?;
    f.seek(SeekFrom::Start(e.off))?;
    let mut buf = vec![0u8; e.len as usize];
    f.read_exact(&mut buf)?;
    decode(&buf)
}

/// Read-only access to sealed chunks.
pub struct ProtosReader {
    dir: PathBuf,
    entries: Vec<IdxEntry>,
}

impl ProtosReader {
    pub fn open(dir: &Path) -> Self {
        ProtosReader {
            dir: dir.to_path_buf(),
            entries: load_index(dir),
        }
    }

    pub fn chunks(&self) -> usize {
        self.entries.len()
    }

    pub fn read_chunk(&self, chunk: usize) -> io::Result<Chunk> {
        let e = self
            .entries
            .get(chunk)
            .ok_or_else(|| bad("no such protocol chunk"))?;
        Ok(read_entry(&self.dir, e)?.1)
    }

    /// All 0-based frames containing `proto`, across sealed chunks.
    pub fn frames_with(&self, proto: &str) -> io::Result<Vec<u64>> {
        let mut out = Vec::new();
        for i in 0..self.entries.len() {
            if let Some(bm) = self.read_chunk(i)?.get(proto) {
                let base = i as u64 * CHUNK_FRAMES;
                out.extend(bm.iter().map(|o| base + o as u64));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protos_of(f: u64) -> Vec<&'static str> {
        let mut v = vec!["frame", "eth"];
        if f.is_multiple_of(3) {
            v.push("dns");
        }
        if f % 1000 == 7 {
            v.push("_ws.malformed");
        }
        v
    }

    #[test]
    fn chunks_round_trip_and_survive_torn_writes() {
        let dir = std::env::temp_dir().join(format!("pi-protos-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let total = 2 * CHUNK_FRAMES + 123;
        let (mut w, kept) = ProtosWriter::open(&dir).unwrap();
        assert_eq!(kept, 0);
        for f in 0..total {
            w.push(protos_of(f)).unwrap();
        }
        w.finish().unwrap();
        let r = ProtosReader::open(&dir);
        assert_eq!(r.chunks(), 3);
        let dns = r.frames_with("dns").unwrap();
        assert_eq!(dns.len() as u64, total.div_ceil(3));
        assert!(dns.iter().all(|f| f % 3 == 0));
        assert_eq!(
            r.frames_with("_ws.malformed").unwrap().len(),
            (0..total).filter(|f| f % 1000 == 7).count()
        );
        assert!(r.frames_with("tcp").unwrap().is_empty());

        // Torn last payload: that chunk is ignored, the rest stay.
        let (data, _) = paths(&dir);
        let len = std::fs::metadata(&data).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&data)
            .unwrap()
            .set_len(len - 3)
            .unwrap();
        assert_eq!(ProtosReader::open(&dir).chunks(), 2);

        // Reopening for write resumes at a chunk boundary.
        let (mut w, kept) = ProtosWriter::open(&dir).unwrap();
        assert_eq!(kept, 2 * CHUNK_FRAMES);
        for f in kept..total {
            w.push(protos_of(f)).unwrap();
        }
        w.finish().unwrap();
        assert_eq!(ProtosReader::open(&dir).frames_with("dns").unwrap(), dns);

        assert_eq!(w.truncate_to(CHUNK_FRAMES + 5).unwrap(), CHUNK_FRAMES);
        assert_eq!(ProtosReader::open(&dir).chunks(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
