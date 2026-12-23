//! `cols.lz4` + `cols.idx`: the packet list's dissected columns (plan.md §4).
//!
//! Rows are grouped in blocks of [`BLOCK_ROWS`]. Each block is LZ4-compressed and
//! self-contained: a block-local string dictionary followed by fixed-width rows that
//! index into it. Writes are ordered payload first (`cols.lz4`), then the 16-byte index
//! entry (`cols.idx`); a reader trusts only index entries whose payload is fully present
//! and checks out, so a crash mid-write loses at most the block being written.
//!
//! `cols.idx` entry (little-endian): `u64 offset, u32 compressed_len, u16 rows, u16 check`
//! where `check` is the first two bytes of the payload's BLAKE3 hash.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const BLOCK_ROWS: usize = 4096;
const IDX_ENTRY: usize = 16;
const ROW_BYTES: usize = 4 * 4 + 1 + 1 + 12;
const FORMAT: u32 = 1;

/// One packet-list row as stored. Colors are 16-bit RGB like Wireshark's `color_t`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ColRow {
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub info: String,
    pub fg: Option<[u16; 3]>,
    pub bg: Option<[u16; 3]>,
    pub severity: u8,
    pub quarantined: bool,
}

/// A decoded block; strings are shared through the block dictionary.
#[derive(Clone, Debug, Default)]
pub struct ColBlock {
    dict: Vec<Box<str>>,
    rows: Vec<RawRow>,
}

#[derive(Clone, Copy, Debug, Default)]
struct RawRow {
    s: [u32; 4],
    severity: u8,
    flags: u8,
    fg: [u16; 3],
    bg: [u16; 3],
}

/// Borrowed view of one row of a [`ColBlock`].
#[derive(Clone, Copy, Debug)]
pub struct RowRef<'a> {
    pub src: &'a str,
    pub dst: &'a str,
    pub protocol: &'a str,
    pub info: &'a str,
    pub fg: Option<[u16; 3]>,
    pub bg: Option<[u16; 3]>,
    pub severity: u8,
    pub quarantined: bool,
}

impl ColBlock {
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn row(&self, i: usize) -> Option<RowRef<'_>> {
        let r = self.rows.get(i)?;
        let s = |k: usize| self.dict.get(r.s[k] as usize).map_or("", |b| &**b);
        let colored = r.flags & 1 != 0;
        Some(RowRef {
            src: s(0),
            dst: s(1),
            protocol: s(2),
            info: s(3),
            fg: colored.then_some(r.fg),
            bg: colored.then_some(r.bg),
            severity: r.severity,
            quarantined: r.flags & 2 != 0,
        })
    }

    /// Gives the rows the colors and severities of `marks`, except those the engine skipped.
    pub fn mark(&mut self, marks: &ColBlock) {
        for (r, m) in self.rows.iter_mut().zip(&marks.rows) {
            if r.flags & 2 == 0 {
                r.flags = m.flags & 1;
                (r.fg, r.bg, r.severity) = (m.fg, m.bg, m.severity);
            }
        }
    }

    fn encode(rows: &[ColRow]) -> Vec<u8> {
        let mut dict: Vec<&str> = Vec::new();
        let mut ids: HashMap<&str, u32> = HashMap::new();
        let mut raw = Vec::with_capacity(rows.len());
        for r in rows {
            let mut s = [0u32; 4];
            for (k, text) in [
                r.src.as_str(),
                r.dst.as_str(),
                r.protocol.as_str(),
                r.info.as_str(),
            ]
            .into_iter()
            .enumerate()
            {
                s[k] = *ids.entry(text).or_insert_with(|| {
                    dict.push(text);
                    (dict.len() - 1) as u32
                });
            }
            raw.push((s, r));
        }
        let mut out = Vec::with_capacity(16 + rows.len() * (ROW_BYTES + 24));
        out.extend_from_slice(&FORMAT.to_le_bytes());
        out.extend_from_slice(&(dict.len() as u32).to_le_bytes());
        for d in &dict {
            out.extend_from_slice(&(d.len() as u32).to_le_bytes());
            out.extend_from_slice(d.as_bytes());
        }
        out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
        for (s, r) in raw {
            for v in s {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.push(r.severity);
            let colored = r.fg.is_some() || r.bg.is_some();
            out.push(colored as u8 | (r.quarantined as u8) << 1);
            for v in
                r.fg.unwrap_or_default()
                    .iter()
                    .chain(r.bg.unwrap_or_default().iter())
            {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        out
    }

    fn decode(b: &[u8]) -> io::Result<Self> {
        let mut c = b;
        let u32_ = |c: &mut &[u8]| -> io::Result<u32> {
            if c.len() < 4 {
                return Err(bad("truncated column block"));
            }
            let v = u32::from_le_bytes(c[..4].try_into().unwrap());
            *c = &c[4..];
            Ok(v)
        };
        if u32_(&mut c)? != FORMAT {
            return Err(bad("unknown column block format"));
        }
        let n = u32_(&mut c)? as usize;
        if n > c.len() / 4 {
            return Err(bad("bad dictionary size"));
        }
        let mut dict = Vec::with_capacity(n);
        for _ in 0..n {
            let l = u32_(&mut c)? as usize;
            if l > c.len() {
                return Err(bad("truncated dictionary"));
            }
            dict.push(
                String::from_utf8_lossy(&c[..l])
                    .into_owned()
                    .into_boxed_str(),
            );
            c = &c[l..];
        }
        let rows_n = u32_(&mut c)? as usize;
        if rows_n > BLOCK_ROWS || c.len() != rows_n * ROW_BYTES {
            return Err(bad("bad row count"));
        }
        let mut rows = Vec::with_capacity(rows_n);
        for chunk in c.as_chunks::<ROW_BYTES>().0 {
            let u = |o: usize| u32::from_le_bytes(chunk[o..o + 4].try_into().unwrap());
            let h = |o: usize| u16::from_le_bytes(chunk[o..o + 2].try_into().unwrap());
            let r = RawRow {
                s: [u(0), u(4), u(8), u(12)],
                severity: chunk[16],
                flags: chunk[17],
                fg: [h(18), h(20), h(22)],
                bg: [h(24), h(26), h(28)],
            };
            if r.s.iter().any(|&i| i as usize >= dict.len()) {
                return Err(bad("string index out of range"));
            }
            rows.push(r);
        }
        Ok(ColBlock { dict, rows })
    }
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

fn check16(payload: &[u8]) -> u16 {
    let h = blake3::hash(payload);
    u16::from_le_bytes([h.as_bytes()[0], h.as_bytes()[1]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IdxEntry {
    off: u64,
    len: u32,
    rows: u16,
    check: u16,
}

impl IdxEntry {
    fn to_bytes(self) -> [u8; IDX_ENTRY] {
        let mut b = [0u8; IDX_ENTRY];
        b[..8].copy_from_slice(&self.off.to_le_bytes());
        b[8..12].copy_from_slice(&self.len.to_le_bytes());
        b[12..14].copy_from_slice(&self.rows.to_le_bytes());
        b[14..16].copy_from_slice(&self.check.to_le_bytes());
        b
    }
    fn from_bytes(b: &[u8]) -> Self {
        IdxEntry {
            off: u64::from_le_bytes(b[..8].try_into().unwrap()),
            len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            rows: u16::from_le_bytes(b[12..14].try_into().unwrap()),
            check: u16::from_le_bytes(b[14..16].try_into().unwrap()),
        }
    }
}

pub fn paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("cols.lz4"), dir.join("cols.idx"))
}

/// Reads index entries, keeping the longest valid prefix. Payload checks are done for
/// the last entry only (cheap); earlier blocks were verified when they were sealed.
fn load_index(dir: &Path) -> io::Result<(Vec<IdxEntry>, u64)> {
    let (lz4, idx) = paths(dir);
    let data_len = std::fs::metadata(&lz4).map(|m| m.len()).unwrap_or(0);
    let raw = std::fs::read(&idx).unwrap_or_default();
    let mut entries = Vec::with_capacity(raw.len() / IDX_ENTRY);
    let mut expect = 0u64;
    for chunk in raw.as_chunks::<IDX_ENTRY>().0 {
        let e = IdxEntry::from_bytes(chunk);
        let full = e.rows as usize == BLOCK_ROWS;
        // Only the final block may be short; anything after a short block is garbage.
        if e.off != expect
            || e.off + e.len as u64 > data_len
            || e.rows == 0
            || e.rows as usize > BLOCK_ROWS
        {
            break;
        }
        expect = e.off + e.len as u64;
        entries.push(e);
        if !full {
            break;
        }
    }
    if let Some(last) = entries.last().copied() {
        let mut f = File::open(&lz4)?;
        f.seek(SeekFrom::Start(last.off))?;
        let mut buf = vec![0u8; last.len as usize];
        f.read_exact(&mut buf)?;
        if check16(&buf) != last.check {
            entries.pop();
            expect = last.off;
        }
    }
    Ok((entries, expect))
}

/// Appends rows; seals a block every [`BLOCK_ROWS`] rows.
pub struct ColsWriter {
    lz4: File,
    idx: File,
    entries: Vec<IdxEntry>,
    end: u64,
    pending: Vec<ColRow>,
}

impl ColsWriter {
    /// Opens for appending, first discarding any torn tail (and a trailing short block,
    /// which is rewritten from `rows()` on). Returns the writer and the number of rows kept.
    pub fn open(dir: &Path) -> io::Result<(Self, u64)> {
        std::fs::create_dir_all(dir)?;
        let (mut entries, mut end) = load_index(dir)?;
        if let Some(e) = entries.pop_if(|e| (e.rows as usize) < BLOCK_ROWS) {
            end = e.off;
        }
        let (lz4p, idxp) = paths(dir);
        let lz4 = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lz4p)?;
        let idx = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(idxp)?;
        lz4.set_len(end)?;
        idx.set_len((entries.len() * IDX_ENTRY) as u64)?;
        let rows = entries.len() as u64 * BLOCK_ROWS as u64;
        Ok((
            ColsWriter {
                lz4,
                idx,
                entries,
                end,
                pending: Vec::with_capacity(BLOCK_ROWS),
            },
            rows,
        ))
    }

    /// Rows durably sealed plus rows waiting in the current block.
    pub fn rows(&self) -> u64 {
        self.entries.iter().map(|e| e.rows as u64).sum::<u64>() + self.pending.len() as u64
    }

    /// Rows not yet sealed (the live tail), oldest first.
    pub fn pending(&self) -> &[ColRow] {
        &self.pending
    }

    pub fn push(&mut self, row: ColRow) -> io::Result<()> {
        self.pending.push(row);
        if self.pending.len() == BLOCK_ROWS {
            self.seal()?;
        }
        Ok(())
    }

    /// Writes the pending rows as a (possibly short) block. Call at the end of Pass 1.
    pub fn finish(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.seal()?;
        }
        self.lz4.sync_data()?;
        self.idx.sync_data()
    }

    fn seal(&mut self) -> io::Result<()> {
        let payload = lz4_flex::compress_prepend_size(&ColBlock::encode(&self.pending));
        let e = IdxEntry {
            off: self.end,
            len: payload.len() as u32,
            rows: self.pending.len() as u16,
            check: check16(&payload),
        };
        // Payload first, made durable, then the index entry: neither a reader nor a reopen
        // after power loss sees an entry without its data.
        self.lz4.seek(SeekFrom::Start(self.end))?;
        self.lz4.write_all(&payload)?;
        self.lz4.sync_data()?;
        self.idx
            .seek(SeekFrom::Start((self.entries.len() * IDX_ENTRY) as u64))?;
        self.idx.write_all(&e.to_bytes())?;
        self.end += payload.len() as u64;
        self.entries.push(e);
        self.pending.clear();
        Ok(())
    }

    /// Cuts everything from `rows` on (crash recovery). `rows` is rounded down to a block.
    pub fn truncate_to(&mut self, rows: u64) -> io::Result<u64> {
        let keep = (rows / BLOCK_ROWS as u64) as usize;
        if keep < self.entries.len() {
            self.end = self.entries[keep].off;
            self.entries.truncate(keep);
            self.lz4.set_len(self.end)?;
            self.idx.set_len((keep * IDX_ENTRY) as u64)?;
        }
        self.pending.clear();
        Ok(keep as u64 * BLOCK_ROWS as u64)
    }
}

/// Random access to sealed blocks.
pub struct ColsReader {
    lz4: File,
    entries: Vec<IdxEntry>,
}

impl ColsReader {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let (entries, _) = load_index(dir)?;
        Ok(ColsReader {
            lz4: File::open(paths(dir).0)?,
            entries,
        })
    }

    /// Re-reads the index to pick up newly sealed blocks.
    pub fn refresh(&mut self, dir: &Path) -> io::Result<()> {
        self.entries = load_index(dir)?.0;
        Ok(())
    }

    pub fn blocks(&self) -> usize {
        self.entries.len()
    }

    pub fn rows(&self) -> u64 {
        self.entries.iter().map(|e| e.rows as u64).sum()
    }

    pub fn read_block(&mut self, block: usize) -> io::Result<ColBlock> {
        let e = *self
            .entries
            .get(block)
            .ok_or_else(|| bad("no such column block"))?;
        self.lz4.seek(SeekFrom::Start(e.off))?;
        let mut buf = vec![0u8; e.len as usize];
        self.lz4.read_exact(&mut buf)?;
        if check16(&buf) != e.check {
            return Err(bad("column block checksum mismatch"));
        }
        // The size prefix comes from a cache file: bound it before allocating. LZ4 can't
        // expand more than 255x, and no block of 4096 rows needs more than MAX_RAW.
        const MAX_RAW: usize = 64 << 20;
        let raw_len = buf
            .get(..4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
            .ok_or_else(|| bad("column block too short"))?;
        if raw_len > MAX_RAW || raw_len > buf.len().saturating_mul(255) {
            return Err(bad("column block size out of range"));
        }
        let raw = lz4_flex::decompress_size_prepended(&buf).map_err(|e| bad(&e.to_string()))?;
        let b = ColBlock::decode(&raw)?;
        if b.len() != e.rows as usize {
            return Err(bad("column block row count mismatch"));
        }
        Ok(b)
    }
}

/// Encodes rows into a block without touching disk (the live tail uses this).
pub fn block_from_rows(rows: &[ColRow]) -> ColBlock {
    ColBlock::decode(&ColBlock::encode(rows)).expect("own encoding decodes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(i: usize) -> ColRow {
        ColRow {
            src: format!("10.0.0.{}", i % 7),
            dst: "10.0.0.255".into(),
            protocol: if i.is_multiple_of(3) {
                "DNS".into()
            } else {
                "TCP".into()
            },
            info: format!("frame {i}"),
            fg: i.is_multiple_of(2).then_some([1, 2, 3]),
            bg: i.is_multiple_of(2).then_some([0xffff, 0, i as u16]),
            severity: (i % 9) as u8,
            quarantined: i == 5000,
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pi-cols-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn marks_go_to_every_row_but_the_skipped_ones() {
        let plain = |quarantined| ColRow {
            info: "x".into(),
            severity: if quarantined { 8 } else { 0 },
            quarantined,
            ..Default::default()
        };
        let mark = ColRow {
            fg: Some([1, 2, 3]),
            bg: Some([4, 5, 6]),
            severity: 6,
            ..Default::default()
        };
        let mut b = block_from_rows(&[plain(false), plain(true), plain(false)]);
        b.mark(&block_from_rows(&[mark.clone(), mark]));
        let r = |i| {
            let r = b.row(i).unwrap();
            (r.info, r.bg, r.severity, r.quarantined)
        };
        assert_eq!(r(0), ("x", Some([4, 5, 6]), 6, false));
        assert_eq!(r(1), ("x", None, 8, true));
        assert_eq!(r(2), ("x", None, 0, false), "no mark yet");
    }

    #[test]
    fn rows_round_trip_across_blocks() {
        let dir = tmp("rt");
        let (mut w, kept) = ColsWriter::open(&dir).unwrap();
        assert_eq!(kept, 0);
        for i in 0..10_000 {
            w.push(row(i)).unwrap();
        }
        w.finish().unwrap();
        let mut r = ColsReader::open(&dir).unwrap();
        assert_eq!((r.blocks(), r.rows()), (3, 10_000));
        for i in [0, 1, 4095, 4096, 5000, 9999] {
            let b = r.read_block(i / BLOCK_ROWS).unwrap();
            let got = b.row(i % BLOCK_ROWS).unwrap();
            let want = row(i);
            assert_eq!(
                (
                    got.src,
                    got.dst,
                    got.protocol,
                    got.info,
                    got.fg,
                    got.bg,
                    got.severity,
                    got.quarantined
                ),
                (
                    &*want.src,
                    &*want.dst,
                    &*want.protocol,
                    &*want.info,
                    want.fg,
                    want.bg,
                    want.severity,
                    want.quarantined
                )
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_writes_lose_only_the_last_block() {
        let dir = tmp("torn");
        let (mut w, _) = ColsWriter::open(&dir).unwrap();
        for i in 0..(3 * BLOCK_ROWS) {
            w.push(row(i)).unwrap();
        }
        drop(w);
        let (lz4, idx) = paths(&dir);
        // Index entry for block 3 written, payload torn.
        let len = std::fs::metadata(&lz4).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&lz4)
            .unwrap()
            .set_len(len - 10)
            .unwrap();
        assert_eq!(
            ColsReader::open(&dir).unwrap().rows(),
            2 * BLOCK_ROWS as u64
        );
        // Half an index entry: ignored.
        let ilen = std::fs::metadata(&idx).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&idx)
            .unwrap()
            .set_len(ilen - 24)
            .unwrap();
        let (mut w, kept) = ColsWriter::open(&dir).unwrap();
        assert_eq!(kept, BLOCK_ROWS as u64);
        for i in BLOCK_ROWS..(BLOCK_ROWS + 10) {
            w.push(row(i)).unwrap();
        }
        w.finish().unwrap();
        let mut r = ColsReader::open(&dir).unwrap();
        assert_eq!(r.rows(), BLOCK_ROWS as u64 + 10);
        assert_eq!(r.read_block(1).unwrap().row(9).unwrap().info, "frame 4105");
        // A flipped payload byte in the last block is caught.
        let len = std::fs::metadata(&lz4).unwrap().len();
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lz4)
            .unwrap();
        f.seek(SeekFrom::Start(len - 1)).unwrap();
        f.write_all(&[0xAA]).unwrap();
        assert_eq!(ColsReader::open(&dir).unwrap().rows(), BLOCK_ROWS as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncate_rounds_down_to_a_block_and_reopen_rewrites_short_tail() {
        let dir = tmp("trunc");
        let (mut w, _) = ColsWriter::open(&dir).unwrap();
        for i in 0..(2 * BLOCK_ROWS + 7) {
            w.push(row(i)).unwrap();
        }
        assert_eq!(
            w.truncate_to(BLOCK_ROWS as u64 + 100).unwrap(),
            BLOCK_ROWS as u64
        );
        assert_eq!(w.rows(), BLOCK_ROWS as u64);
        for i in BLOCK_ROWS..(BLOCK_ROWS + 3) {
            w.push(row(i)).unwrap();
        }
        w.finish().unwrap();
        drop(w);
        // A short final block is dropped on reopen for writing (Pass 1 resumes there).
        let (w, kept) = ColsWriter::open(&dir).unwrap();
        assert_eq!((kept, w.rows()), (BLOCK_ROWS as u64, BLOCK_ROWS as u64));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
