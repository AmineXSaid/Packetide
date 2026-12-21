//! Random access to `frames.idx` through one long-lived positional handle (no per-call opens,
//! no `mmap`), safe while a live tailer keeps appending.

use crate::pcapng::FrameIndexEntry;
use crate::positional_io::PositionalReader;
use std::io;
use std::path::Path;

const REC: usize = FrameIndexEntry::RECORD_SIZE;

pub struct FrameIndex {
    reader: PositionalReader,
}

impl FrameIndex {
    pub fn open(frames_idx: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self {
            reader: PositionalReader::open(frames_idx)?,
        })
    }

    /// Whole records currently on disk. For live captures prefer the tailer's
    /// `committed_frames` watermark, which is only advanced after records are flushed.
    pub fn len(&self) -> io::Result<u64> {
        Ok(self.reader.file_len()? / REC as u64)
    }

    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    pub fn get(&self, frame: u64) -> io::Result<FrameIndexEntry> {
        let mut buf = [0u8; REC];
        self.reader.read_exact_at(frame * REC as u64, &mut buf)?;
        Ok(FrameIndexEntry::from_le_bytes(&buf))
    }

    /// Reads up to `count` entries from `start` into `out` (cleared first); returns how many.
    pub fn read_range(
        &self,
        start: u64,
        count: usize,
        out: &mut Vec<FrameIndexEntry>,
    ) -> io::Result<usize> {
        out.clear();
        let mut raw = vec![0u8; count * REC];
        let n = self.reader.read_at(start * REC as u64, &mut raw)? / REC;
        out.extend(
            raw[..n * REC]
                .as_chunks::<REC>()
                .0
                .iter()
                .map(FrameIndexEntry::from_le_bytes),
        );
        Ok(n)
    }
}
