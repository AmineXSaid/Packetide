use crate::positional_io::SlabCacheReader;
use crate::sync_msg::SyncPipeMessage;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub const BLOCK_TYPE_SHB: u32 = 0x0A0D_0D0A;
pub const BLOCK_TYPE_IDB: u32 = 0x0000_0001;
pub const BLOCK_TYPE_PB: u32 = 0x0000_0002;
pub const BLOCK_TYPE_SPB: u32 = 0x0000_0003;
pub const BLOCK_TYPE_NRB: u32 = 0x0000_0004;
pub const BLOCK_TYPE_ISB: u32 = 0x0000_0005;
pub const BLOCK_TYPE_EPB: u32 = 0x0000_0006;
pub const BLOCK_TYPE_DSB: u32 = 0x0000_000A;
pub const BLOCK_TYPE_CUSTOM_COPY: u32 = 0x0000_0BAD;
pub const BLOCK_TYPE_CUSTOM_NOCOPY: u32 = 0x4000_0BAD;
pub const BLOCK_TYPE_LEGACY_DPIB: u32 = 0x8000_0001;
pub const BLOCK_TYPE_DARWIN_PIB: u32 = BLOCK_TYPE_LEGACY_DPIB;

pub const PEN_WIRESHARK: u32 = 32_622;
pub const BLOCK_TYPE_SYSTEMD_JOURNAL_EXPORT: u32 = 0x0000_0009;
/// Sysdig event blocks: libwiretap returns each one as a record (a frame).
pub const BLOCK_TYPES_SYSDIG_EVENT: [u32; 6] = [0x204, 0x208, 0x216, 0x217, 0x221, 0x222];
/// `global_iface_id` of a frame that isn't a packet (a custom block, systemd journal entry
/// or Sysdig event that libwiretap returns as a record, numbered like a packet).
pub const NON_PACKET_IFACE: u16 = u16::MAX;
/// The same for one whose time counts nanoseconds (a Sysdig event), not microseconds.
pub const NON_PACKET_NS_IFACE: u16 = u16::MAX - 1;

/// Bytes of link-layer pseudo-header libwiretap takes off the front of every packet of
/// this LINKTYPE (pcap-common.c, pcap_process_pseudo_header): Wireshark's frame length,
/// Length column and `frame.len` don't count them, and its bytes start after them.
pub fn pseudo_header_len(link_type: u16) -> u32 {
    match link_type {
        123 => 4,  // SUNATM
        139 => 4,  // MTP2_WITH_PHDR
        144 => 16, // IRDA
        177 => 16, // LINUX_LAPD
        196 => 5,  // SITA
        201 => 4,  // BLUETOOTH_HCI_H4_WITH_PHDR
        204 => 1,  // PPP_WITH_DIR
        209 => 5,  // I2C_LINUX
        245 => 2,  // NFC_LLCP
        254 => 4,  // BLUETOOTH_LINUX_MONITOR
        _ => 0,
    }
}

/// LINKTYPE_ERF: each packet begins with an ERF header, and libwiretap takes its time and
/// lengths from that rather than from the block.
pub const LINK_TYPE_ERF: u16 = 197;
pub const WIRESHARK_CB_ENTRY_FILE_PREFERENCES: u32 = 1;
pub const WIRESHARK_CB_ENTRY_DECRYPTION_KEY: u32 = 2;
pub const WIRESHARK_CB_ENTRY_PROCESS_INFORMATION: u32 = 3;

pub const SHB_BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;

pub const PCAP_MAGIC_US_BE: [u8; 4] = [0xA1, 0xB2, 0xC3, 0xD4];
pub const PCAP_MAGIC_US_LE: [u8; 4] = [0xD4, 0xC3, 0xB2, 0xA1];
pub const PCAP_MAGIC_NS_BE: [u8; 4] = [0xA1, 0xB2, 0x3C, 0x4D];
pub const PCAP_MAGIC_NS_LE: [u8; 4] = [0x4D, 0x3C, 0xB2, 0xA1];

pub const SECTIONS_IDX_MAGIC: &[u8; 8] = b"PKTSIDX1";

pub const TS_FLAG_HAS_TS: u32 = 0x8000_0000;
pub const TS_FLAG_HAS_OPTIONS: u32 = 0x4000_0000;
pub const TS_NSECS_MASK: u32 = 0x3FFF_FFFF;

pub const MAX_BLOCK_OFFSET: u64 = 0xFFFF_FFFF_FFFF;
pub const MAX_SECTION_ID: u16 = 0x3FFF;
pub const MAX_PCAPNG_BLOCK_LEN: u32 = 64 * 1024 * 1024;

/// The largest packet libwiretap accepts for a link type (`wtap_max_snaplen_for_encap`). A
/// longer one is damage to it, and so to us: the packet list would disagree with the
/// dissection otherwise.
pub fn max_packet_len(link_type: u16) -> u32 {
    match link_type {
        // D-Bus and USB captures.
        231 | 186 | 189 | 220 | 249 | 266 => 128 * 1024 * 1024,
        // EBHSCR.
        279 => 32 * 1024 * 1024,
        _ => 262_144,
    }
}

fn check_packet_len(link_type: u16, cap_len: u32, offset: u64) -> io::Result<()> {
    let max = max_packet_len(link_type);
    if cap_len <= max {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "a packet of {cap_len} bytes at offset {offset} is longer than the maximum of {max}"
        ),
    ))
}
pub const MAX_AUX_BLOCKS: usize = 65_536;

pub fn is_critical_forensic_aux(block_type: u32) -> bool {
    matches!(
        block_type,
        BLOCK_TYPE_DSB | BLOCK_TYPE_NRB | BLOCK_TYPE_LEGACY_DPIB
    )
}

const FLUSH_BATCH_FRAMES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
}

impl Endianness {
    #[inline]
    pub fn read_u16(self, b: &[u8]) -> u16 {
        let arr: [u8; 2] = b[..2].try_into().expect("2-byte slice");
        match self {
            Endianness::Little => u16::from_le_bytes(arr),
            Endianness::Big => u16::from_be_bytes(arr),
        }
    }

    #[inline]
    pub fn read_u32(self, b: &[u8]) -> u32 {
        let arr: [u8; 4] = b[..4].try_into().expect("4-byte slice");
        match self {
            Endianness::Little => u32::from_le_bytes(arr),
            Endianness::Big => u32::from_be_bytes(arr),
        }
    }

    #[inline]
    pub fn read_i32(self, b: &[u8]) -> i32 {
        let arr: [u8; 4] = b[..4].try_into().expect("4-byte slice");
        match self {
            Endianness::Little => i32::from_le_bytes(arr),
            Endianness::Big => i32::from_be_bytes(arr),
        }
    }

    #[inline]
    pub fn read_i64(self, b: &[u8]) -> i64 {
        let arr: [u8; 8] = b[..8].try_into().expect("8-byte slice");
        match self {
            Endianness::Little => i64::from_le_bytes(arr),
            Endianness::Big => i64::from_be_bytes(arr),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsResol {
    Decimal(u8),
    Binary(u8),
}

impl TsResol {
    pub fn from_raw(raw: u8) -> Self {
        if (raw & 0x80) != 0 {
            TsResol::Binary(raw & 0x7F)
        } else {
            TsResol::Decimal(raw)
        }
    }

    pub fn to_raw(self) -> u8 {
        match self {
            TsResol::Decimal(k) => k & 0x7F,
            TsResol::Binary(k) => 0x80 | (k & 0x7F),
        }
    }

    /// Digits after the point Wireshark shows for times of this resolution.
    pub fn digits(self) -> usize {
        match self {
            TsResol::Decimal(k) => (k as usize).min(9),
            TsResol::Binary(k) => {
                let per_second = 1u64.checked_shl(k as u32).unwrap_or(u64::MAX);
                (0..9).find(|&d| per_second < 10u64.pow(d + 1)).unwrap_or(9) as usize
            }
        }
    }

    /// Normalizes a 64-bit timestamp tick count and signed second offset into
    /// `(secs, nsecs)` with `0 <= nsecs < 1_000_000_000`.
    pub fn normalize(self, raw_ts: u64, ts_offset: i64) -> (i64, u32) {
        let (secs_u64, nsecs) = match self {
            TsResol::Decimal(k) => {
                if k == 0 {
                    (raw_ts, 0u32)
                } else if k <= 9 {
                    let denom = 10u64.pow(k as u32);
                    let s = raw_ts / denom;
                    let rem = raw_ts % denom;
                    let ns = (rem * (1_000_000_000 / denom)) as u32;
                    (s, ns)
                } else if k <= 38 {
                    let scale = 10u128.pow((k - 9) as u32);
                    let total_ns = (raw_ts as u128) / scale;
                    let s = (total_ns / 1_000_000_000) as u64;
                    let ns = (total_ns % 1_000_000_000) as u32;
                    (s, ns)
                } else {
                    (0, 0)
                }
            }
            TsResol::Binary(k) => {
                if k == 0 {
                    (raw_ts, 0u32)
                } else if k < 64 {
                    let s = raw_ts >> k;
                    let mask = (1u128 << k) - 1;
                    let frac = (raw_ts as u128) & mask;
                    let ns = ((frac * 1_000_000_000u128) >> k) as u32;
                    (s, ns)
                } else if k == 64 {
                    let ns = (((raw_ts as u128) * 1_000_000_000u128) >> 64) as u32;
                    (0, ns)
                } else {
                    // k in 65..=127: raw_ts < 2^64 < 2^k, so secs == 0.
                    let shift = k - 64;
                    if shift >= 64 {
                        (0, 0)
                    } else {
                        let frac_hi = (raw_ts as u128) >> shift;
                        let ns = ((frac_hi * 1_000_000_000u128) >> 64) as u32;
                        (0, ns)
                    }
                }
            }
        };

        let clamped_secs = i64::try_from(secs_u64).unwrap_or(i64::MAX);
        let secs = clamped_secs.saturating_add(ts_offset);
        (secs, nsecs.min(999_999_999))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameBlockKind {
    Epb = 0,
    Spb = 1,
    Pb = 2,
    ClassicPcap = 3,
}

/// 32-byte aligned `frames.idx` entry matching `docs/plan.md`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrameIndexEntry {
    pub block_offset_and_iface: u64,
    pub ts_secs: i64,
    pub ts_nsecs_and_flags: u32,
    pub cap_len: u32,
    pub orig_len: u32,
    pub payload_rel_offset: u16,
    pub section_and_block_kind: u16,
}

const _: () = assert!(std::mem::size_of::<FrameIndexEntry>() == 32);

impl FrameIndexEntry {
    pub const RECORD_SIZE: usize = 32;

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        block_offset: u64,
        global_iface_id: u16,
        ts_secs: i64,
        nsecs: u32,
        has_ts: bool,
        has_options: bool,
        cap_len: u32,
        orig_len: u32,
        payload_rel_offset: u16,
        section_id: u16,
        block_kind: FrameBlockKind,
    ) -> io::Result<Self> {
        if block_offset > MAX_BLOCK_OFFSET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("block_offset 0x{block_offset:X} exceeds 48-bit FrameIndexEntry limit"),
            ));
        }
        if section_id > MAX_SECTION_ID {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("section_id {section_id} exceeds 14-bit FrameIndexEntry limit"),
            ));
        }
        if nsecs > 999_999_999 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("nsecs {nsecs} exceeds 999_999_999"),
            ));
        }

        let block_offset_and_iface =
            (block_offset & MAX_BLOCK_OFFSET) | ((global_iface_id as u64) << 48);
        let ts_nsecs_and_flags = Self::pack_nsecs_and_flags(has_ts, has_options, nsecs);
        let section_and_block_kind =
            (section_id & MAX_SECTION_ID) | (((block_kind as u16) & 0x3) << 14);

        Ok(Self {
            block_offset_and_iface,
            ts_secs,
            ts_nsecs_and_flags,
            cap_len,
            orig_len,
            payload_rel_offset,
            section_and_block_kind,
        })
    }

    #[inline]
    pub fn pack_nsecs_and_flags(has_ts: bool, has_options: bool, nsecs: u32) -> u32 {
        let mut v = nsecs & TS_NSECS_MASK;
        if has_ts {
            v |= TS_FLAG_HAS_TS;
        }
        if has_options {
            v |= TS_FLAG_HAS_OPTIONS;
        }
        v
    }

    #[inline]
    pub fn block_offset(&self) -> u64 {
        self.block_offset_and_iface & MAX_BLOCK_OFFSET
    }

    #[inline]
    pub fn packet_offset(&self) -> u64 {
        self.block_offset() + self.payload_rel_offset as u64
    }

    #[inline]
    pub fn global_iface_id(&self) -> u16 {
        (self.block_offset_and_iface >> 48) as u16
    }

    #[inline]
    pub fn section_id(&self) -> u16 {
        self.section_and_block_kind & MAX_SECTION_ID
    }

    #[inline]
    pub fn block_kind(&self) -> FrameBlockKind {
        match (self.section_and_block_kind >> 14) & 0x3 {
            0 => FrameBlockKind::Epb,
            1 => FrameBlockKind::Spb,
            2 => FrameBlockKind::Pb,
            _ => FrameBlockKind::ClassicPcap,
        }
    }

    /// Not a packet: a record libwiretap numbers like one (see [`NON_PACKET_IFACE`]).
    #[inline]
    pub fn is_non_packet(&self) -> bool {
        self.global_iface_id() >= NON_PACKET_NS_IFACE
    }

    /// Digits after the point in its time: as many as its clock had, as in Wireshark. None
    /// if its interface isn't in `sections` (yet).
    pub fn time_digits(&self, sections: &SectionsIndexSnapshot) -> Option<usize> {
        match self.global_iface_id() {
            NON_PACKET_IFACE => Some(6),
            NON_PACKET_NS_IFACE => Some(9),
            id => sections
                .interfaces
                .get(id as usize)
                .map(|i| TsResol::from_raw(i.ts_resol_raw).digits()),
        }
    }

    #[inline]
    pub fn has_ts(&self) -> bool {
        (self.ts_nsecs_and_flags & TS_FLAG_HAS_TS) != 0
    }

    #[inline]
    pub fn has_options(&self) -> bool {
        (self.ts_nsecs_and_flags & TS_FLAG_HAS_OPTIONS) != 0
    }

    #[inline]
    pub fn nsecs(&self) -> u32 {
        self.ts_nsecs_and_flags & TS_NSECS_MASK
    }

    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.block_offset_and_iface.to_le_bytes());
        out[8..16].copy_from_slice(&self.ts_secs.to_le_bytes());
        out[16..20].copy_from_slice(&self.ts_nsecs_and_flags.to_le_bytes());
        out[20..24].copy_from_slice(&self.cap_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.orig_len.to_le_bytes());
        out[28..30].copy_from_slice(&self.payload_rel_offset.to_le_bytes());
        out[30..32].copy_from_slice(&self.section_and_block_kind.to_le_bytes());
        out
    }

    pub fn from_le_bytes(b: &[u8; 32]) -> Self {
        Self {
            block_offset_and_iface: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            ts_secs: i64::from_le_bytes(b[8..16].try_into().unwrap()),
            ts_nsecs_and_flags: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            cap_len: u32::from_le_bytes(b[20..24].try_into().unwrap()),
            orig_len: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            payload_rel_offset: u16::from_le_bytes(b[28..30].try_into().unwrap()),
            section_and_block_kind: u16::from_le_bytes(b[30..32].try_into().unwrap()),
        }
    }
}

pub fn read_frames_idx(path: impl AsRef<Path>) -> io::Result<Vec<FrameIndexEntry>> {
    let mut f = File::open(path)?;
    let raw_len = f.metadata()?.len();
    let len = usize::try_from(raw_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frames.idx length {raw_len} exceeds usize::MAX"),
        )
    })?;
    if len % FrameIndexEntry::RECORD_SIZE != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frames.idx length {len} is not 32-byte aligned"),
        ));
    }
    let mut raw = Vec::with_capacity(len);
    f.read_to_end(&mut raw)?;
    let count = raw.len() / FrameIndexEntry::RECORD_SIZE;
    let mut out = Vec::with_capacity(count);
    for chunk in raw.as_chunks::<{ FrameIndexEntry::RECORD_SIZE }>().0 {
        out.push(FrameIndexEntry::from_le_bytes(chunk));
    }
    Ok(out)
}

pub fn read_frame_idx_at(path: &Path, index: u64) -> io::Result<FrameIndexEntry> {
    use crate::positional_io::PositionalReader;
    let offset = index.checked_mul(32).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "frame index offset overflow")
    })?;
    let reader = PositionalReader::open(path)?;
    let mut buf = [0u8; 32];
    reader.read_exact_at(offset, &mut buf)?;
    Ok(FrameIndexEntry::from_le_bytes(&buf))
}

pub fn read_frame_entry_at(path: impl AsRef<Path>, frame_idx: u64) -> io::Result<FrameIndexEntry> {
    read_frame_idx_at(path.as_ref(), frame_idx)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuxBlockKind {
    Dsb = 1,
    Nrb = 2,
    CustomOrPib = 3,
    Isb = 4,
}

impl AuxBlockKind {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            1 => Ok(Self::Dsb),
            2 => Ok(Self::Nrb),
            3 => Ok(Self::CustomOrPib),
            4 => Ok(Self::Isb),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown aux block kind {v}"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionRecord {
    pub section_id: u16,
    pub endianness: Endianness,
    pub is_classic_pcap: bool,
    pub major_version: u16,
    pub minor_version: u16,
    pub file_offset: u64,
    pub block_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceRecord {
    pub global_iface_id: u16,
    pub section_id: u16,
    pub local_iface_id: u32,
    pub link_type: u16,
    pub raw_link_type_flags: u32,
    pub ts_resol_raw: u8,
    pub snaplen: u32,
    pub ts_offset: i64,
    pub file_offset: u64,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxBlockRecord {
    pub kind: AuxBlockKind,
    pub section_id: u16,
    pub block_type: u32,
    pub file_offset: u64,
    pub block_len: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SectionsIndexSnapshot {
    pub sections: Vec<SectionRecord>,
    pub interfaces: Vec<InterfaceRecord>,
    pub aux_blocks: Vec<AuxBlockRecord>,
}

/// A section record as `sections.idx` stores it.
pub fn encode_section_record(rec: &SectionRecord) -> Vec<u8> {
    let mut buf = Vec::with_capacity(21);
    buf.push(1u8);
    buf.extend_from_slice(&rec.section_id.to_le_bytes());
    buf.push(match rec.endianness {
        Endianness::Little => 0,
        Endianness::Big => 1,
    });
    buf.push(u8::from(rec.is_classic_pcap));
    buf.extend_from_slice(&rec.major_version.to_le_bytes());
    buf.extend_from_slice(&rec.minor_version.to_le_bytes());
    buf.extend_from_slice(&rec.file_offset.to_le_bytes());
    buf.extend_from_slice(&rec.block_len.to_le_bytes());
    buf
}

/// An interface record as `sections.idx` stores it.
pub fn encode_interface_record(rec: &InterfaceRecord) -> Vec<u8> {
    let name_bytes = rec.name.as_deref().unwrap_or("").as_bytes();
    let name_len = name_bytes.len().min(u16::MAX as usize);
    let mut buf = Vec::with_capacity(39 + name_len);
    buf.push(2u8);
    buf.extend_from_slice(&rec.global_iface_id.to_le_bytes());
    buf.extend_from_slice(&rec.section_id.to_le_bytes());
    buf.extend_from_slice(&rec.local_iface_id.to_le_bytes());
    buf.extend_from_slice(&rec.link_type.to_le_bytes());
    buf.push(rec.ts_resol_raw);
    buf.push(1u8); // ext_flags bit 0: raw_link_type_flags follows name
    buf.extend_from_slice(&rec.snaplen.to_le_bytes());
    buf.extend_from_slice(&rec.ts_offset.to_le_bytes());
    buf.extend_from_slice(&rec.file_offset.to_le_bytes());
    buf.extend_from_slice(&(name_len as u16).to_le_bytes());
    buf.extend_from_slice(&name_bytes[..name_len]);
    buf.extend_from_slice(&rec.raw_link_type_flags.to_le_bytes());
    buf
}

pub fn read_sections_idx(path: impl AsRef<Path>) -> io::Result<SectionsIndexSnapshot> {
    let mut f = File::open(path)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;

    if data.len() < 8 || &data[0..8] != SECTIONS_IDX_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sections.idx magic header",
        ));
    }

    let mut snap = SectionsIndexSnapshot::default();
    let mut noncritical_aux_count = 0usize;
    let mut pos = 8usize;
    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        match tag {
            1 => {
                if pos + 20 > data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated section record in sections.idx",
                    ));
                }
                let section_id = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap());
                let endianness = match data[pos + 2] {
                    0 => Endianness::Little,
                    1 => Endianness::Big,
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid endianness byte {other}"),
                        ));
                    }
                };
                let is_classic_pcap = data[pos + 3] != 0;
                let major_version = u16::from_le_bytes(data[pos + 4..pos + 6].try_into().unwrap());
                let minor_version = u16::from_le_bytes(data[pos + 6..pos + 8].try_into().unwrap());
                let file_offset = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
                let block_len = u32::from_le_bytes(data[pos + 16..pos + 20].try_into().unwrap());
                pos += 20;
                snap.sections.push(SectionRecord {
                    section_id,
                    endianness,
                    is_classic_pcap,
                    major_version,
                    minor_version,
                    file_offset,
                    block_len,
                });
            }
            2 => {
                if pos + 34 > data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated interface record in sections.idx",
                    ));
                }
                let global_iface_id = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap());
                let section_id = u16::from_le_bytes(data[pos + 2..pos + 4].try_into().unwrap());
                let local_iface_id = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
                let link_type = u16::from_le_bytes(data[pos + 8..pos + 10].try_into().unwrap());
                let ts_resol_raw = data[pos + 10];
                let ext_flags = data[pos + 11];
                let snaplen = u32::from_le_bytes(data[pos + 12..pos + 16].try_into().unwrap());
                let ts_offset = i64::from_le_bytes(data[pos + 16..pos + 24].try_into().unwrap());
                let file_offset = u64::from_le_bytes(data[pos + 24..pos + 32].try_into().unwrap());
                let name_len =
                    u16::from_le_bytes(data[pos + 32..pos + 34].try_into().unwrap()) as usize;
                pos += 34;
                if pos + name_len > data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated interface name in sections.idx",
                    ));
                }
                let name = if name_len > 0 {
                    Some(String::from_utf8_lossy(&data[pos..pos + name_len]).into_owned())
                } else {
                    None
                };
                pos += name_len;
                let raw_link_type_flags = if (ext_flags & 1) != 0 {
                    if pos + 4 > data.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated raw_link_type_flags in sections.idx",
                        ));
                    }
                    let v = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    v
                } else {
                    link_type as u32
                };
                snap.interfaces.push(InterfaceRecord {
                    global_iface_id,
                    section_id,
                    local_iface_id,
                    link_type,
                    raw_link_type_flags,
                    ts_resol_raw,
                    snaplen,
                    ts_offset,
                    file_offset,
                    name,
                });
            }
            3 => {
                if pos + 19 > data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated aux block record in sections.idx",
                    ));
                }
                let kind = AuxBlockKind::from_u8(data[pos])?;
                let section_id = u16::from_le_bytes(data[pos + 1..pos + 3].try_into().unwrap());
                let block_type = u32::from_le_bytes(data[pos + 3..pos + 7].try_into().unwrap());
                let file_offset = u64::from_le_bytes(data[pos + 7..pos + 15].try_into().unwrap());
                let block_len = u32::from_le_bytes(data[pos + 15..pos + 19].try_into().unwrap());
                pos += 19;
                let is_critical = is_critical_forensic_aux(block_type);
                if is_critical || noncritical_aux_count < MAX_AUX_BLOCKS {
                    if !is_critical {
                        noncritical_aux_count += 1;
                    }
                    snap.aux_blocks.push(AuxBlockRecord {
                        kind,
                        section_id,
                        block_type,
                        file_offset,
                        block_len,
                    });
                }
            }
            4 => {
                if pos + 20 > data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated flagged aux block record in sections.idx",
                    ));
                }
                let kind = AuxBlockKind::from_u8(data[pos])?;
                let flags = data[pos + 1];
                let section_id = u16::from_le_bytes(data[pos + 2..pos + 4].try_into().unwrap());
                let block_type = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
                let file_offset = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
                let block_len = u32::from_le_bytes(data[pos + 16..pos + 20].try_into().unwrap());
                pos += 20;
                let is_critical = (flags & 1) != 0 || is_critical_forensic_aux(block_type);
                if is_critical || noncritical_aux_count < MAX_AUX_BLOCKS {
                    if !is_critical {
                        noncritical_aux_count += 1;
                    }
                    snap.aux_blocks.push(AuxBlockRecord {
                        kind,
                        section_id,
                        block_type,
                        file_offset,
                        block_len,
                    });
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown record tag {other} in sections.idx"),
                ));
            }
        }
    }

    Ok(snap)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureFormat {
    Unknown,
    Pcapng,
    ClassicPcap { is_ns: bool, endian: Endianness },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollStats {
    pub frames_added: u64,
    pub blocks_parsed: u64,
    pub need_more_data: bool,
    pub cursor: u64,
}

pub type TailPollOutcome = PollStats;

#[derive(Debug, Clone)]
struct LiveIface {
    global_iface_id: u16,
    snaplen: u32,
    ts_resol: TsResol,
    ts_offset: i64,
}

pub struct CaptureTailer {
    reader: Arc<SlabCacheReader>,
    sections_idx_path: PathBuf,
    frames_idx_path: PathBuf,
    sections_writer: BufWriter<File>,
    frames_writer: BufWriter<File>,
    committed_frames: Arc<AtomicU64>,
    committed_cursor: Arc<AtomicU64>,
    pending_frames: Vec<u8>,
    format: CaptureFormat,
    cursor: u64,
    current_endian: Endianness,
    has_active_section: bool,
    current_section_id: u16,
    next_section_id: u16,
    next_global_iface_id: u32,
    next_local_iface_id: u32,
    iface_map: HashMap<(u16, u32), LiveIface>,
    sections: Vec<SectionRecord>,
    interfaces: Vec<InterfaceRecord>,
    aux_blocks: Vec<AuxBlockRecord>,
    /// The last timestamped frame's time: a record without one shows it, as in Wireshark.
    last_ts: (i64, u32),
    noncritical_aux_count: usize,
    dropped_noncritical_aux_blocks: u64,
    verified_zero_tail: Option<(u64, u64)>,
    /// The file is finished: zeros at the end of a pcap are empty records, as libwiretap
    /// reads them, not space a writer has yet to fill.
    finished: bool,
    foreign: bool,
}

impl CaptureTailer {
    pub fn open(
        capture_path: impl AsRef<Path>,
        sections_idx_path: impl AsRef<Path>,
        frames_idx_path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        let reader = Arc::new(SlabCacheReader::open(capture_path)?);
        Self::with_reader(reader, sections_idx_path, frames_idx_path)
    }

    pub fn with_reader(
        reader: Arc<SlabCacheReader>,
        sections_idx_path: impl AsRef<Path>,
        frames_idx_path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        let sec_path = sections_idx_path.as_ref().to_path_buf();
        let frm_path = frames_idx_path.as_ref().to_path_buf();

        if let Some(p) = sec_path.parent()
            && !p.as_os_str().is_empty()
        {
            std::fs::create_dir_all(p)?;
        }
        if let Some(p) = frm_path.parent()
            && !p.as_os_str().is_empty()
        {
            std::fs::create_dir_all(p)?;
        }

        let sec_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&sec_path)?;
        let mut sections_writer = BufWriter::new(sec_file);
        sections_writer.write_all(SECTIONS_IDX_MAGIC)?;
        sections_writer.flush()?;

        let frm_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&frm_path)?;
        let frames_writer = BufWriter::new(frm_file);

        Ok(Self {
            reader,
            sections_idx_path: sec_path,
            frames_idx_path: frm_path,
            sections_writer,
            frames_writer,
            committed_frames: Arc::new(AtomicU64::new(0)),
            committed_cursor: Arc::new(AtomicU64::new(0)),
            pending_frames: Vec::with_capacity(FLUSH_BATCH_FRAMES * FrameIndexEntry::RECORD_SIZE),
            format: CaptureFormat::Unknown,
            cursor: 0,
            current_endian: Endianness::Little,
            has_active_section: false,
            current_section_id: 0,
            next_section_id: 0,
            next_global_iface_id: 0,
            next_local_iface_id: 0,
            iface_map: HashMap::new(),
            sections: Vec::new(),
            interfaces: Vec::new(),
            aux_blocks: Vec::new(),
            last_ts: (0, 0),
            noncritical_aux_count: 0,
            dropped_noncritical_aux_blocks: 0,
            verified_zero_tail: None,
            finished: false,
            foreign: false,
        })
    }

    pub fn committed_frames(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.committed_frames)
    }

    /// Shares externally owned counters (e.g. a UI progress model) as this tailer's
    /// `committed_frames` watermark and committed byte cursor. Call before the first poll.
    pub fn set_progress_counters(&mut self, frames: Arc<AtomicU64>, cursor: Arc<AtomicU64>) {
        frames.store(
            self.committed_frames.load(Ordering::Acquire),
            Ordering::Release,
        );
        cursor.store(
            self.committed_cursor.load(Ordering::Acquire),
            Ordering::Release,
        );
        self.committed_frames = frames;
        self.committed_cursor = cursor;
    }

    /// The capture isn't being written any more. Call before the first poll.
    pub fn set_finished(&mut self) {
        self.finished = true;
    }

    /// The file has something libwiretap reads in a way of its own (ERF records, versions of
    /// pcap other than 2.4, repeated interface options, times out of range), so times,
    /// lengths or even the packets here can differ from Wireshark's.
    pub fn is_foreign(&self) -> bool {
        self.foreign
    }

    /// The file's first header was read: it is a capture.
    pub fn has_section(&self) -> bool {
        self.has_active_section
    }

    /// Commits the frames parsed before [`CaptureTailer::poll`] failed on damage.
    pub fn commit_parsed(&mut self) -> io::Result<()> {
        self.flush_frames()
    }

    pub fn committed_count(&self) -> u64 {
        self.committed_frames.load(Ordering::Acquire)
    }

    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    pub fn format(&self) -> CaptureFormat {
        self.format
    }

    pub fn slab_reader(&self) -> &Arc<SlabCacheReader> {
        &self.reader
    }

    pub fn sections_idx_path(&self) -> &Path {
        &self.sections_idx_path
    }

    pub fn frames_idx_path(&self) -> &Path {
        &self.frames_idx_path
    }

    pub fn snapshot_sections(&self) -> SectionsIndexSnapshot {
        SectionsIndexSnapshot {
            sections: self.sections.clone(),
            interfaces: self.interfaces.clone(),
            aux_blocks: self.aux_blocks.clone(),
        }
    }

    pub fn dropped_noncritical_aux_blocks(&self) -> u64 {
        self.dropped_noncritical_aux_blocks
    }

    pub fn lookup_global_iface(&self, section_id: u16, local_iface: u32) -> Option<u16> {
        self.iface_map
            .get(&(section_id, local_iface))
            .map(|i| i.global_iface_id)
    }

    /// A record that isn't a packet but that libwiretap numbers like one.
    fn push_non_packet(&mut self, offset: u64, len: u32, payload_rel: u16) -> io::Result<()> {
        self.push_record(offset, len, payload_rel, None, NON_PACKET_IFACE)
    }

    /// A non-packet record; `ts` is its own time if it has one (else it shows the last
    /// frame's, as in Wireshark).
    fn push_record(
        &mut self,
        offset: u64,
        len: u32,
        payload_rel: u16,
        ts: Option<(i64, u32)>,
        kind: u16,
    ) -> io::Result<()> {
        let (secs, nsecs) = ts.unwrap_or(self.last_ts);
        let e = FrameIndexEntry::new(
            offset,
            kind,
            secs,
            nsecs,
            ts.is_some(),
            false,
            len,
            len,
            payload_rel,
            self.current_section_id,
            FrameBlockKind::Epb,
        )?;
        self.push_frame(e)
    }

    fn push_frame(&mut self, entry: FrameIndexEntry) -> io::Result<()> {
        let mut entry = entry;
        if !entry.is_non_packet() {
            let link_type = self
                .interfaces
                .iter()
                .rev()
                .find(|i| i.global_iface_id == entry.global_iface_id())
                .map_or(0, |i| i.link_type);
            // Wireshark's frame starts after the pseudo-header (and is that much shorter).
            let n = pseudo_header_len(link_type);
            check_packet_len(link_type, entry.cap_len, entry.block_offset())?;
            if n > entry.cap_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the packet at offset {} is shorter than its {n}-byte pseudo-header",
                        entry.block_offset()
                    ),
                ));
            }
            if n > 0 {
                entry.cap_len -= n;
                entry.orig_len = entry.orig_len.saturating_sub(n);
                entry.payload_rel_offset += n as u16;
            }
        }
        if entry.has_ts() {
            self.last_ts = (entry.ts_secs, entry.nsecs());
        }
        self.pending_frames.extend_from_slice(&entry.to_le_bytes());
        if self.pending_frames.len() >= FLUSH_BATCH_FRAMES * FrameIndexEntry::RECORD_SIZE {
            self.flush_frames()?;
        }
        Ok(())
    }

    fn flush_frames(&mut self) -> io::Result<()> {
        if self.pending_frames.is_empty() {
            return Ok(());
        }
        debug_assert_eq!(self.pending_frames.len() % FrameIndexEntry::RECORD_SIZE, 0);
        let batch_count = (self.pending_frames.len() / FrameIndexEntry::RECORD_SIZE) as u64;
        self.frames_writer.write_all(&self.pending_frames)?;
        self.frames_writer.flush()?;
        self.pending_frames.clear();
        // Release ordering guarantees frames.idx bytes are flushed before readers observe count.
        self.committed_frames
            .fetch_add(batch_count, Ordering::Release);
        self.committed_cursor.store(self.cursor, Ordering::Release);
        Ok(())
    }

    fn append_section_record(&mut self, rec: SectionRecord) -> io::Result<()> {
        let buf = encode_section_record(&rec);
        self.sections_writer.write_all(&buf)?;
        self.sections_writer.flush()?;
        self.sections.push(rec);
        Ok(())
    }

    fn append_interface_record(&mut self, rec: InterfaceRecord) -> io::Result<()> {
        let buf = encode_interface_record(&rec);
        self.sections_writer.write_all(&buf)?;
        self.sections_writer.flush()?;
        self.interfaces.push(rec);
        Ok(())
    }

    fn append_aux_record(&mut self, rec: AuxBlockRecord, is_critical: bool) -> io::Result<()> {
        if !is_critical && self.noncritical_aux_count >= MAX_AUX_BLOCKS {
            self.dropped_noncritical_aux_blocks =
                self.dropped_noncritical_aux_blocks.saturating_add(1);
            return Ok(());
        }
        let mut buf = [0u8; 21];
        buf[0] = 4u8;
        buf[1] = rec.kind as u8;
        buf[2] = u8::from(is_critical);
        buf[3..5].copy_from_slice(&rec.section_id.to_le_bytes());
        buf[5..9].copy_from_slice(&rec.block_type.to_le_bytes());
        buf[9..17].copy_from_slice(&rec.file_offset.to_le_bytes());
        buf[17..21].copy_from_slice(&rec.block_len.to_le_bytes());
        self.sections_writer.write_all(&buf)?;
        self.sections_writer.flush()?;
        if !is_critical {
            self.noncritical_aux_count += 1;
        }
        self.aux_blocks.push(rec);
        Ok(())
    }

    fn alloc_section_id(&mut self) -> io::Result<u16> {
        if self.next_section_id > MAX_SECTION_ID {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("section_id exceeded 14-bit limit ({MAX_SECTION_ID})"),
            ));
        }
        let id = self.next_section_id;
        self.next_section_id += 1;
        Ok(id)
    }

    fn alloc_global_iface_id(&mut self) -> io::Result<u16> {
        let id = u16::try_from(self.next_global_iface_id)
            .ok()
            .filter(|id| *id < NON_PACKET_NS_IFACE)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the capture has too many interfaces",
                )
            })?;
        self.next_global_iface_id += 1;
        Ok(id)
    }

    fn alloc_local_iface_id(&mut self) -> io::Result<u32> {
        let id = self.next_local_iface_id;
        self.next_local_iface_id = self.next_local_iface_id.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "local_iface_id exceeded u32::MAX",
            )
        })?;
        Ok(id)
    }

    pub fn poll(&mut self) -> io::Result<PollStats> {
        self.verified_zero_tail = None;
        let file_len = self.reader.file_len()?;
        if file_len < self.cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "capture file truncated below cursor: file_len={file_len} < cursor={}",
                    self.cursor
                ),
            ));
        }

        let mut frames_added = 0u64;
        let mut blocks_parsed = 0u64;
        let need_more_data;
        let invalidate_from_offset: Option<u64>;

        loop {
            match self.format {
                CaptureFormat::Unknown => {
                    if file_len < 4 {
                        invalidate_from_offset = Some(self.cursor);
                        need_more_data = true;
                        break;
                    }
                    let mut magic = [0u8; 4];
                    if self.reader.read_at(0, &mut magic)? < 4 {
                        invalidate_from_offset = Some(0);
                        need_more_data = true;
                        break;
                    }
                    if magic == [0x0A, 0x0D, 0x0D, 0x0A] {
                        self.format = CaptureFormat::Pcapng;
                    } else if magic == PCAP_MAGIC_US_LE {
                        self.format = CaptureFormat::ClassicPcap {
                            is_ns: false,
                            endian: Endianness::Little,
                        };
                    } else if magic == PCAP_MAGIC_US_BE {
                        self.format = CaptureFormat::ClassicPcap {
                            is_ns: false,
                            endian: Endianness::Big,
                        };
                    } else if magic == PCAP_MAGIC_NS_LE {
                        self.format = CaptureFormat::ClassicPcap {
                            is_ns: true,
                            endian: Endianness::Little,
                        };
                    } else if magic == PCAP_MAGIC_NS_BE {
                        self.format = CaptureFormat::ClassicPcap {
                            is_ns: true,
                            endian: Endianness::Big,
                        };
                    } else if magic == [0, 0, 0, 0] {
                        // Zeroed preallocated start: wait for real header.
                        invalidate_from_offset = Some(0);
                        need_more_data = true;
                        break;
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unrecognized capture magic bytes: {magic:02X?}"),
                        ));
                    }
                }
                CaptureFormat::ClassicPcap { is_ns, endian } => {
                    if !self.has_active_section {
                        if file_len < 24 {
                            invalidate_from_offset = Some(0);
                            need_more_data = true;
                            break;
                        }
                        let mut ghdr = [0u8; 24];
                        if self.reader.read_at(0, &mut ghdr)? < 24 {
                            invalidate_from_offset = Some(0);
                            need_more_data = true;
                            break;
                        }
                        let major = endian.read_u16(&ghdr[4..6]);
                        let minor = endian.read_u16(&ghdr[6..8]);
                        let raw_snaplen = endian.read_u32(&ghdr[16..20]);
                        let snaplen = if raw_snaplen == 0 {
                            u32::MAX
                        } else {
                            raw_snaplen
                        };
                        let raw_network = endian.read_u32(&ghdr[20..24]);
                        let link_type = (raw_network & 0xFFFF) as u16;
                        self.foreign |= (major, minor) != (2, 4) || link_type == LINK_TYPE_ERF;

                        let section_id = self.alloc_section_id()?;
                        self.current_section_id = section_id;
                        self.has_active_section = true;

                        self.append_section_record(SectionRecord {
                            section_id,
                            endianness: endian,
                            is_classic_pcap: true,
                            major_version: major,
                            minor_version: minor,
                            file_offset: 0,
                            block_len: 24,
                        })?;

                        let global_iface_id = self.alloc_global_iface_id()?;
                        let ts_resol = TsResol::Decimal(if is_ns { 9 } else { 6 });
                        self.iface_map.insert(
                            (section_id, 0),
                            LiveIface {
                                global_iface_id,
                                snaplen,
                                ts_resol,
                                ts_offset: 0,
                            },
                        );
                        self.append_interface_record(InterfaceRecord {
                            global_iface_id,
                            section_id,
                            local_iface_id: 0,
                            link_type,
                            raw_link_type_flags: raw_network,
                            ts_resol_raw: ts_resol.to_raw(),
                            snaplen,
                            ts_offset: 0,
                            file_offset: 0,
                            name: None,
                        })?;
                        self.cursor = 24;
                        blocks_parsed += 1;
                    }

                    let offset = self.cursor;
                    let after_hdr = offset.checked_add(16).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "classic pcap offset overflow")
                    })?;
                    if file_len < after_hdr {
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }
                    let mut phdr = [0u8; 16];
                    if self.reader.read_at(offset, &mut phdr)? < 16 {
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }
                    let ts_sec = endian.read_u32(&phdr[0..4]);
                    let ts_subsec = endian.read_u32(&phdr[4..8]);
                    let incl_len = endian.read_u32(&phdr[8..12]);
                    let orig_len = endian.read_u32(&phdr[12..16]);

                    // Guard against page-sized zero-filled preallocated tails in classic pcap
                    // while always parsing valid 0-byte epoch-0 packets.
                    if !self.finished
                        && phdr == [0u8; 16]
                        && is_preallocated_zero_tail(&self.reader, offset, file_len)?
                    {
                        self.verified_zero_tail = Some((offset, file_len));
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }

                    let link_type = self.interfaces.last().map_or(0, |i| i.link_type);
                    check_packet_len(link_type, incl_len, offset)?;

                    let rec_end = after_hdr.checked_add(incl_len as u64).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "classic pcap record overflow")
                    })?;
                    if file_len < rec_end {
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }

                    self.foreign |= ts_subsec >= if is_ns { 1_000_000_000 } else { 1_000_000 };
                    let (ts_secs, nsecs) = if is_ns {
                        let extra_secs = (ts_subsec / 1_000_000_000) as i64;
                        let ns = ts_subsec % 1_000_000_000;
                        (ts_sec as i64 + extra_secs, ns)
                    } else {
                        let ns_total = (ts_subsec as u64) * 1000;
                        let extra_secs = (ns_total / 1_000_000_000) as i64;
                        let ns = (ns_total % 1_000_000_000) as u32;
                        (ts_sec as i64 + extra_secs, ns)
                    };

                    let global_iface_id = self
                        .lookup_global_iface(self.current_section_id, 0)
                        .unwrap_or(0);

                    let entry = FrameIndexEntry::new(
                        offset,
                        global_iface_id,
                        ts_secs,
                        nsecs,
                        true,
                        false,
                        incl_len,
                        orig_len,
                        16,
                        self.current_section_id,
                        FrameBlockKind::ClassicPcap,
                    )?;
                    self.push_frame(entry)?;

                    self.cursor = rec_end;
                    frames_added += 1;
                    blocks_parsed += 1;
                }
                CaptureFormat::Pcapng => {
                    let offset = self.cursor;
                    // Validation step 1: bytes_available >= offset + 12
                    let hdr_end = offset.checked_add(12).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "pcapng block header offset overflow",
                        )
                    })?;
                    if file_len < hdr_end {
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }

                    let mut hdr12 = [0u8; 12];
                    if self.reader.read_at(offset, &mut hdr12)? < 12 {
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }

                    // Determine endianness locally for SHB without committing until SHB validates.
                    let is_shb = hdr12[0..4] == [0x0A, 0x0D, 0x0D, 0x0A];
                    let block_endian = if is_shb {
                        let shb_magic: [u8; 4] = hdr12[8..12].try_into().unwrap();
                        if shb_magic == [0x4D, 0x3C, 0x2B, 0x1A] {
                            Endianness::Little
                        } else if shb_magic == [0x1A, 0x2B, 0x3C, 0x4D] {
                            Endianness::Big
                        } else if is_partial_shb_magic(shb_magic) {
                            invalidate_from_offset = Some(offset);
                            need_more_data = true;
                            break;
                        } else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "invalid SHB byte-order magic at offset {offset}: {:02X?}",
                                    &hdr12[8..12]
                                ),
                            ));
                        }
                    } else {
                        if !self.has_active_section {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("pcapng block before SHB at offset {offset}"),
                            ));
                        }
                        self.current_endian
                    };

                    let block_type = block_endian.read_u32(&hdr12[0..4]);
                    let block_len = block_endian.read_u32(&hdr12[4..8]);

                    // Validation step 2: block_total_length >= min_block_len and <= MAX_PCAPNG_BLOCK_LEN
                    let min_block_len: u32 = match block_type {
                        BLOCK_TYPE_SHB => 28,
                        BLOCK_TYPE_IDB => 20,
                        BLOCK_TYPE_EPB | BLOCK_TYPE_PB => 32,
                        BLOCK_TYPE_SPB => 16,
                        _ => 12,
                    };

                    if block_len == 0 {
                        // Zeroed preallocated tail (0 == 0 trap): MUST NOT advance or loop!
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }

                    if block_len > MAX_PCAPNG_BLOCK_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "block_total_length {block_len} exceeds MAX_PCAPNG_BLOCK_LEN ({MAX_PCAPNG_BLOCK_LEN}) for block 0x{block_type:08X} at offset {offset}"
                            ),
                        ));
                    }

                    if block_len < min_block_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "invalid block_total_length {block_len} < min {min_block_len} for block 0x{block_type:08X} at offset {offset}"
                            ),
                        ));
                    }

                    // Validation step 3: (len & 3) == 0
                    if (block_len & 3) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "unaligned block_total_length {block_len} for block 0x{block_type:08X} at offset {offset}"
                            ),
                        ));
                    }

                    let aligned_len = block_len as u64;
                    // Validation step 4: bytes_available >= offset + aligned_len
                    let block_end = offset.checked_add(aligned_len).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "pcapng block end offset overflow",
                        )
                    })?;
                    if file_len < block_end {
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }

                    // Validation step 5: hdr_len == footer_len
                    let footer_off = block_end.checked_sub(4).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "pcapng block footer offset underflow",
                        )
                    })?;
                    let mut footer = [0u8; 4];
                    if self.reader.read_at(footer_off, &mut footer)? < 4 {
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }
                    let footer_len = block_endian.read_u32(&footer);
                    if block_len != footer_len {
                        // Partial write (e.g. header written over preallocated zeros before trailing len).
                        invalidate_from_offset = Some(offset);
                        need_more_data = true;
                        break;
                    }

                    // Block is structurally complete and valid! Process by type.
                    match block_type {
                        BLOCK_TYPE_SHB => {
                            let mut shb_hdr = [0u8; 24];
                            self.reader.read_exact_at(offset, &mut shb_hdr)?;
                            let major = block_endian.read_u16(&shb_hdr[12..14]);
                            let minor = block_endian.read_u16(&shb_hdr[14..16]);
                            self.foreign |= major != 1 || (minor != 0 && minor != 2);

                            let opts_total = (block_len as u64) - 28;
                            if opts_total > 0 {
                                let shb_opts_off = offset.checked_add(24).ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "SHB options offset overflow",
                                    )
                                })?;
                                validate_shb_options_streaming(
                                    &self.reader,
                                    shb_opts_off,
                                    opts_total,
                                    block_endian,
                                )?;
                            }

                            let section_id = self.alloc_section_id()?;
                            self.current_section_id = section_id;
                            self.current_endian = block_endian;
                            self.has_active_section = true;
                            self.next_local_iface_id = 0;

                            self.append_section_record(SectionRecord {
                                section_id,
                                endianness: block_endian,
                                is_classic_pcap: false,
                                major_version: major,
                                minor_version: minor,
                                file_offset: offset,
                                block_len,
                            })?;
                        }
                        BLOCK_TYPE_IDB => {
                            let mut idb_hdr = [0u8; 16];
                            self.reader.read_exact_at(offset, &mut idb_hdr)?;
                            let link_type = block_endian.read_u16(&idb_hdr[8..10]);
                            let raw_snaplen = block_endian.read_u32(&idb_hdr[12..16]);
                            let snaplen = if raw_snaplen == 0 {
                                u32::MAX
                            } else {
                                raw_snaplen
                            };

                            let opts_total = (block_len as u64) - 20;
                            let (ts_resol, ts_offset, if_name, repeated) = if opts_total > 0 {
                                let idb_opts_off = offset.checked_add(16).ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "IDB options offset overflow",
                                    )
                                })?;
                                parse_idb_options_streaming(
                                    &self.reader,
                                    idb_opts_off,
                                    opts_total,
                                    block_endian,
                                )?
                            } else {
                                (TsResol::Decimal(6), 0i64, None, false)
                            };
                            self.foreign |= repeated || link_type == LINK_TYPE_ERF;

                            let local_iface_id = self.alloc_local_iface_id()?;
                            let global_iface_id = self.alloc_global_iface_id()?;

                            self.iface_map.insert(
                                (self.current_section_id, local_iface_id),
                                LiveIface {
                                    global_iface_id,
                                    snaplen,
                                    ts_resol,
                                    ts_offset,
                                },
                            );

                            self.append_interface_record(InterfaceRecord {
                                global_iface_id,
                                section_id: self.current_section_id,
                                local_iface_id,
                                link_type,
                                raw_link_type_flags: link_type as u32,
                                ts_resol_raw: ts_resol.to_raw(),
                                snaplen,
                                ts_offset,
                                file_offset: offset,
                                name: if_name,
                            })?;
                        }
                        BLOCK_TYPE_EPB => {
                            let mut epb_hdr = [0u8; 28];
                            self.reader.read_exact_at(offset, &mut epb_hdr)?;
                            let local_iface = block_endian.read_u32(&epb_hdr[8..12]);
                            let ts_high = block_endian.read_u32(&epb_hdr[12..16]);
                            let ts_low = block_endian.read_u32(&epb_hdr[16..20]);
                            let cap_len = block_endian.read_u32(&epb_hdr[20..24]);
                            let orig_len = block_endian.read_u32(&epb_hdr[24..28]);

                            let max_payload =
                                (block_len as u64).checked_sub(32).ok_or_else(|| {
                                    io::Error::new(io::ErrorKind::InvalidData, "EPB block_len < 32")
                                })?;
                            let padded_cap = (cap_len as u64)
                                .checked_add(3)
                                .map(|v| v & !3)
                                .ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "EPB cap_len overflow",
                                    )
                                })?;
                            if padded_cap > max_payload {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "EPB cap_len {cap_len} exceeds block_len {block_len} at offset {offset}"
                                    ),
                                ));
                            }
                            let has_options = aligned_len > 32 + padded_cap;

                            let iface = self
                                .iface_map
                                .get(&(self.current_section_id, local_iface))
                                .ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "EPB references unknown interface ({}, {}) at offset {offset}",
                                            self.current_section_id, local_iface
                                        ),
                                    )
                                })?;

                            let raw_ts = ((ts_high as u64) << 32) | (ts_low as u64);
                            let (ts_secs, nsecs) =
                                iface.ts_resol.normalize(raw_ts, iface.ts_offset);

                            let entry = FrameIndexEntry::new(
                                offset,
                                iface.global_iface_id,
                                ts_secs,
                                nsecs,
                                true,
                                has_options,
                                cap_len,
                                orig_len,
                                28,
                                self.current_section_id,
                                FrameBlockKind::Epb,
                            )?;
                            self.push_frame(entry)?;
                            frames_added += 1;
                        }
                        BLOCK_TYPE_PB => {
                            let mut pb_hdr = [0u8; 28];
                            self.reader.read_exact_at(offset, &mut pb_hdr)?;
                            let local_iface = block_endian.read_u16(&pb_hdr[8..10]) as u32;
                            let ts_high = block_endian.read_u32(&pb_hdr[12..16]);
                            let ts_low = block_endian.read_u32(&pb_hdr[16..20]);
                            let cap_len = block_endian.read_u32(&pb_hdr[20..24]);
                            let orig_len = block_endian.read_u32(&pb_hdr[24..28]);

                            let max_payload =
                                (block_len as u64).checked_sub(32).ok_or_else(|| {
                                    io::Error::new(io::ErrorKind::InvalidData, "PB block_len < 32")
                                })?;
                            let padded_cap = (cap_len as u64)
                                .checked_add(3)
                                .map(|v| v & !3)
                                .ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "PB cap_len overflow",
                                    )
                                })?;
                            if padded_cap > max_payload {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "PB cap_len {cap_len} exceeds block_len {block_len} at offset {offset}"
                                    ),
                                ));
                            }
                            let has_options = aligned_len > 32 + padded_cap;

                            let iface = self
                                .iface_map
                                .get(&(self.current_section_id, local_iface))
                                .ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "PB references unknown interface ({}, {}) at offset {offset}",
                                            self.current_section_id, local_iface
                                        ),
                                    )
                                })?;

                            let raw_ts = ((ts_high as u64) << 32) | (ts_low as u64);
                            let (ts_secs, nsecs) =
                                iface.ts_resol.normalize(raw_ts, iface.ts_offset);

                            let entry = FrameIndexEntry::new(
                                offset,
                                iface.global_iface_id,
                                ts_secs,
                                nsecs,
                                true,
                                has_options,
                                cap_len,
                                orig_len,
                                28,
                                self.current_section_id,
                                FrameBlockKind::Pb,
                            )?;
                            self.push_frame(entry)?;
                            frames_added += 1;
                        }
                        BLOCK_TYPE_SPB => {
                            let mut spb_hdr = [0u8; 12];
                            self.reader.read_exact_at(offset, &mut spb_hdr)?;
                            let orig_len = block_endian.read_u32(&spb_hdr[8..12]);

                            let iface = self
                                .iface_map
                                .get(&(self.current_section_id, 0))
                                .ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "SPB in section {} with no local iface 0 at offset {offset}",
                                            self.current_section_id
                                        ),
                                    )
                                })?;

                            let cap_len = orig_len.min(iface.snaplen);
                            let max_payload =
                                (block_len as u64).checked_sub(16).ok_or_else(|| {
                                    io::Error::new(io::ErrorKind::InvalidData, "SPB block_len < 16")
                                })?;
                            let padded_cap = (cap_len as u64)
                                .checked_add(3)
                                .map(|v| v & !3)
                                .ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "SPB cap_len overflow",
                                    )
                                })?;
                            if padded_cap > max_payload {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "SPB cap_len {cap_len} exceeds block_len {block_len} at offset {offset}"
                                    ),
                                ));
                            }

                            let entry = FrameIndexEntry::new(
                                offset,
                                iface.global_iface_id,
                                0,
                                0,
                                false,
                                false,
                                cap_len,
                                orig_len,
                                12,
                                self.current_section_id,
                                FrameBlockKind::Spb,
                            )?;
                            self.push_frame(entry)?;
                            frames_added += 1;
                        }
                        BLOCK_TYPE_DSB => {
                            self.append_aux_record(
                                AuxBlockRecord {
                                    kind: AuxBlockKind::Dsb,
                                    section_id: self.current_section_id,
                                    block_type,
                                    file_offset: offset,
                                    block_len,
                                },
                                true,
                            )?;
                        }
                        BLOCK_TYPE_NRB => {
                            self.append_aux_record(
                                AuxBlockRecord {
                                    kind: AuxBlockKind::Nrb,
                                    section_id: self.current_section_id,
                                    block_type,
                                    file_offset: offset,
                                    block_len,
                                },
                                true,
                            )?;
                        }
                        BLOCK_TYPE_ISB => {
                            self.append_aux_record(
                                AuxBlockRecord {
                                    kind: AuxBlockKind::Isb,
                                    section_id: self.current_section_id,
                                    block_type,
                                    file_offset: offset,
                                    block_len,
                                },
                                false,
                            )?;
                        }
                        BLOCK_TYPE_CUSTOM_COPY | BLOCK_TYPE_CUSTOM_NOCOPY => {
                            let is_critical = is_critical_custom_block(
                                &self.reader,
                                offset,
                                block_len,
                                block_endian,
                            )?;
                            self.append_aux_record(
                                AuxBlockRecord {
                                    kind: AuxBlockKind::CustomOrPib,
                                    section_id: self.current_section_id,
                                    block_type,
                                    file_offset: offset,
                                    block_len,
                                },
                                is_critical,
                            )?;
                            // libwiretap returns every custom block as a record except a
                            // Wireshark process-information entry, which it keeps.
                            if block_len >= 16
                                && !is_process_info_block(
                                    &self.reader,
                                    offset,
                                    block_len,
                                    block_endian,
                                )?
                            {
                                self.push_non_packet(offset, block_len - 16, 12)?;
                                frames_added += 1;
                            }
                        }
                        BLOCK_TYPE_SYSTEMD_JOURNAL_EXPORT => {
                            let (len, ts) = systemd_entry(&self.reader, offset, block_len)?;
                            self.push_record(offset, len, 8, ts, NON_PACKET_IFACE)?;
                            frames_added += 1;
                        }
                        t if BLOCK_TYPES_SYSDIG_EVENT.contains(&t) => {
                            if let Some((len, rel, ts)) =
                                sysdig_event(&self.reader, offset, block_len, t, block_endian)?
                            {
                                self.push_record(offset, len, rel, ts, NON_PACKET_NS_IFACE)?;
                                frames_added += 1;
                            }
                        }
                        BLOCK_TYPE_LEGACY_DPIB => {
                            self.append_aux_record(
                                AuxBlockRecord {
                                    kind: AuxBlockKind::CustomOrPib,
                                    section_id: self.current_section_id,
                                    block_type,
                                    file_offset: offset,
                                    block_len,
                                },
                                true,
                            )?;
                        }
                        other if (other & 0x8000_0000) != 0 => {
                            // Local/private custom block (e.g., vendor/Darwin extensions)
                            self.append_aux_record(
                                AuxBlockRecord {
                                    kind: AuxBlockKind::CustomOrPib,
                                    section_id: self.current_section_id,
                                    block_type: other,
                                    file_offset: offset,
                                    block_len,
                                },
                                false,
                            )?;
                        }
                        _ => {
                            // Other valid generic pcapng block: advance cleanly.
                        }
                    }

                    self.cursor = block_end;
                    blocks_parsed += 1;
                }
            }
        }

        // Eagerly invalidate cached slabs from the incomplete tail offset immediately before
        // returning so external `tailer.slab_reader()` callers never see stale zeros, while
        // skipping no-op polls where file_len == offset.
        if let Some(off) = invalidate_from_offset
            && file_len > off
        {
            self.reader.invalidate_from(off);
        }

        // Flush any remaining aligned frames BEFORE advancing committed_frames.
        self.flush_frames()?;

        Ok(PollStats {
            frames_added,
            blocks_parsed,
            need_more_data,
            cursor: self.cursor,
        })
    }

    /// Final EOF / rotated-file poll: parses all complete blocks, then fails if
    /// unread non-zero trailing bytes or mismatched `hdr_len != footer_len` remain.
    pub fn poll_final(&mut self) -> io::Result<TailPollOutcome> {
        let stats = self.poll()?;
        let file_len = self.reader.file_len()?;
        if file_len < self.cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "capture file truncated below cursor: file_len={file_len} < cursor={}",
                    self.cursor
                ),
            ));
        }

        if file_len == self.cursor {
            return Ok(TailPollOutcome {
                need_more_data: false,
                ..stats
            });
        }

        // Check whether remaining trailing bytes are purely preallocated zeros
        // directly through PositionalReader so slab cache is never polluted.
        let all_zero = if self.verified_zero_tail == Some((self.cursor, file_len)) {
            true
        } else {
            let zero_tail =
                is_zero_range_positional(self.reader.positional(), self.cursor, file_len)?;
            // Eagerly invalidate any slab-cached trailing bytes from cursor onward.
            self.reader.invalidate_from(self.cursor);
            zero_tail
        };

        if all_zero {
            if self.cursor == 0 || matches!(self.format, CaptureFormat::Unknown) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "capture file contains only {file_len} zero bytes with no valid SHB/pcap header"
                    ),
                ));
            }
            return Ok(TailPollOutcome {
                need_more_data: false,
                ..stats
            });
        }

        // Non-zero trailing bytes remain: distinguish partial SHB magic / corrupt hdr_len != footer_len vs UnexpectedEof.
        if matches!(self.format, CaptureFormat::Pcapng) && file_len - self.cursor >= 12 {
            let mut hdr12 = [0u8; 12];
            if self.reader.read_at(self.cursor, &mut hdr12)? == 12 {
                let is_shb = hdr12[0..4] == [0x0A, 0x0D, 0x0D, 0x0A];
                if is_shb {
                    let shb_magic: [u8; 4] = hdr12[8..12].try_into().unwrap();
                    if is_partial_shb_magic(shb_magic) {
                        self.reader.invalidate_from(self.cursor);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "incomplete SHB byte-order magic at EOF offset {}: {shb_magic:02X?}",
                                self.cursor
                            ),
                        ));
                    }
                }
                let endian = if is_shb && hdr12[8..12] == [0x4D, 0x3C, 0x2B, 0x1A] {
                    Some(Endianness::Little)
                } else if is_shb && hdr12[8..12] == [0x1A, 0x2B, 0x3C, 0x4D] {
                    Some(Endianness::Big)
                } else if !is_shb && self.has_active_section {
                    Some(self.current_endian)
                } else {
                    None
                };

                if let Some(endian) = endian {
                    let block_len = endian.read_u32(&hdr12[4..8]);
                    if block_len == 0 {
                        if hdr12[8..12] != [0, 0, 0, 0] {
                            self.reader.invalidate_from(self.cursor);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "corrupt pcapng block at EOF offset {}: block_len=0 with non-zero trailing bytes {:02X?}",
                                    self.cursor,
                                    &hdr12[8..12]
                                ),
                            ));
                        }
                    } else if block_len < 12
                        || (block_len & 3) != 0
                        || block_len > MAX_PCAPNG_BLOCK_LEN
                    {
                        self.reader.invalidate_from(self.cursor);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "invalid pcapng block length {block_len} at EOF offset {}",
                                self.cursor
                            ),
                        ));
                    } else {
                        let block_end =
                            self.cursor.checked_add(block_len as u64).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "EOF pcapng block end offset overflow",
                                )
                            })?;
                        if block_end <= file_len {
                            let footer_off = block_end.checked_sub(4).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "EOF pcapng footer offset underflow",
                                )
                            })?;
                            let mut footer = [0u8; 4];
                            if self.reader.read_at(footer_off, &mut footer)? == 4 {
                                let footer_len = endian.read_u32(&footer);
                                if footer_len != block_len {
                                    self.reader.invalidate_from(self.cursor);
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "corrupt pcapng block at EOF offset {}: hdr_len={block_len} != footer_len={footer_len}",
                                            self.cursor
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                self.reader.invalidate_from(self.cursor);
            }
        }

        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "unread non-zero trailing bytes at EOF: cursor={}, file_len={file_len}",
                self.cursor
            ),
        ))
    }
}

#[derive(Debug, Clone)]
pub struct CompletedRingFile {
    pub capture_path: PathBuf,
    pub sections_idx_path: PathBuf,
    pub frames_idx_path: PathBuf,
    pub frames_count: u64,
    pub sections_snapshot: SectionsIndexSnapshot,
}

#[derive(Debug, Clone)]
pub struct FailedRingFile {
    pub capture_path: PathBuf,
    pub sections_idx_path: PathBuf,
    pub frames_idx_path: PathBuf,
    pub frames_count: u64,
    pub error_kind: io::ErrorKind,
    pub error_message: String,
}

struct ActiveRingFile {
    seq: usize,
    capture_path: PathBuf,
    sections_idx_path: PathBuf,
    frames_idx_path: PathBuf,
    tailer: CaptureTailer,
}

fn same_capture_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub struct LiveRingTailer {
    index_dir: PathBuf,
    next_seq: usize,
    current: Option<ActiveRingFile>,
    pending_finalize: Vec<ActiveRingFile>,
    completed_files: Vec<CompletedRingFile>,
    completed_seqs: Vec<usize>,
    failed_files: Vec<FailedRingFile>,
    failed_seqs: Vec<usize>,
    reported_packets: u64,
}

impl LiveRingTailer {
    pub fn new(index_dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = index_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            index_dir: dir,
            next_seq: 0,
            current: None,
            pending_finalize: Vec::new(),
            completed_files: Vec::new(),
            completed_seqs: Vec::new(),
            failed_files: Vec::new(),
            failed_seqs: Vec::new(),
            reported_packets: 0,
        })
    }

    fn record_completed(
        completed: &mut Vec<CompletedRingFile>,
        completed_seqs: &mut Vec<usize>,
        active: ActiveRingFile,
    ) {
        let seq = active.seq;
        let frames_count = active.tailer.committed_count();
        let sections_snapshot = active.tailer.snapshot_sections();
        drop(active.tailer);
        let item = CompletedRingFile {
            capture_path: active.capture_path,
            sections_idx_path: active.sections_idx_path,
            frames_idx_path: active.frames_idx_path,
            frames_count,
            sections_snapshot,
        };
        let insert_idx = completed_seqs
            .iter()
            .position(|&s| s > seq)
            .unwrap_or(completed.len());
        completed_seqs.insert(insert_idx, seq);
        completed.insert(insert_idx, item);
    }

    fn record_failed(
        failed: &mut Vec<FailedRingFile>,
        failed_seqs: &mut Vec<usize>,
        active: ActiveRingFile,
        err: &io::Error,
    ) {
        let seq = active.seq;
        let frames_count = active.tailer.committed_count();
        drop(active.tailer);
        failed_seqs.push(seq);
        failed.push(FailedRingFile {
            capture_path: active.capture_path,
            sections_idx_path: active.sections_idx_path,
            frames_idx_path: active.frames_idx_path,
            frames_count,
            error_kind: err.kind(),
            error_message: err.to_string(),
        });
    }

    fn is_transient_tail_error(tailer: &CaptureTailer, err: &io::Error) -> bool {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return true;
        }
        if err.kind() == io::ErrorKind::InvalidData {
            let msg = err.to_string();
            if msg.starts_with("incomplete SHB byte-order magic") {
                return true;
            }
            if msg.starts_with("corrupt pcapng block at EOF") && msg.contains("footer_len=0") {
                return true;
            }
        }
        let _ = tailer;
        false
    }

    fn try_finalize_pending(&mut self) {
        if self.pending_finalize.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending_finalize);
        for mut active in pending {
            match active.tailer.poll_final() {
                Ok(_) => {
                    Self::record_completed(
                        &mut self.completed_files,
                        &mut self.completed_seqs,
                        active,
                    );
                }
                Err(e) => {
                    if Self::is_transient_tail_error(&active.tailer, &e) {
                        self.pending_finalize.push(active);
                    } else {
                        Self::record_failed(
                            &mut self.failed_files,
                            &mut self.failed_seqs,
                            active,
                            &e,
                        );
                    }
                }
            }
        }
    }

    pub fn rotate_to(&mut self, new_path: impl AsRef<Path>) -> io::Result<()> {
        let new_path = new_path.as_ref();

        // 0. If rotating to the already-active path (raw or canonicalized), treat as a live poll
        //    instead of closing and double-indexing the same file.
        let same_as_current = self
            .current
            .as_ref()
            .is_some_and(|cur| same_capture_path(&cur.capture_path, new_path));
        if same_as_current {
            self.try_finalize_pending();
            if let Some(active) = self.current.as_mut() {
                active.tailer.poll()?;
            }
            return Ok(());
        }

        // 0b. Finalize any pending ring files first; if new_path is still in pending_finalize,
        //     do not open a duplicate handle/seq for it.
        self.try_finalize_pending();
        if self
            .pending_finalize
            .iter()
            .any(|p| same_capture_path(&p.capture_path, new_path))
        {
            return Ok(());
        }

        // 1. Stage-open new_path using self.next_seq BEFORE touching self.current or self.next_seq.
        let seq = self.next_seq;
        let sections_idx_path = self.index_dir.join(format!("ring_{seq:05}_sections.idx"));
        let frames_idx_path = self.index_dir.join(format!("ring_{seq:05}_frames.idx"));

        let mut new_tailer =
            match CaptureTailer::open(new_path, &sections_idx_path, &frames_idx_path) {
                Ok(t) => t,
                Err(e) => {
                    let _ = std::fs::remove_file(&sections_idx_path);
                    let _ = std::fs::remove_file(&frames_idx_path);
                    return Err(e);
                }
            };
        if let Err(e) = new_tailer.poll() {
            drop(new_tailer);
            let _ = std::fs::remove_file(&sections_idx_path);
            let _ = std::fs::remove_file(&frames_idx_path);
            return Err(e);
        }

        // 2. Outgoing current: bounded short retry loop (10 attempts x 10 ms = 100 ms) calling poll_final().
        if let Some(mut outgoing) = self.current.take() {
            let mut finalized = false;
            let mut last_err: Option<io::Error> = None;
            for attempt in 0..10 {
                match outgoing.tailer.poll_final() {
                    Ok(_) => {
                        finalized = true;
                        break;
                    }
                    Err(e) => {
                        let transient = Self::is_transient_tail_error(&outgoing.tailer, &e);
                        last_err = Some(e);
                        if !transient {
                            break;
                        }
                        if attempt < 9 {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            }
            if finalized {
                Self::record_completed(
                    &mut self.completed_files,
                    &mut self.completed_seqs,
                    outgoing,
                );
            } else if let Some(err) = last_err {
                if Self::is_transient_tail_error(&outgoing.tailer, &err) {
                    self.pending_finalize.push(outgoing);
                } else {
                    Self::record_failed(
                        &mut self.failed_files,
                        &mut self.failed_seqs,
                        outgoing,
                        &err,
                    );
                }
            }
        }

        // 3. Commit new current and increment next_seq.
        self.current = Some(ActiveRingFile {
            seq,
            capture_path: new_path.to_path_buf(),
            sections_idx_path,
            frames_idx_path,
            tailer: new_tailer,
        });
        self.next_seq += 1;

        self.try_finalize_pending();
        Ok(())
    }

    pub fn on_sync_message(&mut self, msg: &SyncPipeMessage) -> io::Result<()> {
        match msg {
            SyncPipeMessage::File(path) => self.rotate_to(Path::new(path)),
            SyncPipeMessage::PacketCount(n) => {
                self.reported_packets += *n;
                self.try_finalize_pending();
                if let Some(active) = self.current.as_mut() {
                    let _ = active.tailer.poll()?;
                }
                Ok(())
            }
            _ => {
                self.try_finalize_pending();
                Ok(())
            }
        }
    }

    pub fn poll(&mut self) -> io::Result<Option<TailPollOutcome>> {
        self.try_finalize_pending();
        match self.current.as_mut() {
            Some(active) => Ok(Some(active.tailer.poll()?)),
            None => Ok(None),
        }
    }

    pub fn finish(&mut self) -> io::Result<()> {
        let mut errors: Vec<(usize, PathBuf, io::Error)> = Vec::new();

        let pending = std::mem::take(&mut self.pending_finalize);
        for mut active in pending {
            match active.tailer.poll_final() {
                Ok(_) => {
                    Self::record_completed(
                        &mut self.completed_files,
                        &mut self.completed_seqs,
                        active,
                    );
                }
                Err(e) => {
                    let seq = active.seq;
                    let path = active.capture_path.clone();
                    if Self::is_transient_tail_error(&active.tailer, &e) {
                        self.pending_finalize.push(active);
                    } else {
                        Self::record_failed(
                            &mut self.failed_files,
                            &mut self.failed_seqs,
                            active,
                            &e,
                        );
                    }
                    errors.push((seq, path, e));
                }
            }
        }

        if let Some(mut active) = self.current.take() {
            match active.tailer.poll_final() {
                Ok(_) => {
                    Self::record_completed(
                        &mut self.completed_files,
                        &mut self.completed_seqs,
                        active,
                    );
                }
                Err(e) => {
                    let seq = active.seq;
                    let path = active.capture_path.clone();
                    if Self::is_transient_tail_error(&active.tailer, &e) {
                        self.current = Some(active);
                    } else {
                        Self::record_failed(
                            &mut self.failed_files,
                            &mut self.failed_seqs,
                            active,
                            &e,
                        );
                    }
                    errors.push((seq, path, e));
                }
            }
        }

        if !errors.is_empty() {
            if errors.len() == 1 && self.failed_files.is_empty() {
                return Err(errors.into_iter().next().unwrap().2);
            }
            let first_kind = errors[0].2.kind();
            let mut details: Vec<String> = self
                .failed_files
                .iter()
                .map(|f| format!("{}: {}", f.capture_path.display(), f.error_message))
                .collect();
            for (seq, p, e) in &errors {
                if !self.failed_seqs.contains(seq) {
                    details.push(format!("{}: {e}", p.display()));
                }
            }
            return Err(io::Error::new(
                first_kind,
                format!("ring finalization failed: {}", details.join("; ")),
            ));
        }

        if !self.failed_files.is_empty() {
            let first_kind = self.failed_files[0].error_kind;
            let details: Vec<String> = self
                .failed_files
                .iter()
                .map(|f| format!("{}: {}", f.capture_path.display(), f.error_message))
                .collect();
            return Err(io::Error::new(
                first_kind,
                format!("ring finalization failed: {}", details.join("; ")),
            ));
        }

        Ok(())
    }

    pub fn completed_files(&self) -> &[CompletedRingFile] {
        &self.completed_files
    }

    pub fn failed_files(&self) -> &[FailedRingFile] {
        &self.failed_files
    }

    pub fn pending_finalize_count(&self) -> usize {
        self.pending_finalize.len()
    }

    pub fn next_seq(&self) -> usize {
        self.next_seq
    }

    pub fn current_tailer(&self) -> Option<&CaptureTailer> {
        self.current.as_ref().map(|a| &a.tailer)
    }

    pub fn current_path(&self) -> Option<&Path> {
        self.current.as_ref().map(|a| a.capture_path.as_path())
    }

    pub fn reported_packets(&self) -> u64 {
        self.reported_packets
    }

    pub fn total_frames_indexed(&self) -> u64 {
        let done: u64 = self.completed_files.iter().map(|f| f.frames_count).sum();
        let pending: u64 = self
            .pending_finalize
            .iter()
            .map(|a| a.tailer.committed_count())
            .sum();
        let failed: u64 = self.failed_files.iter().map(|f| f.frames_count).sum();
        let cur = self
            .current
            .as_ref()
            .map(|a| a.tailer.committed_count())
            .unwrap_or(0);
        done + pending + failed + cur
    }
}

use std::time::Duration;

/// A systemd journal export block, as libwiretap reads it: the entry's length without
/// trailing NULs, and its `__REALTIME_TIMESTAMP=` (microseconds) if it has a valid one.
fn systemd_entry(
    reader: &SlabCacheReader,
    offset: u64,
    block_len: u32,
) -> io::Result<(u32, Option<(i64, u32)>)> {
    let content = block_len.saturating_sub(12) as usize;
    let mut buf = vec![0u8; content];
    reader.read_exact_at(offset + 8, &mut buf)?;
    while buf.last() == Some(&0) {
        buf.pop();
    }
    const KEY: &[u8] = b"__REALTIME_TIMESTAMP=";
    let ts = buf
        .windows(KEY.len())
        .position(|w| w == KEY)
        .and_then(|at| {
            let digits: Vec<u8> = buf[at + KEY.len()..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .copied()
                .collect();
            std::str::from_utf8(&digits).ok()?.parse::<u64>().ok()
        })
        .map(|us| ((us / 1_000_000) as i64, (us % 1_000_000) as u32 * 1000));
    Ok((buf.len() as u32, ts))
}

/// (event data length, data offset in the block, own timestamp).
type SysdigRecord = (u32, u16, Option<(i64, u32)>);

/// A Sysdig event block, as libwiretap reads it (pcapng-sysdig.c): (event data length,
/// offset of the data in the block, timestamp if non-zero). `None` if it's malformed.
fn sysdig_event(
    reader: &SlabCacheReader,
    offset: u64,
    block_len: u32,
    block_type: u32,
    e: Endianness,
) -> io::Result<Option<SysdigRecord>> {
    let has_flags = matches!(block_type, 0x208 | 0x217 | 0x222);
    let has_nparams = matches!(block_type, 0x216 | 0x217 | 0x221 | 0x222);
    let preamble = 2 + if has_flags { 4 } else { 0 };
    let header = 22 + if has_nparams { 4 } else { 0 };
    let content = block_len.saturating_sub(12);
    let Some(remaining) = content.checked_sub(preamble + header) else {
        return Ok(None);
    };
    let mut h = [0u8; 32];
    reader.read_exact_at(offset + 8, &mut h[..(preamble + header) as usize])?;
    let p = preamble as usize;
    let ts = match e {
        Endianness::Little => u64::from_le_bytes(h[p..p + 8].try_into().unwrap()),
        Endianness::Big => u64::from_be_bytes(h[p..p + 8].try_into().unwrap()),
    };
    let event_len = e.read_u32(&h[p + 16..p + 20]);
    let Some(mut data) = event_len.checked_sub(header) else {
        return Ok(None);
    };
    // Writers that count an absent number-of-params field (see libwiretap).
    let in_memory = if has_nparams { 0 } else { 4 };
    if data > remaining && in_memory <= data && data - in_memory <= remaining {
        data -= in_memory;
    }
    let data = data.min(remaining);
    let ts = (ts != 0).then_some(((ts / 1_000_000_000) as i64, (ts % 1_000_000_000) as u32));
    Ok(Some((data, (8 + preamble + header) as u16, ts)))
}

/// A Wireshark custom block holding a process-information entry (kept by libwiretap, not
/// returned as a record).
fn is_process_info_block(
    reader: &SlabCacheReader,
    offset: u64,
    block_len: u32,
    block_endian: Endianness,
) -> io::Result<bool> {
    if block_len < 24 {
        return Ok(false);
    }
    let mut cb_hdr = [0u8; 8];
    reader.read_exact_at(offset + 8, &mut cb_hdr)?;
    Ok(block_endian.read_u32(&cb_hdr[0..4]) == PEN_WIRESHARK
        && u32::from_le_bytes(cb_hdr[4..8].try_into().unwrap())
            == WIRESHARK_CB_ENTRY_PROCESS_INFORMATION)
}

fn is_critical_custom_block(
    reader: &SlabCacheReader,
    offset: u64,
    block_len: u32,
    block_endian: Endianness,
) -> io::Result<bool> {
    if block_len < 24 {
        return Ok(false);
    }
    let Some(pen_off) = offset.checked_add(8) else {
        return Ok(false);
    };
    let mut cb_hdr = [0u8; 8];
    reader.read_exact_at(pen_off, &mut cb_hdr)?;
    let pen = block_endian.read_u32(&cb_hdr[0..4]);
    if pen != PEN_WIRESHARK {
        return Ok(false);
    }
    let entry_type = u32::from_le_bytes(cb_hdr[4..8].try_into().unwrap());
    Ok(matches!(
        entry_type,
        WIRESHARK_CB_ENTRY_FILE_PREFERENCES
            | WIRESHARK_CB_ENTRY_DECRYPTION_KEY
            | WIRESHARK_CB_ENTRY_PROCESS_INFORMATION
    ))
}

fn is_zero_range_positional(
    reader: &crate::positional_io::PositionalReader,
    offset: u64,
    file_len: u64,
) -> io::Result<bool> {
    let mut pos = offset;
    let mut buf = [0u8; 16 * 1024];
    while pos < file_len {
        let want = ((file_len - pos) as usize).min(buf.len());
        let n = reader.read_at(pos, &mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("unexpected EOF reading trailing bytes at offset {pos}"),
            ));
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        pos = pos.checked_add(n as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "zero tail scan offset overflow")
        })?;
    }
    Ok(true)
}

pub fn is_preallocated_zero_tail(
    reader: &SlabCacheReader,
    offset: u64,
    file_len: u64,
) -> io::Result<bool> {
    if file_len.saturating_sub(offset) < 4096 {
        return Ok(false);
    }
    let mut pos = offset;
    let mut buf = [0u8; 16 * 1024];
    while pos < file_len {
        let want = ((file_len - pos) as usize).min(buf.len());
        let n = reader.positional().read_at(pos, &mut buf[..want])?;
        if n == 0 {
            return Ok(false);
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        pos = pos.checked_add(n as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "zero tail scan offset overflow")
        })?;
    }
    Ok(true)
}

pub fn is_partial_shb_magic(magic: [u8; 4]) -> bool {
    const LE: [u8; 4] = [0x4D, 0x3C, 0x2B, 0x1A];
    const BE: [u8; 4] = [0x1A, 0x2B, 0x3C, 0x4D];
    if magic == [0, 0, 0, 0] {
        return true;
    }
    (1..4).any(|len| {
        (magic[..len] == LE[..len] && magic[len..].iter().all(|&b| b == 0))
            || (magic[..len] == BE[..len] && magic[len..].iter().all(|&b| b == 0))
    })
}

fn validate_shb_options_streaming(
    reader: &SlabCacheReader,
    opts_start: u64,
    opts_total: u64,
    endian: Endianness,
) -> io::Result<()> {
    let opts_end = opts_start
        .checked_add(opts_total)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SHB options end overflow"))?;
    let mut pos = opts_start;
    let mut hdr = [0u8; 4];

    while let Some(hdr_end) = pos.checked_add(4) {
        if hdr_end > opts_end {
            break;
        }
        reader.read_exact_at(pos, &mut hdr)?;
        let code = endian.read_u16(&hdr[0..2]);
        let len = endian.read_u16(&hdr[2..4]) as u64;
        if code == 0 {
            if len != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("opt_endofopt must have length 0, got {len}"),
                ));
            }
            break;
        }
        let padded = (len + 3) & !3;
        let next_pos = hdr_end.checked_add(padded).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "SHB option offset overflow")
        })?;
        if next_pos > opts_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated option payload",
            ));
        }
        pos = next_pos;
    }
    Ok(())
}

fn parse_idb_options_streaming(
    reader: &SlabCacheReader,
    opts_start: u64,
    opts_total: u64,
    endian: Endianness,
) -> io::Result<(TsResol, i64, Option<String>, bool)> {
    let (mut resols, mut offsets) = (0, 0);
    let mut ts_resol = TsResol::Decimal(6);
    let mut ts_offset = 0i64;
    let mut if_name: Option<String> = None;

    let opts_end = opts_start
        .checked_add(opts_total)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "IDB options end overflow"))?;
    let mut pos = opts_start;
    let mut hdr = [0u8; 4];

    while let Some(hdr_end) = pos.checked_add(4) {
        if hdr_end > opts_end {
            break;
        }
        reader.read_exact_at(pos, &mut hdr)?;
        let opt_code = endian.read_u16(&hdr[0..2]);
        let opt_len = endian.read_u16(&hdr[2..4]) as u64;

        if opt_code == 0 {
            if opt_len != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("IDB opt_endofopt must have length 0, got {opt_len}"),
                ));
            }
            break;
        }

        let padded_len = (opt_len + 3) & !3;
        let next_pos = hdr_end.checked_add(padded_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "IDB option offset overflow")
        })?;
        if next_pos > opts_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated IDB option payload",
            ));
        }

        match opt_code {
            2 => {
                // OPT_IDB_NAME: read up to 4096 bytes, trim at valid UTF-8 char boundary, skip remainder
                let read_len = (opt_len as usize).min(4096);
                if read_len > 0 {
                    let mut name_buf = [0u8; 4096];
                    reader.read_exact_at(hdr_end, &mut name_buf[..read_len])?;
                    let mut slice = &name_buf[..read_len];
                    if (opt_len as usize) > 4096 {
                        let mut back = 0usize;
                        while back < slice.len()
                            && back < 3
                            && (slice[slice.len() - 1 - back] & 0xC0) == 0x80
                        {
                            back += 1;
                        }
                        if back < slice.len() {
                            let lead_idx = slice.len() - 1 - back;
                            if let Err(e) = std::str::from_utf8(&slice[lead_idx..])
                                && e.valid_up_to() == 0
                                && e.error_len().is_none()
                            {
                                slice = &slice[..lead_idx];
                            }
                        }
                    }
                    let s = String::from_utf8_lossy(slice)
                        .trim_end_matches('\0')
                        .to_string();
                    if !s.is_empty() {
                        if_name = Some(s);
                    }
                }
            }
            9 => {
                // OPT_IDB_TSRESOL: validate opt_len == 1, read 1 byte
                if opt_len != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("IDB if_tsresol must have length 1, got {opt_len}"),
                    ));
                }
                let mut b = [0u8; 1];
                reader.read_exact_at(hdr_end, &mut b)?;
                ts_resol = TsResol::from_raw(b[0]);
                resols += 1;
            }
            14 => {
                // OPT_IDB_TSOFFSET: validate opt_len == 8, read 8 bytes
                if opt_len != 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("IDB if_tsoffset must have length 8, got {opt_len}"),
                    ));
                }
                let mut b = [0u8; 8];
                reader.read_exact_at(hdr_end, &mut b)?;
                ts_offset = endian.read_i64(&b);
                offsets += 1;
            }
            _ => {
                // All other options (even >64 KiB if_description): skip without allocating
            }
        }

        pos = next_pos;
    }

    Ok((ts_resol, ts_offset, if_name, resols > 1 || offsets > 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("packetide_tailer_unit_{name}_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ts_resol_decimal_and_binary_and_offset() {
        // 10^-6 with offset +100
        let r_us = TsResol::from_raw(6);
        assert_eq!(r_us.normalize(1_500_000, 100), (101, 500_000_000));

        // 10^-9 with negative offset
        let r_ns = TsResol::from_raw(9);
        assert_eq!(r_ns.normalize(2_000_000_123, -5), (-3, 123));

        // 2^-30 (0x80 | 30): 0.5s = 2^29 ticks
        let r_bin = TsResol::from_raw(0x80 | 30);
        assert_eq!(
            r_bin.normalize((3u64 << 30) + (1u64 << 29), 10),
            (13, 500_000_000)
        );

        // Overflow clamp: Decimal(0) with 1 << 63 must clamp to i64::MAX, not wrap negative
        assert_eq!(TsResol::Decimal(0).normalize(1u64 << 63, 0), (i64::MAX, 0));
    }

    #[test]
    fn frame_index_entry_32_byte_roundtrip() {
        let e = FrameIndexEntry::new(
            0x1234_5678_9ABC,
            7,
            -42,
            987_654_321,
            true,
            true,
            1514,
            1514,
            28,
            0x2345,
            FrameBlockKind::Epb,
        )
        .unwrap();
        assert_eq!(e.block_offset(), 0x1234_5678_9ABC);
        assert_eq!(e.packet_offset(), 0x1234_5678_9ABC + 28);
        assert_eq!(e.global_iface_id(), 7);
        assert_eq!(e.section_id(), 0x2345);
        assert_eq!(e.block_kind(), FrameBlockKind::Epb);
        assert!(e.has_ts());
        assert!(e.has_options());
        assert_eq!(e.nsecs(), 987_654_321);

        let bytes = e.to_le_bytes();
        let decoded = FrameIndexEntry::from_le_bytes(&bytes);
        assert_eq!(e, decoded);

        // Verify range checks
        assert!(
            FrameIndexEntry::new(
                MAX_BLOCK_OFFSET + 1,
                0,
                0,
                0,
                false,
                false,
                0,
                0,
                12,
                0,
                FrameBlockKind::Spb
            )
            .is_err()
        );
        assert!(
            FrameIndexEntry::new(
                0,
                0,
                0,
                0,
                false,
                false,
                0,
                0,
                12,
                MAX_SECTION_ID + 1,
                FrameBlockKind::Spb
            )
            .is_err()
        );
    }

    #[test]
    fn classic_pcap_raw_link_type_flags_preserved() {
        let dir = temp_dir("raw_link_flags");
        let cap_path = dir.join("flags.pcap");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut pcap = Vec::new();
        pcap.extend_from_slice(&PCAP_MAGIC_US_LE);
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&0xF000_0001u32.to_le_bytes());
        // Single 4-byte packet
        pcap.extend_from_slice(&1700000000u32.to_le_bytes());
        pcap.extend_from_slice(&123456u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&[1, 2, 3, 4]);
        std::fs::write(&cap_path, &pcap).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll_final().unwrap();
        assert_eq!(st.frames_added, 1);

        let snap = read_sections_idx(&sec_path).unwrap();
        assert_eq!(snap.interfaces.len(), 1);
        assert_eq!(snap.interfaces[0].link_type, 1);
        assert_eq!(snap.interfaces[0].raw_link_type_flags, 0xF000_0001);

        let entry = read_frame_idx_at(&frm_path, 0).unwrap();
        assert_eq!(entry.block_kind(), FrameBlockKind::ClassicPcap);
        assert_eq!(entry.payload_rel_offset, 16);
        assert_eq!(entry.block_offset(), 24);
        assert_eq!(entry.packet_offset(), 40);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_block_len_file_truncation_and_poll_final_errors() {
        let dir = temp_dir("corrupt_trunc");
        let cap_path = dir.join("corrupt.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        // 1. Valid SHB + IDB, followed by corrupt block with block_len = 0x8000_0000
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        let valid_len = bytes.len();
        bytes.extend_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
        bytes.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(&cap_path, &bytes).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let err = tailer.poll().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Truncate file below cursor -> poll() must return InvalidData
        let mut tailer2 = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        std::fs::write(&cap_path, &bytes[..valid_len]).unwrap();
        assert_eq!(tailer2.poll_final().unwrap().blocks_parsed, 1);
        std::fs::write(&cap_path, &bytes[..8]).unwrap();
        let trunc_err = tailer2.poll().unwrap_err();
        assert_eq!(trunc_err.kind(), io::ErrorKind::InvalidData);

        // 3. poll_final() rejects unread non-zero trailing bytes (hdr_len != footer_len)
        let cap3 = dir.join("bad_footer.pcapng");
        let mut bad_footer = bytes[..valid_len].to_vec();
        bad_footer.extend_from_slice(&BLOCK_TYPE_NRB.to_le_bytes());
        bad_footer.extend_from_slice(&12u32.to_le_bytes());
        bad_footer.extend_from_slice(&99u32.to_le_bytes()); // mismatched footer
        std::fs::write(&cap3, &bad_footer).unwrap();
        let mut tailer3 = CaptureTailer::open(&cap3, &sec_path, &frm_path).unwrap();
        let final_err = tailer3.poll_final().unwrap_err();
        assert_eq!(final_err.kind(), io::ErrorKind::InvalidData);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn huge_idb_over_64kb_before_tsresol_and_tsoffset() {
        let dir = temp_dir("huge_idb");
        let cap_path = dir.join("huge_idb.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut bytes = Vec::new();
        // SHB
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        // IDB with 65500B if_description (opt 3) BEFORE if_tsresol=9 (opt 9) & if_tsoffset=1234 (opt 14)
        let desc = vec![b'D'; 65500];
        let desc_pad = (desc.len() + 3) & !3;
        let mut idb_opts = Vec::new();
        // opt 3: if_description
        idb_opts.extend_from_slice(&3u16.to_le_bytes());
        idb_opts.extend_from_slice(&(desc.len() as u16).to_le_bytes());
        idb_opts.extend_from_slice(&desc);
        idb_opts.resize(idb_opts.len() + (desc_pad - desc.len()), 0);
        // opt 2: if_name
        idb_opts.extend_from_slice(&2u16.to_le_bytes());
        idb_opts.extend_from_slice(&4u16.to_le_bytes());
        idb_opts.extend_from_slice(b"eth9");
        // opt 9: if_tsresol = 9
        idb_opts.extend_from_slice(&9u16.to_le_bytes());
        idb_opts.extend_from_slice(&1u16.to_le_bytes());
        idb_opts.push(9u8);
        idb_opts.extend_from_slice(&[0u8; 3]);
        // opt 14: if_tsoffset = 1234
        idb_opts.extend_from_slice(&14u16.to_le_bytes());
        idb_opts.extend_from_slice(&8u16.to_le_bytes());
        idb_opts.extend_from_slice(&1234i64.to_le_bytes());
        // opt 0: endofopt
        idb_opts.extend_from_slice(&0u16.to_le_bytes());
        idb_opts.extend_from_slice(&0u16.to_le_bytes());

        let idb_len = (20 + idb_opts.len()) as u32;
        assert!(idb_len > 65536);
        bytes.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        bytes.extend_from_slice(&idb_len.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&idb_opts);
        bytes.extend_from_slice(&idb_len.to_le_bytes());

        // EPB with raw_ts = 5_000_000_123 -> secs = 5 + 1234 = 1239, nsecs = 123
        let raw_ts: u64 = 5_000_000_123;
        let epb_len = 36u32;
        bytes.extend_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
        bytes.extend_from_slice(&epb_len.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&((raw_ts >> 32) as u32).to_le_bytes());
        bytes.extend_from_slice(&(raw_ts as u32).to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        bytes.extend_from_slice(&epb_len.to_le_bytes());

        std::fs::write(&cap_path, &bytes).unwrap();
        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll_final().unwrap();
        assert_eq!(st.frames_added, 1);

        let snap = read_sections_idx(&sec_path).unwrap();
        assert_eq!(snap.interfaces[0].name.as_deref(), Some("eth9"));
        assert_eq!(snap.interfaces[0].ts_resol_raw, 9);
        assert_eq!(snap.interfaces[0].ts_offset, 1234);

        let entry = read_frame_idx_at(&frm_path, 0).unwrap();
        assert_eq!(entry.ts_secs, 1239);
        assert_eq!(entry.nsecs(), 123);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_shb_magic_waits_in_poll_completes_and_fails_in_poll_final() {
        let dir = temp_dir("partial_shb_magic");
        let cap_path = dir.join("partial_shb.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        // Write 28-byte SHB with partial LE magic [0x4D, 0x3C, 0x00, 0x00]
        let mut shb = vec![0u8; 28];
        shb[0..4].copy_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        shb[4..8].copy_from_slice(&28u32.to_le_bytes());
        shb[8..12].copy_from_slice(&[0x4D, 0x3C, 0x00, 0x00]);
        shb[12..14].copy_from_slice(&1u16.to_le_bytes());
        shb[14..16].copy_from_slice(&0u16.to_le_bytes());
        shb[16..24].copy_from_slice(&(-1i64).to_le_bytes());
        shb[24..28].copy_from_slice(&28u32.to_le_bytes());
        std::fs::write(&cap_path, &shb).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st1 = tailer.poll().unwrap();
        assert!(st1.need_more_data);
        assert_eq!(st1.blocks_parsed, 0);
        assert_eq!(tailer.cursor(), 0);

        // poll_final() while still partial must return InvalidData
        let mut tailer_final =
            CaptureTailer::open(&cap_path, dir.join("s2.idx"), dir.join("f2.idx")).unwrap();
        let err = tailer_final.poll_final().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Complete the SHB magic on disk -> live poll() parses the SHB cleanly!
        shb[8..12].copy_from_slice(&[0x4D, 0x3C, 0x2B, 0x1A]);
        std::fs::write(&cap_path, &shb).unwrap();
        let st2 = tailer.poll().unwrap();
        assert_eq!(st2.blocks_parsed, 1);
        assert_eq!(tailer.cursor(), 28);
        assert!(!tailer.poll_final().unwrap().need_more_data);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aux_blocks_cap_matches_between_ram_and_disk() {
        let dir = temp_dir("aux_cap");
        let cap_path = dir.join("many_aux.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut bytes = Vec::new();
        // SHB
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        // MAX_AUX_BLOCKS + 5 minimal 12-byte non-critical ISB blocks
        let total_isb = MAX_AUX_BLOCKS + 5;
        bytes.reserve(total_isb * 12);
        for _ in 0..total_isb {
            bytes.extend_from_slice(&BLOCK_TYPE_ISB.to_le_bytes());
            bytes.extend_from_slice(&12u32.to_le_bytes());
            bytes.extend_from_slice(&12u32.to_le_bytes());
        }
        std::fs::write(&cap_path, &bytes).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll_final().unwrap();
        assert_eq!(st.blocks_parsed, (1 + total_isb) as u64);
        assert_eq!(tailer.dropped_noncritical_aux_blocks(), 5);

        let ram_count = tailer.snapshot_sections().aux_blocks.len();
        let disk_count = read_sections_idx(&sec_path).unwrap().aux_blocks.len();
        assert_eq!(ram_count, MAX_AUX_BLOCKS);
        assert_eq!(disk_count, MAX_AUX_BLOCKS);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn eager_slab_invalidation_exposes_updated_bytes_immediately_after_poll() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = temp_dir("eager_invalidate");
        let cap_path = dir.join("eager.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        // SHB (28B) + 64B zeroed tail
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 64]);
        std::fs::write(&cap_path, &bytes).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll().unwrap();
        assert!(st.need_more_data);
        assert_eq!(st.cursor, 28);

        // Overwrite byte at offset 28 with 0x42 WITHOUT calling poll() again.
        {
            let mut f = OpenOptions::new().write(true).open(&cap_path).unwrap();
            f.seek(SeekFrom::Start(28)).unwrap();
            f.write_all(&[0x42]).unwrap();
            f.flush().unwrap();
        }

        let mut b = [0u8; 1];
        assert_eq!(tailer.slab_reader().read_at(28, &mut b).unwrap(), 1);
        assert_eq!(
            b[0], 0x42,
            "slab_reader() returned stale 0x00 instead of eager invalidation"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classic_pcap_valid_zero_byte_epoch_zero_packet_followed_by_nonzero_packet() {
        let dir = temp_dir("epoch0_zero_pkt");
        let cap_path = dir.join("epoch0.pcap");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut pcap = Vec::new();
        pcap.extend_from_slice(&PCAP_MAGIC_US_LE);
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());

        // Packet 0: valid 0-byte epoch-0 packet -> 16 all-zero bytes!
        pcap.extend_from_slice(&[0u8; 16]);

        // Packet 1: non-zero 4-byte packet
        pcap.extend_from_slice(&1700000005u32.to_le_bytes());
        pcap.extend_from_slice(&500_000u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        std::fs::write(&cap_path, &pcap).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll_final().unwrap();
        assert_eq!(st.frames_added, 2);

        let frames = read_frames_idx(&frm_path).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].ts_secs, 0);
        assert_eq!(frames[0].nsecs(), 0);
        assert_eq!(frames[0].cap_len, 0);
        assert_eq!(frames[1].ts_secs, 1700000005);
        assert_eq!(frames[1].nsecs(), 500_000_000);
        assert_eq!(frames[1].cap_len, 4);

        let mut got = [0u8; 4];
        tailer
            .slab_reader()
            .read_exact_at(frames[1].packet_offset(), &mut got)
            .unwrap();
        assert_eq!(got, [0xDE, 0xAD, 0xBE, 0xEF]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_ring_tailer_rotate_survives_unflushed_outgoing_and_open_failure() {
        use std::io::Write;

        let dir = temp_dir("ring_resilient");
        let idx_dir = dir.join("idx");
        let ring0 = dir.join("ring_00001.pcapng");
        let ring1 = dir.join("ring_00002.pcapng");
        let missing = dir.join("does_not_exist.pcapng");

        // Build valid SHB + IDB + EPB0 for ring0, but hold back the last 4-byte footer of EPB0!
        let mut r0 = Vec::new();
        r0.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        r0.extend_from_slice(&28u32.to_le_bytes());
        r0.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        r0.extend_from_slice(&1u16.to_le_bytes());
        r0.extend_from_slice(&0u16.to_le_bytes());
        r0.extend_from_slice(&(-1i64).to_le_bytes());
        r0.extend_from_slice(&28u32.to_le_bytes());

        r0.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        r0.extend_from_slice(&20u32.to_le_bytes());
        r0.extend_from_slice(&1u16.to_le_bytes());
        r0.extend_from_slice(&0u16.to_le_bytes());
        r0.extend_from_slice(&65535u32.to_le_bytes());
        r0.extend_from_slice(&20u32.to_le_bytes());

        let epb_start = r0.len();
        r0.extend_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
        r0.extend_from_slice(&36u32.to_le_bytes());
        r0.extend_from_slice(&0u32.to_le_bytes());
        r0.extend_from_slice(&0u32.to_le_bytes());
        r0.extend_from_slice(&1000u32.to_le_bytes());
        r0.extend_from_slice(&4u32.to_le_bytes());
        r0.extend_from_slice(&4u32.to_le_bytes());
        r0.extend_from_slice(&[1, 2, 3, 4]);
        // Omit trailing 36u32 footer for now!
        std::fs::write(&ring0, &r0).unwrap();

        // Build complete ring1
        let mut r1 = r0[..epb_start].to_vec();
        r1.extend_from_slice(&r0[epb_start..]);
        r1.extend_from_slice(&36u32.to_le_bytes());
        std::fs::write(&ring1, &r1).unwrap();

        let mut rt = LiveRingTailer::new(&idx_dir).unwrap();
        rt.rotate_to(&ring0).unwrap();
        assert_eq!(rt.next_seq(), 1);
        assert_eq!(rt.current_path(), Some(ring0.as_path()));

        // Opening missing file must fail WITHOUT dropping current or leaking next_seq!
        assert!(rt.rotate_to(&missing).is_err());
        assert_eq!(rt.next_seq(), 1);
        assert_eq!(rt.current_path(), Some(ring0.as_path()));

        // Rotate to ring1 while ring0 has unflushed footer -> ring0 moves to pending_finalize!
        rt.rotate_to(&ring1).unwrap();
        assert_eq!(rt.next_seq(), 2);
        assert_eq!(rt.current_path(), Some(ring1.as_path()));
        assert_eq!(rt.pending_finalize_count(), 1);

        // finish() fails before ring0 footer is flushed, without losing pending_finalize
        assert!(rt.finish().is_err());
        assert_eq!(rt.pending_finalize_count(), 1);

        // Flush missing 4-byte footer to ring0, then finish() finalizes both cleanly!
        {
            let mut f = OpenOptions::new().append(true).open(&ring0).unwrap();
            f.write_all(&36u32.to_le_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        rt.finish().unwrap();
        assert_eq!(rt.pending_finalize_count(), 0);
        assert_eq!(rt.completed_files().len(), 2);
        assert_eq!(rt.total_frames_indexed(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classic_pcap_single_40_byte_epoch_zero_packet() {
        let dir = temp_dir("single_40b_epoch0");
        let cap_path = dir.join("single_epoch0.pcap");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut pcap = Vec::with_capacity(40);
        pcap.extend_from_slice(&PCAP_MAGIC_US_LE);
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());
        pcap.extend_from_slice(&[0u8; 16]);
        assert_eq!(pcap.len(), 40);
        std::fs::write(&cap_path, &pcap).unwrap();

        // Live poll() must commit 1 frame.
        let mut tailer_live = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st_live = tailer_live.poll().unwrap();
        assert_eq!(st_live.frames_added, 1);
        assert_eq!(tailer_live.committed_count(), 1);
        assert_eq!(tailer_live.cursor(), 40);

        // Fresh poll_final() must also commit 1 frame.
        let sec2 = dir.join("sections2.idx");
        let frm2 = dir.join("frames2.idx");
        let mut tailer_final = CaptureTailer::open(&cap_path, &sec2, &frm2).unwrap();
        let st_final = tailer_final.poll_final().unwrap();
        assert_eq!(st_final.frames_added, 1);
        assert!(!st_final.need_more_data);
        assert_eq!(tailer_final.committed_count(), 1);

        let frames = read_frames_idx(&frm2).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].ts_secs, 0);
        assert_eq!(frames[0].nsecs(), 0);
        assert_eq!(frames[0].cap_len, 0);
        assert_eq!(frames[0].orig_len, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classic_pcap_five_consecutive_epoch_zero_packets_then_valid_packet() {
        let dir = temp_dir("five_epoch0_then_pkt");
        let cap_path = dir.join("five_epoch0.pcap");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut pcap = Vec::new();
        pcap.extend_from_slice(&PCAP_MAGIC_US_LE);
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());
        // 5 consecutive 0-byte epoch-0 packets = 80 zero bytes
        pcap.extend_from_slice(&[0u8; 80]);
        // Followed by 1 valid 4-byte packet
        pcap.extend_from_slice(&1700000010u32.to_le_bytes());
        pcap.extend_from_slice(&250_000u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        std::fs::write(&cap_path, &pcap).unwrap();

        let mut tailer_live = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st_live = tailer_live.poll().unwrap();
        assert_eq!(st_live.frames_added, 6);
        assert_eq!(tailer_live.committed_count(), 6);

        let sec2 = dir.join("sections2.idx");
        let frm2 = dir.join("frames2.idx");
        let mut tailer_final = CaptureTailer::open(&cap_path, &sec2, &frm2).unwrap();
        let st_final = tailer_final.poll_final().unwrap();
        assert_eq!(st_final.frames_added, 6);
        assert!(!st_final.need_more_data);

        let frames = read_frames_idx(&frm2).unwrap();
        assert_eq!(frames.len(), 6);
        for f in &frames[..5] {
            assert_eq!(f.ts_secs, 0);
            assert_eq!(f.nsecs(), 0);
            assert_eq!(f.cap_len, 0);
        }
        assert_eq!(frames[5].ts_secs, 1700000010);
        assert_eq!(frames[5].nsecs(), 250_000_000);
        assert_eq!(frames[5].cap_len, 4);

        let mut payload = [0u8; 4];
        tailer_final
            .slab_reader()
            .read_exact_at(frames[5].packet_offset(), &mut payload)
            .unwrap();
        assert_eq!(payload, [0xCA, 0xFE, 0xBA, 0xBE]);

        // Also confirm a 4096-byte page-sized zero tail IS treated as preallocated zero tail.
        let zero_tail_cap = dir.join("zero_tail.pcap");
        let mut zcap = pcap[..24].to_vec();
        zcap.extend_from_slice(&[0u8; 4096]);
        std::fs::write(&zero_tail_cap, &zcap).unwrap();
        let mut ztailer =
            CaptureTailer::open(&zero_tail_cap, dir.join("zs.idx"), dir.join("zf.idx")).unwrap();
        let zst = ztailer.poll().unwrap();
        assert!(zst.need_more_data);
        assert_eq!(zst.frames_added, 0);
        assert_eq!(ztailer.cursor(), 24);
        assert!(!ztailer.poll_final().unwrap().need_more_data);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn eof_dsb_after_65540_isb_blocks_preserved_in_ram_and_disk() {
        let dir = temp_dir("dsb_after_isb_cap");
        let cap_path = dir.join("dsb_after_isb.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let isb_count = 65_540usize;
        let mut bytes = Vec::with_capacity(28 + isb_count * 12 + 12);
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        for _ in 0..isb_count {
            bytes.extend_from_slice(&BLOCK_TYPE_ISB.to_le_bytes());
            bytes.extend_from_slice(&12u32.to_le_bytes());
            bytes.extend_from_slice(&12u32.to_le_bytes());
        }

        let dsb_offset = bytes.len() as u64;
        bytes.extend_from_slice(&BLOCK_TYPE_DSB.to_le_bytes());
        bytes.extend_from_slice(&12u32.to_le_bytes());
        bytes.extend_from_slice(&12u32.to_le_bytes());

        std::fs::write(&cap_path, &bytes).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll_final().unwrap();
        assert_eq!(st.blocks_parsed, (1 + isb_count + 1) as u64);
        assert_eq!(tailer.dropped_noncritical_aux_blocks(), 4);

        let ram = tailer.snapshot_sections();
        assert_eq!(ram.aux_blocks.len(), MAX_AUX_BLOCKS + 1);
        assert_eq!(
            ram.aux_blocks
                .iter()
                .filter(|b| b.kind == AuxBlockKind::Isb)
                .count(),
            MAX_AUX_BLOCKS
        );
        let ram_dsb = ram
            .aux_blocks
            .iter()
            .find(|b| b.block_type == BLOCK_TYPE_DSB)
            .expect("EOF DSB must be preserved in RAM");
        assert_eq!(ram_dsb.file_offset, dsb_offset);

        let disk = read_sections_idx(&sec_path).unwrap();
        assert_eq!(disk.aux_blocks.len(), MAX_AUX_BLOCKS + 1);
        assert_eq!(
            disk.aux_blocks
                .iter()
                .filter(|b| b.kind == AuxBlockKind::Isb)
                .count(),
            MAX_AUX_BLOCKS
        );
        let disk_dsb = disk
            .aux_blocks
            .iter()
            .find(|b| b.block_type == BLOCK_TYPE_DSB)
            .expect("EOF DSB must be preserved on disk via read_sections_idx");
        assert_eq!(disk_dsb.file_offset, dsb_offset);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_ring_tailer_rotate_to_same_path_no_double_counting() {
        use std::io::Write;

        let dir = temp_dir("ring_same_path");
        let idx_dir = dir.join("idx");
        let ring0 = dir.join("ring_00001.pcapng");

        let mut data = Vec::new();
        data.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        data.extend_from_slice(&28u32.to_le_bytes());
        data.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&(-1i64).to_le_bytes());
        data.extend_from_slice(&28u32.to_le_bytes());

        data.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        data.extend_from_slice(&20u32.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&65535u32.to_le_bytes());
        data.extend_from_slice(&20u32.to_le_bytes());

        let mut epb = Vec::new();
        epb.extend_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
        epb.extend_from_slice(&36u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&1000u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&[1, 2, 3, 4]);
        epb.extend_from_slice(&36u32.to_le_bytes());

        data.extend_from_slice(&epb);
        data.extend_from_slice(&epb);
        std::fs::write(&ring0, &data).unwrap();

        let mut rt = LiveRingTailer::new(&idx_dir).unwrap();
        rt.rotate_to(&ring0).unwrap();
        assert_eq!(rt.next_seq(), 1);
        assert_eq!(rt.total_frames_indexed(), 2);

        // Duplicate raw path
        rt.rotate_to(&ring0).unwrap();
        assert_eq!(rt.next_seq(), 1);
        assert_eq!(rt.completed_files().len(), 0);
        assert_eq!(rt.total_frames_indexed(), 2);

        // Duplicate canonicalized equivalent path
        let alias = dir.join(".").join("ring_00001.pcapng");
        rt.rotate_to(&alias).unwrap();
        assert_eq!(rt.next_seq(), 1);
        assert_eq!(rt.total_frames_indexed(), 2);

        // Append one more EPB and rotate_to same path -> polls newly appended frame cleanly.
        {
            let mut f = OpenOptions::new().append(true).open(&ring0).unwrap();
            f.write_all(&epb).unwrap();
            f.sync_all().unwrap();
        }
        rt.rotate_to(&ring0).unwrap();
        assert_eq!(rt.next_seq(), 1);
        assert_eq!(rt.total_frames_indexed(), 3);

        rt.finish().unwrap();
        assert_eq!(rt.completed_files().len(), 1);
        assert_eq!(rt.completed_files()[0].frames_count, 3);
        assert_eq!(rt.total_frames_indexed(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_ring_tailer_failing_rotate_cleans_up_orphan_idx_files() {
        let dir = temp_dir("ring_orphan_cleanup");
        let idx_dir = dir.join("idx");
        let ring0 = dir.join("ring_00001.pcapng");
        let corrupt = dir.join("corrupt.pcapng");

        let mut r0 = Vec::new();
        r0.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        r0.extend_from_slice(&28u32.to_le_bytes());
        r0.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        r0.extend_from_slice(&1u16.to_le_bytes());
        r0.extend_from_slice(&0u16.to_le_bytes());
        r0.extend_from_slice(&(-1i64).to_le_bytes());
        r0.extend_from_slice(&28u32.to_le_bytes());
        std::fs::write(&ring0, &r0).unwrap();

        std::fs::write(&corrupt, [0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4]).unwrap();

        let mut rt = LiveRingTailer::new(&idx_dir).unwrap();
        rt.rotate_to(&ring0).unwrap();
        assert_eq!(rt.next_seq(), 1);

        let err = rt.rotate_to(&corrupt).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(rt.next_seq(), 1);

        let mut idx_files: Vec<String> = std::fs::read_dir(&idx_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("ring_") && n.ends_with(".idx"))
            .collect();
        idx_files.sort();
        assert_eq!(
            idx_files,
            vec![
                "ring_00000_frames.idx".to_string(),
                "ring_00000_sections.idx".to_string(),
            ],
            "orphan ring_*.idx files left behind after failed rotate_to"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn noop_poll_at_eof_does_not_wipe_cached_slab_zero() {
        let dir = temp_dir("noop_poll_slab0");
        let cap_path = dir.join("slab0.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        bytes.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());

        bytes.extend_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
        bytes.extend_from_slice(&36u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&1000u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        bytes.extend_from_slice(&36u32.to_le_bytes());
        std::fs::write(&cap_path, &bytes).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st1 = tailer.poll().unwrap();
        assert_eq!(st1.frames_added, 1);
        assert_eq!(tailer.cursor(), bytes.len() as u64);

        // No-op poll when file_len == cursor must NOT wipe cached slab 0.
        let st2 = tailer.poll().unwrap();
        assert_eq!(st2.frames_added, 0);

        let before = tailer.slab_reader().stats();
        let entry = read_frame_idx_at(&frm_path, 0).unwrap();
        let mut payload = [0u8; 4];
        tailer
            .slab_reader()
            .read_exact_at(entry.packet_offset(), &mut payload)
            .unwrap();
        assert_eq!(payload, [0x11, 0x22, 0x33, 0x44]);
        let after = tailer.slab_reader().stats();
        assert!(
            after.hits > before.hits,
            "expected slab 0 cache hit after no-op poll; before={before:?}, after={after:?}"
        );
        assert_eq!(after.misses, before.misses);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idb_if_name_over_4096_trims_cleanly_without_replacement_char() {
        let dir = temp_dir("if_name_utf8_4096");
        let cap_path = dir.join("utf8_name.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        // 4095 ASCII 'a' + 2-byte 'é' (total 4097 bytes, crossing the 4096 boundary)
        let mut name = "a".repeat(4095);
        name.push('é');
        assert_eq!(name.len(), 4097);
        let name_bytes = name.as_bytes();
        let name_pad = (name_bytes.len() + 3) & !3;

        let mut idb_opts = Vec::new();
        idb_opts.extend_from_slice(&2u16.to_le_bytes());
        idb_opts.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        idb_opts.extend_from_slice(name_bytes);
        idb_opts.resize(idb_opts.len() + (name_pad - name_bytes.len()), 0);
        idb_opts.extend_from_slice(&0u16.to_le_bytes());
        idb_opts.extend_from_slice(&0u16.to_le_bytes());

        let idb_len = (20 + idb_opts.len()) as u32;
        bytes.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        bytes.extend_from_slice(&idb_len.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&idb_opts);
        bytes.extend_from_slice(&idb_len.to_le_bytes());

        // Second IDB with 4093 ASCII 'b' + 4-byte '😀' (total 4097 bytes, 3 bytes before 4096)
        let mut name2 = "b".repeat(4093);
        name2.push('😀');
        assert_eq!(name2.len(), 4097);
        let name2_bytes = name2.as_bytes();
        let name2_pad = (name2_bytes.len() + 3) & !3;
        let mut idb2_opts = Vec::new();
        idb2_opts.extend_from_slice(&2u16.to_le_bytes());
        idb2_opts.extend_from_slice(&(name2_bytes.len() as u16).to_le_bytes());
        idb2_opts.extend_from_slice(name2_bytes);
        idb2_opts.resize(idb2_opts.len() + (name2_pad - name2_bytes.len()), 0);
        idb2_opts.extend_from_slice(&0u16.to_le_bytes());
        idb2_opts.extend_from_slice(&0u16.to_le_bytes());

        let idb2_len = (20 + idb2_opts.len()) as u32;
        bytes.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        bytes.extend_from_slice(&idb2_len.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&idb2_opts);
        bytes.extend_from_slice(&idb2_len.to_le_bytes());

        std::fs::write(&cap_path, &bytes).unwrap();
        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        tailer.poll_final().unwrap();

        let snap = read_sections_idx(&sec_path).unwrap();
        assert_eq!(snap.interfaces.len(), 2);
        let n0 = snap.interfaces[0].name.as_deref().unwrap();
        assert!(!n0.contains('\u{FFFD}'));
        assert_eq!(n0.len(), 4095);
        assert!(n0.bytes().all(|b| b == b'a'));

        let n1 = snap.interfaces[1].name.as_deref().unwrap();
        assert!(!n1.contains('\u{FFFD}'));
        assert_eq!(n1.len(), 4093);
        assert!(n1.bytes().all(|b| b == b'b'));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h1_live_ring_tailer_corrupt_r0_does_not_block_r1_and_r2() {
        let dir = temp_dir("h1_ring_no_hol");
        let idx_dir = dir.join("idx");
        let r0_path = dir.join("ring_00001.pcapng");
        let r1_path = dir.join("ring_00002.pcapng");
        let r2_path = dir.join("ring_00003.pcapng");

        let mut hdr = Vec::new();
        hdr.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        hdr.extend_from_slice(&28u32.to_le_bytes());
        hdr.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        hdr.extend_from_slice(&1u16.to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes());
        hdr.extend_from_slice(&(-1i64).to_le_bytes());
        hdr.extend_from_slice(&28u32.to_le_bytes());
        hdr.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        hdr.extend_from_slice(&20u32.to_le_bytes());
        hdr.extend_from_slice(&1u16.to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes());
        hdr.extend_from_slice(&65535u32.to_le_bytes());
        hdr.extend_from_slice(&20u32.to_le_bytes());

        let mut epb = Vec::new();
        epb.extend_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
        epb.extend_from_slice(&36u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&1000u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&[1, 2, 3, 4]);
        epb.extend_from_slice(&36u32.to_le_bytes());

        // r0: valid SHB + IDB + truncated EPB (missing trailing 4-byte footer)
        let mut r0 = hdr.clone();
        r0.extend_from_slice(&epb[..epb.len() - 4]);
        std::fs::write(&r0_path, &r0).unwrap();

        // r1 and r2: valid complete files with 1 EPB each
        let mut r1 = hdr.clone();
        r1.extend_from_slice(&epb);
        std::fs::write(&r1_path, &r1).unwrap();

        let mut r2 = hdr.clone();
        r2.extend_from_slice(&epb);
        r2.extend_from_slice(&epb);
        std::fs::write(&r2_path, &r2).unwrap();

        let mut rt = LiveRingTailer::new(&idx_dir).unwrap();
        rt.rotate_to(&r0_path).unwrap();
        rt.rotate_to(&r1_path).unwrap();
        assert_eq!(rt.pending_finalize_count(), 1);
        assert_eq!(rt.completed_files().len(), 0);

        // Rotating to r2 must finalize r1 via try_finalize_pending() without stalling behind r0!
        rt.rotate_to(&r2_path).unwrap();
        assert_eq!(rt.pending_finalize_count(), 1);
        assert_eq!(
            rt.completed_files().len(),
            1,
            "r1 must not be HOL-blocked by corrupt r0"
        );
        assert_eq!(rt.completed_files()[0].capture_path, r1_path);

        // finish() must finalize r2 (current) AND report error for r0.
        let finish_err = rt.finish().unwrap_err();
        assert_eq!(finish_err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(rt.completed_files().len(), 2);
        assert_eq!(rt.completed_files()[0].capture_path, r1_path);
        assert_eq!(rt.completed_files()[1].capture_path, r2_path);
        assert_eq!(rt.total_frames_indexed(), 3);

        // Also test permanent InvalidData corruption in r0 -> quarantined in failed_files()
        let idx_dir2 = dir.join("idx2");
        let r0_bad_path = dir.join("ring_00001_bad.pcapng");
        let mut r0_bad = hdr.clone();
        r0_bad.extend_from_slice(&BLOCK_TYPE_NRB.to_le_bytes());
        r0_bad.extend_from_slice(&12u32.to_le_bytes());
        r0_bad.extend_from_slice(&99u32.to_le_bytes()); // non-zero mismatched footer
        std::fs::write(&r0_bad_path, &r0_bad).unwrap();

        let mut rt2 = LiveRingTailer::new(&idx_dir2).unwrap();
        rt2.rotate_to(&r0_bad_path).unwrap();
        rt2.rotate_to(&r1_path).unwrap();
        assert_eq!(rt2.pending_finalize_count(), 0);
        assert_eq!(rt2.failed_files().len(), 1);
        assert_eq!(rt2.failed_files()[0].capture_path, r0_bad_path);
        assert_eq!(rt2.failed_files()[0].error_kind, io::ErrorKind::InvalidData);
        rt2.rotate_to(&r2_path).unwrap();
        let err2 = rt2.finish().unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        assert_eq!(rt2.completed_files().len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h2_legacy_dpib_constant_and_wireshark_process_info_custom_block_preserved_past_cap() {
        assert_eq!(BLOCK_TYPE_LEGACY_DPIB, 0x8000_0001);
        assert_eq!(BLOCK_TYPE_DARWIN_PIB, 0x8000_0001);
        assert_eq!(PEN_WIRESHARK, 32_622);
        assert_eq!(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION, 3);

        let dir = temp_dir("h2_ws_custom_pib");
        let cap_path = dir.join("ws_pib.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let isb_count = 65_537usize;
        let mut bytes = Vec::with_capacity(28 + isb_count * 12 + 64);
        // LE SHB
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        for _ in 0..isb_count {
            bytes.extend_from_slice(&BLOCK_TYPE_ISB.to_le_bytes());
            bytes.extend_from_slice(&12u32.to_le_bytes());
            bytes.extend_from_slice(&12u32.to_le_bytes());
        }

        // Non-Wireshark custom block (PEN=99999) after MAX_AUX_BLOCKS -> must be capped/dropped!
        let bogus_cb_len = 28u32;
        bytes.extend_from_slice(&BLOCK_TYPE_CUSTOM_COPY.to_le_bytes());
        bytes.extend_from_slice(&bogus_cb_len.to_le_bytes());
        bytes.extend_from_slice(&99_999u32.to_le_bytes());
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&42u32.to_le_bytes());
        bytes.extend_from_slice(&bogus_cb_len.to_le_bytes());

        // Wireshark v5.0.1 0x0000_0BAD Process Information Custom Block (PEN=32622, entry_type=3)
        let pib_offset = bytes.len() as u64;
        let pib_len = 28u32;
        bytes.extend_from_slice(&BLOCK_TYPE_CUSTOM_COPY.to_le_bytes());
        bytes.extend_from_slice(&pib_len.to_le_bytes());
        bytes.extend_from_slice(&PEN_WIRESHARK.to_le_bytes());
        bytes.extend_from_slice(&WIRESHARK_CB_ENTRY_PROCESS_INFORMATION.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes()); // entry_length (PID only)
        bytes.extend_from_slice(&1234u32.to_le_bytes()); // PID
        bytes.extend_from_slice(&pib_len.to_le_bytes());

        // Big-Endian Section with BE PEN_WIRESHARK + LE entry_type=3 (per pcapng-wireshark-custom.c)
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_be_bytes());
        bytes.extend_from_slice(&28u32.to_be_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&(-1i64).to_be_bytes());
        bytes.extend_from_slice(&28u32.to_be_bytes());

        let be_pib_offset = bytes.len() as u64;
        bytes.extend_from_slice(&BLOCK_TYPE_CUSTOM_COPY.to_be_bytes());
        bytes.extend_from_slice(&pib_len.to_be_bytes());
        bytes.extend_from_slice(&PEN_WIRESHARK.to_be_bytes()); // PEN in section endianness
        bytes.extend_from_slice(&WIRESHARK_CB_ENTRY_PROCESS_INFORMATION.to_le_bytes()); // entry_type always LE
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&5678u32.to_le_bytes());
        bytes.extend_from_slice(&pib_len.to_be_bytes());

        std::fs::write(&cap_path, &bytes).unwrap();
        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        tailer.poll_final().unwrap();

        // 1 excess ISB + 1 non-Wireshark custom block = 2 dropped non-critical aux blocks
        assert_eq!(tailer.dropped_noncritical_aux_blocks(), 2);

        let ram = tailer.snapshot_sections();
        assert_eq!(ram.aux_blocks.len(), MAX_AUX_BLOCKS + 2);
        let ram_pibs: Vec<&AuxBlockRecord> = ram
            .aux_blocks
            .iter()
            .filter(|b| b.block_type == BLOCK_TYPE_CUSTOM_COPY)
            .collect();
        assert_eq!(ram_pibs.len(), 2);
        assert_eq!(ram_pibs[0].file_offset, pib_offset);
        assert_eq!(ram_pibs[1].file_offset, be_pib_offset);

        let disk = read_sections_idx(&sec_path).unwrap();
        assert_eq!(disk.aux_blocks.len(), MAX_AUX_BLOCKS + 2);
        let disk_pibs: Vec<&AuxBlockRecord> = disk
            .aux_blocks
            .iter()
            .filter(|b| b.block_type == BLOCK_TYPE_CUSTOM_COPY)
            .collect();
        assert_eq!(disk_pibs.len(), 2);
        assert_eq!(disk_pibs[0].file_offset, pib_offset);
        assert_eq!(disk_pibs[1].file_offset, be_pib_offset);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m1_classic_pcap_over_64mb_zero_tail_preserves_cached_packet_slab() {
        let dir = temp_dir("m1_zero_tail_cache");
        let cap_path = dir.join("big_zero_tail.pcap");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        // 24B pcap header + 1 valid 65536B packet (cursor=65576, past slab 0), then > 64 MiB zero tail
        let mut header_and_pkt = Vec::new();
        header_and_pkt.extend_from_slice(&PCAP_MAGIC_US_LE);
        header_and_pkt.extend_from_slice(&2u16.to_le_bytes());
        header_and_pkt.extend_from_slice(&4u16.to_le_bytes());
        header_and_pkt.extend_from_slice(&0u32.to_le_bytes());
        header_and_pkt.extend_from_slice(&0u32.to_le_bytes());
        header_and_pkt.extend_from_slice(&65535u32.to_le_bytes());
        header_and_pkt.extend_from_slice(&1u32.to_le_bytes());
        // Packet 0 (65536B payload starting with b"PKT0DATA")
        let pkt_len = 65_536u32;
        header_and_pkt.extend_from_slice(&1700000000u32.to_le_bytes());
        header_and_pkt.extend_from_slice(&123456u32.to_le_bytes());
        header_and_pkt.extend_from_slice(&pkt_len.to_le_bytes());
        header_and_pkt.extend_from_slice(&pkt_len.to_le_bytes());
        let mut payload = vec![0xA5u8; pkt_len as usize];
        payload[..8].copy_from_slice(b"PKT0DATA");
        header_and_pkt.extend_from_slice(&payload);

        let zero_tail_bytes: u64 = 65 * 1024 * 1024;
        let total_len = header_and_pkt.len() as u64 + zero_tail_bytes;
        {
            let mut f = File::create(&cap_path).unwrap();
            f.write_all(&header_and_pkt).unwrap();
            f.set_len(total_len).unwrap();
            f.sync_all().unwrap();
        }

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st1 = tailer.poll().unwrap();
        assert_eq!(st1.frames_added, 1);
        assert!(st1.need_more_data);
        assert_eq!(tailer.cursor(), header_and_pkt.len() as u64);

        let entry = read_frame_idx_at(&frm_path, 0).unwrap();
        let mut got = [0u8; 8];
        tailer
            .slab_reader()
            .read_exact_at(entry.packet_offset(), &mut got)
            .unwrap();
        assert_eq!(&got, b"PKT0DATA");

        let before = tailer.slab_reader().stats();
        assert_eq!(before.evictions, 0);
        assert!(before.cached_slabs >= 1);

        // Repeated poll() across >64 MiB zero tail must NOT evict slab 0.
        for _ in 0..5 {
            let st = tailer.poll().unwrap();
            assert_eq!(st.frames_added, 0);
            assert!(st.need_more_data);
        }

        let after = tailer.slab_reader().stats();
        assert_eq!(
            after.evictions, 0,
            "zero tail scan thrashed slab cache: before={before:?}, after={after:?}"
        );
        assert!(
            after.cached_slabs >= 1,
            "slab 0 should remain cached: before={before:?}, after={after:?}"
        );

        // Reading packet 0 prefix in slab 0 again must be a slab cache hit (zero new misses).
        tailer
            .slab_reader()
            .read_exact_at(entry.packet_offset(), &mut got)
            .unwrap();
        assert_eq!(&got, b"PKT0DATA");
        let after_read = tailer.slab_reader().stats();
        assert!(after_read.hits > after.hits);
        assert_eq!(after_read.misses, after.misses);

        let final_st = tailer.poll_final().unwrap();
        assert!(!final_st.need_more_data);
        assert_eq!(tailer.slab_reader().stats().evictions, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l6_poll_final_rejects_4096_byte_all_zero_file() {
        let dir = temp_dir("l6_all_zero_4096");
        let cap_path = dir.join("zeros_4096.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        std::fs::write(&cap_path, vec![0u8; 4096]).unwrap();

        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll().unwrap();
        assert!(st.need_more_data);
        assert_eq!(tailer.cursor(), 0);

        let err = tailer.poll_final().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m1_duplicate_pending_rotate_and_finish_seq_dedup() {
        let dir = temp_dir("m1_pending_dup_and_seq_dedup");
        let idx_dir = dir.join("idx");
        let r0_path = dir.join("ring_00001.pcapng");
        let r1_path = dir.join("ring_00002.pcapng");

        let mut hdr = Vec::new();
        hdr.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        hdr.extend_from_slice(&28u32.to_le_bytes());
        hdr.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        hdr.extend_from_slice(&1u16.to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes());
        hdr.extend_from_slice(&(-1i64).to_le_bytes());
        hdr.extend_from_slice(&28u32.to_le_bytes());
        hdr.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        hdr.extend_from_slice(&20u32.to_le_bytes());
        hdr.extend_from_slice(&1u16.to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes());
        hdr.extend_from_slice(&65535u32.to_le_bytes());
        hdr.extend_from_slice(&20u32.to_le_bytes());

        let mut epb = Vec::new();
        epb.extend_from_slice(&BLOCK_TYPE_EPB.to_le_bytes());
        epb.extend_from_slice(&36u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&1000u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&[1, 2, 3, 4]);
        epb.extend_from_slice(&36u32.to_le_bytes());

        // Part A: r0 in pending_finalize -> duplicate rotate_to(r0) does NOT open duplicate handle/seq.
        let mut r0_transient = hdr.clone();
        r0_transient.extend_from_slice(&epb[..epb.len() - 4]);
        std::fs::write(&r0_path, &r0_transient).unwrap();

        let mut r1 = hdr.clone();
        r1.extend_from_slice(&epb);
        std::fs::write(&r1_path, &r1).unwrap();

        let mut rt = LiveRingTailer::new(&idx_dir).unwrap();
        rt.rotate_to(&r0_path).unwrap();
        rt.rotate_to(&r1_path).unwrap();
        assert_eq!(rt.pending_finalize_count(), 1);
        assert_eq!(rt.next_seq(), 2);
        assert_eq!(rt.total_frames_indexed(), 1);

        // Duplicate rotate_to(r0) (raw and canonicalized) while r0 is in pending_finalize.
        rt.rotate_to(&r0_path).unwrap();
        let r0_alias = dir.join(".").join("ring_00001.pcapng");
        rt.rotate_to(&r0_alias).unwrap();
        assert_eq!(rt.pending_finalize_count(), 1);
        assert_eq!(rt.next_seq(), 2);
        assert_eq!(rt.current_path(), Some(r1_path.as_path()));
        assert_eq!(rt.total_frames_indexed(), 1);
        assert!(!idx_dir.join("ring_00002_frames.idx").exists());
        let _ = rt.finish();

        // Part B: earlier failed entry with same capture_path must NOT suppress a later seq error in finish().
        let idx_dir2 = dir.join("idx2");
        let shared_path = dir.join("ring_reused.pcapng");
        let mut r_perm_bad = hdr.clone();
        r_perm_bad.extend_from_slice(&BLOCK_TYPE_NRB.to_le_bytes());
        r_perm_bad.extend_from_slice(&12u32.to_le_bytes());
        r_perm_bad.extend_from_slice(&99u32.to_le_bytes()); // permanent InvalidData
        std::fs::write(&shared_path, &r_perm_bad).unwrap();

        let mut rt2 = LiveRingTailer::new(&idx_dir2).unwrap();
        rt2.rotate_to(&shared_path).unwrap(); // seq=0
        rt2.rotate_to(&r1_path).unwrap(); // seq=0 fails permanently into failed_files/failed_seqs
        assert_eq!(rt2.failed_files().len(), 1);

        // Reuse the same path with a transient UnexpectedEof tail -> seq=2 becomes current.
        std::fs::write(&shared_path, &r0_transient).unwrap();
        rt2.rotate_to(&shared_path).unwrap(); // seq=2

        let err = rt2.finish().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let msg = err.to_string();
        assert!(
            msg.contains("hdr_len=12 != footer_len=99"),
            "missing seq=0 failure detail in: {msg}"
        );
        assert!(
            msg.contains("unread non-zero trailing bytes"),
            "seq=2 error was suppressed by capture_path dedup in: {msg}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l1_poll_final_rejects_block_len_zero_with_nonzero_trailing_garbage() {
        let dir = temp_dir("l1_block_len_zero_garbage");
        let cap_path = dir.join("garbage.pcapng");
        let sec_path = dir.join("sections.idx");
        let frm_path = dir.join("frames.idx");

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&BLOCK_TYPE_SHB.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44]);

        std::fs::write(&cap_path, &bytes).unwrap();
        let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
        let st = tailer.poll().unwrap();
        assert!(st.need_more_data);

        let err = tailer.poll_final().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
