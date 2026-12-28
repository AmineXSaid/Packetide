//! Wire protocol between the app and `packetide-worker --serve`.
//!
//! Mirrors `worker/packetide-worker/src/packetide_ipc.h`; bump [`IPC_VERSION`] on both
//! sides for any change. Framing: `u32 len` (bytes that follow), `u8 type`, body.
//! Integers are little-endian; strings are `u32 len` + UTF-8.

use std::io::{self, Read, Write};

mod export;
mod sessions;
mod stats;

pub use export::*;
pub use sessions::*;
pub use stats::*;

pub const IPC_VERSION: u32 = 17;
/// Largest message either side accepts (a Fields reply is ~15 MB).
pub const MAX_MESSAGE: u32 = 1 << 30;

/// Breadcrumb shared-memory file: 64 bytes, `u32 magic, u32 phase, u32 frame, u32 pid`.
pub const BREADCRUMB_SIZE: usize = 64;
pub const BREADCRUMB_MAGIC: u32 = 0x5049_4243;

mod tag {
    pub const ADVANCE: u8 = 0x01;
    pub const TREE: u8 = 0x02;
    pub const BYTES: u8 = 0x03;
    pub const CHECK_FILTER: u8 = 0x04;
    pub const FIELDS: u8 = 0x05;
    pub const APPLY_FILTER: u8 = 0x06;
    pub const CANCEL: u8 = 0x07;
    pub const QUIT: u8 = 0x08;
    pub const ROWS: u8 = 0x09;
    pub const VALUE: u8 = 0x0A;
    pub const ABOUT: u8 = 0x0B;
    pub const FIELD_AT: u8 = 0x0C;
    pub const PROTOS: u8 = 0x0D;
    pub const FIND: u8 = 0x0E;
    pub const FIND_FIELD: u8 = 0x0F;
    pub const FOLLOW: u8 = 0x10;
    pub const MARK: u8 = 0x11;
    pub const CELLS: u8 = 0x12;
    pub const STATS: u8 = 0x15;
    pub const EXPORT: u8 = 0x16;
    pub const DECODE_AS: u8 = 0x13;
    pub const OPTIONS: u8 = 0x14;

    pub const HELLO: u8 = 0x81;
    pub const SLICE: u8 = 0x82;
    pub const PASS1_DONE: u8 = 0x83;
    pub const TREE_REPLY: u8 = 0x84;
    pub const BYTES_REPLY: u8 = 0x85;
    pub const FILTER_CHECK: u8 = 0x86;
    pub const FIELDS_REPLY: u8 = 0x87;
    pub const FILTER_MATCHES: u8 = 0x88;
    pub const FILTER_DONE: u8 = 0x89;
    pub const ERROR: u8 = 0x8A;
    pub const ROWS_REPLY: u8 = 0x8B;
    pub const VALUE_REPLY: u8 = 0x8C;
    pub const ABOUT_REPLY: u8 = 0x8D;
    pub const NOTICE: u8 = 0x8E;
    pub const FIELD_AT_REPLY: u8 = 0x8F;
    pub const PROTOS_FOUND: u8 = 0x90;
    pub const MARKS: u8 = 0x91;
    pub const STREAM: u8 = 0x92;
    pub const STREAM_DATA: u8 = 0x93;
    pub const CELLS_REPLY: u8 = 0x94;
    pub const STATS_TABLE: u8 = 0x97;
    pub const STATS_SERIES: u8 = 0x98;
    pub const PROPERTIES: u8 = 0x99;
    pub const SESSIONS: u8 = 0x9A;
    pub const DECODE_AS_REPLY: u8 = 0x95;
    pub const PREFS: u8 = 0x96;
}

/// Frame numbers are 1-based, as in Wireshark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Pass 1 may read up to this many frames (`u32::MAX`: to the end of the file).
    Advance(u32),
    /// Children of `parent` (0 = the root protocols) in `frame`'s tree.
    Tree {
        req: u32,
        frame: u32,
        file_off: u64,
        parent: u32,
        /// The field `parent` named when it was handed out (empty for roots); the worker
        /// refuses the request if dissecting the frame again numbered it differently.
        parent_abbrev: String,
    },
    Bytes {
        req: u32,
        frame: u32,
        file_off: u64,
    },
    CheckFilter {
        req: u32,
        expr: String,
    },
    Fields {
        req: u32,
    },
    ApplyFilter {
        req: u32,
        from: u32,
        /// The packet `${field}` references read (0 = none).
        selected: u32,
        expr: String,
    },
    Cancel {
        req: u32,
    },
    /// `count` rows from `first` as they are with the whole file known; Pass 1 must be done.
    Rows {
        req: u32,
        first: u32,
        count: u32,
    },
    /// The whole value of one field of `frame`'s tree (a tree label is cut at 240
    /// characters). `node` and `abbrev` as `parent` in [`Request::Tree`].
    Value {
        req: u32,
        frame: u32,
        file_off: u64,
        node: u32,
        abbrev: String,
    },
    /// What `frame` belongs to: see [`About`].
    About {
        req: u32,
        frame: u32,
        file_off: u64,
    },
    /// The field that byte `offset` of data source `source` belongs to.
    FieldAt {
        req: u32,
        frame: u32,
        file_off: u64,
        source: u32,
        offset: u32,
    },
    /// What an earlier session's [`Message::Protos`] said, in the same order.
    Protos(ProtoSlice),
    /// Which packets from `from` to `to` have `what`. Answered like [`Request::ApplyFilter`],
    /// but what is displayed stays. A new one, or a [`Request::Follow`], stops it.
    Find {
        req: u32,
        from: u32,
        to: u32,
        /// The packet `${field}` references read (0 = none).
        selected: u32,
        place: FindIn,
        how: FindHow,
        what: String,
    },
    /// The first field of `frame`'s details that has `what`; answered as [`Request::FieldAt`].
    FindField {
        req: u32,
        frame: u32,
        file_off: u64,
        how: FindHow,
        what: String,
    },
    /// The bytes of a stream: [`Message::Stream`], [`Message::StreamData`]..., another `Stream`,
    /// then [`Message::FilterDone`].
    Follow {
        req: u32,
        /// Follow the stream this packet is in, unless `stream` says which.
        frame: u32,
        stream: Option<(u32, Option<u32>)>,
        protocol: String,
    },
    /// Marks packets or takes marks away, by runs of frames (first, last).
    Mark {
        what: MarkKind,
        on: bool,
        runs: Vec<(u32, u32)>,
    },
    /// What custom columns show for `frames`: each of `columns` is a field, several with `||`
    /// between them, or an expression. With `filters`, a filter for each of these texts.
    Cells {
        req: u32,
        filters: bool,
        frames: Vec<u32>,
        columns: Vec<String>,
    },
    /// What Decode As can change about a packet.
    DecodeAs {
        req: u32,
        frame: u32,
        file_off: u64,
    },
    /// Counts something over the capture, or over what is `displayed`: tables, points or
    /// properties, then [`Message::FilterDone`]. They run one after the other.
    Stats {
        req: u32,
        displayed: bool,
        what: Stats,
    },
    /// Writes a file; [`Message::FilterDone`] says how many of what it is about are in it. Runs
    /// in turn with `Stats`.
    Export {
        req: u32,
        what: Export,
    },
    /// The first message to a worker started with `--options`, and only to such a one.
    Options(Vec<Opt>),
    Quit,
}

/// Something the user sets for the dissection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Opt {
    /// As tshark's `-o`: `tls.keylog_file:/a/file`, `uat:esp_sa:"IPv4","*",...`.
    Pref(String),
    /// As tshark's `-d`: `tcp.port==8888,http`.
    DecodeAs(String),
}

/// A table of protocols that Decode As can change, with its values in one packet.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DecodeTable {
    /// `tcp.port`
    pub table: String,
    /// `TCP port`
    pub title: String,
    pub values: Vec<DecodeValue>,
    pub choices: Vec<Choice>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DecodeValue {
    /// Empty for a table without values.
    pub value: String,
    pub label: String,
    /// The protocol (its filter name) it is decoded as now; empty for none.
    pub now: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Choice {
    pub value: String,
    pub label: String,
}

/// Wireshark's preferences, with the values the user's profile and options give them.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Prefs {
    /// Options that can't be, by their place among those given, and why.
    pub refused: Vec<(u32, String)>,
    pub modules: Vec<PrefModule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PrefModule {
    pub name: String,
    pub title: String,
    /// The title of the module it is under; empty for none.
    pub under: String,
    pub prefs: Vec<Pref>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PrefKind {
    Number,
    Bool,
    Choice,
    #[default]
    Text,
    /// Ports or other numbers: `80,8000-8080`.
    Range,
    File,
    Folder,
    /// Its value isn't told.
    Password,
    Table,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Pref {
    /// As in [`Opt::Pref`]: `tls.keylog_file`, `uat:esp_sa`.
    pub name: String,
    pub title: String,
    pub about: String,
    pub kind: PrefKind,
    pub value: String,
    pub default: String,
    pub choices: Vec<Choice>,
    /// Of a table.
    pub columns: Vec<PrefColumn>,
    pub rows: Vec<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PrefColumn {
    pub title: String,
    pub about: String,
    pub kind: PrefKind,
    /// Its values are bytes in hex, written without quotes.
    pub hex: bool,
    pub choices: Vec<Choice>,
}

impl PrefKind {
    /// `pref_type_e` in Wireshark's epan/prefs-int.h.
    fn from_wire(v: u8) -> Self {
        match v {
            0 | 16 | 17 => Self::Number,
            1 => Self::Bool,
            2 | 14 => Self::Choice,
            4 | 11 => Self::Range,
            6 => Self::Table,
            7 | 12 => Self::File,
            10 => Self::Folder,
            13 => Self::Password,
            _ => Self::Text,
        }
    }
    fn to_wire(self) -> u8 {
        match self {
            Self::Number => 0,
            Self::Bool => 1,
            Self::Choice => 2,
            Self::Text => 3,
            Self::Range => 4,
            Self::Table => 6,
            Self::File => 12,
            Self::Folder => 10,
            Self::Password => 13,
        }
    }
    /// `uat_text_mode_t` in Wireshark's epan/uat.h, and whether it is hex.
    fn from_mode(v: u8) -> (Self, bool) {
        match v {
            2 => (Self::Text, true),
            3 => (Self::Choice, false),
            6 => (Self::File, false),
            7 => (Self::Folder, false),
            10 => (Self::Bool, false),
            _ => (Self::Text, false),
        }
    }
    fn to_mode(self, hex: bool) -> u8 {
        match self {
            _ if hex => 2,
            Self::Choice => 3,
            Self::File => 6,
            Self::Folder => 7,
            Self::Bool => 10,
            _ => 1,
        }
    }
}

/// Where a search looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FindIn {
    /// `what` is a display filter.
    #[default]
    Filter,
    /// The packet list's text columns.
    List,
    /// The text of the fields in the details.
    Details,
}

/// How a search looks for text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FindHow {
    pub case: bool,
    pub regex: bool,
    /// Only among the packets the applied filter displays.
    pub displayed: bool,
}

impl FindHow {
    fn to_wire(self) -> u8 {
        self.case as u8 | (self.regex as u8) << 1 | (self.displayed as u8) << 2
    }
    fn from_wire(v: u8) -> Self {
        FindHow {
            case: v & 1 != 0,
            regex: v & 2 != 0,
            displayed: v & 4 != 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkKind {
    /// A mark of the user's.
    Mark,
    /// Times count from this packet. Set one at a time.
    TimeReference,
}

/// The protocols a filter could find in a run of packets.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ProtoSlice {
    /// 1, 65, 129, ...: whole words come before it.
    pub first: u32,
    pub frames: u32,
    /// Dense protocol id (index into [`Message::Hello::protos`]) and the packets that have it:
    /// bit `i` is packet `first + i`. `frames / 64` words, rounded up.
    pub sets: Vec<(u16, Vec<u64>)>,
}

impl ProtoSlice {
    fn encode(&self, tag: u8) -> W {
        let mut w = W::new(tag);
        w.u32(self.first)
            .u32(self.frames)
            .u32(self.sets.len() as u32);
        for (dense, words) in &self.sets {
            w.u16(*dense);
            for v in words {
                w.u64(*v);
            }
        }
        w
    }

    fn decode(c: &mut R) -> io::Result<Self> {
        let (first, frames) = (c.u32()?, c.u32()?);
        let words = frames.div_ceil(64) as usize;
        let n = c.count(2 + 8 * words)?;
        let mut sets = Vec::with_capacity(n);
        for _ in 0..n {
            let dense = c.u16()?;
            sets.push((
                dense,
                (0..words).map(|_| c.u64()).collect::<Result<_, _>>()?,
            ));
        }
        Ok(ProtoSlice {
            first,
            frames,
            sets,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Color {
    pub fg: [u16; 3],
    pub bg: [u16; 3],
}

/// A packet-list row once the whole file is known.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FinalRow {
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub info: String,
    pub color: Option<Color>,
    pub severity: u8,
    /// Its conversation; 0 for none.
    pub conversation: u32,
}

/// What a packet belongs to, for the packet list's marks and its context menu.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct About {
    /// Its conversation (0 for none), and that one's first and last frame.
    pub conversation: u32,
    pub first: u32,
    pub last: u32,
    /// Frames its fields refer to, in the tree's order.
    pub related: Vec<(u32, Relation)>,
    /// Filters for its source, destination, protocol and info columns; empty for none.
    pub columns: [String; 4],
    /// Filters for the conversations it is in: (name, filter).
    pub conversations: Vec<(String, String)>,
    /// Only while a live capture runs: the conversation's packets so far, or the last 20,000.
    pub members: Vec<u32>,
    /// The streams it is part of that [`Request::Follow`] takes, the lowest protocol first.
    pub streams: Vec<StreamOf>,
}

/// A stream a packet is part of.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct StreamOf {
    /// The protocol's filter name (`tcp`) and its short name (`TCP`).
    pub protocol: String,
    pub name: String,
    pub filter: String,
}

/// What is being followed: see [`Request::Follow`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Stream {
    pub filter: String,
    pub number: u32,
    /// How many streams of its kind the capture has (0: unknown).
    pub streams: u32,
    /// Its sub-stream (HTTP/2, QUIC), and the ones before and after it.
    pub sub_stream: Option<u32>,
    pub before: Option<u32>,
    pub after: Option<u32>,
    /// Its ends, "address:port"; empty until it has data.
    pub client: String,
    pub server: String,
}

/// Bytes one packet added to a stream.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct StreamPart {
    pub from_server: bool,
    pub frame: u32,
    pub data: Vec<u8>,
}

/// How a frame is related to the one that refers to it (`ft_framenum_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    Other,
    Request,
    Response,
    Ack,
    DupAck,
    RetransPrev,
    RetransNext,
}

impl Relation {
    fn from_wire(k: u8) -> Self {
        match k {
            1 => Relation::Request,
            2 => Relation::Response,
            3 => Relation::Ack,
            4 => Relation::DupAck,
            5 => Relation::RetransPrev,
            6 => Relation::RetransNext,
            _ => Relation::Other,
        }
    }
}

/// One packet-list row from Pass 1.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Row {
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub info: String,
    pub quarantined: bool,
}

/// `frames` packets in a row with the same coloring rule and severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MarkRun {
    pub frames: u32,
    pub color: Option<Color>,
    /// Highest expert severity, `PI_SEVERITY >> 20` (0 none, 1 comment, 2 chat, 4 note, 6 warn, 8 error).
    pub severity: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Node {
    pub id: u32,
    pub has_children: bool,
    pub generated: bool,
    pub hidden: bool,
    pub severity: u8,
    pub label: String,
    pub abbrev: String,
    /// Index into the frame's data sources (see [`Message::Bytes`]); -1 if none.
    pub data_source: i16,
    pub start: u32,
    pub len: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSource {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Protocol,
    Field,
}

/// How the app fingerprints a settings path for the cache key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ConfigKind {
    /// The files directly in a folder (a profile, the global data folder).
    Dir = 0,
    /// Every file below a folder (plugins).
    Tree = 1,
    /// One file (a TLS key log).
    File = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConfigInput {
    pub kind: ConfigKind,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub kind: FieldKind,
    pub abbrev: String,
    pub name: String,
    pub type_name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Hello {
        ipc_version: u32,
        abi: String,
        protos: Vec<String>,
        /// Settings the worker read (profile, global data, plugins, key logs). Their
        /// contents are part of the cache key.
        config: Vec<ConfigInput>,
    },
    Slice {
        first: u32,
        rows: Vec<Row>,
    },
    Pass1Done {
        frames: u32,
    },
    /// After Pass 1, while the worker has nothing else to do: in order, from packet 1 or
    /// where [`Request::Protos`] ended.
    Protos(ProtoSlice),
    /// How the packets from `first` on look in the list (those of the `Protos` that follows).
    Marks {
        first: u32,
        runs: Vec<MarkRun>,
    },
    Tree {
        req: u32,
        frame: u32,
        parent: u32,
        nodes: Vec<Node>,
    },
    Bytes {
        req: u32,
        frame: u32,
        sources: Vec<DataSource>,
    },
    FilterCheck {
        req: u32,
        ok: bool,
        message: String,
        loc: Option<(u32, u32)>,
        warning: String,
    },
    Fields {
        req: u32,
        fields: Vec<Field>,
    },
    FilterMatches {
        req: u32,
        /// Frames up to this one were checked.
        scanned_to: u32,
        /// A live capture: that is every packet so far; the run follows new ones.
        caught_up: bool,
        frames: Vec<u32>,
    },
    FilterDone {
        req: u32,
        scanned_to: u32,
        matched: u32,
        cancelled: bool,
        /// Filtered before the whole file was read (a live capture): a frame's matches
        /// may change once later frames are known.
        one_pass: bool,
        error: String,
    },
    Rows {
        req: u32,
        first: u32,
        /// None: the frame couldn't be dissected again; keep Pass 1's row.
        rows: Vec<Option<FinalRow>>,
    },
    /// A row for each frame asked for, with a text for each column.
    Cells {
        req: u32,
        rows: Vec<Vec<String>>,
    },
    DecodeAs {
        req: u32,
        tables: Vec<DecodeTable>,
    },
    Prefs(Prefs),
    /// A table, or more rows of the one with the same id.
    StatsTable {
        req: u32,
        table: Table,
    },
    StatsSeries {
        req: u32,
        points: Points,
    },
    Properties {
        req: u32,
        about: Box<Properties>,
    },
    /// Messages of [`Stats::Sessions`]; more may follow.
    Sessions {
        req: u32,
        parts: Vec<Part>,
    },
    Value {
        req: u32,
        value: String,
        /// The filter that selects it; empty for none.
        filter: String,
    },
    About {
        req: u32,
        frame: u32,
        about: About,
    },
    /// Node ids from the root of the tree to the field; empty for none.
    FieldAt {
        req: u32,
        path: Vec<u32>,
    },
    Stream {
        req: u32,
        stream: Stream,
    },
    StreamData {
        req: u32,
        parts: Vec<StreamPart>,
    },
    /// A warning of libwireshark's for the user: a bad line in the profile, a damaged part of
    /// the file. The session goes on.
    Notice(String),
    /// `req` 0 means the error is about Pass 1 / the session itself.
    Error {
        req: u32,
        message: String,
    },
}

/// On the wire: no number.
const NONE: u32 = u32::MAX;

// ---------- encoding ----------

struct W(Vec<u8>);

impl W {
    fn new(tag: u8) -> Self {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&[0, 0, 0, 0, tag]);
        W(v)
    }
    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
        self
    }
    fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }
    fn choices(&mut self, all: &[Choice]) -> &mut Self {
        self.u32(all.len() as u32);
        for c in all {
            self.str(&c.value).str(&c.label);
        }
        self
    }
    fn color(&mut self, c: Option<Color>) -> &mut Self {
        self.u8(c.is_some() as u8);
        let c = c.unwrap_or_default();
        for v in c.fg.iter().chain(c.bg.iter()) {
            self.u16(*v);
        }
        self
    }
    fn finish(mut self) -> Vec<u8> {
        let len = (self.0.len() - 4) as u32;
        self.0[..4].copy_from_slice(&len.to_le_bytes());
        self.0
    }
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let w = match self {
            Request::Advance(n) => {
                let mut w = W::new(tag::ADVANCE);
                w.u32(*n);
                w
            }
            Request::Tree {
                req,
                frame,
                file_off,
                parent,
                parent_abbrev,
            } => {
                let mut w = W::new(tag::TREE);
                w.u32(*req)
                    .u32(*frame)
                    .u64(*file_off)
                    .u32(*parent)
                    .str(parent_abbrev);
                w
            }
            Request::Bytes {
                req,
                frame,
                file_off,
            } => {
                let mut w = W::new(tag::BYTES);
                w.u32(*req).u32(*frame).u64(*file_off);
                w
            }
            Request::CheckFilter { req, expr } => {
                let mut w = W::new(tag::CHECK_FILTER);
                w.u32(*req).str(expr);
                w
            }
            Request::Fields { req } => {
                let mut w = W::new(tag::FIELDS);
                w.u32(*req);
                w
            }
            Request::ApplyFilter {
                req,
                from,
                selected,
                expr,
            } => {
                let mut w = W::new(tag::APPLY_FILTER);
                w.u32(*req).u32(*from).u32(*selected).str(expr);
                w
            }
            Request::Cancel { req } => {
                let mut w = W::new(tag::CANCEL);
                w.u32(*req);
                w
            }
            Request::Rows { req, first, count } => {
                let mut w = W::new(tag::ROWS);
                w.u32(*req).u32(*first).u32(*count);
                w
            }
            Request::Value {
                req,
                frame,
                file_off,
                node,
                abbrev,
            } => {
                let mut w = W::new(tag::VALUE);
                w.u32(*req)
                    .u32(*frame)
                    .u64(*file_off)
                    .u32(*node)
                    .str(abbrev);
                w
            }
            Request::About {
                req,
                frame,
                file_off,
            } => {
                let mut w = W::new(tag::ABOUT);
                w.u32(*req).u32(*frame).u64(*file_off);
                w
            }
            Request::FieldAt {
                req,
                frame,
                file_off,
                source,
                offset,
            } => {
                let mut w = W::new(tag::FIELD_AT);
                w.u32(*req)
                    .u32(*frame)
                    .u64(*file_off)
                    .u32(*source)
                    .u32(*offset);
                w
            }
            Request::Protos(p) => p.encode(tag::PROTOS),
            Request::Find {
                req,
                from,
                to,
                selected,
                place,
                how,
                what,
            } => {
                let mut w = W::new(tag::FIND);
                w.u32(*req).u32(*from).u32(*to).u32(*selected);
                w.u8(*place as u8).u8(how.to_wire()).str(what);
                w
            }
            Request::FindField {
                req,
                frame,
                file_off,
                how,
                what,
            } => {
                let mut w = W::new(tag::FIND_FIELD);
                w.u32(*req).u32(*frame).u64(*file_off);
                w.u8(how.to_wire()).str(what);
                w
            }
            Request::Follow {
                req,
                frame,
                stream,
                protocol,
            } => {
                let mut w = W::new(tag::FOLLOW);
                let (stream, sub) = stream.unwrap_or((NONE, None));
                w.u32(*req).u32(*frame).u32(stream);
                w.u32(sub.unwrap_or(NONE)).str(protocol);
                w
            }
            Request::Cells {
                req,
                filters,
                frames,
                columns,
            } => {
                let mut w = W::new(tag::CELLS);
                w.u32(*req).u8(*filters as u8).u32(frames.len() as u32);
                for f in frames {
                    w.u32(*f);
                }
                w.u32(columns.len() as u32);
                for c in columns {
                    w.str(c);
                }
                w
            }
            Request::DecodeAs {
                req,
                frame,
                file_off,
            } => {
                let mut w = W::new(tag::DECODE_AS);
                w.u32(*req).u32(*frame).u64(*file_off);
                w
            }
            Request::Options(all) => {
                let mut w = W::new(tag::OPTIONS);
                w.u32(all.len() as u32);
                for o in all {
                    let (kind, text) = match o {
                        Opt::Pref(t) => (0, t),
                        Opt::DecodeAs(t) => (1, t),
                    };
                    w.u8(kind).str(text);
                }
                w
            }
            Request::Mark { what, on, runs } => {
                let mut w = W::new(tag::MARK);
                w.u8((*what == MarkKind::TimeReference) as u8).u8(*on as u8);
                w.u32(runs.len() as u32);
                for (first, last) in runs {
                    w.u32(*first).u32(*last);
                }
                w
            }
            Request::Stats {
                req,
                displayed,
                what,
            } => {
                let mut w = W::new(tag::STATS);
                w.u32(*req).u8(what.number()).u8(*displayed as u8);
                match what {
                    Stats::Series(s) => {
                        w.u8(s.unit as u8).u32(s.interval_us);
                        w.str(&s.filter).str(&s.field)
                    }
                    Stats::Tree(name) => w.u8(0).u32(0).str("").str(name),
                    _ => w.u8(0).u32(0).str("").str(""),
                };
                w
            }
            Request::Export { req, what } => what.encode(*req),
            Request::Quit => W::new(tag::QUIT),
        };
        w.finish()
    }

    pub fn write_to(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&self.encode())?;
        w.flush()
    }

    /// Reads one request (used by test doubles of the worker). `Ok(None)` at clean EOF.
    pub fn read_from(r: &mut impl Read) -> io::Result<Option<Self>> {
        let Some((tag, body)) = read_frame(r)? else {
            return Ok(None);
        };
        let mut c = R::new(&body);
        let req = match tag {
            tag::ADVANCE => Request::Advance(c.u32()?),
            tag::TREE => Request::Tree {
                req: c.u32()?,
                frame: c.u32()?,
                file_off: c.u64()?,
                parent: c.u32()?,
                parent_abbrev: c.str()?,
            },
            tag::BYTES => Request::Bytes {
                req: c.u32()?,
                frame: c.u32()?,
                file_off: c.u64()?,
            },
            tag::CHECK_FILTER => Request::CheckFilter {
                req: c.u32()?,
                expr: c.str()?,
            },
            tag::FIELDS => Request::Fields { req: c.u32()? },
            tag::PROTOS => Request::Protos(ProtoSlice::decode(&mut c)?),
            tag::FIND => Request::Find {
                req: c.u32()?,
                from: c.u32()?,
                to: c.u32()?,
                selected: c.u32()?,
                place: match c.u8()? {
                    0 => FindIn::Filter,
                    1 => FindIn::List,
                    2 => FindIn::Details,
                    k => return Err(bad(format!("unknown place to search {k}"))),
                },
                how: FindHow::from_wire(c.u8()?),
                what: c.str()?,
            },
            tag::FIND_FIELD => Request::FindField {
                req: c.u32()?,
                frame: c.u32()?,
                file_off: c.u64()?,
                how: FindHow::from_wire(c.u8()?),
                what: c.str()?,
            },
            tag::FOLLOW => Request::Follow {
                req: c.u32()?,
                frame: c.u32()?,
                stream: {
                    let (stream, sub) = (c.opt()?, c.opt()?);
                    stream.map(|s| (s, sub))
                },
                protocol: c.str()?,
            },
            tag::MARK => {
                let what = match c.u8()? {
                    0 => MarkKind::Mark,
                    _ => MarkKind::TimeReference,
                };
                let on = c.u8()? != 0;
                let n = c.count(8)?;
                let runs = (0..n)
                    .map(|_| Ok((c.u32()?, c.u32()?)))
                    .collect::<io::Result<_>>()?;
                Request::Mark { what, on, runs }
            }
            tag::APPLY_FILTER => Request::ApplyFilter {
                req: c.u32()?,
                from: c.u32()?,
                selected: c.u32()?,
                expr: c.str()?,
            },
            tag::CANCEL => Request::Cancel { req: c.u32()? },
            tag::CELLS => Request::Cells {
                req: c.u32()?,
                filters: c.u8()? != 0,
                frames: c.list(4, |c| c.u32())?,
                columns: c.list(4, |c| c.str())?,
            },
            tag::STATS => {
                let (req, what, displayed) = (c.u32()?, c.u8()?, c.u8()? != 0);
                let (unit, interval_us) = (c.u8()?, c.u32()?);
                let (filter, name) = (c.str()?, c.str()?);
                let what = match what {
                    0 => Stats::Properties,
                    1 => Stats::Hierarchy,
                    2 => Stats::Talkers,
                    3 => Stats::Series(Series {
                        unit: Unit::ALL
                            .into_iter()
                            .find(|u| *u as u8 == unit)
                            .ok_or_else(|| bad(format!("unknown unit {unit}")))?,
                        interval_us,
                        filter,
                        field: name,
                    }),
                    4 => Stats::Expert,
                    5 => Stats::Tree(name),
                    6 => Stats::Kinds,
                    7 => Stats::Objects,
                    8 => Stats::Formats,
                    9 => Stats::Sessions,
                    k => return Err(bad(format!("unknown statistics {k}"))),
                };
                Request::Stats {
                    req,
                    displayed,
                    what,
                }
            }
            tag::EXPORT => Request::Export {
                req: c.u32()?,
                what: Export::decode(&mut c)?,
            },
            tag::DECODE_AS => Request::DecodeAs {
                req: c.u32()?,
                frame: c.u32()?,
                file_off: c.u64()?,
            },
            tag::OPTIONS => Request::Options(c.list(5, |c| {
                Ok(match c.u8()? {
                    0 => Opt::Pref(c.str()?),
                    _ => Opt::DecodeAs(c.str()?),
                })
            })?),
            tag::ROWS => Request::Rows {
                req: c.u32()?,
                first: c.u32()?,
                count: c.u32()?,
            },
            tag::VALUE => Request::Value {
                req: c.u32()?,
                frame: c.u32()?,
                file_off: c.u64()?,
                node: c.u32()?,
                abbrev: c.str()?,
            },
            tag::ABOUT => Request::About {
                req: c.u32()?,
                frame: c.u32()?,
                file_off: c.u64()?,
            },
            tag::FIELD_AT => Request::FieldAt {
                req: c.u32()?,
                frame: c.u32()?,
                file_off: c.u64()?,
                source: c.u32()?,
                offset: c.u32()?,
            },
            tag::QUIT => Request::Quit,
            t => return Err(bad(format!("unknown request type {t:#x}"))),
        };
        Ok(Some(req))
    }
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let w = match self {
            Message::Hello {
                ipc_version,
                abi,
                protos,
                config,
            } => {
                let mut w = W::new(tag::HELLO);
                w.u32(*ipc_version).str(abi).u32(protos.len() as u32);
                for p in protos {
                    w.str(p);
                }
                w.u32(config.len() as u32);
                for c in config {
                    w.u8(c.kind as u8).str(&c.path);
                }
                w
            }
            Message::Slice { first, rows } => {
                let mut w = W::new(tag::SLICE);
                w.u32(*first).u32(rows.len() as u32);
                for r in rows {
                    w.str(&r.src).str(&r.dst).str(&r.protocol).str(&r.info);
                    w.u8(r.quarantined as u8);
                }
                w
            }
            Message::Protos(p) => p.encode(tag::PROTOS_FOUND),
            Message::Marks { first, runs } => {
                let mut w = W::new(tag::MARKS);
                w.u32(*first).u32(runs.len() as u32);
                for r in runs {
                    w.u32(r.frames);
                    w.color(r.color);
                    w.u8(r.severity);
                }
                w
            }
            Message::Pass1Done { frames } => {
                let mut w = W::new(tag::PASS1_DONE);
                w.u32(*frames);
                w
            }
            Message::Tree {
                req,
                frame,
                parent,
                nodes,
            } => {
                let mut w = W::new(tag::TREE_REPLY);
                w.u32(*req).u32(*frame).u32(*parent).u32(nodes.len() as u32);
                for n in nodes {
                    let flags =
                        n.generated as u8 | (n.hidden as u8) << 1 | (n.severity.min(15)) << 4;
                    w.u32(n.id)
                        .u8(n.has_children as u8)
                        .u8(flags)
                        .str(&n.label)
                        .str(&n.abbrev);
                    w.u16(n.data_source as u16).u32(n.start).u32(n.len);
                }
                w
            }
            Message::Bytes {
                req,
                frame,
                sources,
            } => {
                let mut w = W::new(tag::BYTES_REPLY);
                w.u32(*req).u32(*frame).u16(sources.len() as u16);
                for s in sources {
                    w.str(&s.name).bytes(&s.data);
                }
                w
            }
            Message::FilterCheck {
                req,
                ok,
                message,
                loc,
                warning,
            } => {
                let mut w = W::new(tag::FILTER_CHECK);
                let (start, len) = loc.unwrap_or((u32::MAX, 0));
                w.u32(*req)
                    .u8(*ok as u8)
                    .str(message)
                    .u32(start)
                    .u32(len)
                    .str(warning);
                w
            }
            Message::Fields { req, fields } => {
                let mut w = W::new(tag::FIELDS_REPLY);
                w.u32(*req).u32(fields.len() as u32);
                for f in fields {
                    w.u8((f.kind == FieldKind::Field) as u8)
                        .str(&f.abbrev)
                        .str(&f.name)
                        .str(&f.type_name);
                }
                w
            }
            Message::FilterMatches {
                req,
                scanned_to,
                caught_up,
                frames,
            } => {
                let mut w = W::new(tag::FILTER_MATCHES);
                w.u32(*req)
                    .u32(*scanned_to)
                    .u8(*caught_up as u8)
                    .u32(frames.len() as u32);
                for f in frames {
                    w.u32(*f);
                }
                w
            }
            Message::FilterDone {
                req,
                scanned_to,
                matched,
                cancelled,
                one_pass,
                error,
            } => {
                let mut w = W::new(tag::FILTER_DONE);
                w.u32(*req)
                    .u32(*scanned_to)
                    .u32(*matched)
                    .u8(*cancelled as u8 | (*one_pass as u8) << 1)
                    .str(error);
                w
            }
            Message::StatsTable { req, table } => {
                let mut w = W::new(tag::STATS_TABLE);
                table.encode(w.u32(*req));
                w
            }
            Message::StatsSeries { req, points } => {
                let mut w = W::new(tag::STATS_SERIES);
                points.encode(w.u32(*req));
                w
            }
            Message::Properties { req, about } => {
                let mut w = W::new(tag::PROPERTIES);
                about.encode(w.u32(*req));
                w
            }
            Message::Sessions { req, parts } => {
                let mut w = W::new(tag::SESSIONS);
                w.u32(*req).u32(parts.len() as u32);
                parts.iter().for_each(|p| p.encode(&mut w));
                w
            }
            Message::Cells { req, rows } => {
                let mut w = W::new(tag::CELLS_REPLY);
                w.u32(*req).u32(rows.len() as u32);
                w.u32(rows.first().map_or(0, Vec::len) as u32);
                for text in rows.iter().flatten() {
                    w.str(text);
                }
                w
            }
            Message::DecodeAs { req, tables } => {
                let mut w = W::new(tag::DECODE_AS_REPLY);
                w.u32(*req).u32(tables.len() as u32);
                for t in tables {
                    w.str(&t.table).str(&t.title);
                    w.u8(0).u32(t.values.len() as u32);
                    for v in &t.values {
                        w.str(&v.value).str(&v.label).str(&v.now);
                    }
                    w.choices(&t.choices);
                }
                w
            }
            Message::Prefs(p) => {
                let mut w = W::new(tag::PREFS);
                w.u32(p.refused.len() as u32);
                for (at, why) in &p.refused {
                    w.u32(*at).str(why);
                }
                w.u32(p.modules.len() as u32);
                for m in &p.modules {
                    w.str(&m.name).str(&m.title).str(&m.under);
                    w.u32(m.prefs.len() as u32);
                    for p in &m.prefs {
                        w.str(&p.name).str(&p.title).str(&p.about);
                        w.u8(p.kind.to_wire()).str(&p.value).str(&p.default);
                        w.choices(&p.choices);
                        if p.kind == PrefKind::Table {
                            w.u32(p.columns.len() as u32);
                            for c in &p.columns {
                                w.str(&c.title).str(&c.about).u8(c.kind.to_mode(c.hex));
                                w.choices(&c.choices);
                            }
                            w.u32(p.rows.len() as u32);
                            for text in p.rows.iter().flatten() {
                                w.str(text);
                            }
                        }
                    }
                }
                w
            }
            Message::Rows { req, first, rows } => {
                let mut w = W::new(tag::ROWS_REPLY);
                w.u32(*req).u32(*first).u32(rows.len() as u32);
                for r in rows {
                    w.u8(r.is_some() as u8);
                    if let Some(r) = r {
                        w.str(&r.src).str(&r.dst).str(&r.protocol).str(&r.info);
                        w.color(r.color).u8(r.severity).u32(r.conversation);
                    }
                }
                w
            }
            Message::Value { req, value, filter } => {
                let mut w = W::new(tag::VALUE_REPLY);
                w.u32(*req).str(value).str(filter);
                w
            }
            Message::About { req, frame, about } => {
                let mut w = W::new(tag::ABOUT_REPLY);
                w.u32(*req).u32(*frame);
                w.u32(about.conversation).u32(about.first).u32(about.last);
                w.u32(about.related.len() as u32);
                for (f, k) in &about.related {
                    w.u32(*f).u8(*k as u8);
                }
                for f in &about.columns {
                    w.str(f);
                }
                w.u32(about.conversations.len() as u32);
                for (name, filter) in &about.conversations {
                    w.str(name).str(filter);
                }
                w.u32(about.members.len() as u32);
                for f in &about.members {
                    w.u32(*f);
                }
                w.u32(about.streams.len() as u32);
                for s in &about.streams {
                    w.str(&s.protocol).str(&s.name).str(&s.filter);
                }
                w
            }
            Message::FieldAt { req, path } => {
                let mut w = W::new(tag::FIELD_AT_REPLY);
                w.u32(*req).u32(path.len() as u32);
                for id in path {
                    w.u32(*id);
                }
                w
            }
            Message::Stream { req, stream: s } => {
                let mut w = W::new(tag::STREAM);
                w.u32(*req).str(&s.filter).u32(s.number).u32(s.streams);
                for v in [s.sub_stream, s.before, s.after] {
                    w.u32(v.unwrap_or(NONE));
                }
                w.str(&s.client).str(&s.server);
                w
            }
            Message::StreamData { req, parts } => {
                let mut w = W::new(tag::STREAM_DATA);
                w.u32(*req).u32(parts.len() as u32);
                for p in parts {
                    w.u8(p.from_server as u8).u32(p.frame).bytes(&p.data);
                }
                w
            }
            Message::Notice(text) => {
                let mut w = W::new(tag::NOTICE);
                w.str(text);
                w
            }
            Message::Error { req, message } => {
                let mut w = W::new(tag::ERROR);
                w.u32(*req).str(message);
                w
            }
        };
        w.finish()
    }

    /// Reads one message. `Ok(None)` at clean EOF (the worker exited).
    pub fn read_from(r: &mut impl Read) -> io::Result<Option<Self>> {
        let Some((tag, body)) = read_frame(r)? else {
            return Ok(None);
        };
        Self::decode(tag, &body).map(Some)
    }

    fn decode(tag: u8, body: &[u8]) -> io::Result<Self> {
        let mut c = R::new(body);
        Ok(match tag {
            tag::HELLO => {
                let ipc_version = c.u32()?;
                if ipc_version != IPC_VERSION {
                    // Only the version is sure to be where we look for it.
                    return Ok(Message::Hello {
                        ipc_version,
                        abi: String::new(),
                        protos: Vec::new(),
                        config: Vec::new(),
                    });
                }
                let abi = c.str()?;
                let n = c.count(4)?;
                let mut protos = Vec::with_capacity(n);
                for _ in 0..n {
                    protos.push(c.str()?);
                }
                let n = c.count(5)?;
                let mut config = Vec::with_capacity(n);
                for _ in 0..n {
                    let kind = match c.u8()? {
                        0 => ConfigKind::Dir,
                        1 => ConfigKind::Tree,
                        2 => ConfigKind::File,
                        k => return Err(bad(format!("unknown config kind {k}"))),
                    };
                    config.push(ConfigInput {
                        kind,
                        path: c.str()?,
                    });
                }
                Message::Hello {
                    ipc_version,
                    abi,
                    protos,
                    config,
                }
            }
            tag::SLICE => {
                let first = c.u32()?;
                let n = c.count(17)?;
                let mut rows = Vec::with_capacity(n);
                for _ in 0..n {
                    let (src, dst, protocol, info) = (c.str()?, c.str()?, c.str()?, c.str()?);
                    let quarantined = c.u8()? & 1 != 0;
                    rows.push(Row {
                        src,
                        dst,
                        protocol,
                        info,
                        quarantined,
                    });
                }
                Message::Slice { first, rows }
            }
            tag::PROTOS_FOUND => Message::Protos(ProtoSlice::decode(&mut c)?),
            tag::MARKS => {
                let first = c.u32()?;
                let n = c.count(18)?;
                let mut runs = Vec::with_capacity(n);
                for _ in 0..n {
                    runs.push(MarkRun {
                        frames: c.u32()?,
                        color: c.color()?,
                        severity: c.u8()?,
                    });
                }
                Message::Marks { first, runs }
            }
            tag::PASS1_DONE => Message::Pass1Done { frames: c.u32()? },
            tag::TREE_REPLY => {
                let (req, frame, parent) = (c.u32()?, c.u32()?, c.u32()?);
                let n = c.count(24)?;
                let mut nodes = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = c.u32()?;
                    let has_children = c.u8()? != 0;
                    let flags = c.u8()?;
                    let label = c.str()?;
                    let abbrev = c.str()?;
                    let data_source = c.u16()? as i16;
                    let (start, len) = (c.u32()?, c.u32()?);
                    nodes.push(Node {
                        id,
                        has_children,
                        generated: flags & 1 != 0,
                        hidden: flags & 2 != 0,
                        severity: flags >> 4,
                        label,
                        abbrev,
                        data_source,
                        start,
                        len,
                    });
                }
                Message::Tree {
                    req,
                    frame,
                    parent,
                    nodes,
                }
            }
            tag::BYTES_REPLY => {
                let (req, frame) = (c.u32()?, c.u32()?);
                let n = c.u16()? as usize;
                let mut sources = Vec::with_capacity(n);
                for _ in 0..n {
                    let name = c.str()?;
                    let data = c.bytes()?.to_vec();
                    sources.push(DataSource { name, data });
                }
                Message::Bytes {
                    req,
                    frame,
                    sources,
                }
            }
            tag::FILTER_CHECK => {
                let req = c.u32()?;
                let ok = c.u8()? != 0;
                let message = c.str()?;
                let (start, len) = (c.u32()?, c.u32()?);
                let warning = c.str()?;
                let loc = (start != u32::MAX).then_some((start, len));
                Message::FilterCheck {
                    req,
                    ok,
                    message,
                    loc,
                    warning,
                }
            }
            tag::FIELDS_REPLY => {
                let req = c.u32()?;
                let n = c.count(13)?;
                let mut fields = Vec::with_capacity(n);
                for _ in 0..n {
                    let kind = if c.u8()? == 0 {
                        FieldKind::Protocol
                    } else {
                        FieldKind::Field
                    };
                    fields.push(Field {
                        kind,
                        abbrev: c.str()?,
                        name: c.str()?,
                        type_name: c.str()?,
                    });
                }
                Message::Fields { req, fields }
            }
            tag::FILTER_MATCHES => {
                let (req, scanned_to, caught_up) = (c.u32()?, c.u32()?, c.u8()? != 0);
                let n = c.count(4)?;
                let mut frames = Vec::with_capacity(n);
                for _ in 0..n {
                    frames.push(c.u32()?);
                }
                Message::FilterMatches {
                    req,
                    scanned_to,
                    caught_up,
                    frames,
                }
            }
            tag::FILTER_DONE => {
                let (req, scanned_to, matched, flags) = (c.u32()?, c.u32()?, c.u32()?, c.u8()?);
                Message::FilterDone {
                    req,
                    scanned_to,
                    matched,
                    cancelled: flags & 1 != 0,
                    one_pass: flags & 2 != 0,
                    error: c.str()?,
                }
            }
            tag::ROWS_REPLY => {
                let (req, first) = (c.u32()?, c.u32()?);
                let n = c.count(1)?;
                let mut rows = Vec::with_capacity(n);
                for _ in 0..n {
                    rows.push(if c.u8()? == 0 {
                        None
                    } else {
                        Some(FinalRow {
                            src: c.str()?,
                            dst: c.str()?,
                            protocol: c.str()?,
                            info: c.str()?,
                            color: c.color()?,
                            severity: c.u8()?,
                            conversation: c.u32()?,
                        })
                    });
                }
                Message::Rows { req, first, rows }
            }
            tag::CELLS_REPLY => {
                let req = c.u32()?;
                let (rows, columns) = (c.u32()?, c.u32()?);
                Message::Cells {
                    req,
                    rows: c.table(rows, columns)?,
                }
            }
            tag::STATS_TABLE => Message::StatsTable {
                req: c.u32()?,
                table: Table::decode(&mut c)?,
            },
            tag::STATS_SERIES => Message::StatsSeries {
                req: c.u32()?,
                points: Points::decode(&mut c)?,
            },
            tag::PROPERTIES => Message::Properties {
                req: c.u32()?,
                about: Box::new(Properties::decode(&mut c)?),
            },
            tag::SESSIONS => Message::Sessions {
                req: c.u32()?,
                parts: c.list(6, Part::decode)?,
            },
            tag::DECODE_AS_REPLY => Message::DecodeAs {
                req: c.u32()?,
                tables: c.list(17, |c| {
                    let (table, title) = (c.str()?, c.str()?);
                    c.u8()?;
                    Ok(DecodeTable {
                        table,
                        title,
                        values: c.list(12, |c| {
                            Ok(DecodeValue {
                                value: c.str()?,
                                label: c.str()?,
                                now: c.str()?,
                            })
                        })?,
                        choices: c.choices()?,
                    })
                })?,
            },
            tag::PREFS => Message::Prefs(Prefs {
                refused: c.list(8, |c| Ok((c.u32()?, c.str()?)))?,
                modules: c.list(16, |c| {
                    Ok(PrefModule {
                        name: c.str()?,
                        title: c.str()?,
                        under: c.str()?,
                        prefs: c.list(25, R::pref)?,
                    })
                })?,
            }),
            tag::VALUE_REPLY => Message::Value {
                req: c.u32()?,
                value: c.str()?,
                filter: c.str()?,
            },
            tag::ABOUT_REPLY => {
                let (req, frame) = (c.u32()?, c.u32()?);
                let (conversation, first, last) = (c.u32()?, c.u32()?, c.u32()?);
                let n = c.count(5)?;
                let mut related = Vec::with_capacity(n);
                for _ in 0..n {
                    related.push((c.u32()?, Relation::from_wire(c.u8()?)));
                }
                let columns = [c.str()?, c.str()?, c.str()?, c.str()?];
                let n = c.count(8)?;
                let mut conversations = Vec::with_capacity(n);
                for _ in 0..n {
                    conversations.push((c.str()?, c.str()?));
                }
                let n = c.count(4)?;
                let members = (0..n).map(|_| c.u32()).collect::<io::Result<_>>()?;
                let n = c.count(12)?;
                let mut streams = Vec::with_capacity(n);
                for _ in 0..n {
                    streams.push(StreamOf {
                        protocol: c.str()?,
                        name: c.str()?,
                        filter: c.str()?,
                    });
                }
                let about = About {
                    conversation,
                    first,
                    last,
                    related,
                    columns,
                    conversations,
                    members,
                    streams,
                };
                Message::About { req, frame, about }
            }
            tag::FIELD_AT_REPLY => {
                let req = c.u32()?;
                let n = c.count(4)?;
                let path = (0..n).map(|_| c.u32()).collect::<io::Result<_>>()?;
                Message::FieldAt { req, path }
            }
            tag::STREAM => Message::Stream {
                req: c.u32()?,
                stream: Stream {
                    filter: c.str()?,
                    number: c.u32()?,
                    streams: c.u32()?,
                    sub_stream: c.opt()?,
                    before: c.opt()?,
                    after: c.opt()?,
                    client: c.str()?,
                    server: c.str()?,
                },
            },
            tag::STREAM_DATA => {
                let req = c.u32()?;
                let n = c.count(9)?;
                let mut parts = Vec::with_capacity(n);
                for _ in 0..n {
                    parts.push(StreamPart {
                        from_server: c.u8()? != 0,
                        frame: c.u32()?,
                        data: c.bytes()?.to_vec(),
                    });
                }
                Message::StreamData { req, parts }
            }
            tag::NOTICE => Message::Notice(c.str()?),
            tag::ERROR => Message::Error {
                req: c.u32()?,
                message: c.str()?,
            },
            t => return Err(bad(format!("unknown message type {t:#x}"))),
        })
    }
}

// ---------- decoding ----------

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn read_frame(r: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 4];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(hdr);
    if len == 0 || len > MAX_MESSAGE {
        return Err(bad(format!("bad message length {len}")));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    let tag = body[0];
    body.remove(0);
    Ok(Some((tag, body)))
}

struct R<'a> {
    b: &'a [u8],
}

impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Self {
        R { b }
    }
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(bad("truncated message".into()));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn opt(&mut self) -> io::Result<Option<u32>> {
        Ok(Some(self.u32()?).filter(|v| *v != NONE))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn str(&mut self) -> io::Result<String> {
        // Dissector text is normally UTF-8; never fail a whole slice over one bad byte.
        Ok(String::from_utf8_lossy(self.bytes()?).into_owned())
    }
    fn color(&mut self) -> io::Result<Option<Color>> {
        let has_color = self.u8()? != 0;
        let mut v = [0u16; 6];
        for x in &mut v {
            *x = self.u16()?;
        }
        Ok(has_color.then_some(Color {
            fg: [v[0], v[1], v[2]],
            bg: [v[3], v[4], v[5]],
        }))
    }
    /// A count, then that many of what `item` reads, each at least `min` bytes long.
    fn list<T>(
        &mut self,
        min: usize,
        mut item: impl FnMut(&mut Self) -> io::Result<T>,
    ) -> io::Result<Vec<T>> {
        (0..self.count(min)?).map(|_| item(self)).collect()
    }
    /// `rows` rows of `columns` strings.
    fn table(&mut self, rows: u32, columns: u32) -> io::Result<Vec<Vec<String>>> {
        // Rows without columns take no bytes, so they'd need no message to be many.
        let least = (rows as u64).saturating_mul((columns as u64).max(1) * 4);
        if columns > 0 && least > self.b.len() as u64 || columns == 0 && rows > 1 << 20 {
            return Err(bad("item count exceeds message".into()));
        }
        (0..rows)
            .map(|_| (0..columns).map(|_| self.str()).collect())
            .collect()
    }
    fn choices(&mut self) -> io::Result<Vec<Choice>> {
        self.list(8, |c| {
            Ok(Choice {
                value: c.str()?,
                label: c.str()?,
            })
        })
    }
    fn pref(&mut self) -> io::Result<Pref> {
        let mut p = Pref {
            name: self.str()?,
            title: self.str()?,
            about: self.str()?,
            kind: PrefKind::from_wire(self.u8()?),
            value: self.str()?,
            default: self.str()?,
            choices: self.choices()?,
            ..Pref::default()
        };
        // A choice is told by its label.
        for v in [&mut p.value, &mut p.default] {
            if let Some(c) = p.choices.iter().find(|c| c.label == *v) {
                *v = c.value.clone();
            }
        }
        if p.kind == PrefKind::Table {
            p.columns = self.list(13, |c| {
                let (title, about) = (c.str()?, c.str()?);
                let (kind, hex) = PrefKind::from_mode(c.u8()?);
                Ok(PrefColumn {
                    title,
                    about,
                    kind,
                    hex,
                    choices: c.choices()?,
                })
            })?;
            let rows = self.u32()?;
            p.rows = self.table(rows, p.columns.len() as u32)?;
        }
        Ok(p)
    }
    /// A count of items each at least `min` bytes long, checked against what remains.
    fn count(&mut self, min: usize) -> io::Result<usize> {
        let n = self.u32()? as usize;
        if n.saturating_mul(min) > self.b.len() {
            return Err(bad("item count exceeds message".into()));
        }
        Ok(n)
    }
}
