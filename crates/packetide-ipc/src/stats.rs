//! Statistics: what [`Request::Stats`](crate::Request::Stats) asks for, and its answers.

use std::io;

use crate::{R, W, bad};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Stats {
    /// About the file: answered with [`Properties`].
    Properties,
    Hierarchy,
    /// Conversations and endpoints, a table each for every protocol that has some.
    Talkers,
    /// One line of an I/O graph: answered with [`Points`].
    Series(Series),
    Expert,
    /// What a protocol counts itself, by a name (the row's filter) that `Kinds` gives.
    Tree(String),
    Kinds,
    /// Files that were transferred, one a row; [`Export`](super::Export) writes them.
    Objects,
    /// The capture file formats the packets can be written in, the best one first. The row's
    /// filter is the name [`Export`](super::Export) takes.
    Formats,
    /// Messages of DoIP, UDS and SOME/IP: answered with [`Part`](super::Part)s.
    Sessions,
}

impl Stats {
    pub(crate) fn number(&self) -> u8 {
        match self {
            Stats::Properties => 0,
            Stats::Hierarchy => 1,
            Stats::Talkers => 2,
            Stats::Series(_) => 3,
            Stats::Expert => 4,
            Stats::Tree(_) => 5,
            Stats::Kinds => 6,
            Stats::Objects => 7,
            Stats::Formats => 8,
            Stats::Sessions => 9,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Series {
    pub unit: Unit,
    pub interval_us: u32,
    /// The packets counted; empty for all.
    pub filter: String,
    /// What the units from `Sum` on are about.
    pub field: String,
}

/// What an I/O graph shows for each interval; numbered as Wireshark's `io_graph_item_unit_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Unit {
    #[default]
    Packets,
    Bytes,
    Bits,
    Sum,
    CountFrames,
    CountFields,
    Max,
    Min,
    Average,
    Throughput,
    Load,
}

impl Unit {
    pub const ALL: [Unit; 11] = [
        Unit::Packets,
        Unit::Bytes,
        Unit::Bits,
        Unit::Sum,
        Unit::CountFrames,
        Unit::CountFields,
        Unit::Max,
        Unit::Min,
        Unit::Average,
        Unit::Throughput,
        Unit::Load,
    ];

    pub fn needs_field(self) -> bool {
        self as u8 >= Unit::Sum as u8
    }
}

/// What the cells of a column are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CellKind {
    #[default]
    Text,
    /// A number, as text.
    Numeral,
    Count,
    Bytes,
    /// A number that isn't a count, such as a stream's.
    Number,
    Seconds,
    Percent,
    /// Bits per second.
    BitRate,
}

impl CellKind {
    const ALL: [CellKind; 8] = [
        CellKind::Text,
        CellKind::Numeral,
        CellKind::Count,
        CellKind::Bytes,
        CellKind::Number,
        CellKind::Seconds,
        CellKind::Percent,
        CellKind::BitRate,
    ];
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Text(String),
    Whole(u64),
    Real(f64),
    None,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Table {
    /// `hierarchy`, `conversations.tcp`, `endpoints.ip`, `expert`, ...
    pub id: String,
    pub title: String,
    /// How many rows there are; the worker leaves some out if they are too many.
    pub all: u32,
    pub columns: Vec<(String, CellKind)>,
    pub rows: Vec<StatsRow>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct StatsRow {
    pub depth: u16,
    /// Selects the packets it is about; empty for none.
    pub filter: String,
    /// The first of them (from 1), if it is known.
    pub frame: Option<u32>,
    pub cells: Vec<Cell>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Points {
    pub interval_us: u32,
    /// Intervals from the start of the capture to the last one with a packet.
    pub intervals: u32,
    /// The number of each with packets, its value and its first packet (from 1).
    pub points: Vec<(u32, f64, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Properties {
    pub format: String,
    pub link: String,
    /// Empty for none.
    pub compression: String,
    pub size: u64,
    pub snapshot: u32,
    pub all: Tally,
    pub displayed: Tally,
    pub marked: Tally,
    pub sections: Vec<Section>,
    pub interfaces: Vec<Interface>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Tally {
    pub packets: u32,
    pub bytes: u64,
    /// The earliest and the latest, in ns since 1970.
    pub times: Option<(i64, i64)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Section {
    pub hardware: String,
    pub system: String,
    pub program: String,
    pub comments: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Interface {
    pub name: String,
    pub description: String,
    pub filter: String,
    pub link: String,
    pub snapshot: u32,
    /// Packets it lost, if the file says.
    pub lost: Option<u64>,
}

impl Table {
    pub(crate) fn encode(&self, w: &mut W) {
        w.str(&self.id).str(&self.title).u32(self.all);
        w.u32(self.columns.len() as u32);
        for (title, kind) in &self.columns {
            w.str(title).u8(*kind as u8);
        }
        w.u32(self.rows.len() as u32);
        for r in &self.rows {
            w.0.extend_from_slice(&r.depth.to_le_bytes());
            w.str(&r.filter).u32(r.frame.unwrap_or(0));
            for (cell, (_, kind)) in r.cells.iter().zip(&self.columns) {
                match cell {
                    Cell::Text(s) => w.str(s),
                    Cell::Whole(n) => w.u64(*n),
                    Cell::Real(v) => w.u64(v.to_bits()),
                    Cell::None if (*kind as u8) < CellKind::Seconds as u8 => w.u64(u64::MAX),
                    Cell::None => w.u64(f64::NAN.to_bits()),
                };
            }
        }
    }

    pub(crate) fn decode(c: &mut R) -> io::Result<Self> {
        let (id, title, all) = (c.str()?, c.str()?, c.u32()?);
        let columns = c.list(5, |c| {
            let (title, kind) = (c.str()?, c.u8()?);
            let kind = CellKind::ALL.get(kind as usize);
            let kind = *kind.ok_or_else(|| bad("unknown kind of column".into()))?;
            Ok((title, kind))
        })?;
        let rows = c.list(10 + 4 * columns.len(), |c| {
            Ok(StatsRow {
                depth: c.u16()?,
                filter: c.str()?,
                frame: Some(c.u32()?).filter(|f| *f != 0),
                cells: columns
                    .iter()
                    .map(|(_, kind)| {
                        Ok(match kind {
                            CellKind::Text | CellKind::Numeral => Cell::Text(c.str()?),
                            CellKind::Count | CellKind::Bytes | CellKind::Number => {
                                match c.u64()? {
                                    u64::MAX => Cell::None,
                                    n => Cell::Whole(n),
                                }
                            }
                            _ => match f64::from_bits(c.u64()?) {
                                v if v.is_finite() => Cell::Real(v),
                                _ => Cell::None,
                            },
                        })
                    })
                    .collect::<io::Result<_>>()?,
            })
        })?;
        Ok(Self {
            id,
            title,
            all,
            columns,
            rows,
        })
    }
}

impl Points {
    pub(crate) fn encode(&self, w: &mut W) {
        w.u32(self.interval_us).u32(self.intervals);
        w.u32(self.points.len() as u32);
        for (n, v, first) in &self.points {
            w.u32(*n).u64(v.to_bits()).u32(*first);
        }
    }

    pub(crate) fn decode(c: &mut R) -> io::Result<Self> {
        Ok(Self {
            interval_us: c.u32()?,
            intervals: c.u32()?,
            points: c.list(16, |c| Ok((c.u32()?, f64::from_bits(c.u64()?), c.u32()?)))?,
        })
    }
}

impl Properties {
    pub(crate) fn encode(&self, w: &mut W) {
        w.str(&self.format).str(&self.link).str(&self.compression);
        w.u64(self.size).u32(self.snapshot);
        for t in [&self.all, &self.displayed, &self.marked] {
            let (first, last) = t.times.unwrap_or_default();
            w.u32(t.packets).u64(t.bytes).u8(t.times.is_some() as u8);
            w.u64(first as u64).u64(last as u64);
        }
        w.u32(self.sections.len() as u32);
        for s in &self.sections {
            w.str(&s.hardware).str(&s.system).str(&s.program);
            w.u32(s.comments.len() as u32);
            for c in &s.comments {
                w.str(c);
            }
        }
        w.u32(self.interfaces.len() as u32);
        for i in &self.interfaces {
            w.str(&i.name).str(&i.description).str(&i.filter);
            w.str(&i.link).u32(i.snapshot);
            w.u64(i.lost.unwrap_or(u64::MAX));
        }
    }

    pub(crate) fn decode(c: &mut R) -> io::Result<Self> {
        let tally = |c: &mut R| {
            let (packets, bytes, timed) = (c.u32()?, c.u64()?, c.u8()? != 0);
            let times = (c.u64()? as i64, c.u64()? as i64);
            io::Result::Ok(Tally {
                packets,
                bytes,
                times: timed.then_some(times),
            })
        };
        Ok(Self {
            format: c.str()?,
            link: c.str()?,
            compression: c.str()?,
            size: c.u64()?,
            snapshot: c.u32()?,
            all: tally(c)?,
            displayed: tally(c)?,
            marked: tally(c)?,
            sections: c.list(16, |c| {
                Ok(Section {
                    hardware: c.str()?,
                    system: c.str()?,
                    program: c.str()?,
                    comments: c.list(4, |c| c.str())?,
                })
            })?,
            interfaces: c.list(28, |c| {
                Ok(Interface {
                    name: c.str()?,
                    description: c.str()?,
                    filter: c.str()?,
                    link: c.str()?,
                    snapshot: c.u32()?,
                    lost: Some(c.u64()?).filter(|n| *n != u64::MAX),
                })
            })?,
        })
    }
}
