//! What can be written to a file: packets, text about them, and files found in them.

use super::{R, W, bad, tag};
use std::io;

/// A file to write. It is there once it is complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub path: String,
    pub what: ExportKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportKind {
    /// A capture file.
    Packets {
        which: Which,
        /// By the name that [`Stats::Formats`](super::Stats::Formats) gives: `pcapng`.
        format: String,
        compress: bool,
        /// Also the packets that those are put together from.
        needed: bool,
        /// The TLS keys that are in use, so that others can read the packets too.
        keys: bool,
    },
    Text {
        which: Which,
        format: TextFormat,
        /// What [`TextFormat::Plain`] has of each packet; the bytes also for JSON.
        summary: bool,
        details: bool,
        bytes: bool,
        time: Clock,
        /// A title and what `gui.column.format` calls the column: `%t`, `%Cus:tcp.len:0:R`.
        columns: Vec<(String, String)>,
    },
    /// Some of what [`Stats::Objects`](super::Stats::Objects) listed last, by their rows
    /// (none: all of them). It keeps what it listed of all packets and of those displayed.
    Objects {
        displayed: bool,
        rows: Vec<u32>,
        /// The path is a folder; each gets the name it was transferred with.
        folder: bool,
    },
    /// The TLS keys that decrypted something.
    Keys,
}

/// Packets: those that all of this is true of.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Which {
    pub displayed: bool,
    pub marked: bool,
    /// The numbers of the first and the last packet of each run; none for the whole capture.
    pub runs: Vec<(u32, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextFormat {
    Plain = 0,
    Csv = 1,
    Json = 2,
    Pdml = 3,
    Psml = 4,
    CArrays = 5,
    /// A line of JSON for each packet, as Elasticsearch takes them.
    JsonLines = 6,
}

impl TextFormat {
    pub const ALL: [TextFormat; 7] = [
        TextFormat::Plain,
        TextFormat::Csv,
        TextFormat::Json,
        TextFormat::JsonLines,
        TextFormat::Pdml,
        TextFormat::Psml,
        TextFormat::CArrays,
    ];
}

/// How a column says the time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    Date = 0,
    Day = 1,
    UtcDate = 2,
    UtcDay = 3,
    Epoch = 4,
    SinceStart = 5,
    SinceCaptured = 6,
    SinceDisplayed = 7,
}

impl Clock {
    const ALL: [Clock; 8] = [
        Clock::Date,
        Clock::Day,
        Clock::UtcDate,
        Clock::UtcDay,
        Clock::Epoch,
        Clock::SinceStart,
        Clock::SinceCaptured,
        Clock::SinceDisplayed,
    ];
}

const DISPLAYED: u8 = 1;
const MARKED: u8 = 2;
const FOLDER: u8 = 4;

const NEEDED: u8 = 1;
const KEYS: u8 = 2;
const SUMMARY: u8 = 4;
const DETAILS: u8 = 8;
const BYTES: u8 = 16;

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `"No.","%m","Time","%t"`
fn columns_text(columns: &[(String, String)]) -> String {
    let all: Vec<_> = columns.iter().flat_map(|(t, f)| [t, f]).collect();
    let all: Vec<_> = all.into_iter().map(|s| quoted(s)).collect();
    all.join(",")
}

fn columns_of(text: &str) -> Vec<(String, String)> {
    let (mut all, mut now, mut inside) = (Vec::new(), String::new(), false);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' if inside => {
                all.push(std::mem::take(&mut now));
                inside = false;
            }
            '"' => inside = true,
            '\\' if inside => now.extend(chars.next()),
            c if inside => now.push(c),
            _ => {}
        }
    }
    let (pairs, _) = all.as_chunks::<2>();
    let pair = |[title, format]: &[String; 2]| (title.clone(), format.clone());
    pairs.iter().map(pair).collect()
}

impl Export {
    pub(super) fn encode(&self, req: u32) -> W {
        let flag = |on: bool, f: u8| if on { f } else { 0 };
        let all = Which::default();
        let mut w = W::new(tag::EXPORT);
        w.u32(req);
        let from = |w: &Which| flag(w.displayed, DISPLAYED) | flag(w.marked, MARKED);
        let mut rows = Vec::new();
        let (which, name) = match &self.what {
            ExportKind::Packets {
                which,
                format,
                compress,
                needed,
                keys,
            } => {
                w.u8(0).u8(from(which));
                w.u8(flag(*needed, NEEDED) | flag(*keys, KEYS));
                w.u8(*compress as u8).u8(0);
                (which, format.clone())
            }
            ExportKind::Text {
                which,
                format,
                summary,
                details,
                bytes,
                time,
                columns,
            } => {
                w.u8(1).u8(from(which));
                w.u8(flag(*summary, SUMMARY) | flag(*details, DETAILS) | flag(*bytes, BYTES));
                w.u8(*format as u8).u8(*time as u8);
                (which, columns_text(columns))
            }
            ExportKind::Objects {
                displayed,
                rows: r,
                folder,
            } => {
                w.u8(2)
                    .u8(flag(*folder, FOLDER) | flag(*displayed, DISPLAYED))
                    .u8(0)
                    .u8(0)
                    .u8(0);
                rows = r.iter().map(|r| (*r, *r)).collect();
                (&all, String::new())
            }
            ExportKind::Keys => {
                w.u8(3).u8(0).u8(0).u8(0).u8(0);
                (&all, String::new())
            }
        };
        w.str(&self.path).str(&name);
        let runs = if rows.is_empty() { &which.runs } else { &rows };
        w.u32(runs.len() as u32);
        for (a, b) in runs {
            w.u32(*a).u32(*b);
        }
        w
    }

    pub(super) fn decode(c: &mut R) -> io::Result<Self> {
        let (what, from, with) = (c.u8()?, c.u8()?, c.u8()?);
        let (format, time) = (c.u8()?, c.u8()?);
        let (path, name) = (c.str()?, c.str()?);
        let runs = c.list(8, |c| Ok((c.u32()?, c.u32()?)))?;
        let (from, with) = (|f| from & f != 0, |f| with & f != 0);
        let which = Which {
            displayed: from(DISPLAYED),
            marked: from(MARKED),
            runs,
        };
        let what = match what {
            0 => ExportKind::Packets {
                which,
                format: name,
                compress: format != 0,
                needed: with(NEEDED),
                keys: with(KEYS),
            },
            1 => ExportKind::Text {
                which,
                format: TextFormat::ALL
                    .into_iter()
                    .find(|f| *f as u8 == format)
                    .ok_or_else(|| bad(format!("unknown text format {format}")))?,
                summary: with(SUMMARY),
                details: with(DETAILS),
                bytes: with(BYTES),
                time: Clock::ALL
                    .into_iter()
                    .find(|t| *t as u8 == time)
                    .ok_or_else(|| bad(format!("unknown time format {time}")))?,
                columns: columns_of(&name),
            },
            2 => ExportKind::Objects {
                displayed: which.displayed,
                rows: which.runs.iter().flat_map(|(a, b)| *a..=*b).collect(),
                folder: from(FOLDER),
            },
            3 => ExportKind::Keys,
            k => return Err(bad(format!("unknown export {k}"))),
        };
        Ok(Export { path, what })
    }
}
