//! Sorting the packet list by a column, as clicking its title does in Wireshark: ties go by
//! packet number, and the other direction is the exact reverse.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use crate::model::{BLOCK_ROWS, Capture};
use crate::options;
use crate::panes::packet_table::{OWN, title};
use crate::settings::{self, TimeFormat};

pub const NO: usize = 0;
pub const TIME: usize = 1;
pub const DELTA: usize = 2;
pub const SRC: usize = 3;
pub const DST: usize = 4;
pub const PROTOCOL: usize = 5;
pub const LENGTH: usize = 6;
pub const INFO: usize = 7;

/// These columns' text comes from the worker, which dissects every packet shown to sort them.
pub const MAX_TEXT_ROWS: u64 = 200_000;
/// The others are read from the index and kept in memory.
pub const MAX_ROWS: u64 = 20_000_000;

/// Packets whose text is asked for together.
const TEXT_ROWS: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Sort {
    pub col: usize,
    pub desc: bool,
}

impl Sort {
    /// The order the packets were captured in.
    pub fn is_natural(self) -> bool {
        self == Self::default()
    }

    /// What a click on the title of `col` does.
    pub fn clicked(self, col: usize) -> Self {
        Self {
            col,
            desc: self.col == col && !self.desc,
        }
    }

    pub fn needs_text(self) -> bool {
        matches!(self.col, SRC | DST | PROTOCOL | INFO) || self.col >= OWN
    }

    pub fn max_rows(self) -> u64 {
        match self.col {
            NO => u64::MAX,
            _ if self.needs_text() => MAX_TEXT_ROWS,
            _ => MAX_ROWS,
        }
    }
}

/// Where each row of the unsorted list goes.
#[derive(Debug, PartialEq)]
pub enum Order {
    Reversed(u64),
    /// The row at each place, and the place of each row.
    Sorted {
        rows: Vec<u32>,
        places: Vec<u32>,
    },
}

impl Order {
    pub fn len(&self) -> u64 {
        match self {
            Order::Reversed(n) => *n,
            Order::Sorted { rows, .. } => rows.len() as u64,
        }
    }

    /// The unsorted row at `place`.
    pub fn row(&self, place: u64) -> Option<u64> {
        match self {
            Order::Reversed(n) => n.checked_sub(place + 1),
            Order::Sorted { rows, .. } => rows.get(place as usize).map(|r| u64::from(*r)),
        }
    }

    /// Where the unsorted `row` is.
    pub fn place(&self, row: u64) -> Option<u64> {
        match self {
            Order::Reversed(n) => n.checked_sub(row + 1),
            Order::Sorted { places, .. } => places.get(row as usize).map(|p| u64::from(*p)),
        }
    }

    fn by<K: Ord>(keys: &[K], desc: bool) -> Self {
        let mut rows: Vec<u32> = (0..keys.len() as u32).collect();
        rows.sort_unstable_by(|a, b| (&keys[*a as usize], a).cmp(&(&keys[*b as usize], b)));
        if desc {
            rows.reverse();
        }
        let mut places = vec![0; rows.len()];
        for (at, r) in rows.iter().enumerate() {
            places[*r as usize] = at as u32;
        }
        Order::Sorted { rows, places }
    }
}

/// A sort going on in the background.
#[derive(Default)]
pub struct Progress {
    pub cancel: AtomicBool,
    /// Thousandths done.
    pub done: AtomicU32,
}

impl Progress {
    fn at(&self, n: u64, all: u64) -> bool {
        let part = (n * 1000 / all.max(1)) as u32;
        self.done.store(part, Ordering::Relaxed);
        !self.cancel.load(Ordering::Relaxed)
    }
}

/// Sorts the `count` packets shown: `shown` (increasing), or every packet. None if it was
/// cancelled.
pub fn sort(
    c: &Capture,
    shown: Option<&[u64]>,
    count: u64,
    by: Sort,
    progress: &Progress,
) -> Result<Option<Order>, String> {
    if by.col == NO {
        return Ok(Some(Order::Reversed(count)));
    }
    if by.col >= OWN {
        let Some(keys) = own_texts(c, shown, count, by.col - OWN, progress)? else {
            return Ok(None);
        };
        return Ok(Some(match numbers(&keys) {
            Some(n) => Order::by(&n, by.desc),
            None => Order::by(&keys, by.desc),
        }));
    }
    if by.needs_text() {
        let keys = texts(c, shown, count, by.col, progress)?;
        return Ok(keys.map(|k| Order::by(&k, by.desc)));
    }
    let mut keys: Vec<Option<i64>> = Vec::with_capacity(count as usize);
    // The packet shown before, for the time since then.
    let mut before: Option<Option<i64>> = None;
    // The Time column may say that too, or the time since the packet captured before.
    let time = settings::get().time;
    let mut captured: Option<Option<i64>> = None;
    let since = |at: Option<i64>, b: Option<Option<i64>>| Some(at?.saturating_sub(b??));
    let last = shown.map_or(count.checked_sub(1), |s| s.last().copied());
    let end = c
        .scan_entries(0, |i, e| {
            if i.is_multiple_of(BLOCK_ROWS) && !progress.at(i, c.frame_count()) {
                return false;
            }
            if last.is_none_or(|l| i > l) {
                return false;
            }
            let at = e.has_ts().then(|| {
                e.ts_secs
                    .saturating_mul(1_000_000_000)
                    .saturating_add(i64::from(e.nsecs()))
            });
            let previous = captured.replace(at);
            if shown.is_some_and(|s| s.get(keys.len()) != Some(&i)) {
                return true;
            }
            keys.push(match by.col {
                LENGTH => Some(i64::from(e.orig_len)),
                DELTA => since(at, before),
                TIME if time == TimeFormat::SinceDisplayed => since(at, before),
                TIME if time == TimeFormat::SinceCaptured => since(at, previous),
                _ => at,
            });
            before = Some(at);
            true
        })
        .map_err(|e| e.to_string())?;
    if progress.cancel.load(Ordering::Relaxed) {
        return Ok(None);
    }
    if keys.len() as u64 != count {
        return Err(format!("only {end} packets could be read"));
    }
    Ok(Some(Order::by(&keys, by.desc)))
}

/// What the user's own column `own` says for each packet shown.
fn own_texts(
    c: &Capture,
    shown: Option<&[u64]>,
    count: u64,
    own: usize,
    progress: &Progress,
) -> Result<Option<Vec<String>>, String> {
    let (Some(d), Some(column)) = (c.dissection(), options::get().columns.get(own).cloned()) else {
        return Ok(Some(vec![String::new(); count as usize]));
    };
    let field = [column.field];
    let mut keys = Vec::with_capacity(count as usize);
    while (keys.len() as u64) < count {
        let at = keys.len() as u64;
        if !progress.at(at, count) {
            return Ok(None);
        }
        let frames: Vec<u64> = (at..count.min(at + TEXT_ROWS))
            .map(|row| shown.map_or(row, |s| s[row as usize]))
            .collect();
        let rows = d
            .engine
            .cells(&frames, &field, Duration::from_secs(60))
            .map_err(|e| e.to_string())?
            .ok_or("the dissection isn't complete")?;
        if rows.len() != frames.len() {
            return Err("some packets are missing".into());
        }
        keys.extend(rows.into_iter().map(|mut r| r.pop().unwrap_or_default()));
    }
    Ok(Some(keys))
}

/// A number, to be sorted as one.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Num(f64);
impl Eq for Num {}
impl PartialOrd for Num {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Num {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// `texts` as numbers (the first of several in one), if that is what they all are. Those
/// without come first.
fn numbers(texts: &[String]) -> Option<Vec<Option<Num>>> {
    let one = |t: &String| {
        let t = t.split(',').next().unwrap_or("").trim();
        if t.is_empty() {
            return Some(None);
        }
        let n = match t.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).ok()? as f64,
            // Not "inf", nor "nan".
            None if t.ends_with(|c: char| c.is_ascii_digit()) => t.parse().ok()?,
            None => return None,
        };
        Some(Some(Num(n)))
    };
    texts.iter().map(one).collect()
}

/// The text of `col` for each packet shown, as the list shows it with the whole file known.
fn texts(
    c: &Capture,
    shown: Option<&[u64]>,
    count: u64,
    col: usize,
    progress: &Progress,
) -> Result<Option<Vec<String>>, String> {
    let Some(d) = c.dissection() else {
        // Nothing in these columns.
        return Ok(Some(vec![String::new(); count as usize]));
    };
    let frame = |row: u64| shown.map_or(row, |s| s[row as usize]);
    let mut keys = Vec::with_capacity(count as usize);
    while (keys.len() as u64) < count {
        if !progress.at(keys.len() as u64, count) {
            return Ok(None);
        }
        let first = frame(keys.len() as u64) / TEXT_ROWS * TEXT_ROWS;
        let rows = d
            .engine
            .final_rows(first, TEXT_ROWS as u32, Duration::from_secs(60))
            .map_err(|e| e.to_string())?
            .ok_or("the dissection isn't complete")?;
        while (keys.len() as u64) < count {
            let f = frame(keys.len() as u64);
            let Some(at) = f.checked_sub(first).filter(|at| *at < TEXT_ROWS) else {
                break;
            };
            keys.push(match rows.get(at as usize) {
                Some(Some(r)) => match col {
                    SRC => r.src.clone(),
                    DST => r.dst.clone(),
                    PROTOCOL => r.protocol.clone(),
                    _ => r.info.clone(),
                },
                // It couldn't be dissected again: the list keeps Pass 1's row.
                _ => {
                    let b = d
                        .engine
                        .block((f / BLOCK_ROWS) as usize)
                        .map_err(|e| e.to_string())?;
                    b.as_ref()
                        .and_then(|b| b.row((f % BLOCK_ROWS) as usize))
                        .map(|r| match col {
                            SRC => r.src,
                            DST => r.dst,
                            PROTOCOL => r.protocol,
                            _ => r.info,
                        })
                        .unwrap_or_default()
                        .to_string()
                }
            });
        }
    }
    Ok(Some(keys))
}

/// Why the list will never be sorted this way, if it won't: the worker, which has the text of
/// every packet once it has read the whole file, stopped before that.
pub fn never(c: &Arc<Capture>, by: Sort) -> Option<String> {
    let d = c.dissection().filter(|_| by.needs_text())?;
    let failed = matches!(d.state(), packetide_engine::Pass1State::Failed(_));
    (failed && !d.is_busy() && !d.engine.session_done()).then(|| {
        format!(
            "The list can't be sorted by {}: the dissection stopped.",
            title(by.col)
        )
    })
}

/// The sort can start: nothing it needs is still to come.
pub fn is_ready(c: &Arc<Capture>, by: Sort) -> bool {
    !c.is_indexing()
        && (!by.needs_text()
            || c.dissection()
                .is_none_or(|d| !d.is_busy() && d.engine.session_done()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clicking_a_title_again_turns_it_around() {
        let s = Sort::default();
        assert!(s.is_natural());
        let len = s.clicked(LENGTH);
        assert_eq!((len.col, len.desc), (LENGTH, false));
        assert!(len.clicked(LENGTH).desc);
        assert!(!len.clicked(LENGTH).clicked(LENGTH).desc);
        assert!(s.clicked(NO).desc && s.clicked(NO).clicked(NO).is_natural());
    }

    #[test]
    fn numbers_are_sorted_as_numbers() {
        let n = |t: &[&str]| {
            let t: Vec<String> = t.iter().map(|t| t.to_string()).collect();
            numbers(&t).map(|n| n.iter().map(|n| n.map(|n| n.0)).collect::<Vec<_>>())
        };
        assert_eq!(
            n(&["10", "", "9,80", "0x0b", "-1.5"]),
            Some(vec![Some(10.0), None, Some(9.0), Some(11.0), Some(-1.5)])
        );
        assert_eq!(n(&["10", "10.0.0.1"]), None);
        assert_eq!(n(&["inf"]), None);
        assert!(Some(Num(9.0)) < Some(Num(10.0)) && None < Some(Num(-1.0)));
    }

    #[test]
    fn ties_go_by_number_and_the_other_way_is_the_reverse() {
        let keys = [Some(5), None, Some(1), Some(5)];
        let up = Order::by(&keys, false);
        let list = |o: &Order| (0..4).map(|p| o.row(p).unwrap()).collect::<Vec<_>>();
        assert_eq!(list(&up), [1, 2, 0, 3]);
        assert_eq!(list(&Order::by(&keys, true)), [3, 0, 2, 1]);
        for r in 0..4 {
            assert_eq!(up.row(up.place(r).unwrap()), Some(r));
        }
        let back = Order::Reversed(4);
        assert_eq!(list(&back), [3, 2, 1, 0]);
        assert_eq!(
            (back.place(0), back.row(4), up.row(4)),
            (Some(3), None, None)
        );
    }
}
