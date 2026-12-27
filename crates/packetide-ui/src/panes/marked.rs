//! Marked packets and time references: chosen by the user, gone with the capture.

use std::collections::BTreeMap;

use roaring::RoaringBitmap;

/// Seconds and nanoseconds since 1970.
type Time = (i64, u32);

#[derive(Default)]
pub struct Marked {
    packets: RoaringBitmap,
    /// Time references with their times.
    refs: BTreeMap<u64, Time>,
}

impl Marked {
    pub fn has(&self, frame: u64) -> bool {
        u32::try_from(frame).is_ok_and(|f| self.packets.contains(f))
    }

    pub fn len(&self) -> u64 {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Marks or unmarks runs of packets (first and last).
    pub fn set(&mut self, on: bool, runs: &[(u64, u64)]) {
        for (a, b) in runs {
            let run = *a as u32..=*b as u32;
            if on {
                self.packets.insert_range(run);
            } else {
                self.packets.remove_range(run);
            }
        }
    }

    /// Runs of marked packets.
    pub fn runs(&self) -> Vec<(u64, u64)> {
        runs(self.packets.iter().map(u64::from))
    }

    /// Makes `frame` a time reference, or no longer one.
    pub fn set_ref(&mut self, frame: u64, at: Option<Time>) {
        match at {
            Some(t) => self.refs.insert(frame, t),
            None => self.refs.remove(&frame),
        };
    }

    pub fn is_ref(&self, frame: u64) -> bool {
        self.refs.contains_key(&frame)
    }

    pub fn clear_refs(&mut self) {
        self.refs.clear();
    }

    pub fn refs(&self) -> impl DoubleEndedIterator<Item = u64> {
        self.refs.keys().copied()
    }

    /// The time that `frame`'s time counts from, unless that is the first packet's.
    pub fn since(&self, frame: u64) -> Option<Time> {
        self.refs.range(..=frame).next_back().map(|(_, t)| *t)
    }

    /// The next marked packet after `from` that `shown` has, or the one before it, going on
    /// at the other end.
    pub fn step(&self, from: Option<u64>, back: bool, shown: impl Fn(u64) -> bool) -> Option<u64> {
        let all = self.packets.iter().map(u64::from);
        step(all, from, back, shown)
    }

    pub fn step_ref(
        &self,
        from: Option<u64>,
        back: bool,
        shown: impl Fn(u64) -> bool,
    ) -> Option<u64> {
        step(self.refs(), from, back, shown)
    }
}

/// Increasing numbers as runs of consecutive ones.
pub fn runs(all: impl Iterator<Item = u64>) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for f in all {
        match out.last_mut() {
            Some((_, last)) if *last + 1 == f => *last = f,
            _ => out.push((f, f)),
        }
    }
    out
}

fn step(
    all: impl DoubleEndedIterator<Item = u64>,
    from: Option<u64>,
    back: bool,
    shown: impl Fn(u64) -> bool,
) -> Option<u64> {
    // The first one past `from` in the direction asked for, or else the first of all.
    let pick = |all: &mut dyn Iterator<Item = u64>, past: &dyn Fn(u64) -> bool| {
        let mut first = None;
        for f in all {
            if (past(f) || first.is_none()) && shown(f) {
                if past(f) {
                    return Some(f);
                }
                first = Some(f);
            }
        }
        first
    };
    let mut all = all;
    if back {
        pick(&mut all.by_ref().rev(), &|f| from.is_none_or(|x| f < x))
    } else {
        pick(&mut all, &|f| from.is_none_or(|x| f > x))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_are_runs() {
        let mut m = Marked::default();
        m.set(true, &[(3, 6), (9, 9)]);
        m.set(false, &[(5, 5)]);
        assert_eq!(m.runs(), [(3, 4), (6, 6), (9, 9)]);
        assert_eq!((m.len(), m.has(4), m.has(5)), (4, true, false));
    }

    #[test]
    fn the_next_mark_is_one_that_shows_and_wraps() {
        let mut m = Marked::default();
        m.set(true, &[(3, 4), (9, 9)]);
        let all = |_| true;
        assert_eq!(m.step(Some(3), false, all), Some(4));
        assert_eq!(m.step(Some(9), false, all), Some(3));
        assert_eq!(m.step(Some(3), true, all), Some(9));
        assert_eq!(m.step(None, true, all), Some(9));
        assert_eq!(m.step(Some(3), false, |f| f != 4), Some(9));
        assert_eq!(m.step(Some(3), false, |_| false), None);
    }

    #[test]
    fn times_count_from_the_last_reference() {
        let mut m = Marked::default();
        m.set_ref(4, Some((10, 5)));
        m.set_ref(8, Some((20, 0)));
        assert_eq!(m.since(3), None);
        assert_eq!(m.since(4), Some((10, 5)));
        assert_eq!(m.since(7), Some((10, 5)));
        assert_eq!(m.since(100), Some((20, 0)));
        m.set_ref(8, None);
        assert_eq!(m.since(100), Some((10, 5)));
    }
}
