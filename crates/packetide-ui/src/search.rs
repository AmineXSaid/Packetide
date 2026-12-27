//! What a search has found so far, and where it has still to look: forward from the selected
//! packet and round, or backward in growing steps, so that the next hit is there long before
//! the whole capture has been searched.

/// What to do for the next hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Hit(u64),
    /// Search these packets first (first and last).
    Look(u64, u64),
    Nothing,
}

#[derive(Default)]
pub struct Found {
    hits: Vec<u64>,
    /// Packets searched: sorted, apart from each other, ends not included.
    done: Vec<(u64, u64)>,
}

impl Found {
    pub fn len(&self) -> u64 {
        self.hits.len() as u64
    }

    /// The packets from `from` up to `to` (not included) were searched, with these `hits`.
    pub fn add(&mut self, hits: &[u64], from: u64, to: u64) {
        if let Some(first) = hits.first() {
            let at = self.hits.partition_point(|h| h < first);
            self.hits.splice(at..at, hits.iter().copied());
        }
        if from >= to {
            return;
        }
        let a = self.done.partition_point(|(_, end)| *end < from);
        let b = self.done.partition_point(|(start, _)| *start <= to);
        let mut new = (from, to);
        for (start, end) in &self.done[a..b] {
            new = (new.0.min(*start), new.1.max(*end));
        }
        self.done.splice(a..b, [new]);
    }

    /// The first part of `from..to` not searched yet.
    fn gap(&self, from: u64, to: u64) -> Option<(u64, u64)> {
        let i = self.done.partition_point(|(_, end)| *end <= from);
        let mut from = from;
        let mut next = self.done.get(i);
        if let Some((start, end)) = next
            && *start <= from
        {
            from = *end;
            next = self.done.get(i + 1);
        }
        let to = next.map_or(to, |(start, _)| to.min(*start));
        (from < to).then_some((from, to))
    }

    fn last_gap(&self, from: u64, to: u64) -> Option<(u64, u64)> {
        let i = self.done.partition_point(|(start, _)| *start < to);
        let mut to = to;
        let mut before = i.checked_sub(1);
        if let Some(j) = before
            && self.done[j].1 >= to
        {
            to = self.done[j].0;
            before = j.checked_sub(1);
        }
        let from = before.map_or(from, |j| from.max(self.done[j].1));
        (from < to).then_some((from, to))
    }

    /// The next hit after packet `at` among `total`, or the one before it, going on at the
    /// other end. Searches backward `chunk` packets at a time.
    pub fn step(&self, at: Option<u64>, back: bool, total: u64, chunk: u64) -> Step {
        let hits = |a: u64, b: u64| {
            let i = self.hits.partition_point(|h| *h < a);
            let j = self.hits.partition_point(|h| *h < b);
            &self.hits[i..j.max(i)]
        };
        if back {
            let at = at.unwrap_or(total).min(total);
            for (a, b) in [(0, at), (at, total)] {
                let gap = self.last_gap(a, b);
                match (hits(a, b).last(), gap) {
                    (Some(h), g) if g.is_none_or(|g| *h >= g.1) => return Step::Hit(*h),
                    (_, Some((from, to))) => {
                        return Step::Look(from.max(to.saturating_sub(chunk)), to - 1);
                    }
                    _ => {}
                }
            }
        } else {
            let at = at.map_or(0, |f| f + 1).min(total);
            for (a, b) in [(at, total), (0, at)] {
                let gap = self.gap(a, b);
                match (hits(a, b).first(), gap) {
                    (Some(h), g) if g.is_none_or(|g| *h < g.0) => return Step::Hit(*h),
                    (_, Some((from, to))) => return Step::Look(from, to - 1),
                    _ => {}
                }
            }
        }
        Step::Nothing
    }

    /// What of `total` packets is still to be searched, from packet `at` on and round.
    pub fn rest(&self, at: u64, total: u64) -> Option<(u64, u64)> {
        let at = at.min(total);
        let gap = self.gap(at, total).or_else(|| self.gap(0, at));
        gap.map(|(a, b)| (a, b - 1))
    }

    /// Which hit `frame` is, from 1.
    pub fn place(&self, frame: u64) -> Option<u64> {
        self.hits.binary_search(&frame).ok().map(|i| i as u64 + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `step` to its hit over packets where `is` says which match; what was searched.
    fn go(f: &mut Found, at: Option<u64>, back: bool, total: u64, is: fn(u64) -> bool) -> Step {
        for _ in 0..1000 {
            match f.step(at, back, total, 7) {
                Step::Look(a, b) => {
                    assert!(a <= b && b < total);
                    let hits: Vec<u64> = (a..=b).filter(|x| is(*x)).collect();
                    f.add(&hits, a, b + 1);
                }
                s => return s,
            }
        }
        panic!("never ends");
    }

    #[test]
    fn every_order_of_steps_finds_the_same() {
        let is = |f: u64| matches!(f, 0 | 13 | 14 | 40 | 99);
        for start in 0..100 {
            let mut f = Found::default();
            let next = (start + 1..100).chain(0..=start).find(|x| is(*x)).unwrap();
            let prev = (0..start)
                .rev()
                .chain((start..100).rev())
                .find(|x| is(*x))
                .unwrap();
            assert_eq!(go(&mut f, Some(start), true, 100, is), Step::Hit(prev));
            assert_eq!(go(&mut f, Some(start), false, 100, is), Step::Hit(next));
            while let Some((a, b)) = f.rest(start, 100) {
                let hits: Vec<u64> = (a..=b).filter(|x| is(*x)).collect();
                f.add(&hits, a, b + 1);
            }
            assert_eq!((f.len(), f.place(14), f.place(15)), (5, Some(3), None));
            assert_eq!(f.done, [(0, 100)]);
        }
    }

    #[test]
    fn no_hit_ends_the_search() {
        let mut f = Found::default();
        assert_eq!(go(&mut f, Some(5), false, 50, |_| false), Step::Nothing);
        assert_eq!(f.step(None, true, 50, 7), Step::Nothing);
        // More packets came in.
        assert_eq!(f.step(Some(5), false, 60, 7), Step::Look(50, 59));
        assert_eq!(f.step(None, false, 0, 7), Step::Nothing);
    }

    #[test]
    fn hits_show_while_the_search_goes_on() {
        let mut f = Found::default();
        f.add(&[20], 10, 25);
        assert_eq!(f.step(Some(9), false, 100, 7), Step::Hit(20));
        assert_eq!(f.step(Some(20), false, 100, 7), Step::Look(25, 99));
        assert_eq!(f.step(Some(9), true, 100, 7), Step::Look(2, 8));
    }
}
