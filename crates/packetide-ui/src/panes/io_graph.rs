//! What an I/O graph draws: its scale, its marks and its lines, in shares of the plot's size.

/// The intervals to choose from, in µs.
pub const INTERVALS: [(u32, &str); 14] = [
    (100, "100 µs"),
    (1_000, "1 ms"),
    (2_000, "2 ms"),
    (5_000, "5 ms"),
    (10_000, "10 ms"),
    (20_000, "20 ms"),
    (50_000, "50 ms"),
    (100_000, "100 ms"),
    (200_000, "200 ms"),
    (500_000, "500 ms"),
    (1_000_000, "1 s"),
    (10_000_000, "10 s"),
    (60_000_000, "1 min"),
    (3_600_000_000, "1 h"),
];
/// The worker makes no more intervals than this.
pub const MOST: f64 = (1 << 18) as f64;
/// About as many intervals as the automatic choice gives.
const AUTO: f64 = 1000.0;

/// Which of [`INTERVALS`] suits a capture of this length.
pub fn auto_interval(seconds: f64) -> u32 {
    let fits = |(us, _): &&(u32, &str)| seconds * 1e6 / f64::from(*us) <= AUTO;
    INTERVALS.iter().find(fits).unwrap_or(&INTERVALS[13]).0
}

pub fn interval_name(us: u32) -> String {
    let known = INTERVALS.iter().find(|i| i.0 == us);
    known.map_or_else(|| format!("{} µs", us), |i| i.1.to_string())
}

/// Values worth a mark between 0 (or `low`, if that is less) and `high`, three to six of them.
pub fn ticks(low: f64, high: f64) -> Vec<f64> {
    let span = high - low.min(0.0);
    if span.is_nan() || span <= 0.0 {
        return vec![0.0, 1.0];
    }
    let rough = span / 4.0;
    let ten = 10f64.powf(rough.log10().floor());
    let step = [1.0, 2.0, 5.0, 10.0]
        .into_iter()
        .map(|m| m * ten)
        .find(|s| span / s <= 5.0)
        .unwrap_or(10.0 * ten);
    let first = (low.min(0.0) / step).floor() as i64;
    let last = (high / step).ceil() as i64;
    (first..=last).map(|i| i as f64 * step).collect()
}

/// The vertical scale.
#[derive(Clone, Debug, PartialEq)]
pub struct Scale {
    pub ticks: Vec<f64>,
    log: bool,
}

impl Scale {
    pub fn new(low: f64, high: f64, log: bool) -> Self {
        let ticks = if log {
            let top = high.max(1.0).log10().ceil().max(1.0) as i32;
            // Not more marks than fit.
            let by = (top as usize).div_ceil(6);
            [0.0]
                .into_iter()
                .chain((0..=top).step_by(by).map(|e| 10f64.powi(e)))
                .collect()
        } else {
            ticks(low, high)
        };
        Self { ticks, log }
    }

    /// How far up `v` is, from 0 to 1.
    pub fn at(&self, v: f64) -> f32 {
        let f = |v: f64| if self.log { v.max(0.0).ln_1p() } else { v };
        let (low, high) = (f(self.ticks[0]), f(self.ticks[self.ticks.len() - 1]));
        ((f(v) - low) / (high - low)).clamp(0.0, 1.0) as f32
    }
}

/// A value on an axis: "1,500", "2.5 M".
pub fn short(v: f64) -> String {
    let (n, unit) = match v.abs() {
        a if a >= 1e9 => (v / 1e9, " G"),
        a if a >= 1e6 => (v / 1e6, " M"),
        a if a >= 1e4 => (v / 1e3, " k"),
        _ => (v, ""),
    };
    let s = format!("{n:.3}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    let s = if s.is_empty() || s == "-0" { "0" } else { s };
    match (unit, s.len(), s.contains('.')) {
        ("", 4, false) if v > 0.0 => format!("{},{}", &s[..1], &s[1..]),
        _ => format!("{s}{unit}"),
    }
}

/// Where `n` marks along the time axis go: seconds from the start, and how many decimals tell
/// them apart.
pub fn time_ticks(from: f64, to: f64) -> (Vec<f64>, usize) {
    let span = to - from;
    if span.is_nan() || span <= 0.0 {
        return (vec![from], 3);
    }
    let rough = span / 6.0;
    let ten = 10f64.powf(rough.log10().floor());
    let by = |m: f64| m * ten;
    let steps = [by(1.0), by(2.0), by(5.0), by(10.0)];
    let step = steps.into_iter().find(|s| *s >= rough).unwrap_or(rough);
    let first = (from / step - 1e-9).ceil() as i64;
    let last = (to / step + 1e-9).floor() as i64;
    let digits = (-step.log10().floor()).clamp(0.0, 6.0) as usize;
    ((first..=last).map(|i| i as f64 * step).collect(), digits)
}

/// One line's points: (interval, value, first packet), sorted.
pub type Points = [(u32, f64, u32)];

/// Connected points of a line: (how far along, value).
pub type Piece = Vec<(f32, f64)>;

/// The point nearest to interval `at`, no more than `near` intervals away.
pub fn nearest(points: &Points, at: u32, near: u32) -> Option<(u32, f64, u32)> {
    let i = points.partition_point(|p| p.0 < at);
    let mut both = [i.checked_sub(1), Some(i)].into_iter().flatten();
    let away = |p: &(u32, f64, u32)| p.0.abs_diff(at);
    let best = both
        .by_ref()
        .filter_map(|i| points.get(i))
        .min_by_key(|p| away(p));
    best.filter(|p| away(p) <= near).copied()
}

/// The part of a line of `intervals` between intervals `from` and `to`, as connected pieces of (how far
/// along, value). An interval without packets is `gaps`' value, or with None a gap. With more
/// intervals than `columns` of pixels, each column has its greatest value: no peak is lost.
pub fn trace(
    points: &Points,
    intervals: u32,
    (from, to): (f64, f64),
    columns: usize,
    gaps: Option<f64>,
) -> Vec<Piece> {
    let span = (to - from).max(1.0);
    let columns = columns.max(1);
    let along = |i: f64| ((i - from) / span) as f32;
    let mut pieces: Vec<Piece> = vec![Vec::new()];
    let mut add = |x: f32, v: Option<f64>| match (v.or(gaps), pieces.last_mut()) {
        (Some(v), Some(p)) => p.push((x, v)),
        (None, Some(p)) if !p.is_empty() => pieces.push(Vec::new()),
        _ => {}
    };
    if span <= columns as f64 {
        // One more on each side: the line goes on past the edges.
        let first = (from.floor() - 1.0).max(0.0) as u32;
        let last = (to.ceil() as u32 + 1).min(intervals.saturating_sub(1));
        let mut i = points.partition_point(|p| p.0 < first);
        for n in first..=last {
            let v = points.get(i).filter(|p| p.0 == n).map(|p| p.1);
            i += usize::from(v.is_some());
            add(along(f64::from(n)), v);
        }
    } else {
        let edge = |c: usize| from + span * c as f64 / columns as f64;
        let mut i = points.partition_point(|p| f64::from(p.0) < from);
        for c in 0..columns {
            let end = edge(c + 1);
            let mut v: Option<f64> = None;
            while let Some(p) = points.get(i).filter(|p| f64::from(p.0) < end) {
                v = Some(v.map_or(p.1, |v| v.max(p.1)));
                i += 1;
            }
            add(c as f32 / columns as f32, v);
        }
    }
    pieces.retain(|p| !p.is_empty());
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_are_round_and_reach_past_the_top() {
        assert_eq!(ticks(0.0, 10.0), [0.0, 2.0, 4.0, 6.0, 8.0, 10.0]);
        assert_eq!(ticks(0.0, 0.0), [0.0, 1.0]);
        assert_eq!(ticks(-3.0, 7.0), [-4.0, -2.0, 0.0, 2.0, 4.0, 6.0, 8.0]);
        for high in [0.003, 1.0, 7.7, 99.0, 1234.0, 5e9] {
            let t = ticks(0.0, high);
            assert!(t[t.len() - 1] >= high * 0.999_999, "{high}: {t:?}");
            assert!((3..=7).contains(&t.len()), "{high}: {t:?}");
        }
        assert_eq!(ticks(0.0, f64::NAN).len(), 2);
    }

    #[test]
    fn small_values_show_on_a_logarithmic_scale() {
        let s = Scale::new(0.0, 5000.0, true);
        assert_eq!(s.ticks, [0.0, 1.0, 10.0, 100.0, 1000.0, 10_000.0]);
        assert_eq!((s.at(0.0), s.at(10_000.0)), (0.0, 1.0));
        assert!(s.at(1.0) > 0.05);
        assert!(Scale::new(0.0, 1e12, true).ticks.len() < 9);
        assert_eq!(Scale::new(0.0, 10.0, false).at(5.0), 0.5);
    }

    #[test]
    fn values_are_short() {
        let all = [0.0, 0.25, 1500.0, 20_000.0, 2.5e6, 3e9, -4.0].map(short);
        assert_eq!(all, ["0", "0.25", "1,500", "20 k", "2.5 M", "3 G", "-4"]);
    }

    #[test]
    fn times_are_told_apart() {
        assert_eq!(time_ticks(0.0, 6.0), (vec![0., 1., 2., 3., 4., 5., 6.], 0));
        let (t, digits) = time_ticks(0.0, 0.01);
        assert!((3..=7).contains(&t.len()) && digits == 3, "{t:?} {digits}");
        assert_eq!(time_ticks(5.0, 5.0).0, [5.0]);
    }

    #[test]
    fn the_interval_suits_the_capture() {
        assert_eq!(auto_interval(0.0), 100);
        assert_eq!(auto_interval(0.9), 1000);
        assert_eq!(auto_interval(1000.0), 1_000_000);
        assert_eq!(auto_interval(1e12), 3_600_000_000);
        assert_eq!(interval_name(1000), "1 ms");
    }

    #[test]
    fn a_line_keeps_its_peaks_and_its_gaps() {
        let p = [(0, 1.0, 1), (1, 2.0, 5), (4, 9.0, 6)];
        let whole = trace(&p, 5, (0.0, 4.0), 100, Some(0.0));
        assert_eq!(whole.len(), 1);
        let values: Vec<f64> = whole[0].iter().map(|p| p.1).collect();
        assert_eq!(values, [1.0, 2.0, 0.0, 0.0, 9.0]);
        assert_eq!(whole[0][4].0, 1.0);
        assert_eq!(trace(&p, 5, (0.0, 4.0), 100, None).len(), 2);

        let many: Vec<_> = (0..10_000)
            .map(|i| (i, if i == 7_777 { 50.0 } else { 1.0 }, i + 1))
            .collect();
        let line = trace(&many, 10_000, (0.0, 10_000.0), 100, Some(0.0));
        assert_eq!(line[0].len(), 100);
        assert_eq!(line[0][77].1, 50.0);
        assert!(trace(&[], 11, (0.0, 10.0), 100, None).is_empty());
    }

    #[test]
    fn the_pointer_finds_a_packet() {
        let p = [(3, 1.0, 1), (10, 2.0, 5)];
        assert_eq!(nearest(&p, 4, 2), Some(p[0]));
        assert_eq!(nearest(&p, 9, 2), Some(p[1]));
        assert_eq!(nearest(&p, 6, 2), None);
        assert_eq!(nearest(&[], 6, 2), None);
    }
}
