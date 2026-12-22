//! Wireshark's default Time column: seconds since the first packet.

use crate::pcapng::FrameIndexEntry;

/// A time in the Time column.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RelTime {
    nanos: i128,
    digits: usize,
}

impl RelTime {
    /// `e`'s time since `first` (seconds, nanoseconds), shown with `digits` after the point
    /// (see [`crate::pcapng::TsResol::digits`]).
    pub fn between(first: (i64, u32), e: &FrameIndexEntry, digits: usize) -> Self {
        Self {
            nanos: (e.ts_secs as i128 - first.0 as i128) * 1_000_000_000
                + (e.nsecs() as i128 - first.1 as i128),
            digits,
        }
    }

    /// `e`'s time since `before`, the packet shown before it. None if either has no time.
    pub fn since(before: &FrameIndexEntry, e: &FrameIndexEntry, digits: usize) -> Option<Self> {
        (before.has_ts() && e.has_ts())
            .then(|| Self::between((before.ts_secs, before.nsecs()), e, digits))
    }
}

impl std::fmt::Display for RelTime {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let n = self.nanos.unsigned_abs();
        let (secs, frac) = (n / 1_000_000_000, (n % 1_000_000_000) as u32);
        let sign = if self.nanos < 0 { "-" } else { "" };
        if self.digits == 0 {
            return write!(f, "{sign}{secs}");
        }
        // Cut, not rounded: a packet isn't shown later than it was.
        let shown = frac / 10u32.pow(9 - self.digits as u32);
        write!(f, "{sign}{secs}.{shown:0w$}", w = self.digits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcapng::TsResol;

    #[test]
    fn times_show_the_digits_their_clock_had() {
        let t = |nanos, raw: u8| {
            let digits = TsResol::from_raw(raw).digits();
            RelTime { nanos, digits }.to_string()
        };
        assert_eq!(t(1_234_567_899, 6), "1.234567");
        assert_eq!(t(1_234_567_899, 9), "1.234567899");
        assert_eq!(t(1_234_567_899, 12), "1.234567899");
        assert_eq!(t(1_234_567_899, 3), "1.234");
        assert_eq!(t(1_234_567_899, 0), "1");
        assert_eq!(t(-5_000_000, 6), "-0.005000");
        // 2^-10 and 2^-30 seconds.
        assert_eq!(t(1_234_567_899, 0x8a), "1.234");
        assert_eq!(t(1_234_567_899, 0x9e), "1.234567899");
    }
}
