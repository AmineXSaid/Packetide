//! Points in time as Wireshark's Time column writes them, and the display filters that find
//! them again. Times since another packet are [`RelTime`]'s.

use std::sync::OnceLock;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use packetide_core::pcapng::FrameIndexEntry;
use packetide_core::reltime::RelTime;

use crate::settings::TimeFormat;

/// What the Time column says of a time reference.
pub const REFERENCE: &str = "*REF*";

fn local() -> &'static TimeZone {
    static ZONE: OnceLock<TimeZone> = OnceLock::new();
    ZONE.get_or_init(TimeZone::system)
}

fn write(zone: Option<&TimeZone>, date: bool, at: (i64, u32), digits: usize) -> Option<String> {
    let ts = Timestamp::new(at.0, at.1 as i32).ok()?;
    let t = zone.unwrap_or(&TimeZone::UTC).to_datetime(ts);
    let mut out = String::with_capacity(32);
    use std::fmt::Write as _;
    if date {
        let _ = write!(out, "{:04}-{:02}-{:02} ", t.year(), t.month(), t.day());
    }
    let _ = write!(out, "{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second());
    if let Some(cut) = 9u32.checked_sub(digits as u32).filter(|_| digits > 0) {
        let _ = write!(out, ".{:0digits$}", at.1 / 10u32.pow(cut));
    }
    if zone.is_none() {
        out.push('Z');
    }
    Some(out)
}

/// A time in ns since 1970, in the user's time zone, down to the ns.
pub fn local_ns(ns: i64) -> String {
    let at = (
        ns.div_euclid(1_000_000_000),
        ns.rem_euclid(1_000_000_000) as u32,
    );
    write(Some(local()), true, at, 9).unwrap_or_default()
}

/// `e`'s own time in `how`; None if it has none, or `how` says when it was after another one.
pub fn absolute(how: TimeFormat, e: &FrameIndexEntry, digits: usize) -> Option<String> {
    let at = e.has_ts().then(|| (e.ts_secs, e.nsecs()))?;
    match how {
        TimeFormat::DateTime => write(Some(local()), true, at, digits),
        TimeFormat::TimeOfDay => write(Some(local()), false, at, digits),
        TimeFormat::UtcDateTime => write(None, true, at, digits),
        TimeFormat::UtcTimeOfDay => write(None, false, at, digits),
        TimeFormat::Epoch => Some(RelTime::between((0, 0), e, digits).to_string()),
        _ => None,
    }
}

/// The filter for packets whose Time column says `shown`, as `e`'s does.
pub fn filter(how: TimeFormat, e: &FrameIndexEntry, digits: usize, shown: &str) -> String {
    if shown == REFERENCE {
        return "frame.ref_time".into();
    }
    let day = |field: &str, how| {
        absolute(how, e, digits)
            .map(|t| format!("{field} == \"{t}\""))
            .unwrap_or_default()
    };
    let field = match how {
        TimeFormat::DateTime | TimeFormat::TimeOfDay => {
            return day("frame.time", TimeFormat::DateTime);
        }
        TimeFormat::UtcDateTime | TimeFormat::UtcTimeOfDay => {
            return day("frame.time_utc", TimeFormat::UtcDateTime);
        }
        TimeFormat::Epoch => "frame.time_epoch",
        TimeFormat::SinceStart => "frame.time_relative",
        TimeFormat::SinceCaptured => "frame.time_delta",
        TimeFormat::SinceDisplayed => "frame.time_delta_displayed",
    };
    match shown {
        "" | "-" => String::new(),
        v => format!("{field} == {v}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_written_as_in_wireshark() {
        let at = (1_554_560_767, 302_443_532);
        let tokyo = TimeZone::fixed(jiff::tz::offset(9));
        let w = |z: Option<&TimeZone>, date, digits| write(z, date, at, digits).unwrap();
        assert_eq!(w(None, true, 9), "2019-04-06 14:26:07.302443532Z");
        assert_eq!(w(None, false, 6), "14:26:07.302443Z");
        assert_eq!(w(Some(&tokyo), true, 3), "2019-04-06 23:26:07.302");
        assert_eq!(w(Some(&tokyo), false, 0), "23:26:07");
        // Before 1970 the parts have different signs.
        let t = write(None, true, (-1, 500_000_000), 3).unwrap();
        assert_eq!(t, "1969-12-31 23:59:59.500Z");
        assert_eq!(write(None, true, (i64::MAX, 0), 6), None);
    }
}
