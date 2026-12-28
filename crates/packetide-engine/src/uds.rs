//! Diagnostic requests and answers (UDS, ISO 14229) in plain words.

/// A request's or answer's text, and what of it is better read as bytes or codes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    pub text: String,
    pub data: String,
}

fn said(text: impl Into<String>, data: impl Into<String>) -> Said {
    Said {
        text: text.into(),
        data: data.into(),
    }
}

pub const TRANSFER: u8 = 0x36;
pub const TESTER_PRESENT: u8 = 0x3E;
/// The answer that only says the real one comes later.
pub const STILL_WORKING: u8 = 0x78;

fn be(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0, |n, x| n << 8 | u64::from(*x))
}

/// "22 F1 90", of a message `length` bytes long.
pub fn hex(b: &[u8], length: usize, most: usize) -> String {
    let shown = &b[..b.len().min(most)];
    let mut s: Vec<String> = shown.iter().map(|x| format!("{x:02X}")).collect();
    if length > shown.len() {
        s.push("…".into());
    }
    s.join(" ")
}

pub fn size(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} bytes"),
        1024..=1_048_575 if bytes.is_multiple_of(1024) => format!("{} kB", bytes >> 10),
        1024..=1_048_575 => format!("{:.1} kB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
    }
}

/// Whether the request asks not to be answered if all is well.
pub fn is_silent(b: &[u8]) -> bool {
    const WITH_SUBFUNCTION: [u8; 13] = [
        0x10, 0x11, 0x19, 0x27, 0x28, 0x29, 0x2C, 0x31, 0x3E, 0x83, 0x85, 0x86, 0x87,
    ];
    b.len() > 1 && WITH_SUBFUNCTION.contains(&b[0]) && b[1] & 0x80 != 0
}

fn data_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0xF180 => "bootloader version",
        0xF181 => "application version",
        0xF182 => "application data version",
        0xF183 => "bootloader fingerprint",
        0xF184 => "application fingerprint",
        0xF186 => "active session",
        0xF187 => "spare part number",
        0xF188 => "ECU software number",
        0xF189 => "ECU software version",
        0xF18A => "supplier",
        0xF18B => "ECU manufacturing date",
        0xF18C => "ECU serial number",
        0xF190 => "VIN",
        0xF191 => "ECU hardware number",
        0xF192 => "supplier's hardware number",
        0xF193 => "supplier's hardware version",
        0xF194 => "supplier's software number",
        0xF195 => "supplier's software version",
        0xF197 => "system name",
        0xF198 => "repair shop code",
        0xF199 => "programming date",
        0xF19D => "ECU installation date",
        0xF19E => "ODX file",
        _ => return None,
    })
}

fn data_names(ids: &[u8]) -> String {
    let name = |id: &[u8]| {
        let id = be(id) as u16;
        data_name(id).map_or_else(|| format!("0x{id:04X}"), Into::into)
    };
    let mut all: Vec<String> = ids
        .as_chunks::<2>()
        .0
        .iter()
        .take(3)
        .map(|id| name(id))
        .collect();
    if ids.len() / 2 > 3 {
        all.push(format!("{} more", ids.len() / 2 - 3));
    }
    all.join(", ")
}

/// The size that a request for a download, an upload or memory names, after the address.
fn memory_size(b: &[u8]) -> Option<u64> {
    let form = *b.first()?;
    let (size, address) = ((form >> 4) as usize, (form & 15) as usize);
    let at = b.get(1 + address..1 + address + size)?;
    (1..=8).contains(&size).then(|| be(at))
}

/// What a request asks for. `length`: of all of it.
pub fn request(b: &[u8], length: usize) -> Said {
    let Some(&sid) = b.first() else {
        return said("Empty request", "");
    };
    let sub = b.get(1).map(|s| s & 0x7F);
    let with = |what: &str, names: &[(u8, &str)]| match sub {
        None => what.to_string(),
        Some(s) => match names.iter().find(|n| n.0 == s) {
            Some((_, name)) => format!("{what}, {name}"),
            None => format!("{what}, 0x{s:02X}"),
        },
    };
    let sized = |what: &str, from: usize| match b.get(from..).and_then(memory_size) {
        Some(n) => format!("{what}, {}", size(n)),
        None => what.into(),
    };
    let text = match sid {
        0x10 => with(
            "Session control",
            &[
                (1, "default"),
                (2, "programming"),
                (3, "extended"),
                (4, "safety system"),
            ],
        ),
        0x11 => with(
            "Reset",
            &[
                (1, "hard"),
                (2, "key off and on"),
                (3, "soft"),
                (4, "prepare rapid shutdown"),
                (5, "no rapid shutdown"),
            ],
        ),
        0x14 => "Clear trouble codes".into(),
        0x19 => match sub {
            Some(1 | 7 | 0x11 | 0x12) => "Count trouble codes".into(),
            Some(3..=5) => "Read trouble code snapshot".into(),
            Some(6 | 0x10) => "Read trouble code details".into(),
            Some(0x0A) => "List supported trouble codes".into(),
            _ => "Read trouble codes".into(),
        },
        0x22 => format!("Read {}", data_names(&b[1..])),
        0x23 => sized("Read memory", 1),
        0x24 => format!("Read scaling of {}", data_names(&b[1..])),
        0x27 => match sub {
            Some(s) => {
                let what = if s % 2 == 1 {
                    "ask for seed"
                } else {
                    "send key"
                };
                match s.div_ceil(2) {
                    1 => format!("Security access, {what}"),
                    _ => {
                        let level = (s - 1) | 1;
                        format!("Security access, {what}, level 0x{level:02X}")
                    }
                }
            }
            None => "Security access".into(),
        },
        0x28 => with(
            "Communication",
            &[
                (0, "receive and send"),
                (1, "receive only"),
                (2, "send only"),
                (3, "off"),
            ],
        ),
        0x29 => "Authentication".into(),
        0x2A => "Read data regularly".into(),
        0x2C => with(
            "Define data",
            &[(1, "by identifier"), (2, "by address"), (3, "clear")],
        ),
        0x2E => format!("Write {}", data_names(b.get(1..3).unwrap_or_default())),
        0x2F => format!("Control {}", data_names(b.get(1..3).unwrap_or_default())),
        0x31 => {
            let what = match sub {
                Some(1) => "Start routine",
                Some(2) => "Stop routine",
                Some(3) => "Routine results",
                _ => "Routine",
            };
            match b.get(2..4).map(be) {
                Some(0xFF00) => format!("{what}, erase memory"),
                Some(0xFF01) => format!("{what}, check dependencies"),
                Some(0xFF02) => format!("{what}, erase data mirror"),
                Some(id) => format!("{what} 0x{id:04X}"),
                None => what.into(),
            }
        }
        0x34 => sized("Request download", 2),
        0x35 => sized("Request upload", 2),
        TRANSFER => match b.get(1) {
            Some(n) => format!("Transfer data, block {n}"),
            None => "Transfer data".into(),
        },
        0x37 => "End transfer".into(),
        0x38 => "Transfer file".into(),
        0x3D => sized("Write memory", 1),
        TESTER_PRESENT => "Tester present".into(),
        0x83 => "Timing parameters".into(),
        0x84 => "Secured data".into(),
        0x85 => with("Trouble code recording", &[(1, "on"), (2, "off")]),
        0x86 => "Answer on event".into(),
        0x87 => "Link control".into(),
        _ => format!("Service 0x{sid:02X}"),
    };
    let plain = matches!(sid, 0x10 | 0x11 | 0x27 | 0x28 | 0x34 | 0x35)
        || matches!(sid, TRANSFER | 0x37 | TESTER_PRESENT | 0x85);
    let data = if plain {
        String::new()
    } else {
        hex(b, length, 8)
    };
    said(text, data)
}

/// "P0301-11" (SAE J2012, then the kind of failure).
fn trouble_code(b: &[u8]) -> String {
    let letter = ['P', 'C', 'B', 'U'][(b[0] >> 6) as usize];
    let code = u16::from(b[0] & 0x3F) << 8 | u16::from(b[1]);
    format!("{letter}{code:04X}-{:02X}", b[2])
}

/// Text if the bytes are text, else the bytes.
fn value(b: &[u8], length: usize) -> String {
    let end = b.iter().rposition(|c| *c != 0 && *c != 0xFF);
    let text = &b[..end.map_or(0, |e| e + 1)];
    let printable = text.iter().all(|c| (0x20..0x7F).contains(c));
    if text.len() >= 3 && printable {
        let mut s = String::from_utf8_lossy(text).trim().to_string();
        if length > b.len() {
            s.push('…');
        }
        return s;
    }
    hex(b, length, 8)
}

/// What a positive answer says. `length`: of all of it.
pub fn answer(b: &[u8], length: usize, request: &[u8]) -> Said {
    let rest = |from: usize| {
        (
            b.get(from..).unwrap_or_default(),
            length.saturating_sub(from),
        )
    };
    match b.first().map(|s| s & !0x40) {
        Some(0x22) if request.len() == 3 && length > 3 => {
            let (data, len) = rest(3);
            said("", value(data, len))
        }
        Some(0x22) if length > 1 => {
            let (data, len) = rest(1);
            said("", hex(data, len, 8))
        }
        Some(0x23) if length > 1 => {
            let (data, len) = rest(1);
            said("", hex(data, len, 8))
        }
        Some(0x27) => match b.get(1) {
            Some(s) if s % 2 == 0 => said("Unlocked", ""),
            _ => {
                let (seed, len) = rest(2);
                if !seed.is_empty() && seed.iter().all(|x| *x == 0) {
                    return said("Already unlocked", "");
                }
                said("", hex(seed, len, 8))
            }
        },
        Some(0x19) => {
            let (codes, len) = rest(3);
            match b.get(1) {
                Some(1 | 7 | 0x11 | 0x12) if b.len() >= 6 => {
                    said(format!("{} stored", be(&b[4..6])), "")
                }
                Some(2 | 0x0A | 0x0B..=0x0F | 0x13 | 0x15 | 0x17) => {
                    let n = len / 4;
                    if n == 0 {
                        return said("None stored", "");
                    }
                    let shown = codes
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .take(3)
                        .map(|c| trouble_code(c));
                    let mut shown: Vec<_> = shown.collect();
                    if n > shown.len() {
                        shown.push("…".into());
                    }
                    let what = if b[1] == 0x0A { "supported" } else { "stored" };
                    said(format!("{n} {what}:"), shown.join(", "))
                }
                _ => said("Accepted", ""),
            }
        }
        Some(0x14) => said("Cleared", ""),
        Some(0x2E | 0x3D) => said("Written", ""),
        Some(0x31) => {
            let (more, len) = rest(4);
            said("Done", hex(more, len, 8))
        }
        _ => said("Accepted", ""),
    }
}

/// Why an ECU refuses a request.
pub fn refusal(code: u8) -> String {
    match code {
        0x10 => "general reject",
        0x11 => "service not supported",
        0x12 => "sub-function not supported",
        0x13 => "wrong length or format",
        0x14 => "answer too long",
        0x21 => "busy, repeat the request",
        0x22 => "conditions not correct",
        0x24 => "wrong order of requests",
        0x25 => "no answer from the sub-network",
        0x26 => "a failure prevents it",
        0x31 => "out of range",
        0x33 => "security access denied",
        0x34 => "authentication needed",
        0x35 => "invalid key",
        0x36 => "too many attempts",
        0x37 => "wait before the next attempt",
        0x38 => "secured data needed",
        0x39 => "secured data not allowed",
        0x3A => "secured data not verified",
        0x50..=0x5D => "certificate not accepted",
        0x70 => "transfer not accepted",
        0x71 => "transfer stopped",
        0x72 => "programming failed",
        0x73 => "wrong block number",
        STILL_WORKING => "still working",
        0x7E => "sub-function not supported in this session",
        0x7F => "service not supported in this session",
        0x81 => "engine speed too high",
        0x82 => "engine speed too low",
        0x83 => "engine is running",
        0x84 => "engine is not running",
        0x85 => "engine run time too short",
        0x86 => "temperature too high",
        0x87 => "temperature too low",
        0x88 => "vehicle speed too high",
        0x89 => "vehicle speed too low",
        0x8A => "throttle too high",
        0x8B => "throttle too low",
        0x8C => "transmission not in neutral",
        0x8D => "transmission not in gear",
        0x8F => "brake not pressed",
        0x90 => "shifter not in park",
        0x91 => "torque converter locked",
        0x92 => "voltage too high",
        0x93 => "voltage too low",
        0x94 => "resource not available for now",
        _ => return format!("reason 0x{code:02X}"),
    }
    .into()
}

/// Why a DoIP gateway doesn't pass a request on.
pub fn undelivered(code: u8) -> String {
    match code {
        0x02 => "invalid tester address",
        0x03 => "unknown ECU address",
        0x04 => "message too large",
        0x05 => "gateway out of memory",
        0x06 => "ECU not reachable",
        0x07 => "unknown network",
        0x08 => "transport protocol error",
        _ => return format!("reason 0x{code:02X}"),
    }
    .into()
}

/// Why a DoIP gateway refuses a tester.
pub fn activation(code: u8) -> String {
    match code {
        0x00 => "unknown tester address",
        0x01 => "all connections in use",
        0x02 => "another tester address on this connection",
        0x03 => "tester address already in use",
        0x04 => "authentication missing",
        0x05 => "not confirmed",
        0x06 => "activation type not supported",
        0x07 => "TLS needed",
        0x10 => "accepted",
        0x11 => "waits for confirmation",
        _ => return format!("reason 0x{code:02X}"),
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_read_as_words() {
        let r = |b: &[u8]| request(b, b.len());
        assert_eq!(r(&[0x10, 0x83]).text, "Session control, extended");
        assert_eq!(r(&[0x22, 0xF1, 0x90]), said("Read VIN", "22 F1 90"));
        assert_eq!(
            r(&[0x22, 0x12, 0x34, 0xF1, 0x8C]).text,
            "Read 0x1234, ECU serial number"
        );
        assert_eq!(r(&[0x27, 1]).text, "Security access, ask for seed");
        assert_eq!(r(&[0x27, 2, 9]).text, "Security access, send key");
        assert_eq!(
            r(&[0x27, 0x12]).text,
            "Security access, send key, level 0x11"
        );
        assert_eq!(
            r(&[0x31, 1, 0xFF, 0]),
            said("Start routine, erase memory", "31 01 FF 00")
        );
        let down = [0x34, 0, 0x44, 0, 1, 0, 0, 0, 8, 0, 0];
        assert_eq!(r(&down).text, "Request download, 512 kB");
        assert_eq!(r(&[0xBA]).text, "Service 0xBA");
        // Cut short or odd ones don't break it.
        for sid in 0..=255 {
            for n in 0..6 {
                let b = [sid, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
                request(&b[..n], n);
                answer(&b[..n], n + 3, &b[..n]);
                is_silent(&b[..n]);
            }
        }
    }

    #[test]
    fn answers_read_as_words() {
        let mut vin = vec![0x62, 0xF1, 0x90];
        vin.extend(b"TESTVIN0000000001");
        let ask = [0x22, 0xF1, 0x90];
        assert_eq!(answer(&vin, 20, &ask), said("", "TESTVIN0000000001"));
        assert_eq!(
            answer(&[0x62, 0xF1, 0x90, 1, 2], 5, &ask),
            said("", "01 02")
        );
        let codes = [0x59, 2, 0xFF, 0xC1, 0, 0, 8, 3, 1, 0x11, 9];
        assert_eq!(
            answer(&codes, 11, &[0x19, 2, 0xFF]),
            said("2 stored:", "U0100-00, P0301-11")
        );
        assert_eq!(answer(&[0x59, 2, 0xFF], 3, &[]), said("None stored", ""));
        assert_eq!(answer(&[0x67, 2], 2, &[]), said("Unlocked", ""));
        assert_eq!(answer(&[0x67, 1, 0, 0], 4, &[]).text, "Already unlocked");
        assert_eq!(refusal(0x35), "invalid key");
        assert_eq!(refusal(0xEE), "reason 0xEE");
    }

    #[test]
    fn silent_requests_are_told_apart() {
        assert!(is_silent(&[0x3E, 0x80]) && !is_silent(&[0x3E, 0]));
        // The second byte is part of an identifier here.
        assert!(!is_silent(&[0x22, 0xF1, 0x90]) && !is_silent(&[0x3E]));
    }
}
