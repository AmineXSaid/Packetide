//! What filters can do without the dissection worker: fields that live in `frames.idx`. With
//! the worker, every filter goes to libwireshark.
//!
//! The syntax is Wireshark's (`&&`/`and`, `||`/`or`, `!`/`not`, `==`/`eq`, ...). Any other field
//! parses but is reported as needing the worker and is never run.

use std::ops::Range;

use packetide_core::pcapng::FrameIndexEntry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Number,
    Len,
    CapLen,
    InterfaceId,
}

/// Fields offered by autocomplete: `(name, description, runnable in M1)`.
pub const FIELDS: &[(&str, &str, bool)] = &[
    ("frame.number", "Frame number", true),
    ("frame.len", "Frame length on the wire", true),
    ("frame.cap_len", "Frame length captured", true),
    ("frame.interface_id", "Interface id", true),
    ("eth.addr", "Ethernet address", false),
    ("ip.addr", "IPv4 source or destination", false),
    ("ip.src", "IPv4 source", false),
    ("ip.dst", "IPv4 destination", false),
    ("ipv6.addr", "IPv6 source or destination", false),
    ("tcp.port", "TCP source or destination port", false),
    ("tcp.flags.syn", "TCP SYN flag", false),
    ("tcp.analysis.flags", "TCP expert flags", false),
    ("udp.port", "UDP source or destination port", false),
    ("dns", "Domain Name System", false),
    ("dns.qry.name", "DNS query name", false),
    ("http", "Hypertext Transfer Protocol", false),
    ("http.request.method", "HTTP request method", false),
    ("tls", "Transport Layer Security", false),
    ("tls.handshake.extensions_server_name", "TLS SNI", false),
    ("arp", "Address Resolution Protocol", false),
    ("icmp", "ICMP", false),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// A bare field.
    Exists(Field),
    Cmp(Field, Op, u64),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Check {
    Empty,
    Valid(Expr),
    /// Well-formed, but uses a field only the dissection engine knows.
    NeedsDissector {
        field: String,
        span: Range<usize>,
    },
    Invalid {
        message: String,
        span: Range<usize>,
    },
}

impl Check {
    #[cfg(test)]
    pub fn is_runnable(&self) -> bool {
        matches!(self, Check::Valid(_) | Check::Empty)
    }
}

pub fn check(src: &str) -> Check {
    if src.trim().is_empty() {
        return Check::Empty;
    }
    let toks = match lex(src) {
        Ok(t) => t,
        Err((message, span)) => return Check::Invalid { message, span },
    };
    let mut p = Parser {
        toks: &toks,
        pos: 0,
        src_len: src.len(),
        deferred: None,
    };
    let r = p.or();
    match r {
        Err((message, span)) => Check::Invalid { message, span },
        Ok(e) => {
            if let Some(t) = toks.get(p.pos) {
                return Check::Invalid {
                    message: format!("Unexpected \"{}\"", &src[t.span.clone()]),
                    span: t.span.clone(),
                };
            }
            match p.deferred {
                Some((field, span)) => Check::NeedsDissector { field, span },
                None => Check::Valid(e),
            }
        }
    }
}

impl Expr {
    /// Whether it needs to know the packets' interfaces.
    pub fn uses_interface(&self) -> bool {
        match self {
            Expr::Exists(f) | Expr::Cmp(f, _, _) => *f == Field::InterfaceId,
            Expr::Not(a) => a.uses_interface(),
            Expr::And(a, b) | Expr::Or(a, b) => a.uses_interface() || b.uses_interface(),
        }
    }
}

/// `iface` is the packet's `frame.interface_id`, which a classic pcap's packets don't have.
/// As in Wireshark, no comparison with a missing field is true, `!=` included.
pub fn eval(e: &Expr, frame_no: u64, entry: &FrameIndexEntry, iface: Option<u32>) -> bool {
    match e {
        Expr::Exists(f) => *f != Field::InterfaceId || iface.is_some(),
        Expr::Cmp(f, op, v) => {
            let x = match f {
                Field::Number => frame_no,
                Field::Len => entry.orig_len as u64,
                Field::CapLen => entry.cap_len as u64,
                Field::InterfaceId => match iface {
                    Some(i) => i as u64,
                    None => return false,
                },
            };
            match op {
                Op::Eq => x == *v,
                Op::Ne => x != *v,
                Op::Lt => x < *v,
                Op::Le => x <= *v,
                Op::Gt => x > *v,
                Op::Ge => x >= *v,
            }
        }
        Expr::Not(a) => !eval(a, frame_no, entry, iface),
        Expr::And(a, b) => eval(a, frame_no, entry, iface) && eval(b, frame_no, entry, iface),
        Expr::Or(a, b) => eval(a, frame_no, entry, iface) || eval(b, frame_no, entry, iface),
    }
}

/// The field name being typed at `cursor`, for autocomplete: all of it, though only what is
/// before the cursor is what it starts with. None where a value or an operator belongs.
pub fn field_at(src: &str, cursor: usize) -> Option<Range<usize>> {
    let part = |c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let (left, right) = (src.get(..cursor)?, src.get(cursor..)?);
    let start = left.rfind(part).map_or(0, |i| {
        i + left[i..].chars().next().map_or(1, char::len_utf8)
    });
    let end = cursor + right.find(part).unwrap_or(right.len());
    // A number, or a sign.
    if !left[start..].contains(|c: char| c.is_ascii_alphabetic()) || left[start..].starts_with('-')
    {
        return None;
    }
    let before = &src[..start];
    let last = highlight(before)
        .into_iter()
        .rev()
        .find(|(r, _)| !before[r.clone()].trim().is_empty());
    let ok = match last {
        None => true,
        Some((r, Ink::Operator)) => {
            let op = before[r].trim_end();
            let in_set = || before.rfind('{') > before.rfind('}');
            op.ends_with("${")
                || op.ends_with(['(', '!', '&', '|', '@'])
                || (op.ends_with(',') && !in_set())
                || ["and", "or", "not", "xor"].contains(
                    &op.rsplit(|c: char| !c.is_ascii_alphabetic())
                        .next()
                        .unwrap_or_default(),
                )
        }
        Some(_) => false,
    };
    ok.then_some(start..end)
}

/// What a stretch of filter text is, for colouring it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ink {
    Field,
    Operator,
    Literal,
    Function,
}

/// Splits any filter text, finished or not, into coloured stretches that cover all of it.
pub fn highlight(src: &str) -> Vec<(Range<usize>, Ink)> {
    const WORDS: &[&str] = &[
        "and",
        "or",
        "not",
        "xor",
        "eq",
        "ne",
        "gt",
        "ge",
        "lt",
        "le",
        "contains",
        "matches",
        "in",
        "any",
        "all",
        "bitand",
        "bitwise_and",
        "any_eq",
        "all_eq",
        "any_ne",
        "all_ne",
    ];
    let mut out: Vec<(Range<usize>, Ink)> = Vec::new();
    let mut i = 0;
    // The last thing was a comparison, so a bare word is a value.
    let mut value = false;
    while let Some(c) = src[i..].chars().next() {
        let start = i;
        let ink = if matches!(c, '"' | '\'') {
            i += 1;
            let mut escaped = false;
            for ch in src[i..].chars() {
                i += ch.len_utf8();
                if !escaped && ch == c {
                    break;
                }
                escaped = !escaped && ch == '\\';
            }
            Ink::Literal
        } else if c.is_alphanumeric() || c == '_' {
            i += src[i..]
                .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '-' | '/')))
                .unwrap_or(src.len() - i);
            let word = &src[start..i];
            if WORDS.contains(&word) {
                Ink::Operator
            } else if src[i..].starts_with('(') {
                Ink::Function
            } else if c.is_ascii_digit()
                || word.contains(':')
                || (value && !word.contains('.'))
                || matches!(word, "true" | "false" | "True" | "False")
            {
                Ink::Literal
            } else {
                Ink::Field
            }
        } else {
            i += c.len_utf8();
            Ink::Operator
        };
        let text = &src[start..i];
        if !text.trim().is_empty() {
            value = ink == Ink::Operator
                && !matches!(
                    text,
                    "!" | "&" | "|" | "(" | ")" | "and" | "or" | "not" | "xor"
                );
        }
        match out.last_mut() {
            Some((r, k)) if *k == ink => r.end = i,
            _ => out.push((start..i, ink)),
        }
    }
    out
}

/// Edits (one character added, removed, changed, or two swapped) from `a` to `b`, or None
/// above `max`.
fn edits(a: &[u8], b: &[u8], max: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let mut rows = [
        vec![0; b.len() + 1],
        (0..=b.len()).collect::<Vec<usize>>(),
        vec![0; b.len() + 1],
    ];
    for i in 1..=a.len() {
        rows[2][0] = i;
        let mut least = i;
        for j in 1..=b.len() {
            let same = usize::from(a[i - 1] != b[j - 1]);
            let mut d = (rows[1][j - 1] + same)
                .min(rows[1][j] + 1)
                .min(rows[2][j - 1] + 1);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d = d.min(rows[0][j - 2] + 1);
            }
            rows[2][j] = d;
            least = least.min(d);
        }
        if least > max {
            return None;
        }
        rows.rotate_left(1);
    }
    (rows[1][b.len()] <= max).then_some(rows[1][b.len()])
}

/// The field name that `typed` most likely meant.
pub fn nearest<'a>(typed: &str, names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let max = if typed.len() < 5 { 1 } else { 2 };
    names
        .filter_map(|n| {
            let d = edits(typed.as_bytes(), n.as_bytes(), max)?;
            // Among equals: a name cut short, the same protocol, then the simplest name.
            let proto = |s: &str| s.split('.').next().map(str::to_string);
            Some((
                (
                    d,
                    !n.starts_with(typed),
                    proto(typed) != proto(n),
                    n.matches('.').count(),
                    n.len(),
                ),
                n,
            ))
        })
        .min()
        .map(|(_, n)| n)
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(u64),
    /// A non-integer value (address, float, ...) only M2 fields can use.
    Lit(String),
    Op(Op),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

#[derive(Clone, Debug)]
struct Token {
    tok: Tok,
    span: Range<usize>,
}

fn lex(src: &str) -> Result<Vec<Token>, (String, Range<usize>)> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        let two = src.get(i..i + 2).unwrap_or("");
        let (tok, len) = match two {
            "&&" => (Tok::And, 2),
            "||" => (Tok::Or, 2),
            "==" => (Tok::Op(Op::Eq), 2),
            "!=" => (Tok::Op(Op::Ne), 2),
            "<=" => (Tok::Op(Op::Le), 2),
            ">=" => (Tok::Op(Op::Ge), 2),
            _ => match c {
                b'!' => (Tok::Not, 1),
                b'<' => (Tok::Op(Op::Lt), 1),
                b'>' => (Tok::Op(Op::Gt), 1),
                b'(' => (Tok::LParen, 1),
                b')' => (Tok::RParen, 1),
                b'0'..=b'9' => {
                    let mut j = i;
                    while j < b.len()
                        && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'.' | b':' | b'/'))
                    {
                        j += 1;
                    }
                    let s = &src[i..j];
                    match number(s) {
                        Some(v) => (Tok::Num(v), j - i),
                        None => (Tok::Lit(s.to_string()), j - i),
                    }
                }
                c if c.is_ascii_alphabetic() || c == b'_' => {
                    let mut j = i;
                    while j < b.len()
                        && (b[j].is_ascii_alphanumeric()
                            || b[j] == b'.'
                            || b[j] == b'_'
                            || b[j] == b'-')
                    {
                        j += 1;
                    }
                    let w = &src[i..j];
                    let t = match w {
                        "and" => Tok::And,
                        "or" => Tok::Or,
                        "not" => Tok::Not,
                        "eq" => Tok::Op(Op::Eq),
                        "ne" => Tok::Op(Op::Ne),
                        "lt" => Tok::Op(Op::Lt),
                        "le" => Tok::Op(Op::Le),
                        "gt" => Tok::Op(Op::Gt),
                        "ge" => Tok::Op(Op::Ge),
                        _ => Tok::Ident(w.to_string()),
                    };
                    (t, j - i)
                }
                _ => {
                    let ch = src[i..].chars().next().unwrap();
                    return Err((
                        format!("\"{ch}\" is not allowed here"),
                        i..i + ch.len_utf8(),
                    ));
                }
            },
        };
        i += len;
        out.push(Token {
            tok,
            span: start..i,
        });
    }
    Ok(out)
}

/// A whole number as C writes it: 0x…, 0b…, 0… (octal) or decimal.
fn number(s: &str) -> Option<u64> {
    let (digits, radix) = if let Some(d) = s.strip_prefix("0x").or(s.strip_prefix("0X")) {
        (d, 16)
    } else if let Some(d) = s.strip_prefix("0b").or(s.strip_prefix("0B")) {
        (d, 2)
    } else if let Some(d) = s.strip_prefix('0').filter(|d| !d.is_empty()) {
        (d, 8)
    } else {
        (s, 10)
    };
    u64::from_str_radix(digits, radix).ok()
}

struct Parser<'a> {
    toks: &'a [Token],
    pos: usize,
    src_len: usize,
    deferred: Option<(String, Range<usize>)>,
}

type PResult = Result<Expr, (String, Range<usize>)>;

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.tok)
    }

    fn end_span(&self) -> Range<usize> {
        self.src_len..self.src_len
    }

    fn or(&mut self) -> PResult {
        let mut l = self.and()?;
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            let r = self.and()?;
            l = Expr::Or(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn and(&mut self) -> PResult {
        let mut l = self.not()?;
        while self.peek() == Some(&Tok::And) {
            self.pos += 1;
            let r = self.not()?;
            l = Expr::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn not(&mut self) -> PResult {
        if self.peek() == Some(&Tok::Not) {
            self.pos += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> PResult {
        let Some(t) = self.toks.get(self.pos).cloned() else {
            return Err(("Expected a field or \"(\"".into(), self.end_span()));
        };
        self.pos += 1;
        match t.tok {
            Tok::LParen => {
                let e = self.or()?;
                if self.peek() != Some(&Tok::RParen) {
                    let span = self
                        .toks
                        .get(self.pos)
                        .map(|t| t.span.clone())
                        .unwrap_or(self.end_span());
                    return Err(("Missing \")\"".into(), span));
                }
                self.pos += 1;
                Ok(e)
            }
            Tok::Ident(name) => {
                let field = match name.as_str() {
                    "frame.number" => Some(Field::Number),
                    "frame.len" => Some(Field::Len),
                    "frame.cap_len" => Some(Field::CapLen),
                    "frame.interface_id" => Some(Field::InterfaceId),
                    _ => None,
                };
                if field.is_none() && self.deferred.is_none() {
                    self.deferred = Some((name.clone(), t.span.clone()));
                }
                let f = field.unwrap_or(Field::Number);
                if let Some(Tok::Op(op)) = self.peek().cloned() {
                    self.pos += 1;
                    let v = match self.toks.get(self.pos) {
                        Some(Token {
                            tok: Tok::Num(v), ..
                        }) if field.is_none() || *v <= u32::MAX as u64 => *v,
                        Some(
                            t @ Token {
                                tok: Tok::Num(v), ..
                            },
                        ) => {
                            return Err((format!("{v} is too large for {name}"), t.span.clone()));
                        }
                        // Addresses, names and floats only belong to M2 fields.
                        Some(Token {
                            tok: Tok::Ident(_) | Tok::Lit(_),
                            ..
                        }) if field.is_none() => 0,
                        Some(
                            t @ Token {
                                tok: Tok::Lit(l), ..
                            },
                        ) => {
                            return Err((format!("\"{l}\" is not a whole number"), t.span.clone()));
                        }
                        Some(t) => return Err(("Expected a number".into(), t.span.clone())),
                        None => return Err(("Expected a value".into(), self.end_span())),
                    };
                    self.pos += 1;
                    return Ok(Expr::Cmp(f, op, v));
                }
                Ok(Expr::Exists(f))
            }
            _ => Err(("Expected a field or \"(\"".into(), t.span)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_coloured_by_what_it_is() {
        let ink = |src: &str| -> Vec<(String, Ink)> {
            let h = highlight(src);
            assert_eq!(h.iter().map(|(r, _)| r.len()).sum::<usize>(), src.len());
            h.into_iter()
                .map(|(r, i)| (src[r].trim().to_string(), i))
                .collect()
        };
        use Ink::*;
        let own = |v: &[(&str, Ink)]| -> Vec<(String, Ink)> {
            v.iter().map(|(s, i)| (s.to_string(), *i)).collect()
        };
        assert_eq!(
            ink("!mdns && frame.time_relative < 0.25"),
            own(&[
                ("!", Operator),
                ("mdns", Field),
                ("&&", Operator),
                ("frame.time_relative", Field),
                ("<", Operator),
                ("0.25", Literal)
            ])
        );
        assert_eq!(
            ink("lower(http.host) contains \"a b\""),
            own(&[
                ("lower", Function),
                ("(", Operator),
                ("http.host", Field),
                (") contains", Operator),
                ("\"a b\"", Literal)
            ])
        );
        assert_eq!(ink("eth.addr == ff:ff")[2].1, Literal);
        assert_eq!(ink("http.request.method == GET")[2].1, Literal);
        // Unfinished text must not hang or panic.
        for s in ["\"", "'é", "tcp.", "é == \"ü", "\"\\"] {
            ink(s);
        }
    }

    #[test]
    fn misspelt_fields_get_a_suggestion() {
        let names = [
            "tcp.port",
            "tcp.srcport",
            "udp.port",
            "ip.proto",
            "tcp.pdu.size",
        ];
        let near = |t| nearest(t, names.iter().copied());
        assert_eq!(
            nearest("dns.qry.na", ["dns.qry.qu", "dns.qry.name"].into_iter()),
            Some("dns.qry.name")
        );
        assert_eq!(near("tcp.prot"), Some("tcp.port"));
        assert_eq!(near("tcp.port"), Some("tcp.port"));
        assert_eq!(near("ip.porto"), Some("ip.proto"));
        assert_eq!(near("quux.nothing"), None);
        assert_eq!(edits(b"abc", b"abc", 2), Some(0));
        assert_eq!(edits(b"abc", b"xyz", 2), None);
    }

    fn entry(len: u32, cap: u32) -> FrameIndexEntry {
        FrameIndexEntry {
            cap_len: cap,
            orig_len: len,
            ..Default::default()
        }
    }

    fn run(src: &str, no: u64, e: &FrameIndexEntry) -> bool {
        match check(src) {
            Check::Valid(x) => eval(&x, no, e, Some(2)),
            other => panic!("{src}: {other:?}"),
        }
    }

    #[test]
    fn subset_evaluates() {
        let e = entry(1514, 96);
        assert!(run("frame.len > 1000", 1, &e));
        assert!(run("frame.len == 1514 && frame.cap_len < 100", 1, &e));
        assert!(run("frame.number ge 10 and frame.number le 20", 15, &e));
        assert!(!run("!(frame.number == 15)", 15, &e));
        assert!(run("frame.number == 3 || frame.len == 0x5ea", 9, &e));
        assert!(run("frame.interface_id == 2", 1, &e));
        assert!(run("frame.number == 010", 8, &e) && run("frame.number == 0b11", 3, &e));
        assert!(run("frame.len", 1, &e));
        assert!(run("not frame.len < 60 and (frame.cap_len >= 96)", 1, &e));
    }

    #[test]
    fn a_missing_interface_id_matches_nothing() {
        let on = |src: &str| match check(src) {
            Check::Valid(x) => eval(&x, 1, &entry(60, 60), None),
            o => panic!("{o:?}"),
        };
        for src in [
            "frame.interface_id",
            "frame.interface_id == 0",
            "frame.interface_id != 0",
            "frame.interface_id >= 0",
        ] {
            assert!(!on(src), "{src}");
        }
        assert!(on("!(frame.interface_id == 0)"));
    }

    #[test]
    fn empty_and_errors() {
        assert_eq!(check("   "), Check::Empty);
        assert!(matches!(check("frame.len >"), Check::Invalid { .. }));
        assert!(matches!(check("(frame.len > 3"), Check::Invalid { .. }));
        assert!(matches!(check("frame.len > 3 )"), Check::Invalid { .. }));
        for bad in ["12x", "4294967296", "08", "0x100000000"] {
            let c = check(&format!("frame.len == {bad}"));
            assert!(matches!(c, Check::Invalid { .. }), "{bad}: {c:?}");
        }
        match check("frame.len @ 3") {
            Check::Invalid { span, .. } => assert_eq!(span, 10..11),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn dissector_fields_are_deferred_not_run() {
        match check("frame.len > 60 && tcp.port == 443") {
            Check::NeedsDissector { field, span } => {
                assert_eq!(field, "tcp.port");
                assert_eq!(span, 18..26);
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(check("dns"), Check::NeedsDissector { .. }));
        assert!(matches!(
            check("ip.src == 10.0.0.1"),
            Check::NeedsDissector { .. }
        ));
        assert!(!check("http").is_runnable());
    }

    #[test]
    fn autocomplete_word() {
        // `|` is the cursor.
        for (s, want) in [
            ("tc|", Some("tc")),
            ("frame.len > 3 && fra|", Some("fra")),
            ("not tc|p && udp", Some("tcp")),
            ("(!ip.s|", Some("ip.s")),
            ("len(dn|", Some("dn")),
            ("max(tcp.srcport, tc|", Some("tc")),
            ("ip.dst == ${ip.s|}", Some("ip.s")),
            ("a.b-c|", Some("a.b-c")),
            ("6lo|", Some("6lo")),
            ("frame.len > 3 |", None),
            ("tcp.port == 44|", None),
            ("tcp.flags.syn == tr|", None),
            ("tcp.port con|", None),
            ("http.host contains ex|", None),
            ("http.host == \"tc|", None),
            ("tcp.port in {80, a|", None),
            ("|", None),
        ] {
            let at = s.find('|').unwrap();
            let s = if s.matches('|').count() == 1 {
                s.replace('|', "")
            } else {
                s.into()
            };
            assert_eq!(field_at(&s, at).map(|r| &s[r]), want, "{s}");
        }
        assert_eq!(field_at("a || tc", 7), Some(5..7));
    }
}
