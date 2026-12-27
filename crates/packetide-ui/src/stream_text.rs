//! The bytes of a followed stream as lines of text: wrapped to the view, with a new line
//! wherever the other side speaks. Every line knows its bytes, so that what is selected,
//! searched and saved are the bytes themselves.

use std::fmt::Write as _;
use std::ops::Range;

/// How the bytes are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Show {
    Ascii,
    Utf8,
    Hex,
    Raw,
}

/// What one packet added.
struct Part {
    start: usize,
    frame: u32,
    from_server: bool,
    /// Bytes its side has sent before.
    before: u64,
}

/// A line: its bytes, without the end of line.
type Line = Range<u32>;

/// A piece of a line on screen.
#[derive(Debug, PartialEq)]
pub struct Cell {
    /// Bytes of the line's text, and columns.
    pub len: usize,
    pub cols: usize,
    /// The byte it stands for.
    pub byte: Option<usize>,
    /// There is no character for it.
    pub dim: bool,
}

pub struct StreamText {
    data: Vec<u8>,
    parts: Vec<Part>,
    /// Bytes from the client and from the server.
    totals: [u64; 2],
    show: Show,
    /// Only what this side sent: true for the server.
    only: Option<bool>,
    cols: usize,
    lines: Vec<Line>,
    /// Bytes laid out. More of them can go on in the last line.
    laid: usize,
    open: bool,
}

const HEX_ROW: usize = 16;
const TAB: usize = 4;

fn char_at(b: &[u8]) -> (Option<char>, usize) {
    let n = match b[0] {
        0..0x80 => return (Some(b[0] as char), 1),
        0xc2..0xe0 => 2,
        0xe0..0xf0 => 3,
        0xf0..0xf5 => 4,
        _ => return (None, 1),
    };
    match b.get(..n).and_then(|b| std::str::from_utf8(b).ok()) {
        Some(s) => (s.chars().next(), n),
        None => (None, 1),
    }
}

/// What shows for a character, and its columns.
fn glyph(c: Option<char>, show: Show) -> (char, usize, bool) {
    match c {
        Some(' '..='~') => (c.unwrap_or(' '), 1, false),
        Some(c) if show == Show::Utf8 && !c.is_control() => {
            // East Asian scripts and pictures take two columns.
            let wide = matches!(c as u32, 0x1100..0x1160 | 0x2e80..0xa4d0 | 0xac00..0xd7a4
                | 0xf900..0xfb00 | 0xfe30..0xfe70 | 0xff00..0xff61 | 0x1f300..0x1fb00 | 0x20000..);
            (c, 1 + usize::from(wide), false)
        }
        _ => ('·', 1, true),
    }
}

impl StreamText {
    pub fn new(show: Show) -> Self {
        Self {
            data: Vec::new(),
            parts: Vec::new(),
            totals: [0; 2],
            show,
            only: None,
            cols: 80,
            lines: Vec::new(),
            laid: 0,
            open: false,
        }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Bytes the client sent, and the server.
    pub fn totals(&self) -> [u64; 2] {
        self.totals
    }

    pub fn lines(&self) -> usize {
        self.lines.len()
    }

    pub fn show(&self) -> Show {
        self.show
    }

    pub fn only(&self) -> Option<bool> {
        self.only
    }

    /// Adds what packet `frame` (from 1) brought.
    pub fn push(&mut self, from_server: bool, frame: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let total = &mut self.totals[usize::from(from_server)];
        self.parts.push(Part {
            start: self.data.len(),
            frame,
            from_server,
            before: *total,
        });
        *total += data.len() as u64;
        self.data.extend_from_slice(data);
    }

    pub fn set(&mut self, show: Show, only: Option<bool>, cols: usize) {
        let cols = cols.max(20);
        if (self.show, self.only, self.cols) != (show, only, cols) {
            (self.show, self.only, self.cols) = (show, only, cols);
            self.lines.clear();
            self.laid = 0;
            self.open = false;
        }
        self.lay();
    }

    fn part(&self, at: usize) -> usize {
        self.parts.partition_point(|p| p.start <= at).max(1) - 1
    }

    /// The packet (from 1) that brought byte `at`, and whether the server sent it.
    pub fn origin(&self, at: usize) -> Option<(u32, bool)> {
        let p = self.parts.get(self.part(at))?;
        (at < self.data.len()).then_some((p.frame, p.from_server))
    }

    /// Where what one side says from byte `at` on ends.
    fn block_end(&self, at: usize) -> usize {
        let i = self.part(at);
        let side = self.parts[i].from_server;
        let next = self.parts[i..].iter().find(|p| p.from_server != side);
        next.map_or(self.data.len(), |p| p.start)
    }

    fn hidden(&self, from_server: bool) -> bool {
        self.only.is_some_and(|o| o != from_server)
    }

    /// Lays out what isn't yet.
    fn lay(&mut self) {
        let mut at = self.laid;
        if at == self.data.len() {
            return;
        }
        // The last line may go on, if the same side does.
        if self.open
            && let Some(last) = self.lines.last()
            && self.block_end(last.start as usize) > at
        {
            at = last.start as usize;
            self.lines.pop();
        }
        self.open = false;
        while at < self.data.len() {
            let end = self.block_end(at);
            if self.hidden(self.parts[self.part(at)].from_server) {
                at = end;
                continue;
            }
            while at < end {
                let (len, next) = self.line(&self.data[at..end]);
                self.lines.push(at as u32..(at + len) as u32);
                at += next;
                self.open = len == next;
            }
        }
        self.laid = at;
    }

    /// The first line of `b`: its length, and where the next one starts.
    fn line(&self, b: &[u8]) -> (usize, usize) {
        let whole = |n: usize| (n.min(b.len()), n.min(b.len()));
        match self.show {
            Show::Hex => return whole(HEX_ROW),
            Show::Raw => return whole(self.cols / 2),
            _ => {}
        }
        let (mut i, mut col) = (0, 0);
        while i < b.len() {
            let (c, n) = match self.show {
                Show::Utf8 => char_at(&b[i..]),
                _ => (Some(b[i] as char), 1),
            };
            let w = match c {
                Some('\n') => return (i, i + 1),
                Some('\r') if b.get(i + 1) == Some(&b'\n') => return (i, i + 2),
                Some('\t') => TAB,
                c => glyph(c, self.show).1,
            };
            if col + w > self.cols {
                break;
            }
            col += w;
            i += n;
        }
        (i, i)
    }

    /// Whether the server sent line `i`.
    pub fn is_server(&self, i: usize) -> bool {
        let at = self.lines[i].start as usize;
        self.parts[self.part(at)].from_server
    }

    /// Line `i` as it shows.
    pub fn row(&self, i: usize) -> (String, Vec<Cell>) {
        let mut text = String::new();
        let mut cells = Vec::new();
        let Some(line) = self.lines.get(i) else {
            return (text, cells);
        };
        let line = line.start as usize..line.end as usize;
        let mut put = |s: &str, cols: usize, byte: Option<usize>, dim: bool| {
            text.push_str(s);
            let len = s.len();
            cells.push(Cell {
                len,
                cols,
                byte,
                dim,
            });
        };
        match self.show {
            Show::Hex => {
                let p = &self.parts[self.part(line.start)];
                let offset = p.before + (line.start - p.start) as u64;
                let margin = if p.from_server { "    " } else { "" };
                let head = format!("{margin}{offset:08X}  ");
                put(&head, head.len(), None, true);
                for k in 0..HEX_ROW {
                    let at = line.start + k;
                    let gap = if k == 7 { "  " } else { " " };
                    let (s, byte) = if at < line.end {
                        (format!("{:02x}{gap}", self.data[at]), Some(at))
                    } else {
                        (format!("  {gap}"), None)
                    };
                    put(&s, s.len(), byte, false);
                }
                put(" ", 1, None, false);
                for (k, at) in line.enumerate() {
                    if k == 8 {
                        put(" ", 1, None, false);
                    }
                    let (c, _, dim) = glyph(Some(self.data[at] as char), Show::Ascii);
                    put(c.encode_utf8(&mut [0; 4]), 1, Some(at), dim);
                }
            }
            Show::Raw => {
                for at in line {
                    put(&format!("{:02x}", self.data[at]), 2, Some(at), false);
                }
            }
            Show::Ascii | Show::Utf8 => {
                let mut at = line.start;
                while at < line.end {
                    let (c, n) = match self.show {
                        Show::Utf8 => char_at(&self.data[at..line.end]),
                        _ => (Some(self.data[at] as char), 1),
                    };
                    if c == Some('\t') {
                        put(&" ".repeat(TAB), TAB, Some(at), false);
                    } else {
                        let (c, cols, dim) = glyph(c, self.show);
                        put(c.encode_utf8(&mut [0; 4]), cols, Some(at), dim);
                    }
                    at += n;
                }
            }
        }
        (text, cells)
    }

    /// The byte that a caret at `x` columns into line `i` is before.
    pub fn byte_at(&self, i: usize, x: f32) -> usize {
        let Some(line) = self.lines.get(i) else {
            return self.data.len();
        };
        let (_, cells) = self.row(i);
        let mut col = 0;
        let mut after = line.start as usize;
        for c in &cells {
            if let Some(b) = c.byte {
                if x < col as f32 + c.cols as f32 / 2.0 {
                    return b;
                }
                after = b + 1;
            }
            col += c.cols;
        }
        after.max(line.start as usize).min(line.end as usize)
    }

    /// The line that shows byte `at`.
    pub fn line_of(&self, at: usize) -> usize {
        let i = self.lines.partition_point(|l| l.start as usize <= at);
        i.saturating_sub(1)
    }

    /// The bytes that show within `range`, one stretch per change of sides.
    fn blocks(&self, range: Range<usize>) -> Vec<(Range<usize>, bool)> {
        let mut out = Vec::new();
        let mut at = range.start;
        while at < range.end.min(self.data.len()) {
            let end = self.block_end(at).min(range.end);
            let side = self.parts[self.part(at)].from_server;
            if !self.hidden(side) {
                out.push((at..end, side));
            }
            at = end;
        }
        out
    }

    /// The bytes of `range` as text, not wrapped.
    pub fn text(&self, range: Range<usize>) -> String {
        let mut out = String::new();
        if range.is_empty() {
            return out;
        }
        if self.show == Show::Hex {
            for i in self.line_of(range.start)..self.lines.len() {
                if self.lines[i].start as usize >= range.end {
                    break;
                }
                out.push_str(self.row(i).0.trim_end());
                out.push('\n');
            }
            return out;
        }
        for (block, _) in self.blocks(range) {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            let b = &self.data[block];
            match self.show {
                Show::Raw => {
                    for b in b {
                        let _ = write!(out, "{b:02x}");
                    }
                }
                Show::Utf8 => out.push_str(&String::from_utf8_lossy(b).replace("\r\n", "\n")),
                _ => out.extend(b.iter().enumerate().filter_map(|(i, c)| match c {
                    b'\r' if b.get(i + 1) == Some(&b'\n') => None,
                    b' '..=b'~' | b'\n' | b'\t' => Some(*c as char),
                    _ => Some('.'),
                })),
            }
        }
        out
    }

    /// What is saved: the bytes themselves if those are shown, or else the text.
    pub fn file(&self) -> Vec<u8> {
        let all = 0..self.data.len();
        match self.show {
            Show::Raw => {
                let blocks = self.blocks(all).into_iter();
                blocks.flat_map(|(r, _)| self.data[r].to_vec()).collect()
            }
            _ => self.text(all).into_bytes(),
        }
    }

    /// The next match of `re` from byte `from` on, or the last one before it, going on at the
    /// other end.
    pub fn find(&self, re: &regex::bytes::Regex, from: usize, back: bool) -> Option<Range<usize>> {
        let shows = |r: &Range<usize>| {
            !r.is_empty() && !self.hidden(self.parts[self.part(r.start)].from_server)
        };
        let from = from.min(self.data.len());
        if back {
            let (mut before, mut last) = (None, None);
            for r in re.find_iter(&self.data).map(|m| m.range()).filter(shows) {
                if r.start < from {
                    before = Some(r.clone());
                }
                last = Some(r);
            }
            return before.or(last);
        }
        let mut at = from;
        while let Some(m) = re.find_at(&self.data, at) {
            if shows(&m.range()) {
                return Some(m.range());
            }
            at = m.end().max(m.start() + 1);
            if at > self.data.len() {
                break;
            }
        }
        re.find_iter(&self.data).map(|m| m.range()).find(shows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(t: &StreamText) -> Vec<String> {
        (0..t.lines()).map(|i| t.row(i).0).collect()
    }

    fn talk(show: Show, cols: usize) -> StreamText {
        let mut t = StreamText::new(show);
        t.push(false, 4, b"GET / HTTP/1.1\r\nHost: a.");
        t.set(show, None, cols);
        t.push(false, 5, b"example\r\n\r\n");
        t.set(show, None, cols);
        t.push(true, 6, b"200\tOK\n\x00\xc3\xa9");
        t.set(show, None, cols);
        t
    }

    #[test]
    fn lines_wrap_and_sides_change_on_a_new_one() {
        let t = talk(Show::Ascii, 80);
        assert_eq!(
            rows(&t),
            ["GET / HTTP/1.1", "Host: a.example", "", "200    OK", "···"]
        );
        assert_eq!((t.is_server(2), t.is_server(3)), (false, true));
        assert_eq!(rows(&talk(Show::Utf8, 80))[4], "·é");
        // Laid out as it came in or all at once: the same.
        for show in [Show::Ascii, Show::Utf8, Show::Hex, Show::Raw] {
            let mut t = talk(show, 25);
            let pieces = rows(&t);
            t.set(show, None, 80);
            t.set(show, None, 25);
            assert_eq!(rows(&t), pieces);
        }
        let mut long = StreamText::new(Show::Ascii);
        long.push(true, 1, &[b'x'; 45]);
        long.set(Show::Ascii, None, 20);
        assert_eq!(
            rows(&long).iter().map(String::len).collect::<Vec<_>>(),
            [20, 20, 5]
        );
    }

    #[test]
    fn a_side_can_be_shown_alone() {
        let mut t = talk(Show::Ascii, 80);
        t.set(Show::Ascii, Some(true), 80);
        assert_eq!(rows(&t), ["200    OK", "···"]);
        assert_eq!(t.file(), b"200\tOK\n...");
        t.set(Show::Raw, Some(true), 80);
        assert_eq!(t.file(), b"200\tOK\n\x00\xc3\xa9");
        assert_eq!(t.totals(), [35, 10]);
    }

    #[test]
    fn hex_counts_each_side_for_itself() {
        let t = talk(Show::Hex, 80);
        let r = rows(&t);
        assert_eq!(
            r[1],
            "00000010  48 6f 73 74 3a 20 61 2e  65 78 61 6d 70 6c 65 0d  Host: a. example·"
        );
        assert!(r[3].starts_with("    00000000  32 30 30 09"), "{}", r[3]);
        assert_eq!(r[3].find('·').unwrap() - 4, r[1].find("Host").unwrap() + 3);
    }

    #[test]
    fn places_lead_to_bytes_and_back() {
        let t = talk(Show::Ascii, 80);
        assert_eq!(t.origin(0), Some((4, false)));
        assert_eq!(t.origin(26), Some((5, false)));
        assert_eq!(t.origin(35), Some((6, true)));
        assert_eq!(t.origin(45), None);
        assert_eq!(
            (t.byte_at(0, 0.0), t.byte_at(0, 2.6), t.byte_at(0, 99.0)),
            (0, 3, 14)
        );
        assert_eq!(t.line_of(t.byte_at(1, 3.0)), 1);
        assert_eq!(t.text(4..20), "/ HTTP/1.1\nHost");
        assert_eq!(t.text(30..38), "e\n\n200");
        let x = talk(Show::Hex, 80);
        assert_eq!(x.byte_at(1, 13.2), 17);
    }

    #[test]
    fn matches_go_round_and_keep_to_what_shows() {
        let mut t = talk(Show::Ascii, 80);
        let re = regex::bytes::Regex::new("(?i)e").unwrap();
        assert_eq!(t.find(&re, 0, false), Some(1..2));
        assert_eq!(t.find(&re, 2, false), Some(24..25));
        assert_eq!(t.find(&re, 31, false), Some(1..2));
        assert_eq!(t.find(&re, 1, true), Some(30..31));
        t.set(Show::Ascii, Some(true), 80);
        assert_eq!(t.find(&re, 0, false), None);
    }
}
