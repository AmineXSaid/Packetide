//! A table of statistics as it is shown: its rows sorted, those that don't have what is looked
//! for left out, and its cells as text.

use std::cmp::Ordering;

use packetide_engine::{Cell, CellKind, StatsRow, Table};

use crate::recents::thousands;

/// Columns get no wider than this many characters.
const MAX_CHARS: usize = 60;

/// A column, and whether from its greatest value down.
pub type By = (usize, bool);

pub fn is_number(kind: CellKind) -> bool {
    kind != CellKind::Text
}

/// "12.4 Mbit/s"
fn rate(bits: f64) -> String {
    const UNITS: [&str; 4] = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];
    let (mut v, mut i) = (bits, 0);
    while v >= 1000.0 && i < UNITS.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    match i {
        0 => format!("{v:.0} {}", UNITS[i]),
        _ => format!("{v:.1} {}", UNITS[i]),
    }
}

pub fn text(cell: &Cell, kind: CellKind) -> String {
    match (cell, kind) {
        (Cell::Text(t), _) => t.clone(),
        (Cell::Whole(n), CellKind::Number) => n.to_string(),
        (Cell::Whole(n), _) => thousands(*n),
        (Cell::Real(v), CellKind::Percent) => format!("{v:.1} %"),
        (Cell::Real(v), CellKind::BitRate) => rate(*v),
        (Cell::Real(v), _) => format!("{v:.6}"),
        (Cell::None, _) => String::new(),
    }
}

/// The cell for a spreadsheet: its number alone.
fn plain(cell: &Cell) -> String {
    match cell {
        Cell::Text(t) => t.clone(),
        Cell::Whole(n) => n.to_string(),
        Cell::Real(v) => v.to_string(),
        Cell::None => String::new(),
    }
}

/// The number that starts `s`: "12.50%" is 12.5. None for "-" and text.
fn number(s: &str) -> Option<f64> {
    s.trim_end_matches('%').trim().parse().ok()
}

/// Texts with numbers in them as a person sorts them: "10.0.0.9" is before "10.0.0.10".
fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
    loop {
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (None, _) => return Ordering::Less,
            (_, None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let (n, m) = (digits(a), digits(b));
                let (by, used) = if n > 0 && m > 0 {
                    let cut = |s: &'_ [u8], n: usize| {
                        let zeros = s[..n].iter().take_while(|c| **c == b'0').count();
                        s[zeros.min(n - 1)..n].to_vec()
                    };
                    let (x, y) = (cut(a, n), cut(b, m));
                    (x.len().cmp(&y.len()).then(x.cmp(&y)), (n, m))
                } else {
                    let low = |c: &u8| c.to_ascii_lowercase();
                    (low(x).cmp(&low(y)), (1, 1))
                };
                if by != Ordering::Equal {
                    return by;
                }
                (a, b) = (&a[used.0..], &b[used.1..]);
            }
        }
    }
}

/// How two cells are sorted. What has no value is always last, whichever way.
fn compare(a: &Cell, b: &Cell, kind: CellKind, down: bool) -> Ordering {
    let way = |o: Ordering| if down { o.reverse() } else { o };
    let last = |a: bool, b: bool| a.cmp(&b);
    match (a, b) {
        (Cell::Whole(a), Cell::Whole(b)) => way(a.cmp(b)),
        (Cell::Real(a), Cell::Real(b)) => way(a.total_cmp(b)),
        (Cell::Text(a), Cell::Text(b)) if kind == CellKind::Numeral => {
            match (number(a), number(b)) {
                (Some(a), Some(b)) => way(a.total_cmp(&b)),
                (a, b) => last(a.is_none(), b.is_none()),
            }
        }
        (Cell::Text(a), Cell::Text(b)) => match (a.is_empty(), b.is_empty()) {
            (false, false) => way(natural(a, b)),
            (a, b) => last(a, b),
        },
        (a, b) => last(*a == Cell::None, *b == Cell::None),
    }
}

/// Appends rows `from..to`, all of them at `depth` or under one that is, each followed by what
/// is under it.
fn sort(rows: &[StatsRow], from: usize, to: usize, kind: CellKind, by: By, out: &mut Vec<u32>) {
    let Some(first) = rows[from..to].first() else {
        return;
    };
    let depth = first.depth;
    let mut tops: Vec<usize> = (from..to).filter(|i| rows[*i].depth <= depth).collect();
    let ends: Vec<usize> = tops[1..].iter().copied().chain([to]).collect();
    let mut all: Vec<(usize, usize)> = tops.drain(..).zip(ends).collect();
    all.sort_by(|a, b| {
        let cell = |i: usize| rows[i].cells.get(by.0).unwrap_or(&Cell::None);
        compare(cell(a.0), cell(b.0), kind, by.1)
    });
    for (top, end) in all {
        out.push(top as u32);
        sort(rows, top + 1, end, kind, by, out);
    }
}

/// The rows to show, in order: those with `find` in a text, sorted by `by`.
pub fn arrange(t: &Table, by: Option<By>, find: &str) -> Vec<u32> {
    let mut order = Vec::with_capacity(t.rows.len());
    match by.filter(|b| b.0 < t.columns.len()) {
        Some(by) => sort(&t.rows, 0, t.rows.len(), t.columns[by.0].1, by, &mut order),
        None => order.extend(0..t.rows.len() as u32),
    }
    let find = find.trim().to_lowercase();
    if !find.is_empty() {
        order.retain(|i| {
            let cells = &t.rows[*i as usize].cells;
            let mut texts = cells.iter().filter_map(|c| match c {
                Cell::Text(s) => Some(s),
                _ => None,
            });
            texts.any(|s| s.to_lowercase().contains(&find))
        });
    }
    order
}

/// How wide each column's text is, in characters. Long tables are measured by their first rows
/// and some of the others.
pub fn widths(t: &Table) -> Vec<usize> {
    let step = (t.rows.len() / 2000).max(1);
    let mut all: Vec<usize> = t.columns.iter().map(|c| c.0.chars().count()).collect();
    for r in t.rows.iter().take(500).chain(t.rows.iter().step_by(step)) {
        for (i, (cell, w)) in r.cells.iter().zip(&mut all).enumerate() {
            let indent = if i == 0 { 2 * r.depth as usize } else { 0 };
            let n = indent + text(cell, t.columns[i].1).chars().count();
            *w = (*w).max(n.min(MAX_CHARS));
        }
    }
    all
}

/// A line that a spreadsheet takes apart into columns when it is pasted.
pub fn tabbed(cells: impl Iterator<Item = String>) -> String {
    let one_line = |c: String| c.replace(['\t', '\r', '\n'], " ");
    cells.map(one_line).collect::<Vec<_>>().join("\t") + "\n"
}

/// `order`'s rows for a spreadsheet, under the columns' titles.
pub fn for_sheet(t: &Table, order: &[u32]) -> String {
    let mut out = tabbed(t.columns.iter().map(|c| c.0.clone()));
    for i in order {
        out += &tabbed(t.rows[*i as usize].cells.iter().map(plain));
    }
    out
}

/// One row as text, its cells apart by tabs.
pub fn row_text(t: &Table, row: usize) -> String {
    let cells = t.rows[row].cells.iter().zip(&t.columns);
    let texts: Vec<_> = cells.map(|(c, (_, kind))| text(c, *kind)).collect();
    texts.join("\t")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(kind: CellKind, rows: &[(u16, &str, Cell)]) -> Table {
        Table {
            columns: vec![("Name".into(), CellKind::Text), ("Value".into(), kind)],
            rows: rows
                .iter()
                .map(|(depth, name, v)| StatsRow {
                    depth: *depth,
                    cells: vec![Cell::Text(name.to_string()), v.clone()],
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn what_is_under_a_row_stays_there() {
        let n = Cell::Whole;
        let t = table(
            CellKind::Count,
            &[
                (0, "eth", n(5)),
                (1, "ip", n(1)),
                (2, "udp", n(1)),
                (1, "ipv6", n(4)),
                (0, "sll", n(9)),
            ],
        );
        assert_eq!(arrange(&t, Some((1, true)), ""), [4, 0, 3, 1, 2]);
        assert_eq!(arrange(&t, Some((1, false)), ""), [0, 1, 2, 3, 4]);
        assert_eq!(arrange(&t, None, "IP"), [1, 3]);
        assert_eq!(arrange(&t, Some((7, true)), ""), [0, 1, 2, 3, 4]);
        assert!(arrange(&Table::default(), Some((0, true)), "").is_empty());
    }

    #[test]
    fn what_has_no_value_is_last() {
        let t = |s: &str| Cell::Text(s.into());
        let texts = table(
            CellKind::Numeral,
            &[
                (0, "a", t("-")),
                (0, "b", t("9.5%")),
                (0, "c", t("10%")),
                (0, "d", t("")),
            ],
        );
        assert_eq!(arrange(&texts, Some((1, true)), ""), [2, 1, 0, 3]);
        assert_eq!(arrange(&texts, Some((1, false)), ""), [1, 2, 0, 3]);
        let some = table(
            CellKind::Number,
            &[(0, "a", Cell::None), (0, "b", Cell::Whole(3))],
        );
        assert_eq!(arrange(&some, Some((1, true)), ""), [1, 0]);
        assert_eq!(arrange(&some, Some((1, false)), ""), [1, 0]);
    }

    #[test]
    fn addresses_sort_by_their_numbers() {
        use Ordering::*;
        assert_eq!(natural("10.0.0.9", "10.0.0.10"), Less);
        assert_eq!(natural("10.0.0.10", "10.0.0.10"), Equal);
        assert_eq!(natural("Eth0", "eth"), Greater);
        assert_eq!(natural("a007", "a7b"), Less);
        assert_eq!(natural("", "0"), Less);
    }

    #[test]
    fn cells_read_well_and_copy_exactly() {
        assert_eq!(text(&Cell::Whole(12_345), CellKind::Bytes), "12,345");
        assert_eq!(text(&Cell::Whole(12_345), CellKind::Number), "12345");
        assert_eq!(text(&Cell::Real(12.345), CellKind::Percent), "12.3 %");
        assert_eq!(
            text(&Cell::Real(2_500_000.0), CellKind::BitRate),
            "2.5 Mbit/s"
        );
        assert_eq!(text(&Cell::Real(0.0), CellKind::BitRate), "0 bit/s");
        let t = table(CellKind::BitRate, &[(0, "a	b", Cell::Real(1500.5))]);
        assert_eq!(
            for_sheet(&t, &[0]),
            "Name	Value
a b	1500.5
"
        );
        assert_eq!(widths(&t), [4, 10]);
    }
}
