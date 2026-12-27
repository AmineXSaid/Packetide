//! What the user sets for the dissection: preferences over those of their Wireshark profile,
//! Decode As rules, and the packet list's own columns. Kept in a JSON file next to the
//! settings, and readable from anywhere in the UI.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};

use packetide_engine::Opt;
use serde::{Deserialize, Serialize};

/// More columns than anyone reads; each costs time on every row shown.
pub const MAX_COLUMNS: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Values by name (`tls.keylog_file`), over the profile's.
    pub prefs: BTreeMap<String, String>,
    /// Rows added to the profile's tables, by name (`uat:esp_sa`).
    pub tables: BTreeMap<String, Vec<Vec<Cell>>>,
    pub decode_as: Vec<Rule>,
    pub columns: Vec<Column>,
    /// Passwords: never written to the file, as Wireshark never does.
    #[serde(skip)]
    pub passwords: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    pub text: String,
    /// Bytes in hex, which go without quotes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hex: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    /// `tcp.port`, and in words: `TCP port`.
    pub table: String,
    pub title: String,
    /// `8888` or `8000-8080`; empty for a table without values.
    pub value: String,
    /// The protocol's filter name.
    pub protocol: String,
}

impl Rule {
    fn option(&self) -> String {
        match self.value.trim() {
            "" => format!("{},{}", self.table, self.protocol),
            v => format!("{}=={v},{}", self.table, self.protocol),
        }
    }

    /// Both are about the same packets.
    pub fn same_place(&self, other: &Self) -> bool {
        self.table == other.table && self.value.trim() == other.value.trim()
    }
}

/// A column of the packet list: a field, several with `||` between them, or an expression.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Column {
    pub title: String,
    pub field: String,
}

/// A table's row as a line of Wireshark's file for it. Other characters than plain ones, and
/// the `\` of a Windows path, are written as bytes in hex, which it reads back.
fn row(cells: &[Cell]) -> String {
    let mut out = String::new();
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if c.hex {
            out.extend(c.text.chars().filter(char::is_ascii_hexdigit));
            continue;
        }
        out.push('"');
        for b in c.text.bytes() {
            match b {
                b'"' | b'\\' => out.push_str(&format!("\\x{b:02x}")),
                b' '..=b'~' => out.push(b as char),
                _ => out.push_str(&format!("\\x{b:02x}")),
            }
        }
        out.push('"');
    }
    out
}

impl Options {
    /// What the engine is given, in an order that stays the same.
    pub fn for_engine(&self) -> Vec<Opt> {
        self.named().into_iter().map(|(_, o)| o).collect()
    }

    /// The same, each with the preference's or table's name, or the rule's place.
    pub fn named(&self) -> Vec<(Source, Opt)> {
        let mut out = Vec::new();
        for (k, v) in self.prefs.iter().chain(&self.passwords) {
            out.push((Source::Pref(k.clone()), Opt::Pref(format!("{k}:{v}"))));
        }
        for (k, rows) in &self.tables {
            for (i, r) in rows.iter().enumerate() {
                let o = Opt::Pref(format!("{k}:{}", row(r)));
                out.push((Source::Row(k.clone(), i), o));
            }
        }
        for (i, r) in self.decode_as.iter().enumerate() {
            out.push((Source::Rule(i), Opt::DecodeAs(r.option())));
        }
        out
    }

    /// Adds `rule`, in place of one about the same packets.
    pub fn decode(&mut self, rule: Rule) {
        match self.decode_as.iter_mut().find(|r| r.same_place(&rule)) {
            Some(r) => *r = rule,
            None => self.decode_as.push(rule),
        }
    }

    fn sane(mut self) -> Self {
        self.columns.retain(|c| !c.field.trim().is_empty());
        self.columns.truncate(MAX_COLUMNS);
        self
    }
}

/// Where one of the engine's options comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Pref(String),
    Row(String, usize),
    Rule(usize),
}

static CURRENT: LazyLock<RwLock<Arc<Options>>> = LazyLock::new(Default::default);

pub fn get() -> Arc<Options> {
    CURRENT.read().unwrap().clone()
}

fn store_path() -> PathBuf {
    packetide_core::cache::default_cache_root().with_file_name("options.json")
}

fn read(p: &Path) -> Options {
    let b = std::fs::read(p).ok();
    b.and_then(|b| serde_json::from_slice::<Options>(&b).ok())
        .unwrap_or_default()
        .sane()
}

fn write(p: &Path, o: &Options) -> std::io::Result<()> {
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = p.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut how = std::fs::OpenOptions::new();
    how.write(true).create_new(true);
    // It can have keys in it.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    let mut f = how.open(&tmp)?;
    std::io::Write::write_all(&mut f, &serde_json::to_vec_pretty(o)?)?;
    drop(f);
    packetide_core::cache::replace_file(&tmp, p)
}

pub fn load() {
    *CURRENT.write().unwrap() = Arc::new(read(&store_path()));
}

/// Makes `o` current and saves it. An error means it is lost at exit.
pub fn set(o: Options) -> std::io::Result<()> {
    let o = Arc::new(o.sane());
    *CURRENT.write().unwrap() = o.clone();
    write(&store_path(), &o)
}

#[cfg(test)]
mod tests {
    use super::{Cell, Column, Opt, Options, Rule, Source, read, row, write};

    fn cell(text: &str, hex: bool) -> Cell {
        Cell {
            text: text.into(),
            hex,
        }
    }

    #[test]
    fn a_row_is_a_line_of_wiresharks_file() {
        let r = [
            cell("IPv4", false),
            cell("", false),
            cell("C:\\k \"é\"", false),
            cell("ab:CD 12", true),
            cell("", true),
        ];
        assert_eq!(row(&r), r#""IPv4","","C:\x5ck \x22\xc3\xa9\x22",abCD12,"#);
    }

    #[test]
    fn the_engine_gets_every_option_and_each_is_found_again() {
        let rule = |value: &str, protocol: &str| Rule {
            table: "tcp.port".into(),
            value: value.into(),
            protocol: protocol.into(),
            ..Rule::default()
        };
        let mut o = Options::default();
        o.prefs.insert("tls.keylog_file".into(), "C:\\k".into());
        o.tables
            .insert("uat:esp_sa".into(), vec![vec![cell("IPv4", false)]]);
        o.decode(rule("80", "tls"));
        o.decode(rule("81", "tls"));
        o.decode(rule("80 ", "http"));
        assert_eq!(
            o.named(),
            [
                (
                    Source::Pref("tls.keylog_file".into()),
                    Opt::Pref("tls.keylog_file:C:\\k".into())
                ),
                (
                    Source::Row("uat:esp_sa".into(), 0),
                    Opt::Pref("uat:esp_sa:\"IPv4\"".into())
                ),
                (Source::Rule(0), Opt::DecodeAs("tcp.port==80,http".into())),
                (Source::Rule(1), Opt::DecodeAs("tcp.port==81,tls".into())),
            ]
        );
        let none = Rule {
            table: "tls.alpn".into(),
            protocol: "http2".into(),
            ..Rule::default()
        };
        assert_eq!(none.option(), "tls.alpn,http2");
    }

    #[test]
    fn they_are_kept_without_passwords() {
        let dir = std::env::temp_dir().join(format!("packetide-options-{}", std::process::id()));
        let p = dir.join("options.json");
        let mut o = Options::default();
        o.passwords.insert("a.b".into(), "secret".into());
        o.columns.push(Column {
            title: "Port".into(),
            field: "tcp.port".into(),
        });
        write(&p, &o).unwrap();
        assert!(!std::fs::read_to_string(&p).unwrap().contains("secret"));
        assert_eq!(read(&p).columns, o.columns);
        assert!(read(&p).passwords.is_empty());
        std::fs::write(&p, "{\"columns\":[{}]").unwrap();
        assert_eq!(read(&p), Options::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
