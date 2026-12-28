use packetide_ipc::*;

fn slice() -> ProtoSlice {
    ProtoSlice {
        first: 65,
        frames: 70,
        sets: vec![(0, vec![u64::MAX, 0b11_1111]), (300, vec![1, 0])],
    }
}

#[test]
fn every_request_and_message_round_trips() {
    let reqs = vec![
        Request::Advance(u32::MAX),
        Request::Tree {
            req: 1,
            frame: 7,
            file_off: 1 << 40,
            parent: 3,
            parent_abbrev: "ip".into(),
        },
        Request::Bytes {
            req: 2,
            frame: 7,
            file_off: 99,
        },
        Request::CheckFilter {
            req: 3,
            expr: "tcp.port == 443 && ip".into(),
        },
        Request::Fields { req: 4 },
        Request::ApplyFilter {
            req: 5,
            from: 10,
            selected: 7,
            expr: "dns".into(),
        },
        Request::Cancel { req: 5 },
        Request::Export {
            req: 30,
            what: Export {
                path: "/tmp/ä b.pcapng".into(),
                what: ExportKind::Packets {
                    which: Which {
                        displayed: true,
                        marked: false,
                        runs: vec![(1, 5), (9, 9)],
                    },
                    format: "pcapng".into(),
                    compress: true,
                    needed: true,
                    keys: false,
                },
            },
        },
        Request::Export {
            req: 31,
            what: Export {
                path: "a.csv".into(),
                what: ExportKind::Text {
                    which: Which::default(),
                    format: TextFormat::Csv,
                    summary: true,
                    details: false,
                    bytes: true,
                    time: Clock::UtcDate,
                    columns: vec![
                        ("No.".into(), "%m".into()),
                        ("a \"b\" \\, c".into(), "%Cus:tcp.len:0:R".into()),
                    ],
                },
            },
        },
        Request::Export {
            req: 32,
            what: Export {
                path: "out".into(),
                what: ExportKind::Objects {
                    displayed: false,
                    rows: vec![0, 4],
                    folder: true,
                },
            },
        },
        Request::Export {
            req: 33,
            what: Export {
                path: "keys.log".into(),
                what: ExportKind::Keys,
            },
        },
        Request::Stats {
            req: 20,
            displayed: true,
            what: Stats::Tree("someip_messages".into()),
        },
        Request::Stats {
            req: 21,
            displayed: false,
            what: Stats::Series(Series {
                unit: Unit::Load,
                interval_us: 1_000_000,
                filter: "ip".into(),
                field: "smb.time".into(),
            }),
        },
        Request::Rows {
            req: 6,
            first: 9,
            count: 64,
        },
        Request::FieldAt {
            req: 7,
            frame: 9,
            file_off: 1 << 40,
            source: 1,
            offset: 53,
        },
        Request::Protos(slice()),
        Request::Find {
            req: 8,
            from: 1,
            to: u32::MAX,
            selected: 4,
            place: FindIn::Details,
            how: FindHow {
                case: true,
                regex: false,
                displayed: true,
            },
            what: "GET".into(),
        },
        Request::FindField {
            req: 9,
            frame: 4,
            file_off: 1 << 40,
            how: FindHow {
                regex: true,
                ..Default::default()
            },
            what: "GET|POST".into(),
        },
        Request::Follow {
            req: 10,
            frame: 4,
            stream: None,
            protocol: "tcp".into(),
        },
        Request::Follow {
            req: 11,
            frame: 0,
            stream: Some((3, Some(5))),
            protocol: "http2".into(),
        },
        Request::Cells {
            req: 7,
            filters: true,
            frames: vec![1, 900],
            columns: vec!["tcp.port".into(), "udp.port || frame.len + 1".into()],
        },
        Request::DecodeAs {
            req: 8,
            frame: 3,
            file_off: 1 << 40,
        },
        Request::Options(vec![
            Opt::Pref("tls.keylog_file:/k".into()),
            Opt::DecodeAs("tcp.port==8888,http".into()),
        ]),
        Request::Mark {
            what: MarkKind::TimeReference,
            on: true,
            runs: vec![(7, 7)],
        },
        Request::Mark {
            what: MarkKind::Mark,
            on: false,
            runs: vec![(1, u32::MAX), (3, 9)],
        },
        Request::Quit,
    ];
    let mut wire = Vec::new();
    for r in &reqs {
        wire.extend(r.encode());
    }
    let mut cur = wire.as_slice();
    for r in &reqs {
        assert_eq!(Request::read_from(&mut cur).unwrap().as_ref(), Some(r));
    }
    assert_eq!(Request::read_from(&mut cur).unwrap(), None);

    let msgs = vec![
        Message::Hello {
            ipc_version: IPC_VERSION,
            abi: "x".into(),
            protos: vec!["eth".into(), "ip".into()],
            config: vec![
                ConfigInput {
                    kind: ConfigKind::Dir,
                    path: "/home/u/.config/wireshark".into(),
                },
                ConfigInput {
                    kind: ConfigKind::File,
                    path: "keys.log".into(),
                },
            ],
        },
        Message::Cells {
            req: 7,
            rows: vec![vec!["80".into(), "".into()], vec!["".into(), "61".into()]],
        },
        Message::DecodeAs {
            req: 8,
            tables: vec![DecodeTable {
                table: "tcp.port".into(),
                title: "TCP port".into(),
                values: vec![DecodeValue {
                    value: "80".into(),
                    label: "source (80)".into(),
                    now: "http".into(),
                }],
                choices: vec![Choice {
                    value: "http".into(),
                    label: "HTTP".into(),
                }],
            }],
        },
        Message::Prefs(Prefs {
            refused: vec![(1, "no".into())],
            modules: vec![PrefModule {
                name: "esp".into(),
                title: "ESP".into(),
                under: "Protocols".into(),
                prefs: vec![
                    Pref {
                        name: "esp.mode".into(),
                        kind: PrefKind::Choice,
                        value: "b".into(),
                        choices: vec![Choice {
                            value: "b".into(),
                            label: "Both".into(),
                        }],
                        ..Pref::default()
                    },
                    Pref {
                        name: "uat:esp_sa".into(),
                        kind: PrefKind::Table,
                        columns: vec![
                            PrefColumn {
                                title: "SPI".into(),
                                ..PrefColumn::default()
                            },
                            PrefColumn {
                                title: "Key".into(),
                                hex: true,
                                ..PrefColumn::default()
                            },
                        ],
                        rows: vec![vec!["0x1".into(), "ABCD".into()]],
                        ..Pref::default()
                    },
                ],
            }],
        }),
        Message::Rows {
            req: 6,
            first: 9,
            rows: vec![
                Some(FinalRow {
                    src: "10.0.0.1".into(),
                    info: "GET / → 200".into(),
                    color: Some(Color {
                        fg: [1, 2, 3],
                        bg: [4, 5, 0xffff],
                    }),
                    severity: 6,
                    conversation: 70_000,
                    ..Default::default()
                }),
                None,
                Some(FinalRow::default()),
            ],
        },
        Message::Slice {
            first: 4097,
            rows: vec![
                Row {
                    src: "10.0.0.1".into(),
                    dst: "10.0.0.2".into(),
                    protocol: "DNS".into(),
                    info: "Standard query 0x1 A example.com".into(),
                    quarantined: false,
                },
                Row {
                    quarantined: true,
                    ..Default::default()
                },
            ],
        },
        Message::Pass1Done { frames: 12 },
        Message::Protos(slice()),
        Message::Marks {
            first: 65,
            runs: vec![
                MarkRun {
                    frames: 70_000,
                    color: Some(Color {
                        fg: [1, 2, 3],
                        bg: [4, 5, 6],
                    }),
                    severity: 6,
                },
                MarkRun {
                    frames: 1,
                    ..Default::default()
                },
            ],
        },
        Message::Value {
            req: 8,
            value: "GET".into(),
            filter: "http.request.method == \"GET\"".into(),
        },
        Message::StatsTable {
            req: 20,
            table: Table {
                id: "conversations.tcp".into(),
                title: "TCP".into(),
                all: 300_000,
                columns: vec![
                    ("Address A".into(), CellKind::Text),
                    ("Stream".into(), CellKind::Number),
                    ("Duration".into(), CellKind::Seconds),
                ],
                rows: vec![
                    StatsRow {
                        depth: 1,
                        filter: "tcp.stream eq 0".into(),
                        frame: Some(3),
                        cells: vec![
                            Cell::Text("10.0.0.1".into()),
                            Cell::Whole(0),
                            Cell::Real(0.25),
                        ],
                    },
                    StatsRow {
                        cells: vec![Cell::Text("".into()), Cell::None, Cell::None],
                        ..Default::default()
                    },
                ],
            },
        },
        Message::Sessions {
            req: 23,
            parts: vec![
                Part::Name {
                    what: Named::Method,
                    key: 0x1234_8001,
                    name: "Speed changed".into(),
                },
                Part::End {
                    id: 1,
                    address: "fd53::a".into(),
                    port: 30_501,
                },
                Part::Packet {
                    frame: 7,
                    at: -5,
                    from: 1,
                    to: 2,
                },
                Part::Message {
                    protocol: Protocol::Discovery,
                    length: 5000,
                    start: vec![0xC0, 0, 0, 0],
                },
                Part::Times { first: -5, last: 9 },
            ],
        },
        Message::StatsSeries {
            req: 21,
            points: Points {
                interval_us: 1000,
                intervals: 9,
                points: vec![(0, 1.5, 1), (8, -3.0, 40)],
            },
        },
        Message::Properties {
            req: 22,
            about: Box::new(Properties {
                format: "pcapng".into(),
                size: 1 << 40,
                all: Tally {
                    packets: 3,
                    bytes: 900,
                    times: Some((-5, 7)),
                },
                sections: vec![Section {
                    comments: vec!["from the bench".into()],
                    ..Default::default()
                }],
                interfaces: vec![
                    Interface {
                        name: "eth0".into(),
                        lost: Some(4),
                        ..Default::default()
                    },
                    Interface::default(),
                ],
                ..Default::default()
            }),
        },
        Message::Notice("a coloring rule was turned off".into()),
        Message::About {
            req: 9,
            frame: 4,
            about: About {
                conversation: 1,
                first: 1,
                last: 90,
                related: vec![(5, Relation::Response), (3, Relation::RetransNext)],
                columns: ["ip.src == 10.0.0.1".into(), "".into(), "".into(), "".into()],
                conversations: vec![("IPv4".into(), "ip.addr eq 10.0.0.1".into())],
                members: vec![4, 1],
                streams: vec![StreamOf {
                    protocol: "tcp".into(),
                    name: "TCP".into(),
                    filter: "tcp.stream eq 0".into(),
                }],
            },
        },
        Message::FieldAt {
            req: 10,
            path: vec![1, 5, 9],
        },
        Message::Stream {
            req: 11,
            stream: Stream {
                filter: "tcp.stream eq 3 and http2.streamid eq 5".into(),
                number: 3,
                streams: 9,
                sub_stream: Some(5),
                before: None,
                after: Some(7),
                client: "10.0.0.1:5000".into(),
                server: "[::1]:443".into(),
            },
        },
        Message::StreamData {
            req: 11,
            parts: vec![StreamPart {
                from_server: true,
                frame: 12,
                data: b"HTTP/2".to_vec(),
            }],
        },
        Message::Tree {
            req: 1,
            frame: 7,
            parent: 0,
            nodes: vec![Node {
                id: 1,
                has_children: true,
                generated: true,
                hidden: false,
                severity: 8,
                label: "Frame 7".into(),
                abbrev: "frame".into(),
                data_source: -1,
                start: 0,
                len: 60,
            }],
        },
        Message::Bytes {
            req: 2,
            frame: 7,
            sources: vec![DataSource {
                name: "Frame".into(),
                data: vec![1, 2, 3],
            }],
        },
        Message::FilterCheck {
            req: 3,
            ok: false,
            message: "bad".into(),
            loc: Some((4, 2)),
            warning: String::new(),
        },
        Message::FilterCheck {
            req: 3,
            ok: true,
            message: String::new(),
            loc: None,
            warning: "deprecated".into(),
        },
        Message::Fields {
            req: 4,
            fields: vec![Field {
                kind: FieldKind::Field,
                abbrev: "ip.src".into(),
                name: "Source".into(),
                type_name: "FT_IPv4".into(),
            }],
        },
        Message::FilterMatches {
            req: 5,
            scanned_to: 11,
            caught_up: true,
            frames: vec![1, 5, 9],
        },
        Message::FilterDone {
            req: 5,
            scanned_to: 12,
            matched: 3,
            cancelled: false,
            one_pass: true,
            error: String::new(),
        },
        Message::Error {
            req: 0,
            message: "boom".into(),
        },
    ];
    let mut wire = Vec::new();
    for m in &msgs {
        wire.extend(m.encode());
    }
    let mut cur = wire.as_slice();
    for m in &msgs {
        assert_eq!(Message::read_from(&mut cur).unwrap().as_ref(), Some(m));
    }
    assert_eq!(Message::read_from(&mut cur).unwrap(), None);
}

#[test]
fn hostile_lengths_are_rejected_not_allocated() {
    // A slice claiming 2^32-1 rows in a 9-byte body.
    let mut w = vec![0u8; 0];
    w.extend(9u32.to_le_bytes());
    w.push(0x82);
    w.extend(1u32.to_le_bytes());
    w.extend(u32::MAX.to_le_bytes());
    assert!(Message::read_from(&mut w.as_slice()).is_err());
    // Truncated body.
    let mut w = Vec::new();
    w.extend(100u32.to_le_bytes());
    w.push(0x83);
    assert!(Message::read_from(&mut w.as_slice()).is_err());
}
