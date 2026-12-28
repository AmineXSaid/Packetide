//! Made-up traffic of a car's Ethernet network, the same bytes every time. The mix is a guess,
//! not taken from a real car; about, of 100 packets:
//!
//! * 42 SOME/IP events over UDP on ports that service discovery announces, 6 of them in segments
//!   (SOME/IP-TP) and 4 over IPv6
//! * 12 SOME/IP events on ports nothing announces: plain UDP to Wireshark, unless it is told
//! * 8 SOME/IP requests and answers over TCP, with their acknowledgements
//! * 14 DoIP with UDS diagnostics over TCP, some of it a software download
//! * 8 TLS, 5 IPsec (ESP), 5 encrypted MACsec, 2 MACsec that only protects integrity
//! * 2 ICMPv6, 1 gPTP, 1 service discovery, now and then ARP, DNS, a DoIP announcement and a
//!   retransmission
//!
//! Wireshark gives SOME/IP no ports by default, not even service discovery's: it is all plain
//! UDP and TCP then. With [`SOMEIP_PORT`] set it learns the announced ones.
use std::io::{self, Write};

/// The setting that makes Wireshark read service discovery.
#[allow(dead_code)] // the program that writes the file has no use for it
pub const SOMEIP_PORT: &str = "someip.ports.udp:30490";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend(self.next().to_le_bytes());
        }
        v.truncate(n);
        v
    }
}

fn sum(b: &[u8]) -> u32 {
    b.chunks(2)
        .map(|c| (c[0] as u32) << 8 | c.get(1).copied().unwrap_or(0) as u32)
        .sum()
}

fn fold(mut s: u32) -> [u8; 2] {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    (!(s as u16)).to_be_bytes()
}

struct Out<W> {
    w: W,
    rng: Rng,
    us: u64,
    n: u64,
}

fn mac(host: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, host]
}

fn v4(host: u8) -> [u8; 4] {
    [192, 168, 69, host]
}

fn v6(host: u8) -> [u8; 16] {
    let mut a = [0; 16];
    (a[0], a[1], a[15]) = (0xFD, 0x53, host);
    a
}

fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], id: u16, l4: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0];
    ip.extend((20 + l4.len() as u16).to_be_bytes());
    ip.extend(id.to_be_bytes());
    ip.extend([0x40, 0, 64, proto, 0, 0]);
    ip.extend(src);
    ip.extend(dst);
    let c = fold(sum(&ip));
    ip[10..12].copy_from_slice(&c);
    // The checksum of the transport header, whose place depends on the protocol.
    let mut l4 = l4.to_vec();
    if let Some(at) = checksum_at(proto) {
        let s = sum(&src) + sum(&dst) + proto as u32 + l4.len() as u32 + sum(&l4);
        l4[at..at + 2].copy_from_slice(&fold(s));
    }
    ip.extend(l4);
    ip
}

fn ipv6(next: u8, src: [u8; 16], dst: [u8; 16], l4: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x60, 0, 0, 0];
    ip.extend((l4.len() as u16).to_be_bytes());
    // Neighbor discovery is only valid with this hop limit.
    ip.extend([next, 255]);
    ip.extend(src);
    ip.extend(dst);
    let mut l4 = l4.to_vec();
    if let Some(at) = checksum_at(next) {
        let s = sum(&src) + sum(&dst) + next as u32 + l4.len() as u32 + sum(&l4);
        l4[at..at + 2].copy_from_slice(&fold(s));
    }
    ip.extend(l4);
    ip
}

fn checksum_at(proto: u8) -> Option<usize> {
    match proto {
        6 => Some(16),
        17 => Some(6),
        58 => Some(2),
        _ => None,
    }
}

fn udp(src: u16, dst: u16, data: &[u8]) -> Vec<u8> {
    let mut u = Vec::with_capacity(8 + data.len());
    u.extend(src.to_be_bytes());
    u.extend(dst.to_be_bytes());
    u.extend((8 + data.len() as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(data);
    u
}

/// One end of a TCP connection.
#[derive(Clone, Copy)]
struct End {
    host: u8,
    port: u16,
    seq: u32,
}

const ACK: u8 = 0x10;
const PSH: u8 = 0x18;
const SEGMENT: usize = 1400;

impl<W: Write> Out<W> {
    /// `vlan`: the tag's priority and VLAN number, 0 for none.
    fn frame(
        &mut self,
        src: u8,
        dst: [u8; 6],
        vlan: u16,
        kind: u16,
        data: &[u8],
    ) -> io::Result<()> {
        let mut p = Vec::with_capacity(18 + data.len());
        p.extend(dst);
        p.extend(mac(src));
        if vlan != 0 {
            p.extend(0x8100u16.to_be_bytes());
            p.extend(vlan.to_be_bytes());
        }
        p.extend(kind.to_be_bytes());
        p.extend(data);
        p.resize(p.len().max(60), 0);
        self.us += 5 + self.rng.below(80);
        self.n += 1;
        for v in [
            (self.us / 1_000_000) as u32,
            (self.us % 1_000_000) as u32,
            p.len() as u32,
            p.len() as u32,
        ] {
            self.w.write_all(&v.to_le_bytes())?;
        }
        self.w.write_all(&p)
    }

    fn ip4(&mut self, proto: u8, src: u8, dst: u8, l4: &[u8]) -> io::Result<()> {
        let ip = ipv4(proto, v4(src), v4(dst), self.n as u16, l4);
        self.frame(src, mac(dst), 0x2045, 0x0800, &ip)
    }

    fn tcp(&mut self, a: &mut End, b: &End, flags: u8, data: &[u8]) -> io::Result<()> {
        let mut t = Vec::with_capacity(20 + data.len());
        t.extend(a.port.to_be_bytes());
        t.extend(b.port.to_be_bytes());
        t.extend(a.seq.to_be_bytes());
        t.extend(if flags & ACK != 0 { b.seq } else { 0 }.to_be_bytes());
        let syn = flags & 2 != 0;
        t.extend([if syn { 0x60 } else { 0x50 }, flags, 0xFF, 0xFF, 0, 0, 0, 0]);
        if syn {
            t.extend([2, 4, 5, 0x78]);
        }
        t.extend(data);
        let end = data.len() as u32 + (flags & 3 != 0) as u32;
        a.seq = a.seq.wrapping_add(end);
        self.ip4(6, a.host, b.host, &t)
    }

    /// `data` in as many segments as it needs, now and then one of them sent twice, and the
    /// other end's acknowledgement.
    fn send(&mut self, a: &mut End, b: &mut End, data: &[u8]) -> io::Result<()> {
        for part in data.chunks(SEGMENT) {
            let before = *a;
            self.tcp(a, b, PSH, part)?;
            if self.rng.below(500) == 0 {
                self.tcp(&mut { before }, b, PSH, part)?;
            }
        }
        self.tcp(b, a, ACK, &[])
    }

    fn open(&mut self, a: &mut End, b: &mut End) -> io::Result<()> {
        self.tcp(a, b, 0x02, &[])?;
        self.tcp(b, a, 0x12, &[])?;
        self.tcp(a, b, ACK, &[])
    }
}

// ---------- SOME/IP ----------

/// Announced services: UDP at 30521 and up, TCP at 30601 and up.
const UDP_SERVICES: u16 = 24;
const TCP_SERVICES: u16 = 4;

fn someip(service: u16, method: u16, session: u16, kind: u8, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + data.len());
    m.extend(service.to_be_bytes());
    m.extend(method.to_be_bytes());
    m.extend((8 + data.len() as u32).to_be_bytes());
    m.extend(0x0001u16.to_be_bytes());
    m.extend(session.max(1).to_be_bytes());
    m.extend([1, 1, kind, 0]);
    m.extend(data);
    m
}

/// The offer of a few of the announced services, all of them in turn.
fn discovery(round: u16) -> Vec<u8> {
    let (mut entries, mut options) = (Vec::new(), Vec::new());
    for i in 0..4 {
        let n = (round * 4 + i) % (UDP_SERVICES + TCP_SERVICES);
        let (proto, port) = match n.checked_sub(UDP_SERVICES) {
            None => (17, 30521 + n),
            Some(t) => (6, 30601 + t),
        };
        entries.extend([1, i as u8, 0, 0x10]);
        entries.extend((0x1000 + n).to_be_bytes());
        entries.extend([0, 1, 1, 0, 0, 3, 0, 0, 0, 0]);
        options.extend([0, 9, 4, 0]);
        options.extend(v4(10 + (n % 8) as u8));
        options.extend([0, proto]);
        options.extend(port.to_be_bytes());
    }
    let mut sd = vec![0xC0, 0, 0, 0];
    sd.extend((entries.len() as u32).to_be_bytes());
    sd.extend(entries);
    sd.extend((options.len() as u32).to_be_bytes());
    sd.extend(options);
    someip(0xFFFF, 0x8100, round + 1, 2, &sd)
}

// ---------- DoIP ----------

fn doip(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut m = vec![0x02, 0xFD];
    m.extend(kind.to_be_bytes());
    m.extend((data.len() as u32).to_be_bytes());
    m.extend(data);
    m
}

fn diagnostic(kind: u16, from: u16, to: u16, uds: &[u8]) -> Vec<u8> {
    let mut d = from.to_be_bytes().to_vec();
    d.extend(to.to_be_bytes());
    d.extend(uds);
    doip(kind, &d)
}

const VIN: &[u8; 17] = b"WTEST000000000001";

// ---------- TLS ----------

fn record(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut r = vec![kind, 3, 3];
    r.extend((data.len() as u16).to_be_bytes());
    r.extend(data);
    r
}

fn hello(kind: u8, random: &[u8]) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend(&random[..32]);
    b.push(32);
    b.extend(&random[32..64]);
    if kind == 1 {
        b.extend([0, 4, 0xC0, 0x2F, 0xC0, 0x30, 1, 0]);
        let name = b"backend.example.com";
        let n = name.len() as u16;
        b.extend((n + 9).to_be_bytes());
        b.extend([0, 0]);
        b.extend((n + 5).to_be_bytes());
        b.extend((n + 3).to_be_bytes());
        b.push(0);
        b.extend(n.to_be_bytes());
        b.extend(name);
    } else {
        b.extend([0xC0, 0x2F, 0]);
    }
    let mut h = vec![kind, 0];
    h.extend((b.len() as u16).to_be_bytes());
    h.extend(b);
    record(22, &h)
}

// ---------- the mix ----------

type Pair = (End, End);

fn pair(a: u8, a_port: u16, b: u8, b_port: u16) -> Pair {
    let end = |host, port| End {
        host,
        port,
        seq: 1000,
    };
    (end(a, a_port), end(b, b_port))
}

/// Writes at least `total` packets as a pcap file; returns how many.
pub fn write(w: impl Write, total: u64) -> io::Result<u64> {
    let mut o = Out {
        w,
        rng: Rng(0x9E37_79B9_7F4A_7C15),
        us: 1_700_000_000_000_000,
        n: 0,
    };
    for v in [0xA1B2_C3D4u32, 0x0004_0002, 0, 0, 262_144, 1] {
        o.w.write_all(&v.to_le_bytes())?;
    }
    for round in 0..(UDP_SERVICES + TCP_SERVICES).div_ceil(4) {
        service_discovery(&mut o, round)?;
    }
    let mut calls: Vec<Pair> = (0..TCP_SERVICES)
        .map(|i| pair(30 + i as u8, 41_000 + i, 10 + i as u8, 30_601 + i))
        .collect();
    let mut testers: Vec<Pair> = (0..4)
        .map(|i| pair(100, 50_000 + i, 20 + i as u8, 13_400))
        .collect();
    let mut secure: Vec<Pair> = (0..6)
        .map(|i| pair(40 + i as u8, 52_000 + i, 200, 443))
        .collect();
    for (a, b) in &mut calls {
        o.open(a, b)?;
    }
    for (a, b) in &mut testers {
        o.open(a, b)?;
        o.send(a, b, &doip(5, &[0x0E, 0x80, 0, 0, 0, 0, 0]))?;
        o.send(
            b,
            a,
            &doip(6, &[0x0E, 0x80, 0x10, b.host, 0x10, 0, 0, 0, 0]),
        )?;
    }
    for (a, b) in &mut secure {
        o.open(a, b)?;
        let r = o.rng.bytes(64);
        o.send(a, b, &hello(1, &r))?;
        let r = o.rng.bytes(64);
        o.send(b, a, &[hello(2, &r), record(22, &[14, 0, 0, 0])].concat())?;
        let mut key = vec![16, 0, 0, 66, 65, 4];
        key.extend(o.rng.bytes(64));
        let done = record(22, &o.rng.bytes(40));
        o.send(a, b, &[record(22, &key), record(20, &[1]), done].concat())?;
        let done = record(22, &o.rng.bytes(40));
        o.send(b, a, &[record(20, &[1]), done].concat())?;
    }

    let mut session = 0u16;
    let (mut esp_packets, mut macsec_packets) = (0u32, 0u32);
    let mut rounds = 0u64;
    while o.n < total {
        session = session.wrapping_add(1);
        rounds += 1;
        // Shares of the kinds of exchange, not of packets: some take several.
        match o.rng.below(1000) {
            0..=559 => event(&mut o, session)?,
            560..=579 => segmented(&mut o, session)?,
            580..=769 => {
                let (from, port) = (50 + o.rng.below(6) as u8, 42_000 + o.rng.below(12) as u16);
                let n = 8 + o.rng.below(180) as usize;
                let data = o.rng.bytes(n);
                let m = someip(0x2000 + port % 100, 0x8001, session, 2, &data);
                o.ip4(17, from, 60, &udp(port, port, &m))?;
            }
            770..=799 => {
                let i = o.rng.below(TCP_SERVICES as u64) as usize;
                let (a, b) = &mut calls[i];
                let n = 4 + o.rng.below(60) as usize;
                let data = o.rng.bytes(n);
                let service = 0x1000 + UDP_SERVICES + i as u16;
                o.send(a, b, &someip(service, 1, session, 0, &data))?;
                let n = 4 + o.rng.below(3000) as usize;
                let data = o.rng.bytes(n);
                o.send(b, a, &someip(service, 1, session, 0x80, &data))?;
            }
            800..=829 => {
                let i = o.rng.below(4) as usize;
                let (a, b) = &mut testers[i];
                diagnose(&mut o, a, b)?;
            }
            830..=874 => {
                let i = o.rng.below(6) as usize;
                let (a, b) = &mut secure[i];
                let n = 40 + o.rng.below(1200) as usize;
                let data = o.rng.bytes(n);
                if o.rng.below(2) == 0 {
                    o.send(a, b, &record(23, &data))?;
                } else {
                    o.send(b, a, &record(23, &data))?;
                }
            }
            875..=919 => {
                esp_packets += 1;
                let mut esp = 0xC0DE_0001u32.to_be_bytes().to_vec();
                esp.extend(esp_packets.to_be_bytes());
                let n = 64 + 16 * o.rng.below(60) as usize;
                esp.extend(o.rng.bytes(n));
                o.ip4(50, 70, 71, &esp)?;
            }
            920..=979 => {
                macsec_packets += 1;
                macsec(&mut o, macsec_packets, session)?;
            }
            980..=987 => icmpv6(&mut o, session)?,
            988..=992 => gptp(&mut o, session)?,
            993..=998 => service_discovery(&mut o, session % 1000)?,
            _ => now_and_then(&mut o, rounds, session)?,
        }
    }
    o.w.flush()?;
    Ok(o.n)
}

fn service_discovery<W: Write>(o: &mut Out<W>, round: u16) -> io::Result<()> {
    let u = udp(30_490, 30_490, &discovery(round));
    let ip = ipv4(17, v4(10), [224, 244, 224, 245], o.n as u16, &u);
    o.frame(10, [1, 0, 0x5E, 0x74, 0xE0, 0xF5], 0x2045, 0x0800, &ip)
}

fn event<W: Write>(o: &mut Out<W>, session: u16) -> io::Result<()> {
    let n = o.rng.below(UDP_SERVICES as u64) as u16;
    let (from, port) = (10 + (n % 8) as u8, 30_521 + n);
    let mut data = Vec::new();
    // Small events often share a datagram.
    for _ in 0..1 + o.rng.below(3) {
        let len = 4 + o.rng.below(120) as usize;
        let body = o.rng.bytes(len);
        let event = 0x8001 + o.rng.below(5) as u16;
        data.extend(someip(0x1000 + n, event, session, 2, &body));
    }
    let u = udp(port, 30_500, &data);
    if n % 10 == 3 {
        let ip = ipv6(17, v6(from), v6(60), &u);
        o.frame(from, mac(60), 0x2045, 0x86DD, &ip)
    } else {
        o.ip4(17, from, 60, &u)
    }
}

/// One event too long for a datagram (SOME/IP-TP).
fn segmented<W: Write>(o: &mut Out<W>, session: u16) -> io::Result<()> {
    let data = o.rng.bytes(1392 * 2 + 700);
    let parts = data.chunks(1392).count();
    for (i, part) in data.chunks(1392).enumerate() {
        let mut p = ((i * 1392) as u32 | (i + 1 < parts) as u32)
            .to_be_bytes()
            .to_vec();
        p.extend(part);
        let m = someip(0x1005, 0x8010, session, 0x22, &p);
        o.ip4(17, 15, 60, &udp(30_526, 30_500, &m))?;
    }
    Ok(())
}

/// A UDS request, DoIP's acknowledgement and the answer.
fn diagnose<W: Write>(o: &mut Out<W>, a: &mut End, b: &mut End) -> io::Result<()> {
    let ecu = 0x1000 | b.host as u16;
    let (ask, answer) = match o.rng.below(8) {
        0..=2 => (
            vec![0x22, 0xF1, 0x90],
            [&[0x62, 0xF1, 0x90], &VIN[..]].concat(),
        ),
        3 => (vec![0x3E, 0], vec![0x7E, 0]),
        4 => (
            vec![0x19, 2, 0xFF],
            vec![0x59, 2, 0xFF, 0x12, 0x34, 0x56, 9, 0xAB, 0xCD, 0xEF, 8],
        ),
        5 => (vec![0x27, 1], vec![0x7F, 0x27, 0x37]),
        _ => {
            let block = o.rng.next() as u8;
            let mut d = vec![0x36, block];
            d.extend(o.rng.bytes(4093));
            (d, vec![0x76, block])
        }
    };
    o.send(a, b, &diagnostic(0x8001, 0x0E80, ecu, &ask))?;
    o.send(b, a, &diagnostic(0x8002, ecu, 0x0E80, &[0]))?;
    o.send(b, a, &diagnostic(0x8001, ecu, 0x0E80, &answer))
}

fn macsec<W: Write>(o: &mut Out<W>, number: u32, session: u16) -> io::Result<()> {
    let clear = o.rng.below(7) < 2;
    let body = if clear {
        let data = o.rng.bytes(24);
        let u = udp(30_521, 30_500, &someip(0x1000, 0x8001, session, 2, &data));
        let mut b = 0x0800u16.to_be_bytes().to_vec();
        b.extend(ipv4(17, v4(80), v4(81), session, &u));
        b
    } else {
        let n = 60 + o.rng.below(900) as usize;
        o.rng.bytes(n)
    };
    // The secure channel's name is there; encrypted (0x0C) or only signed.
    let mut m = vec![if clear { 0x20 } else { 0x2C }, 0];
    m.extend(number.to_be_bytes());
    m.extend(mac(80));
    m.extend([0, 1]);
    m.extend(body);
    m.extend(o.rng.bytes(16));
    o.frame(80, mac(81), 0, 0x88E5, &m)
}

fn icmpv6<W: Write>(o: &mut Out<W>, session: u16) -> io::Result<()> {
    let (a, b) = (10 + (session % 8) as u8, 60);
    let (mut ask, mut answer) = (Vec::new(), Vec::new());
    if session.is_multiple_of(2) {
        ask.extend([128, 0, 0, 0, 0, 1]);
        ask.extend(session.to_be_bytes());
        ask.extend(o.rng.bytes(32));
        answer.clone_from(&ask);
        answer[0] = 129;
    } else {
        ask.extend([135, 0, 0, 0, 0, 0, 0, 0]);
        ask.extend(v6(b));
        ask.extend([1, 1]);
        ask.extend(mac(a));
        answer.extend([136, 0, 0, 0, 0x60, 0, 0, 0]);
        answer.extend(v6(b));
        answer.extend([2, 1]);
        answer.extend(mac(b));
    }
    let ip = ipv6(58, v6(a), v6(b), &ask);
    o.frame(a, mac(b), 0x2045, 0x86DD, &ip)?;
    let ip = ipv6(58, v6(b), v6(a), &answer);
    o.frame(b, mac(a), 0x2045, 0x86DD, &ip)
}

/// gPTP: a Sync and its Follow_Up.
fn gptp<W: Write>(o: &mut Out<W>, session: u16) -> io::Result<()> {
    for (kind, control, len) in [(0x10u8, 0u8, 44u16), (0x18, 2, 76)] {
        let mut m = vec![kind, 2];
        m.extend(len.to_be_bytes());
        m.extend([0, 0, if kind == 0x10 { 2 } else { 0 }, 8]);
        m.extend([0; 12]);
        m.extend([2, 0, 0, 0xFF, 0xFE, 0, 0, 1, 0, 1]);
        m.extend(session.to_be_bytes());
        m.extend([control, 0xFD]);
        m.extend([0; 10]);
        if kind == 0x18 {
            m.extend([0, 3, 0, 28, 0, 0x80, 0xC2, 0, 0, 1]);
            m.extend([0; 22]);
        }
        o.frame(1, [1, 0x80, 0xC2, 0, 0, 0x0E], 0, 0x88F7, &m)?;
    }
    Ok(())
}

fn now_and_then<W: Write>(o: &mut Out<W>, round: u64, session: u16) -> io::Result<()> {
    match round % 3 {
        0 => {
            let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
            arp.extend(mac(60));
            arp.extend(v4(60));
            arp.extend([0; 6]);
            arp.extend(v4(10));
            o.frame(60, [0xFF; 6], 0, 0x0806, &arp)
        }
        1 => {
            let mut q = session.to_be_bytes().to_vec();
            q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            for l in ["backend", "example", "com"] {
                q.push(l.len() as u8);
                q.extend(l.as_bytes());
            }
            q.extend([0, 0, 1, 0, 1]);
            o.ip4(17, 60, 1, &udp(53_000, 53, &q))?;
            (q[2], q[3], q[7]) = (0x81, 0x80, 1);
            q.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]);
            o.ip4(17, 1, 60, &udp(53, 53_000, &q))
        }
        _ => {
            let mut d = VIN.to_vec();
            d.extend([0x10, 20]);
            d.extend(mac(20));
            d.extend(mac(20));
            d.extend([0, 0]);
            let ip = ipv4(
                17,
                v4(20),
                [255; 4],
                session,
                &udp(13_400, 13_400, &doip(4, &d)),
            );
            o.frame(20, [0xFF; 6], 0x2045, 0x0800, &ip)
        }
    }
}

// ---------- a drive with known problems ----------

/// Service discovery's part of a message: `(kind, service, eventgroup or port, time to live)`.
type Entry = (u8, u16, u16, u32);

struct Drive {
    o: Out<Vec<u8>>,
    /// Service discovery's numbers by sender.
    numbers: [u16; 256],
}

impl Drive {
    fn at(&mut self, s: f64) -> &mut Out<Vec<u8>> {
        self.o.us = 1_700_000_000_000_000 + (s * 1e6) as u64;
        &mut self.o
    }

    fn discover(&mut self, s: f64, from: u8, to: Option<u8>, all: &[Entry]) -> io::Result<()> {
        self.numbers[from as usize] += 1;
        let number = self.numbers[from as usize];
        let (mut entries, mut options) = (Vec::new(), Vec::new());
        for (kind, service, number, ttl) in all {
            let offers = *kind == 1;
            entries.extend([*kind, options.len() as u8 / 12, 0, (offers as u8) << 4]);
            entries.extend(service.to_be_bytes());
            entries.extend([0, 1]);
            entries.extend((1u32 << 24 | ttl).to_be_bytes());
            if offers {
                entries.extend([0; 4]);
                options.extend([0, 9, 4, 0]);
                options.extend(v4(from));
                options.extend([0, 17]);
                options.extend(number.to_be_bytes());
            } else {
                entries.extend(u32::from(*number).to_be_bytes());
            }
        }
        // It has counted since it was switched on.
        let mut sd = vec![0xC0, 0, 0, 0];
        for part in [entries, options] {
            sd.extend((part.len() as u32).to_be_bytes());
            sd.extend(part);
        }
        let u = udp(30_490, 30_490, &someip(0xFFFF, 0x8100, number, 2, &sd));
        let o = self.at(s);
        match to {
            Some(to) => o.ip4(17, from, to, &u),
            None => {
                let ip = ipv4(17, v4(from), [224, 244, 224, 245], o.n as u16, &u);
                o.frame(from, [1, 0, 0x5E, 0x74, 0xE0, 0xF5], 0x2045, 0x0800, &ip)
            }
        }
    }

    fn call(&mut self, s: f64, session: u16, method: u16, answer: Option<u8>) -> io::Result<()> {
        let ask = someip(0x1301, method, session, 0, &[1]);
        self.at(s).ip4(17, 31, 11, &udp(40_000, 30_502, &ask))?;
        let Some(code) = answer else { return Ok(()) };
        let mut m = someip(0x1301, method, session, 0x80, &[]);
        m[15] = code;
        let o = self.at(s + 0.0019);
        o.ip4(17, 11, 31, &udp(30_502, 40_000, &m))
    }

    /// Asks `ecu` at `s` and answers after each of the times.
    fn ask(
        &mut self,
        ends: &mut Pair,
        ecu: u16,
        s: f64,
        request: &[u8],
        answers: &[(f64, &[u8])],
    ) -> io::Result<()> {
        let tester = 0x0E80 + (ends.0.port - 50_000);
        let (a, b) = (&mut ends.0, &mut ends.1);
        self.at(s)
            .send(a, b, &diagnostic(0x8001, tester, ecu, request))?;
        self.at(s + 0.0006)
            .send(b, a, &diagnostic(0x8002, ecu, tester, &[0]))?;
        for (after, answer) in answers {
            self.at(s + after)
                .send(b, a, &diagnostic(0x8001, ecu, tester, answer))?;
        }
        Ok(())
    }
}

/// Sixty seconds of a car with a tester at work on it, in which these things go wrong:
///
/// * the engine (0x1011) refuses a key at 13.055 s and takes 5.41 s to erase its memory
/// * the brakes (0x1020) don't answer at 29.0 s
/// * seven messages of event 0x8001 of service 0x1234 to 192.168.69.31 are lost at 8.11 s
/// * the call at 38 s of method 1 of service 0x1301 isn't answered; the one at 41 s fails
/// * service 0x1410 is stopped at 24 s; its ECU starts again at 28.7 s and offers it from 29 s
/// * service 0x20F1 is searched for and never offered
#[allow(dead_code)] // only the tests and the program that writes the file use it
pub fn write_drive(mut w: impl Write) -> io::Result<u64> {
    let mut d = Drive {
        o: Out {
            w: Vec::new(),
            rng: Rng(0x2545_F491_4F6C_DD1D),
            us: 0,
            n: 0,
        },
        numbers: [0; 256],
    };
    // Services, renewed every two seconds.
    for i in 0..30 {
        let s = 0.31 + 2.0 * f64::from(i);
        d.discover(s, 10, None, &[(1, 0x1234, 30_501, 5)])?;
        let climate = !(24.0..29.0).contains(&s);
        if i == 12 {
            d.discover(24.0, 11, None, &[(1, 0x1410, 30_503, 0)])?;
        }
        if (28.7..30.5).contains(&s) {
            // It begins again, and offers the other one again too.
            d.numbers[11] = 0;
        }
        let both = [(1, 0x1301, 30_502, 5), (1, 0x1410, 30_503, 5)];
        d.discover(s + 0.01, 11, None, &both[..1 + climate as usize])?;
        if s > 6.0 {
            d.discover(s + 0.02, 12, None, &[(1, 0x2002, 30_504, 5)])?;
        }
    }
    for (s, who, server, service) in [
        (0.35, 31, 10, 0x1234),
        (0.36, 32, 10, 0x1234),
        (0.40, 31, 11, 0x1410),
        (6.40, 32, 12, 0x2002),
    ] {
        d.discover(s, who, Some(server), &[(6, service, 1, 5)])?;
        d.discover(s + 0.001, server, Some(who), &[(7, service, 1, 5)])?;
    }
    for s in [1.0, 2.0, 4.0, 8.0, 16.0, 32.0] {
        d.discover(s, 31, None, &[(0, 0x20F1, 0, 5)])?;
    }
    // Events: (service, event, sender, receiver, port, from, to, milliseconds between them)
    for (service, id, from, to, port, begin, end, every) in [
        (0x1234, 0x8001, 10, 31, 30_501, 0.8, 60.0, 10),
        (0x1234, 0x8001, 10, 32, 30_501, 0.803, 60.0, 10),
        (0x1410, 0x8001, 11, 31, 30_503, 1.0, 24.0, 100),
        (0x1410, 0x8001, 11, 31, 30_503, 29.4, 60.0, 100),
        (0x2002, 0x8001, 12, 32, 30_504, 6.5, 60.0, 50),
    ] {
        let mut session = 0u16;
        for i in 0.. {
            let s = begin + f64::from(i * every) / 1000.0;
            if s >= end {
                break;
            }
            session += 1;
            if (service, to) == (0x1234, 31) && (8.115..8.185).contains(&s) {
                continue;
            }
            let data = d.o.rng.bytes(8);
            let m = someip(service, id, session, 2, &data);
            d.at(s).ip4(17, from, to, &udp(port, 30_500, &m))?;
        }
    }
    for (i, s) in [3.0, 3.4, 11.0, 30.0, 31.0, 55.0].into_iter().enumerate() {
        let m = someip(0x1234, 0x8002, i as u16 + 1, 2, &[1]);
        d.at(s).ip4(17, 10, 31, &udp(30_501, 30_500, &m))?;
    }
    for (i, s) in [3.1, 9.1, 14.1, 22.1, 23.1, 31.1, 38.0, 41.0, 47.0]
        .into_iter()
        .enumerate()
    {
        let answer = [Some(0), None, Some(4)][(s == 38.0) as usize + 2 * (s == 41.0) as usize];
        d.call(s, i as u16 + 1, 1, answer)?;
    }
    // The first tester.
    let mut one = pair(30, 50_000, 10, 13_400);
    let (a, b) = (&mut one.0, &mut one.1);
    d.at(12.0).open(a, b)?;
    d.at(12.01)
        .send(a, b, &doip(5, &[0x0E, 0x80, 0, 0, 0, 0, 0]))?;
    d.at(12.0141)
        .send(b, a, &doip(6, &[0x0E, 0x80, 0x10, 0x10, 0x10, 0, 0, 0, 0]))?;
    let vin = [&[0x62, 0xF1, 0x90], &b"TESTVIN0000000001"[..]].concat();
    d.ask(
        &mut one,
        0x1010,
        12.402,
        &[0x10, 3],
        &[(0.0032, &[0x50, 3, 0, 50, 1, 0xF4])],
    )?;
    d.ask(
        &mut one,
        0x1010,
        12.418,
        &[0x22, 0xF1, 0x90],
        &[(0.0032, &vin)],
    )?;
    d.ask(
        &mut one,
        0x1011,
        13.002,
        &[0x27, 1],
        &[(0.0073, &[0x67, 1, 0x9C, 0x41, 7, 0xE2])],
    )?;
    d.ask(
        &mut one,
        0x1011,
        13.055,
        &[0x27, 2, 1, 2, 3, 4],
        &[(0.0065, &[0x7F, 0x27, 0x35])],
    )?;
    d.ask(
        &mut one,
        0x1011,
        23.072,
        &[0x27, 1],
        &[(0.0069, &[0x67, 1, 0x1B, 0xD0, 0x55, 0x3A])],
    )?;
    d.ask(
        &mut one,
        0x1011,
        23.115,
        &[0x27, 2, 5, 6, 7, 8],
        &[(0.0068, &[0x67, 2])],
    )?;
    let wait: &[u8] = &[0x7F, 0x31, 0x78];
    d.ask(
        &mut one,
        0x1011,
        23.14,
        &[0x31, 1, 0xFF, 0],
        &[
            (0.04, wait),
            (2.0, wait),
            (4.0, wait),
            (5.41, &[0x71, 1, 0xFF, 0]),
        ],
    )?;
    d.ask(
        &mut one,
        0x1011,
        28.561,
        &[0x34, 0, 0x44, 0, 1, 0, 0, 0, 8, 0, 0],
        &[(0.008, &[0x74, 0x20, 0x10, 2])],
    )?;
    for block in 1..=128u8 {
        let mut m = vec![0x36, block];
        m.extend(d.o.rng.bytes(4096));
        let s = 28.57 + 0.0033 * f64::from(block - 1);
        d.ask(&mut one, 0x1011, s, &m, &[(0.0021, &[0x76, block])])?;
    }
    d.ask(&mut one, 0x1020, 29.002, &[0x14, 0xFF, 0xFF, 0xFF], &[])?;
    let codes = [0x59, 2, 0xFF, 0xC1, 0, 0, 8, 0xC1, 0xFF, 0, 8];
    d.ask(
        &mut one,
        0x1020,
        34.018,
        &[0x19, 2, 0xFF],
        &[(0.0118, &codes)],
    )?;
    // To all ECUs, which are to stay silent.
    d.ask(&mut one, 0xE400, 35.0, &[0x3E, 0x80], &[])?;
    // Another tester, which isn't let in at first.
    let mut two = pair(31, 50_001, 10, 13_400);
    let (a, b) = (&mut two.0, &mut two.1);
    d.at(17.0).open(a, b)?;
    for (s, code) in [(17.01, 0x04), (17.2, 0x10)] {
        d.at(s).send(a, b, &doip(5, &[0x0E, 0x81, 0, 0, 0, 0, 0]))?;
        let answer = [0x0E, 0x81, 0x10, 0x10, code, 0, 0, 0, 0];
        d.at(s + 0.002).send(b, a, &doip(6, &answer))?;
    }
    for i in 0..9 {
        let s = 17.5 + 0.6 * f64::from(i);
        d.ask(&mut two, 0x1010, s, &[0x3E, 0], &[(0.002, &[0x7E, 0])])?;
    }
    // In the order of their times.
    let (b, mut at, mut all) = (&d.o.w, 0, Vec::new());
    while at < b.len() {
        let word = |i: usize| u32::from_le_bytes(b[at + i..at + i + 4].try_into().unwrap());
        let end = at + 16 + word(8) as usize;
        all.push((word(0), word(4), &b[at..end]));
        at = end;
    }
    all.sort_by_key(|p| (p.0, p.1));
    for v in [0xA1B2_C3D4u32, 0x0004_0002, 0, 0, 262_144, 1] {
        w.write_all(&v.to_le_bytes())?;
    }
    for p in &all {
        w.write_all(p.2)?;
    }
    w.flush()?;
    Ok(all.len() as u64)
}
