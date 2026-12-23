//! Writes a capture for the filter gates: TCP connections carrying data nothing dissects, with a
//! DNS query and its answer every 5,000 packets and an HTTP request and response every 20,000.
//!
//! `cargo run --release -p packetide-core --example gen_traffic -- OUT.pcap PACKETS`
//! (12,000,000 packets are about 6 GB: the size plan.md's M3 gate names.)
use std::io::{BufWriter, Write};

struct Out {
    w: BufWriter<std::fs::File>,
    us: u64,
    n: u64,
}

fn sum(b: &[u8], mut s: u32) -> u32 {
    for c in b.chunks(2) {
        s += (c[0] as u32) << 8 | c.get(1).copied().unwrap_or(0) as u32;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    !(s as u16)
}

impl Out {
    fn ip(&mut self, proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> std::io::Result<()> {
        let mut p = Vec::with_capacity(34 + l4.len());
        p.extend([2, 0, 0, 0, 0, dst[3], 2, 0, 0, 0, 0, src[3], 8, 0]);
        let mut ip = vec![0x45, 0];
        ip.extend((20 + l4.len() as u16).to_be_bytes());
        ip.extend((self.n as u16).to_be_bytes());
        ip.extend([0x40, 0, 64, proto, 0, 0]);
        ip.extend(src);
        ip.extend(dst);
        let c = fold(sum(&ip, 0)).to_be_bytes();
        ip[10..12].copy_from_slice(&c);
        p.extend(&ip);
        p.extend(l4);
        self.us += 40;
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

    fn udp(&mut self, a: ([u8; 4], u16), b: ([u8; 4], u16), data: &[u8]) -> std::io::Result<()> {
        let mut u = Vec::new();
        u.extend(a.1.to_be_bytes());
        u.extend(b.1.to_be_bytes());
        u.extend((8 + data.len() as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(data);
        self.ip(17, a.0, b.0, &u)
    }
}

/// One direction's end of a TCP connection.
#[derive(Clone, Copy)]
struct End {
    ip: [u8; 4],
    port: u16,
    seq: u32,
}

fn tcp(o: &mut Out, a: &mut End, b: &End, flags: u8, data: &[u8]) -> std::io::Result<()> {
    let mut t = Vec::with_capacity(20 + data.len());
    t.extend(a.port.to_be_bytes());
    t.extend(b.port.to_be_bytes());
    t.extend(a.seq.to_be_bytes());
    t.extend(if flags & 0x10 != 0 { b.seq } else { 0 }.to_be_bytes());
    t.extend([0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]);
    t.extend(data);
    a.seq = a
        .seq
        .wrapping_add(data.len() as u32 + (flags & 3 != 0) as u32);
    o.ip(6, a.ip, b.ip, &t)
}

fn open(o: &mut Out, a: &mut End, b: &mut End) -> std::io::Result<()> {
    tcp(o, a, b, 0x02, &[])?;
    tcp(o, b, a, 0x12, &[])?;
    tcp(o, a, b, 0x10, &[])
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (Some(out), Some(total)) = (args.get(1), args.get(2).and_then(|v| v.parse::<u64>().ok()))
    else {
        eprintln!("usage: gen_traffic OUT.pcap PACKETS");
        std::process::exit(2);
    };
    let w = BufWriter::with_capacity(1 << 20, std::fs::File::create(out)?);
    let mut o = Out {
        w,
        us: 1_700_000_000_000_000,
        n: 0,
    };
    for v in [0xA1B2_C3D4u32, 0x0004_0002, 0, 0, 262_144, 1] {
        o.w.write_all(&v.to_le_bytes())?;
    }
    let payload = [0xA5u8; 1400];
    let mut conns: Vec<(End, End)> = (0..64u16)
        .map(|i| {
            let end = |net, port| End {
                ip: [10, 0, net, i as u8 + 1],
                port,
                seq: 1000,
            };
            (end(1, 40_000 + i), end(2, 9_000 + i))
        })
        .collect();
    for (a, b) in &mut conns {
        open(&mut o, a, b)?;
    }
    let mut http = 0u16;
    while o.n < total {
        let n = o.n;
        if n.is_multiple_of(5_000) {
            let mut q = vec![(n >> 8) as u8, n as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for l in ["www", "example", "com"] {
                q.push(l.len() as u8);
                q.extend(l.as_bytes());
            }
            q.extend([0, 0, 1, 0, 1]);
            let (c, s) = (
                ([10, 0, 1, 1], 50_000 + (n % 9_000) as u16),
                ([10, 0, 0, 53], 53),
            );
            o.udp(c, s, &q)?;
            q[2] = 0x81;
            q[3] = 0x80;
            q[7] = 1;
            q.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
            o.udp(s, c, &q)?;
        } else if n % 20_000 == 7 {
            http = http.wrapping_add(1);
            let mut c = End {
                ip: [10, 0, 1, 2],
                port: 20_000 + http % 20_000,
                seq: 1,
            };
            let mut s = End {
                ip: [10, 0, 3, 1],
                port: 80,
                seq: 1,
            };
            open(&mut o, &mut c, &mut s)?;
            let get = format!("GET /item/{n} HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
            tcp(&mut o, &mut c, &s, 0x18, get.as_bytes())?;
            let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            tcp(&mut o, &mut s, &c, 0x18, ok)?;
            tcp(&mut o, &mut c, &s, 0x11, &[])?;
            tcp(&mut o, &mut s, &c, 0x11, &[])?;
        } else {
            let (a, b) = &mut conns[(n % 64) as usize];
            match n / 64 % 3 {
                0 => tcp(&mut o, a, b, 0x18, &payload)?,
                1 => tcp(&mut o, b, a, 0x10, &[])?,
                _ => tcp(&mut o, b, a, 0x18, &payload[..40])?,
            }
        }
    }
    o.w.flush()?;
    eprintln!("wrote {} packets to {out}", o.n);
    Ok(())
}
