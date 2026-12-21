//! Generates a synthetic Ethernet `.pcapng` (or classic `.pcap` with `--pcap`) of a target size.
//! Usage: gen_capture <out> <size_mb> [--pcap]

use std::io::{BufWriter, Write};

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let out = args.get(1).expect("out path");
    let size_mb: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(256);
    let classic = args.iter().any(|a| a == "--pcap");
    let target = size_mb * 1024 * 1024;
    let mut w = BufWriter::with_capacity(8 << 20, std::fs::File::create(out)?);
    let mut written = 0u64;
    if classic {
        let mut h = Vec::new();
        h.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&4u16.to_le_bytes());
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&262_144u32.to_le_bytes());
        h.extend_from_slice(&1u32.to_le_bytes());
        w.write_all(&h)?;
        written += 24;
    } else {
        // SHB (28 B) + IDB (20 B, linktype 1, snaplen 0).
        let mut shb = Vec::new();
        for v in [0x0A0D_0D0Au32, 28, 0x1A2B_3C4D] {
            shb.extend_from_slice(&v.to_le_bytes());
        }
        shb.extend_from_slice(&1u16.to_le_bytes());
        shb.extend_from_slice(&0u16.to_le_bytes());
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        shb.extend_from_slice(&28u32.to_le_bytes());
        w.write_all(&shb)?;
        let mut idb = Vec::new();
        for v in [1u32, 20] {
            idb.extend_from_slice(&v.to_le_bytes());
        }
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&0u32.to_le_bytes());
        idb.extend_from_slice(&20u32.to_le_bytes());
        w.write_all(&idb)?;
        written += 48;
    }
    let payload = vec![0xA5u8; 1600];
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut ts_us = 1_700_000_000_000_000u64;
    let mut n = 0u64;
    while written < target {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        // Bimodal sizes like real traffic: ACK-sized or MTU-sized.
        let len = if seed & 1 == 0 {
            60 + (seed >> 8) % 40
        } else {
            1200 + (seed >> 8) % 314
        } as u32;
        ts_us += 1 + (seed >> 40) % 500;
        if classic {
            w.write_all(&((ts_us / 1_000_000) as u32).to_le_bytes())?;
            w.write_all(&((ts_us % 1_000_000) as u32).to_le_bytes())?;
            w.write_all(&len.to_le_bytes())?;
            w.write_all(&len.to_le_bytes())?;
            w.write_all(&payload[..len as usize])?;
            written += 16 + len as u64;
        } else {
            let pad = (4 - (len % 4)) % 4;
            let total = 32 + len + pad;
            for v in [6u32, total, 0, (ts_us >> 32) as u32, ts_us as u32, len, len] {
                w.write_all(&v.to_le_bytes())?;
            }
            w.write_all(&payload[..len as usize])?;
            w.write_all(&[0u8; 3][..pad as usize])?;
            w.write_all(&total.to_le_bytes())?;
            written += total as u64;
        }
        n += 1;
    }
    w.flush()?;
    eprintln!("wrote {n} packets, {written} bytes to {out}");
    Ok(())
}
