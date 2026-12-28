//! Writes a capture like those from a car's Ethernet network, for the speed measurements.
//!
//! `cargo run --release -p packetide-core --example gen_automotive -- OUT.pcap PACKETS`
//!
//! With `drive` for the number of packets it is a minute with known problems, for the DoIP and
//! SOME/IP sessions.
use std::io::BufWriter;

mod traffic;

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let (Some(out), Some("drive")) = (args.get(1), args.get(2).map(String::as_str)) {
        let n = traffic::write_drive(BufWriter::new(std::fs::File::create(out)?))?;
        eprintln!("wrote {n} packets to {out}");
        return Ok(());
    }
    let (Some(out), Some(total)) = (args.get(1), args.get(2).and_then(|v| v.parse::<u64>().ok()))
    else {
        eprintln!("usage: gen_automotive OUT.pcap PACKETS");
        std::process::exit(2);
    };
    let w = BufWriter::with_capacity(1 << 20, std::fs::File::create(out)?);
    let n = traffic::write(w, total)?;
    eprintln!("wrote {n} packets to {out}");
    Ok(())
}
