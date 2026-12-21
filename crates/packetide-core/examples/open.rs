//! Usage: open <capture> <cache_root>   (runs twice: scan, then cached reopen)
fn main() {
    let a: Vec<String> = std::env::args().collect();
    for _ in 0..2 {
        let p = packetide_core::pass0::Pass0Progress::default();
        let t = std::time::Instant::now();
        let o =
            packetide_core::cache::open_or_scan(a[1].as_ref(), a[2].as_ref(), &p).expect("open");
        println!(
            "reused={} frames={} wall={:.2?}",
            o.reused,
            o.result.frames,
            t.elapsed()
        );
    }
}
