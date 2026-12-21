//! Usage: pass0 <capture> <index_dir>
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let p = packetide_core::pass0::Pass0Progress::default();
    let r = packetide_core::pass0::run(a[1].as_ref(), a[2].as_ref(), &p).expect("pass0");
    let mb = r.file_len as f64 / 1048576.0;
    println!(
        "{:?}: {} frames, {:.0} MB in {:.2?} ({:.0} MB/s), blake3={}",
        r.format,
        r.frames,
        mb,
        r.elapsed,
        mb / r.elapsed.as_secs_f64(),
        r.blake3
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
}
