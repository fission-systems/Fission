use std::io::Write;
fn main() {
    let only: Vec<String> = std::env::args().skip(1).collect();
    for name in fission_wasm_probe::STEPS {
        if !only.is_empty() && !only.iter().any(|o| o == name) { continue; }
        let t = std::time::Instant::now();
        let mut v = fission_wasm_probe::step(name);
        v["ms"] = serde_json::json!(t.elapsed().as_millis() as u64);
        println!("{v}");
        std::io::stdout().flush().ok();
    }
}
