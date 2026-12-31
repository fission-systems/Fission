fn main() {
    let status = std::process::Command::new("bash")
        .arg("probe-tmp/run.sh")
        .status()
        .expect("run the script");
    std::process::exit(status.code().unwrap_or(1));
}
