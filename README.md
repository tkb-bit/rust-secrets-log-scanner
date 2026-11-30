# AegisRust — Multi-Threaded Secrets & Auth-Log Security Scanner

A zero-dependency **Rust** DevSecOps CLI and HTTP Security Audit Dashboard that scans codebases for hardcoded credentials using **signature matching + Shannon entropy scoring**, detects **brute-force IP bursts** in auth logs, and exports **SARIF 2.1.0** and JSON reports.

![AegisRust Dark Mode](assets/dashboard_dark.png)

## Features

- **Multi-Threaded Worker Pool**: Scans source files, configs, and `.log` files concurrently using native OS threads (`std::thread`).
- **Signature + Shannon Entropy Detection**: Catches AWS Access Keys (`AKIA...`), GitHub PATs (`ghp_`/`github_pat_`), PEM private keys, JWTs, and high-entropy credential assignments (`>= 3.6` bits/char) with masked previews.
- **Auth-Log Brute-Force Analyzer**: Aggregates failed SSH/HTTP authentication events per IPv4 address.
- **SARIF 2.1.0 & Built-in Web Console**: Generates CI-ready SARIF reports (`--sarif`) or runs an interactive web audit UI (`--serve`).

## How to Run & Test

```bash
git clone https://github.com/tkb-bit/rust-secrets-log-scanner.git
cd rust-secrets-log-scanner
cargo test
cargo run -- samples --sarif
cargo run -- --serve --target samples
```

Open `http://127.0.0.1:8012` when running with `--serve`.

## License

MIT License — see [LICENSE](LICENSE).
