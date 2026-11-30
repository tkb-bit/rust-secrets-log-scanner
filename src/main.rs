use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;

use rust_secrets_log_scanner::{report_to_json, report_to_sarif, scan_directory};

const DASHBOARD_HTML: &str = include_str!("../web/index.html");

fn handle_http(mut stream: std::net::TcpStream, scan_root: &PathBuf) {
    let mut buf = [0u8; 4096];
    let Ok(n) = stream.read(&mut buf) else { return; };
    if n == 0 { return; }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");

    let (status, ctype, body) = if path == "/api/scan" {
        let rep = scan_directory(scan_root, 4, 3);
        ("200 OK", "application/json", report_to_json(&rep))
    } else if path == "/api/sarif" {
        let rep = scan_directory(scan_root, 4, 3);
        ("200 OK", "application/sarif+json", report_to_sarif(&rep))
    } else if path == "/api/health" {
        ("200 OK", "application/json", r#"{"status":"ok"}"#.to_string())
    } else {
        ("200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.to_string())
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--serve") {
        let target = args.windows(2).find(|w| w[0] == "--target").map(|w| PathBuf::from(&w[1])).unwrap_or_else(|| PathBuf::from("samples"));
        let addr = "127.0.0.1:8012";
        let listener = TcpListener::bind(addr).expect("bind 8012");
        println!("Rust Security Scanner UI listening on http://{addr} (target={})", target.display());
        for stream in listener.incoming().flatten() {
            handle_http(stream, &target);
        }
        return;
    }

    let target = args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("samples"));
    let report = scan_directory(&target, 4, 3);
    if args.iter().any(|a| a == "--sarif") {
        let out = report_to_sarif(&report);
        println!("{out}");
        let _ = fs::write("scan_report.sarif", out);
    } else {
        println!("{}", report_to_json(&report));
    }
}
