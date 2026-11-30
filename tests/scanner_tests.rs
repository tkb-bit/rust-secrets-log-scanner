use std::path::Path;
use rust_secrets_log_scanner::{
    analyze_auth_log, report_to_sarif, scan_directory, scan_line_for_secrets, shannon_entropy,
};

#[test]
fn detects_secrets_and_entropy() {
    assert!(shannon_entropy("aaaaaaaaaa") < 0.1);
    assert!(shannon_entropy("x9K#mP2vQ8zL4nR7wT1yB6cF3hJ5") > 4.0);

    let aws = scan_line_for_secrets("cfg.env", 1, "KEY=AKIAIOSFODNN7EXAMPLE");
    assert_eq!(aws[0].rule_id, "AWS_ACCESS_KEY_ID");

    let gh = scan_line_for_secrets("cfg.env", 2, "TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx");
    assert_eq!(gh[0].rule_id, "GITHUB_TOKEN");

    let pem = scan_line_for_secrets("key.pem", 1, "-----BEGIN RSA PRIVATE KEY-----");
    assert_eq!(pem[0].rule_id, "PEM_PRIVATE_KEY");
}

#[test]
fn detects_bruteforce_and_exports_sarif() {
    let log = "Failed password for root from 198.51.100.44\nFailed password for admin from 198.51.100.44\nFailed password for user from 198.51.100.44\n";
    let threats = analyze_auth_log(log, 3);
    assert_eq!(threats.len(), 1);
    assert_eq!(threats[0].ip, "198.51.100.44");
    assert_eq!(threats[0].failed_attempts, 3);

    let rep = scan_directory(Path::new("samples"), 2, 3);
    assert!(rep.secrets.len() >= 4);
    assert!(rep.log_threats.len() >= 2);
    let sarif = report_to_sarif(&rep);
    assert!(sarif.contains("\"version\":\"2.1.0\""));
}
