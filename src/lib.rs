use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq)]
pub struct SecretFinding {
    pub rule_id: String,
    pub severity: String,
    pub file: String,
    pub line: usize,
    pub preview: String,
    pub entropy: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IpThreat {
    pub ip: String,
    pub failed_attempts: usize,
    pub severity: String,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub elapsed_ms: u128,
    pub secrets: Vec<SecretFinding>,
    pub log_threats: Vec<IpThreat>,
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn mask_secret(tok: &str) -> String {
    if tok.len() <= 8 {
        return "****".to_string();
    }
    format!("{}****{}", &tok[..4], &tok[tok.len() - 4..])
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '+' | '=' | '.')
}

pub fn scan_line_for_secrets(file: &str, line_no: usize, line: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let lower = line.to_ascii_lowercase();

    // 1. AWS Access Key ID (AKIA + 16 uppercase alphanumeric)
    if let Some(pos) = line.find("AKIA") {
        let cand: String = line[pos..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        if cand.len() == 20 && cand[4..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
            findings.push(SecretFinding {
                rule_id: "AWS_ACCESS_KEY_ID".into(),
                severity: "CRITICAL".into(),
                file: file.into(),
                line: line_no,
                preview: mask_secret(&cand),
                entropy: (shannon_entropy(&cand) * 100.0).round() / 100.0,
            });
        }
    }

    // 2. GitHub Personal Access Token (ghp_ / gho_ / github_pat_)
    for prefix in ["ghp_", "gho_", "github_pat_"] {
        if let Some(pos) = line.find(prefix) {
            let cand: String = line[pos..].chars().take_while(|&c| is_token_char(c)).collect();
            if cand.len() >= 20 {
                findings.push(SecretFinding {
                    rule_id: "GITHUB_TOKEN".into(),
                    severity: "CRITICAL".into(),
                    file: file.into(),
                    line: line_no,
                    preview: mask_secret(&cand),
                    entropy: (shannon_entropy(&cand) * 100.0).round() / 100.0,
                });
            }
        }
    }

    // 3. PEM Private Key Header
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
        findings.push(SecretFinding {
            rule_id: "PEM_PRIVATE_KEY".into(),
            severity: "CRITICAL".into(),
            file: file.into(),
            line: line_no,
            preview: "-----BEGIN ... PRIVATE KEY-----".into(),
            entropy: 4.5,
        });
    }

    // 4. JWT Token (eyJ... . ... . ...)
    for word in line.split(|c: char| !is_token_char(c)) {
        if word.starts_with("eyJ") && word.matches('.').count() == 2 && word.len() >= 30 {
            findings.push(SecretFinding {
                rule_id: "HARDCODED_JWT".into(),
                severity: "HIGH".into(),
                file: file.into(),
                line: line_no,
                preview: mask_secret(word),
                entropy: (shannon_entropy(word) * 100.0).round() / 100.0,
            });
        }
    }

    // 5. High-entropy secret assignment (api_key / secret / token / password = "...")
    let has_kw = ["api_key", "secret", "token", "password", "auth_key"]
        .iter()
        .any(|kw| lower.contains(kw));
    if has_kw {
        for part in line.split(&['=', ':', '"', '\'', ' '][..]) {
            let trimmed = part.trim();
            if trimmed.len() >= 20 && !trimmed.starts_with("http") && !trimmed.contains("example") {
                let ent = shannon_entropy(trimmed);
                if ent >= 3.6 && findings.iter().all(|f| f.line != line_no) {
                    findings.push(SecretFinding {
                        rule_id: "HIGH_ENTROPY_CREDENTIAL".into(),
                        severity: "HIGH".into(),
                        file: file.into(),
                        line: line_no,
                        preview: mask_secret(trimmed),
                        entropy: (ent * 100.0).round() / 100.0,
                    });
                }
            }
        }
    }

    findings
}

fn extract_ipv4(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        let parts: Vec<&str> = clean.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
            return Some(clean.to_string());
        }
    }
    None
}

pub fn analyze_auth_log(content: &str, threshold: usize) -> Vec<IpThreat> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for line in content.lines() {
        let low = line.to_ascii_lowercase();
        if low.contains("failed password") || low.contains("invalid user") || low.contains("401 unauthorized") || low.contains("authentication failure") {
            if let Some(ip) = extract_ipv4(line) {
                *counts.entry(ip).or_insert(0) += 1;
            }
        }
    }
    let mut threats: Vec<IpThreat> = counts
        .into_iter()
        .filter(|(_, c)| *c >= threshold)
        .map(|(ip, failed_attempts)| IpThreat {
            ip,
            failed_attempts,
            severity: if failed_attempts >= threshold * 3 { "CRITICAL".into() } else { "HIGH".into() },
        })
        .collect();
    threats.sort_by(|a, b| b.failed_attempts.cmp(&a.failed_attempts));
    threats
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else { return; };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if !matches!(name, ".git" | "target" | "node_modules" | ".venv") {
                collect_files(&p, out);
            }
        } else if p.is_file() {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            if matches!(ext.as_str(), "rs" | "py" | "js" | "ts" | "go" | "json" | "yaml" | "yml" | "env" | "toml" | "txt" | "log" | "conf") {
                out.push(p);
            }
        }
    }
}

pub fn scan_directory(root: &Path, workers: usize, log_threshold: usize) -> ScanReport {
    let t0 = Instant::now();
    let mut files = Vec::new();
    collect_files(root, &mut files);
    let total_files = files.len();

    let queue = Arc::new(Mutex::new(files));
    let secrets_acc = Arc::new(Mutex::new(Vec::<SecretFinding>::new()));
    let log_buf_acc = Arc::new(Mutex::new(String::new()));
    let lines_acc = Arc::new(Mutex::new(0usize));

    let n_threads = workers.max(1).min(total_files.max(1));
    let mut handles = Vec::new();
    for _ in 0..n_threads {
        let q = Arc::clone(&queue);
        let s_acc = Arc::clone(&secrets_acc);
        let l_acc = Arc::clone(&log_buf_acc);
        let ln_acc = Arc::clone(&lines_acc);
        let root_owned = root.to_path_buf();

        handles.push(thread::spawn(move || loop {
            let path = {
                let mut guard = q.lock().unwrap();
                guard.pop()
            };
            let Some(p) = path else { break; };
            let Ok(content) = fs::read_to_string(&p) else { continue; };
            let rel = p.strip_prefix(&root_owned).unwrap_or(&p).to_string_lossy().replace('\\', "/");

            let mut local_lines = 0usize;
            let mut local_findings = Vec::new();
            for (idx, line) in content.lines().enumerate() {
                local_lines += 1;
                local_findings.extend(scan_line_for_secrets(&rel, idx + 1, line));
            }
            *ln_acc.lock().unwrap() += local_lines;
            if !local_findings.is_empty() {
                s_acc.lock().unwrap().extend(local_findings);
            }
            if rel.ends_with(".log") {
                let mut lb = l_acc.lock().unwrap();
                lb.push_str(&content);
                lb.push('\n');
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }

    let secrets = Arc::try_unwrap(secrets_acc).unwrap().into_inner().unwrap();
    let log_buf = Arc::try_unwrap(log_buf_acc).unwrap().into_inner().unwrap();
    let lines_scanned = Arc::try_unwrap(lines_acc).unwrap().into_inner().unwrap();
    let log_threats = analyze_auth_log(&log_buf, log_threshold);

    ScanReport {
        files_scanned: total_files,
        lines_scanned,
        elapsed_ms: t0.elapsed().as_millis(),
        secrets,
        log_threats,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn report_to_json(r: &ScanReport) -> String {
    let sec_items: Vec<String> = r.secrets.iter().map(|f| {
        format!(
            r#"{{"rule_id":"{}","severity":"{}","file":"{}","line":{},"preview":"{}","entropy":{}}}"#,
            json_escape(&f.rule_id), json_escape(&f.severity), json_escape(&f.file), f.line, json_escape(&f.preview), f.entropy
        )
    }).collect();
    let thr_items: Vec<String> = r.log_threats.iter().map(|t| {
        format!(
            r#"{{"ip":"{}","failed_attempts":{},"severity":"{}"}}"#,
            json_escape(&t.ip), t.failed_attempts, json_escape(&t.severity)
        )
    }).collect();
    format!(
        r#"{{"files_scanned":{},"lines_scanned":{},"elapsed_ms":{},"secrets":[{}],"log_threats":[{}]}}"#,
        r.files_scanned, r.lines_scanned, r.elapsed_ms, sec_items.join(","), thr_items.join(",")
    )
}

pub fn report_to_sarif(r: &ScanReport) -> String {
    let results: Vec<String> = r.secrets.iter().map(|f| {
        format!(
            r#"{{"ruleId":"{}","level":"error","message":{{"text":"Detected {} ({}, entropy {})"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"{}"}},"region":{{"startLine":{}}}}}}}]}}"#,
            json_escape(&f.rule_id), json_escape(&f.rule_id), json_escape(&f.preview), f.entropy, json_escape(&f.file), f.line
        )
    }).collect();
    format!(
        r#"{{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{{"tool":{{"driver":{{"name":"rust-secrets-log-scanner","version":"0.1.0"}}}},"results":[{}]}}]}}"#,
        results.join(",")
    )
}
