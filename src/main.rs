use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
struct Finding {
    file: String,
    line: usize,
    rule: String,
    snippet: String,
}

fn is_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn is_allowlisted(snippet: &str, source: &str, allowlist: &[String]) -> bool {
    allowlist.iter().any(|p| !p.is_empty() && (snippet.contains(p) || source.contains(p)))
}

fn scan_text(text: &str, source: &str, findings: &mut Vec<Finding>, allowlist: &[String]) {
    let mut local: Vec<Finding> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let ln = i + 1;
        // Rule 1: AWS access key
        if let Some(idx) = line.find("AKIA") {
            let rest = &line[idx..];
            let mut n = 0;
            for c in rest.chars().skip(4) {
                if is_alnum(c) { n += 1; } else { break; }
            }
            if n >= 16 {
                local.push(Finding { file: source.to_string(), line: ln, rule: "aws-access-key".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule 2: GitHub personal access token
        if line.contains("ghp_") {
            if let Some(idx) = line.find("ghp_") {
                let rest = &line[idx..];
                let mut n = 0;
                for c in rest.chars().skip(4) {
                    if is_alnum(c) { n += 1; } else { break; }
                }
                if n >= 36 {
                    local.push(Finding { file: source.to_string(), line: ln, rule: "github-pat".into(), snippet: trim_snippet(line) });
                    continue;
                }
            }
        }
        // Rule 3: OpenAI-style key
        if line.contains("sk-") {
            if let Some(idx) = line.find("sk-") {
                let rest = &line[idx..];
                let mut n = 0;
                for c in rest.chars().skip(3) {
                    if is_alnum(c) || c == '-' { n += 1; } else { break; }
                }
                if n >= 20 {
                    local.push(Finding { file: source.to_string(), line: ln, rule: "openai-key".into(), snippet: trim_snippet(line) });
                    continue;
                }
            }
        }
        // Rule 4: Private key header
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
            local.push(Finding { file: source.to_string(), line: ln, rule: "private-key".into(), snippet: trim_snippet(line) });
            continue;
        }
        // Rule 5: keyword assignment
        let lower = line.to_lowercase();
        for kw in ["password", "passwd", "secret", "api_key", "apikey", "access_token", "auth_token", "credential"] {
            if lower.contains(kw) {
                // look for assignment
                if let Some(pos) = lower.find(kw) {
                    let after = &line[pos + kw.len()..];
                    let trimmed = after.trim_start();
                    if trimmed.starts_with('=') || trimmed.starts_with(':') {
                        let val = trimmed.trim_start_matches(|c: char| c == '=' || c == ':' || c.is_whitespace());
                        if !val.is_empty() && val.len() >= 4 && !val.starts_with("${") && !val.starts_with("{{") {
                            local.push(Finding { file: source.to_string(), line: ln, rule: format!("keyword-{}", kw), snippet: trim_snippet(line) });
                            break;
                        }
                    }
                }
            }
        }
    }
    for f in local {
        if !is_allowlisted(&f.snippet, &f.file, allowlist) {
            findings.push(f);
        }
    }
}

fn trim_snippet(s: &str) -> String {
    let t = s.trim();
    if t.len() > 120 { format!("{}...", &t[..120]) } else { t.to_string() }
}

fn walk_dir(dir: &Path, findings: &mut Vec<Finding>, allowlist: &[String]) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == ".git" || name == "target" || name == "node_modules" { continue; }
        if path.is_dir() {
            walk_dir(&path, findings, allowlist);
        } else if path.is_file() {
            // skip binary-ish by extension
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                let skip = matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "pdf" | "zip" | "exe" | "dll" | "so" | "dylib" | "wasm");
                if skip { continue; }
            }
            let mut buf = Vec::new();
            if fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
                // skip if contains null bytes (binary)
                if buf.contains(&0) { continue; }
                if let Ok(text) = String::from_utf8(buf) {
                    let src = path.display().to_string();
                    scan_text(&text, &src, findings, allowlist);
                }
            }
        }
    }
}

fn scan_git_history(repo: &Path, findings: &mut Vec<Finding>, allowlist: &[String]) {
    // git log -p --all
    let out = Command::new("git")
        .args(["-C", repo.to_str().unwrap_or("."), "log", "-p", "--all", "--no-color"])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            scan_text(&text, "git-history", findings, allowlist);
        }
    }
}

fn print_findings(findings: &[Finding], json: bool) {
    if json {
        // minimal JSON array
        println!("[");
        for (i, f) in findings.iter().enumerate() {
            let comma = if i + 1 < findings.len() { "," } else { "" };
            println!("  {{\"file\":\"{}\",\"line\":{},\"rule\":\"{}\",\"snippet\":\"{}\"}}{}",
                escape_json(&f.file), f.line, escape_json(&f.rule), escape_json(&f.snippet), comma);
        }
        println!("]");
    } else {
        if findings.is_empty() {
            println!("No secrets found.");
            return;
        }
        for f in findings {
            println!("{}:{} [{}] {}", f.file, f.line, f.rule, f.snippet);
        }
        println!("\nTotal: {}", findings.len());
    }
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn parse_allowlist(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(idx) = content.find("allowlist") {
        if let Some(bracket_rel) = content[idx..].find('[') {
            let start = idx + bracket_rel + 1;
            if let Some(end_rel) = content[start..].find(']') {
                let inner = &content[start..start + end_rel];
                let bytes = inner.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        let mut j = i + 1;
                        while j < bytes.len() && bytes[j] != b'"' {
                            j += 1;
                        }
                        if j < bytes.len() {
                            if let Ok(s) = std::str::from_utf8(&bytes[i + 1..j]) {
                                out.push(s.to_string());
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                    i += 1;
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
    }
    // fallback: one pattern per non-empty, non-comment, non-assignment line
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('[') || t.contains('=') {
            continue;
        }
        let t = t.trim_matches('"').trim_matches('\'').trim();
        if !t.is_empty() {
            out.push(t.to_string());
        }
    }
    out
}

fn load_allowlist(root: &Path) -> Vec<String> {
    for name in [".secret-scan.toml", ".secret-scan.json", "secret-scan.toml", "secret-scan.json"] {
        let p = root.join(name);
        if p.is_file() {
            if let Ok(c) = fs::read_to_string(&p) {
                return parse_allowlist(&c);
            }
        }
    }
    Vec::new()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut path = PathBuf::from(".");
    let mut json = false;
    let mut git_history = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--git-history" => git_history = true,
            "-h" | "--help" => {
                println!("secret-scan: detect secrets in code and git history");
                println!("Usage: secret-scan [PATH] [--json] [--git-history]");
                return;
            }
            other => { path = PathBuf::from(other); }
        }
        i += 1;
    }

    let allowlist = if path.is_dir() {
        load_allowlist(&path)
    } else {
        path.parent().map(load_allowlist).unwrap_or_default()
    };
    let mut findings = Vec::new();
    if path.is_dir() {
        walk_dir(&path, &mut findings, &allowlist);
        if git_history {
            scan_git_history(&path, &mut findings, &allowlist);
        }
    } else if path.is_file() {
        let mut buf = Vec::new();
        if fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
            if let Ok(text) = String::from_utf8(buf) {
                scan_text(&text, &path.display().to_string(), &mut findings, &allowlist);
            }
        }
    } else {
        eprintln!("Path not found: {}", path.display());
        std::process::exit(2);
    }

    print_findings(&findings, json);
    if !findings.is_empty() {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_text_detects_password() {
        let mut f = Vec::new();
        scan_text("password = hunter2secret", "test.txt", &mut f, &[]);
        assert!(!f.is_empty(), "expected a finding");
        assert!(f.iter().any(|x| x.rule.contains("password")), "expected password rule");
    }

    #[test]
    fn allowlist_filters_snippet() {
        let mut f = Vec::new();
        scan_text("password = hunter2secret", "test.txt", &mut f, &["hunter2secret".to_string()]);
        assert!(f.is_empty(), "allowlist should filter by snippet");
    }

    #[test]
    fn allowlist_filters_file() {
        let mut f = Vec::new();
        scan_text("password = hunter2secret", "secret.txt", &mut f, &["secret.txt".to_string()]);
        assert!(f.is_empty(), "allowlist should filter by file");
    }

    #[test]
    fn parse_allowlist_toml() {
        let c = "allowlist = [\"foo\", \"bar\"]\n";
        let v = parse_allowlist(c);
        assert_eq!(v, vec!["foo".to_string(), "bar".to_string()]);
    }

    #[test]
    fn parse_allowlist_json() {
        let c = "{\"allowlist\": [\"baz\"]}";
        let v = parse_allowlist(c);
        assert_eq!(v, vec!["baz".to_string()]);
    }
}