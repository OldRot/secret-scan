use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub snippet: String,
}

pub fn is_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

pub fn is_allowlisted(snippet: &str, source: &str, allowlist: &[String]) -> bool {
    allowlist.iter().any(|p| !p.is_empty() && (snippet.contains(p) || source.contains(p)))
}

pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() { counts[b as usize] += 1; }
    let len = s.len() as f64;
    if len == 0.0 { return 0.0; }
    let mut e = 0.0;
    for c in &counts {
        if *c > 0 {
            let p = *c as f64 / len;
            e -= p * p.log2();
        }
    }
    e
}

pub fn trim_snippet(s: &str) -> String {
    let t = s.trim();
    if t.len() > 120 { format!("{}...", &t[..120]) } else { t.to_string() }
}

// Returns true for obvious placeholder/templated values that are not real secrets.
pub fn is_placeholder_value(val: &str) -> bool {
    let v = val.trim().trim_matches('"').trim_matches('\'').trim();
    if v.is_empty() { return true; }
    if v.len() < 4 { return true; }
    if v.starts_with("${") || v.starts_with("{{") || v.starts_with("<") { return true; }
    if v.starts_with('<') && v.ends_with('>') { return true; }
    let lower = v.to_lowercase();
    for marker in ["your_", "example", "changeme", "xxx", "todo", "fixme", "placeholder", "dummy", "sample", "replace_me", "insert_"] {
        if lower.contains(marker) { return true; }
    }
    // repeated single character
    let mut chars = v.chars();
    if let Some(first) = chars.next() {
        if chars.all(|c| c == first) { return true; }
    }
    false
}

fn contains_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 36 { return false; }
    for i in 0..=bytes.len() - 36 {
        let slice = &bytes[i..i + 36];
        // pattern 8-4-4-4-12 hex
        let ok = slice[8] == b'-'
            && slice[13] == b'-'
            && slice[18] == b'-'
            && slice[23] == b'-'
            && slice[0..8].iter().all(|b| b.is_ascii_hexdigit())
            && slice[9..13].iter().all(|b| b.is_ascii_hexdigit())
            && slice[14..18].iter().all(|b| b.is_ascii_hexdigit())
            && slice[19..23].iter().all(|b| b.is_ascii_hexdigit())
            && slice[24..36].iter().all(|b| b.is_ascii_hexdigit());
        if ok { return true; }
    }
    false
}

#[derive(Debug, Clone)]
pub struct CustomRule {
    pub name: String,
    pub contains: Vec<String>,
    pub prefix: Option<String>,
    pub min_len: usize,
    pub case_sensitive: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ScanConfig {
    pub allowlist: Vec<String>,
    pub custom_rules: Vec<CustomRule>,
}

pub fn scan_text(text: &str, source: &str, findings: &mut Vec<Finding>, allowlist: &[String]) {
    let cfg = ScanConfig { allowlist: allowlist.to_vec(), custom_rules: Vec::new() };
    scan_text_with_config(text, source, findings, &cfg);
}

pub fn scan_text_with_rules(text: &str, source: &str, findings: &mut Vec<Finding>, allowlist: &[String], custom_rules: &[CustomRule]) {
    let cfg = ScanConfig { allowlist: allowlist.to_vec(), custom_rules: custom_rules.to_vec() };
    scan_text_with_config(text, source, findings, &cfg);
}

pub fn scan_text_with_config(text: &str, source: &str, findings: &mut Vec<Finding>, config: &ScanConfig) {
    let allowlist = &config.allowlist;
    let custom_rules = &config.custom_rules;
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
        // Rule: Slack token (xoxb-/xoxp-/xoxa-)
        {
            let mut matched = false;
            for prefix in ["xoxb-", "xoxp-", "xoxa-"] {
                if let Some(idx) = line.find(prefix) {
                    let rest = &line[idx + prefix.len()..];
                    let mut n = 0;
                    for c in rest.chars() {
                        if c.is_alphanumeric() || c == '-' { n += 1; } else { break; }
                    }
                    if n >= 10 {
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                local.push(Finding { file: source.to_string(), line: ln, rule: "slack-token".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule: Stripe key (sk_live_/pk_live_/rk_live_)
        {
            let mut matched = false;
            for prefix in ["sk_live_", "pk_live_", "rk_live_"] {
                if let Some(idx) = line.find(prefix) {
                    let rest = &line[idx + prefix.len()..];
                    let mut n = 0;
                    for c in rest.chars() {
                        if c.is_alphanumeric() { n += 1; } else { break; }
                    }
                    if n >= 16 {
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                local.push(Finding { file: source.to_string(), line: ln, rule: "stripe-key".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule: Google API key (AIza...)
        if let Some(idx) = line.find("AIza") {
            let rest = &line[idx..];
            let mut n = 0;
            for c in rest.chars() {
                if c.is_alphanumeric() || c == '_' || c == '-' { n += 1; } else { break; }
            }
            if n >= 39 {
                local.push(Finding { file: source.to_string(), line: ln, rule: "google-api-key".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule: JWT (eyJ...)
        if let Some(idx) = line.find("eyJ") {
            let rest = &line[idx..];
            let token: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
            if token.len() >= 20 && token.matches('.').count() >= 2 {
                local.push(Finding { file: source.to_string(), line: ln, rule: "jwt".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule: Heroku API key (UUID in heroku context)
        {
            let lower = line.to_lowercase();
            if lower.contains("heroku") && contains_uuid(line) {
                local.push(Finding { file: source.to_string(), line: ln, rule: "heroku-api-key".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule 5: keyword assignment
        let lower = line.to_lowercase();
        let mut keyword_matched = false;
        for kw in ["password", "passwd", "secret", "api_key", "apikey", "access_token", "auth_token", "credential", "heroku_api_key"] {
            if lower.contains(kw) {
                if let Some(pos) = lower.find(kw) {
                    let after = &line[pos + kw.len()..];
                    let trimmed = after.trim_start();
                    if trimmed.starts_with('=') || trimmed.starts_with(':') {
                        let val = trimmed.trim_start_matches(|c: char| c == '=' || c == ':' || c.is_whitespace());
                        if !val.is_empty() && val.len() >= 4 && !is_placeholder_value(val) {
                            local.push(Finding { file: source.to_string(), line: ln, rule: format!("keyword-{}", kw), snippet: trim_snippet(line) });
                            keyword_matched = true;
                            break;
                        }
                    }
                }
            }
        }
        // Entropy-based detection
        {
            let lower = line.to_lowercase();
            let suspicious = ["token", "secret", "key", "pass", "auth", "credential"].iter().any(|k| lower.contains(k));
            if suspicious && !keyword_matched {
                // find runs of base64/url-safe alphabet
                let mut run = String::new();
                let mut runs: Vec<String> = Vec::new();
                for c in line.chars() {
                    if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '-' || c == '_' || c == '=' {
                        run.push(c);
                    } else {
                        if !run.is_empty() { runs.push(std::mem::take(&mut run)); }
                    }
                }
                if !run.is_empty() { runs.push(run); }
                for r in &runs {
                    let len = r.len();
                    if len < 24 || len > 64 { continue; }
                    // exclude pure hex of 40/64 (shas/checksums)
                    if (len == 40 || len == 64) && r.chars().all(|c| c.is_ascii_hexdigit()) { continue; }
                    // exclude uuids
                    if contains_uuid(r) { continue; }
                    // exclude placeholders
                    if is_placeholder_value(r) { continue; }
                    if shannon_entropy(r) >= 4.2 {
                        local.push(Finding { file: source.to_string(), line: ln, rule: "high-entropy".into(), snippet: trim_snippet(line) });
                        break;
                    }
                }
            }
        }
        // Custom rules
        for cr in custom_rules {
            let hay = if cr.case_sensitive { line.to_string() } else { line.to_lowercase() };
            let mut matched = false;
            if let Some(p) = &cr.prefix {
                let pp = if cr.case_sensitive { p.clone() } else { p.to_lowercase() };
                if let Some(idx) = hay.find(&pp) {
                    let rest = &line[idx + p.len()..];
                    let mut n = 0usize;
                    for c in rest.chars() {
                        if c.is_alphanumeric() || c == '_' || c == '-' { n += 1; } else { break; }
                    }
                    let total = p.len() + n;
                    if total >= cr.min_len.max(1) {
                        matched = true;
                    }
                }
            }
            if !matched {
                for lit in &cr.contains {
                    let ll = if cr.case_sensitive { lit.clone() } else { lit.to_lowercase() };
                    if hay.contains(&ll) {
                        if cr.min_len == 0 || lit.len() >= cr.min_len {
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                local.push(Finding { file: source.to_string(), line: ln, rule: cr.name.clone(), snippet: trim_snippet(line) });
                break;
            }
        }
    }
    for f in local {
        if !is_allowlisted(&f.snippet, &f.file, allowlist) {
            findings.push(f);
        }
    }
}

fn collect_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == ".git" || name == "target" || name == "node_modules" { continue; }
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                    let skip = matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "pdf" | "zip" | "exe" | "dll" | "so" | "dylib" | "wasm");
                    if skip { continue; }
                }
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

pub fn walk_dir(dir: &Path, findings: &mut Vec<Finding>, allowlist: &[String]) {
    let cfg = ScanConfig { allowlist: allowlist.to_vec(), custom_rules: Vec::new() };
    walk_dir_with_config(dir, findings, &cfg);
}

pub fn walk_dir_with_config(dir: &Path, findings: &mut Vec<Finding>, config: &ScanConfig) {
    let files = collect_files(dir);
    if files.is_empty() { return; }
    let n_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(files.len()).max(1);
    let chunk_size = (files.len() + n_threads - 1) / n_threads;
    let config = config.clone();
    let mut handles = Vec::new();
    for chunk in files.chunks(chunk_size) {
        let chunk = chunk.to_vec();
        let cfg = config.clone();
        handles.push(std::thread::spawn(move || {
            let mut local = Vec::new();
            for path in chunk {
                let mut buf = Vec::new();
                if fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
                    if buf.contains(&0) { continue; }
                    if let Ok(text) = String::from_utf8(buf) {
                        let src = path.display().to_string();
                        scan_text_with_config(&text, &src, &mut local, &cfg);
                    }
                }
            }
            local
        }));
    }
    for h in handles {
        if let Ok(mut res) = h.join() {
            findings.append(&mut res);
        }
    }
    findings.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
}

pub fn scan_git_history(repo: &Path, findings: &mut Vec<Finding>, allowlist: &[String]) {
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

pub fn scan_path(path: &Path) -> Vec<Finding> {
    let config = if path.is_dir() {
        load_config(path)
    } else {
        path.parent().map(load_config).unwrap_or_default()
    };
    let mut findings = Vec::new();
    if path.is_dir() {
        walk_dir_with_config(path, &mut findings, &config);
    } else if path.is_file() {
        let mut buf = Vec::new();
        if fs::File::open(path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
            if let Ok(text) = String::from_utf8(buf) {
                scan_text_with_config(&text, &path.display().to_string(), &mut findings, &config);
            }
        }
    }
    findings
}

pub fn parse_allowlist(content: &str) -> Vec<String> {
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

pub fn load_allowlist(root: &Path) -> Vec<String> {
    load_config(root).allowlist
}

pub fn parse_config(content: &str) -> ScanConfig {
    ScanConfig {
        allowlist: parse_allowlist(content),
        custom_rules: parse_custom_rules(content),
    }
}

pub fn load_config(root: &Path) -> ScanConfig {
    for name in [".secret-scan.toml", ".secret-scan.json", "secret-scan.toml", "secret-scan.json"] {
        let p = root.join(name);
        if p.is_file() {
            if let Ok(c) = fs::read_to_string(&p) {
                return parse_config(&c);
            }
        }
    }
    ScanConfig::default()
}

fn parse_string_value(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(start) = s.find('"') {
        let rest = &s[start+1..];
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_string());
        }
    }
    if let Some(start) = s.find('\'') {
        let rest = &s[start+1..];
        if let Some(end) = rest.find('\'') {
            return Some(rest[..end].to_string());
        }
    }
    None
}

fn parse_string_array(s: &str) -> Vec<String> {
    // reuse parse_allowlist-style extraction on the bracketed portion
    let mut out = Vec::new();
    if let Some(bracket_rel) = s.find('[') {
        let start = bracket_rel + 1;
        if let Some(end_rel) = s[start..].find(']') {
            let inner = &s[start..start + end_rel];
            let bytes = inner.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let q = bytes[i];
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j] != q { j += 1; }
                    if j < bytes.len() {
                        if let Ok(strv) = std::str::from_utf8(&bytes[i+1..j]) {
                            out.push(strv.to_string());
                        }
                        i = j + 1;
                        continue;
                    }
                }
                i += 1;
            }
        }
    }
    out
}

fn parse_custom_rules(content: &str) -> Vec<CustomRule> {
    let mut rules = Vec::new();
    let mut current: Option<CustomRule> = None;
    for raw in content.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        if t.starts_with('[') && t.ends_with(']') {
            if let Some(r) = current.take() {
                if !r.contains.is_empty() || r.prefix.is_some() { rules.push(r); }
            }
            let section = &t[1..t.len()-1];
            if let Some(rest) = section.strip_prefix("rules.") {
                let name = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                if name.is_empty() || name == "rules" { 
                    // not a custom rule table
                    current = None;
                } else {
                    current = Some(CustomRule {
                        name,
                        contains: Vec::new(),
                        prefix: None,
                        min_len: 1,
                        case_sensitive: false,
                    });
                }
            } else {
                current = None;
            }
            continue;
        }
        if let Some(rule) = current.as_mut() {
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "contains" => { rule.contains = parse_string_array(val); }
                    "prefix" => { rule.prefix = parse_string_value(val); }
                    "min_len" => { if let Ok(n) = val.parse::<usize>() { rule.min_len = n; } }
                    "case_sensitive" => { rule.case_sensitive = val == "true"; }
                    _ => {}
                }
            }
        }
    }
    if let Some(r) = current.take() { rules.push(r); }
    rules
}

pub fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

pub fn print_findings(findings: &[Finding], json: bool) {
    if json {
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

pub fn print_sarif(findings: &[Finding]) {
    println!("{{");
    println!("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",");
    println!("  \"version\": \"2.1.0\",");
    println!("  \"runs\": [");
    println!("    {{");
    println!("      \"tool\": {{\"driver\": {{\"name\": \"secret-scan\", \"version\": \"1.1.0\", \"informationUri\": \"https://github.com/example/secret-scan\"}}}},");
    println!("      \"results\": [");
    for (i, f) in findings.iter().enumerate() {
        let comma = if i + 1 < findings.len() { "," } else { "" };
        println!("        {{\"ruleId\":\"{}\",\"message\":{{\"text\":\"Detected secret: {}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}{}",
            escape_json(&f.rule), escape_json(&f.rule), escape_json(&f.file), f.line, comma);
    }
    println!("      ]");
    println!("    }}");
    println!("  ]");
    println!("}}");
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

    #[test]
    fn detects_slack_token() {
        let mut f = Vec::new();
        scan_text("token = xoxb_SYNTHETIC_FIXTURE", "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "slack-token"), "expected slack-token");
    }

    #[test]
    fn detects_slack_variants() {
        for t in ["xoxb_SYNTHETIC_FIXTURE", "xoxb_SYNTHETIC_FIXTURE"] {
            let mut f = Vec::new();
            scan_text(t, "t.txt", &mut f, &[]);
            assert!(f.iter().any(|x| x.rule == "slack-token"), "expected slack-token for {}", t);
        }
    }

    #[test]
    fn detects_stripe_key() {
        for t in ["stripe_live_SYNTHETIC_FIXTURE", "stripe_live_SYNTHETIC_FIXTURE", "stripe_live_SYNTHETIC_FIXTURE"] {
            let mut f = Vec::new();
            scan_text(t, "t.txt", &mut f, &[]);
            assert!(f.iter().any(|x| x.rule == "stripe-key"), "expected stripe-key for {}", t);
        }
    }

    #[test]
    fn detects_google_api_key() {
        let key = "AIza_SYNTHETIC_FIXTURE";
        // ensure length >= 39
        let mut k = key.to_string();
        while k.len() < 39 { k.push('x'); }
        let mut f = Vec::new();
        scan_text(&k, "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "google-api-key"), "expected google-api-key");
    }

    #[test]
    fn detects_jwt() {
        let jwt = "JWT_SYNTHETIC_FIXTURE";
        let mut f = Vec::new();
        scan_text(jwt, "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "jwt"), "expected jwt");
    }

    #[test]
    fn detects_heroku_api_key() {
        let line = "heroku_api_key = 12345678-1234-1234-1234-123456789abc";
        let mut f = Vec::new();
        scan_text(line, "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "heroku-api-key" || x.rule.contains("heroku")), "expected heroku finding, got {:?}", f);
    }

    #[test]
    fn walk_dir_parallel_sorted() {
        let dir = std::env::temp_dir().join(format!("ss-parallel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("b.txt"), "password = hunter2secret\n").unwrap();
        std::fs::write(dir.join("a.txt"), "password = hunter2secret\n").unwrap();
        let allow = load_allowlist(&dir);
        let mut findings = Vec::new();
        walk_dir(&dir, &mut findings, &allow);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].file <= findings[1].file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entropy_flags_random_secret() {
        let mut f = Vec::new();
        let line = "token = \"aB3dEf7hIjKlMnOpQrStUvWxYz012345\"";
        scan_text(line, "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "high-entropy"), "expected high-entropy, got {:?}", f);
    }

    #[test]
    fn entropy_ignores_normal_sentence() {
        let mut f = Vec::new();
        scan_text("this is a normal sentence with no secrets here", "t.txt", &mut f, &[]);
        assert!(f.is_empty(), "expected no findings, got {:?}", f);
    }

    #[test]
    fn entropy_ignores_sha256() {
        let mut f = Vec::new();
        let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let line = format!("checksum = {}", hash);
        scan_text(&line, "t.txt", &mut f, &[]);
        assert!(f.is_empty(), "expected no findings, got {:?}", f);
    }

    #[test]
    fn custom_rule_contains_prefix() {
        let cfg_content = "[rules.internal]\ncontains = [\"secrettoken\"]\nprefix = \"xyz_\"\nmin_len = 8\n";
        let cfg = parse_config(cfg_content);
        assert_eq!(cfg.custom_rules.len(), 1);
        let mut f = Vec::new();
        scan_text_with_config("xyz_abcdefghij", "t.txt", &mut f, &cfg);
        assert!(f.iter().any(|x| x.rule == "internal"), "expected custom rule, got {:?}", f);
        let mut f2 = Vec::new();
        scan_text_with_config("contains secrettoken here", "t.txt", &mut f2, &cfg);
        assert!(f2.iter().any(|x| x.rule == "internal"), "expected custom contains, got {:?}", f2);
    }

    #[test]
    fn shannon_entropy_basic() {
        assert!(shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaa") < 1.0);
        assert!(shannon_entropy("aB3dEf7hIjKlMnOpQrStUvWx") > 4.0);
    }

    #[test]
    fn placeholder_values_ignored() {
        for v in ["${DB_PASSWORD}", "{{ secret }}", "YOUR_API_KEY_HERE", "<your-token-here>", "xxx", "changeme", "example", "TODO"] {
            let mut f = Vec::new();
            let line = format!("password = \"{}\"", v);
            scan_text(&line, "t.txt", &mut f, &[]);
            assert!(f.is_empty(), "expected no finding for placeholder {}, got {:?}", v, f);
        }
    }

    #[test]
    fn placeholder_value_helper() {
        assert!(is_placeholder_value("${X}"));
        assert!(is_placeholder_value("YOUR_API_KEY_HERE"));
        assert!(!is_placeholder_value("hunter2secretvalue"));
    }

    #[test]
    fn no_duplicate_keyword_entropy() {
        let mut f = Vec::new();
        let line = "token = \"aB3dEf7hIjKlMnOpQrStUvWxYz012345\"";
        scan_text(line, "t.txt", &mut f, &[]);
        // should not produce both keyword and high-entropy for same line if keyword rule didn't match? here no keyword assignment operator? Actually "token =" contains no keyword in list? token not in keyword list. So high-entropy only.
        let rules: Vec<_> = f.iter().map(|x| x.rule.clone()).collect();
        // ensure no duplicate high-entropy
        assert_eq!(rules.iter().filter(|r| r.as_str() == "high-entropy").count(), 1);
    }
}
