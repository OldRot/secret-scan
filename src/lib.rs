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
    pub exclude: Vec<String>,
}

pub fn scan_text(text: &str, source: &str, findings: &mut Vec<Finding>, allowlist: &[String]) -> usize {
    let cfg = ScanConfig { allowlist: allowlist.to_vec(), custom_rules: Vec::new(), exclude: Vec::new() };
    scan_text_with_config(text, source, findings, &cfg)
}

pub fn scan_text_with_rules(text: &str, source: &str, findings: &mut Vec<Finding>, allowlist: &[String], custom_rules: &[CustomRule]) -> usize {
    let cfg = ScanConfig { allowlist: allowlist.to_vec(), custom_rules: custom_rules.to_vec(), exclude: Vec::new() };
    scan_text_with_config(text, source, findings, &cfg)
}

pub fn scan_text_with_config(text: &str, source: &str, findings: &mut Vec<Finding>, config: &ScanConfig) -> usize {
    let allowlist = &config.allowlist;
    let custom_rules = &config.custom_rules;
    let mut local: Vec<Finding> = Vec::new();
    let mut inline_suppressed: usize = 0;
    for (i, line) in text.lines().enumerate() {
        let ln = i + 1;
        let ignored = line.to_ascii_lowercase().contains("secret-scan:ignore")
            || line.to_ascii_lowercase().contains("gitleaks:allow");
        // helper closure to record a finding (suppressed when line is ignored)
        macro_rules! push_finding {
            ($f:expr) => {
                if ignored {
                    inline_suppressed += 1;
                } else {
                    local.push($f);
                }
            };
        }
        // Rule 1: AWS access key
        if let Some(idx) = line.find("AKIA") {
            let rest = &line[idx..];
            let mut n = 0;
            for c in rest.chars().skip(4) {
                if is_alnum(c) { n += 1; } else { break; }
            }
            if n >= 16 {
                push_finding!(Finding { file: source.to_string(), line: ln, rule: "aws-access-key".into(), snippet: trim_snippet(line) });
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
                    push_finding!(Finding { file: source.to_string(), line: ln, rule: "github-pat".into(), snippet: trim_snippet(line) });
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
                    push_finding!(Finding { file: source.to_string(), line: ln, rule: "openai-key".into(), snippet: trim_snippet(line) });
                    continue;
                }
            }
        }
        // Rule 4: Private key header
        if line.contains(concat!("-----", "BEGIN")) && line.contains(concat!("PRIVATE KEY", "-----")) {
            push_finding!(Finding { file: source.to_string(), line: ln, rule: "private-key".into(), snippet: trim_snippet(line) });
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
                push_finding!(Finding { file: source.to_string(), line: ln, rule: "slack-token".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule: Stripe key (sk_live_/pk_live_/rk_live_)
        {
            let mut matched = false;
            for prefix in [concat!("sk_", "live_"), concat!("pk_", "live_"), concat!("rk_", "live_")] {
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
                push_finding!(Finding { file: source.to_string(), line: ln, rule: "stripe-key".into(), snippet: trim_snippet(line) });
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
                push_finding!(Finding { file: source.to_string(), line: ln, rule: "google-api-key".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule: JWT (eyJ...)
        if let Some(idx) = line.find("eyJ") {
            let rest = &line[idx..];
            let token: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
            if token.len() >= 20 && token.matches('.').count() >= 2 {
                push_finding!(Finding { file: source.to_string(), line: ln, rule: "jwt".into(), snippet: trim_snippet(line) });
                continue;
            }
        }
        // Rule: Heroku API key (UUID in heroku context)
        {
            let lower = line.to_lowercase();
            if lower.contains("heroku") && contains_uuid(line) {
                push_finding!(Finding { file: source.to_string(), line: ln, rule: "heroku-api-key".into(), snippet: trim_snippet(line) });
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
                            push_finding!(Finding { file: source.to_string(), line: ln, rule: format!("keyword-{}", kw), snippet: trim_snippet(line) });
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
                        push_finding!(Finding { file: source.to_string(), line: ln, rule: "high-entropy".into(), snippet: trim_snippet(line) });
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
                push_finding!(Finding { file: source.to_string(), line: ln, rule: cr.name.clone(), snippet: trim_snippet(line) });
                break;
            }
        }
    }
    for f in local {
        if !is_allowlisted(&f.snippet, &f.file, allowlist) {
            findings.push(f);
        }
    }
    inline_suppressed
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

pub fn walk_dir(dir: &Path, findings: &mut Vec<Finding>, allowlist: &[String]) -> usize {
    let cfg = ScanConfig { allowlist: allowlist.to_vec(), custom_rules: Vec::new(), exclude: Vec::new() };
    walk_dir_with_config(dir, findings, &cfg)
}

pub fn walk_dir_with_config(dir: &Path, findings: &mut Vec<Finding>, config: &ScanConfig) -> usize {
    let files = collect_files(dir);
    if files.is_empty() { return 0; }
    let n_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(files.len()).max(1);
    let chunk_size = (files.len() + n_threads - 1) / n_threads;
    let config = config.clone();
    let mut handles = Vec::new();
    for chunk in files.chunks(chunk_size) {
        let chunk: Vec<(std::path::PathBuf, String)> = chunk.iter().map(|p| {
            let rel = p.strip_prefix(dir).unwrap_or(p.as_path());
            (p.clone(), rel.display().to_string().replace('\\', "/"))
        }).collect();
        let cfg = config.clone();
        handles.push(std::thread::spawn(move || {
            let mut local = Vec::new();
            let mut count = 0usize;
            for (path, src) in chunk {
                // exclude filter (substring against normalized relative path)
                if cfg.exclude.iter().any(|e| !e.is_empty() && src.contains(e)) {
                    continue;
                }
                let mut buf = Vec::new();
                if fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
                    if buf.contains(&0) { continue; }
                    if let Ok(text) = String::from_utf8(buf) {
                        count += scan_text_with_config(&text, &src, &mut local, &cfg);
                    }
                }
            }
            (local, count)
        }));
    }
    let mut total = 0usize;
    for h in handles {
        if let Ok((mut res, c)) = h.join() {
            findings.append(&mut res);
            total += c;
        }
    }
    findings.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    total
}

pub fn scan_git_history(repo: &Path, findings: &mut Vec<Finding>, allowlist: &[String]) -> usize {
    let out = Command::new("git")
        .args(["-C", repo.to_str().unwrap_or("."), "log", "-p", "--all", "--no-color"])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            return scan_text(&text, "git-history", findings, allowlist);
        }
    }
    0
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
        let src = path.display().to_string().replace('\\', "/");
        if !config.exclude.iter().any(|e| !e.is_empty() && src.contains(e)) {
            let mut buf = Vec::new();
            if fs::File::open(path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
                if let Ok(text) = String::from_utf8(buf) {
                    scan_text_with_config(&text, &src, &mut findings, &config);
                }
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
        exclude: parse_exclude(content),
    }
}

pub fn parse_exclude(content: &str) -> Vec<String> {
    // find an "exclude" key then extract the following bracketed string array
    if let Some(idx) = content.find("exclude") {
        let rest = &content[idx..];
        if let Some(bracket_rel) = rest.find('[') {
            let start = idx + bracket_rel + 1;
            if let Some(end_rel) = content[start..].find(']') {
                let inner = &content[start..start + end_rel];
                let bytes = inner.as_bytes();
                let mut out = Vec::new();
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'"' || bytes[i] == b'\'' {
                        let q = bytes[i];
                        let mut j = i + 1;
                        while j < bytes.len() && bytes[j] != q { j += 1; }
                        if j < bytes.len() {
                            if let Ok(s) = std::str::from_utf8(&bytes[i+1..j]) {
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
    Vec::new()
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
    println!("      \"tool\": {{\"driver\": {{\"name\": \"secret-scan\", \"version\": \"1.3.0\", \"informationUri\": \"https://github.com/OldRot/secret-scan\"}}}},");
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


// ---------- Baseline support ----------

#[derive(Debug, Clone)]
pub struct BaselineEntry {
    pub fingerprint: String,
    pub rule: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct Baseline {
    pub version: u32,
    pub generated_at: String,
    pub tool: String,
    pub entries: Vec<BaselineEntry>,
}

pub fn normalize_snippet(s: &str) -> String {
    s.trim().to_string()
}

pub fn fingerprint(rule: &str, file: &str, snippet: &str) -> String {
    // FNV-1a 64-bit over rule\0file\0normalized_snippet
    let ns = normalize_snippet(snippet);
    let mut data = Vec::new();
    data.extend_from_slice(rule.as_bytes());
    data.push(0);
    data.extend_from_slice(file.as_bytes());
    data.push(0);
    data.extend_from_slice(ns.as_bytes());
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

pub fn fingerprint_finding(f: &Finding) -> String {
    fingerprint(&f.rule, &f.file, &f.snippet)
}

fn escape_json2(s: &str) -> String {
    // reuse improved escaping
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn serialize_baseline(b: &Baseline) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"version\": {},\n", b.version));
    out.push_str(&format!("  \"generated_at\": \"{}\",\n", escape_json2(&b.generated_at)));
    out.push_str(&format!("  \"tool\": \"{}\",\n", escape_json2(&b.tool)));
    out.push_str("  \"entries\": [");
    if b.entries.is_empty() {
        out.push_str("]\n}\n");
        return out;
    }
    out.push('\n');
    let mut entries = b.entries.clone();
    entries.sort_by(|a, c| a.fingerprint.cmp(&c.fingerprint).then(a.file.cmp(&c.file)).then(a.line.cmp(&c.line)));
    for (i, e) in entries.iter().enumerate() {
        let comma = if i + 1 < entries.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"fingerprint\":\"{}\",\"rule\":\"{}\",\"file\":\"{}\",\"line\":{},\"snippet\":\"{}\"}}{}\n",
            escape_json2(&e.fingerprint), escape_json2(&e.rule), escape_json2(&e.file), e.line, escape_json2(&e.snippet), comma
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

fn unescape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('u') => {
                    let mut hex = String::new();
                    for _ in 0..4 { if let Some(h)=chars.next(){hex.push(h);} }
                    if let Ok(v)=u32::from_str_radix(&hex,16){ if let Some(ch)=char::from_u32(v){out.push(ch);} }
                }
                Some(other) => { out.push('\\'); out.push(other); }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn extract_string(obj: &str, key: &str) -> Option<String> {
    // simple find
    let pat = format!("\"{}\":", key);
    let idx = obj.find(&pat)?;
    let rest = &obj[idx + pat.len()..];
    let rest = rest.trim_start();
    if !rest.starts_with('"') { return None; }
    let rest = &rest[1..];
    // find closing quote respecting escapes
    let mut i = 0;
    let bytes = rest.as_bytes();
    let mut buf = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            buf.push('\\');
            if i+1 < bytes.len() { buf.push(bytes[i+1] as char); }
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            break;
        }
        buf.push(bytes[i] as char);
        i += 1;
    }
    Some(unescape_json(&buf))
}

fn extract_number(obj: &str, key: &str) -> Option<usize> {
    let pat = format!("\"{}\":", key);
    let idx = obj.find(&pat)?;
    let rest = &obj[idx + pat.len()..];
    let rest = rest.trim_start();
    let mut num = String::new();
    for c in rest.chars() {
        if c.is_ascii_digit() { num.push(c); } else { break; }
    }
    num.parse().ok()
}

pub fn parse_baseline(content: &str) -> Result<Baseline, String> {
    // version
    let version = extract_number(content, "version").ok_or("missing version")? as u32;
    if version != 1 { return Err(format!("unsupported baseline version {}", version)); }
    let generated_at = extract_string(content, "generated_at").unwrap_or_default();
    let tool = extract_string(content, "tool").unwrap_or_else(|| "secret-scan".to_string());
    // entries array
    let entries_key = content.find("\"entries\"").ok_or("missing entries")?;
    let bracket = content[entries_key..].find('[').ok_or("missing entries array")? + entries_key;
    // find matching ]
    let mut depth = 0;
    let mut end = None;
    for (i, c) in content[bracket..].chars().enumerate() {
        if c == '[' { depth += 1; }
        else if c == ']' { depth -= 1; if depth == 0 { end = Some(bracket + i); break; } }
    }
    let end = end.ok_or("unterminated entries array")?;
    let arr = &content[bracket+1..end];
    // split objects
    let mut objs = Vec::new();
    let mut depth2 = 0;
    let mut start = None;
    for (i, c) in arr.chars().enumerate() {
        if c == '{' {
            if depth2 == 0 { start = Some(i); }
            depth2 += 1;
        } else if c == '}' {
            depth2 -= 1;
            if depth2 == 0 {
                if let Some(s) = start {
                    objs.push(&arr[s..=i]);
                }
            }
        }
    }
    let mut entries = Vec::new();
    for o in objs {
        let fp = extract_string(o, "fingerprint").ok_or("entry missing fingerprint")?;
        let rule = extract_string(o, "rule").ok_or("entry missing rule")?;
        let file = extract_string(o, "file").ok_or("entry missing file")?;
        let line = extract_number(o, "line").ok_or("entry missing line")?;
        let snippet = extract_string(o, "snippet").unwrap_or_default();
        entries.push(BaselineEntry { fingerprint: fp, rule, file, line, snippet });
    }
    Ok(Baseline { version, generated_at, tool, entries })
}

pub fn load_baseline(path: &std::path::Path) -> Result<Baseline, String> {
    let content = std::fs::read_to_string(path).map_err(|e| format!("cannot read baseline {}: {}", path.display(), e))?;
    parse_baseline(&content)
}

pub fn write_baseline(path: &std::path::Path, findings: &[Finding]) -> Result<(), String> {
    let entries: Vec<BaselineEntry> = findings.iter().map(|f| BaselineEntry {
        fingerprint: fingerprint_finding(f),
        rule: f.rule.clone(),
        file: f.file.clone(),
        line: f.line,
        snippet: f.snippet.clone(),
    }).collect();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // format UTC RFC3339-ish
    let (y, mo, d, h, mi, s) = unix_to_ymdhms(now);
    let generated_at = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, mi, s);
    let b = Baseline { version: 1, generated_at, tool: "secret-scan".to_string(), entries };
    let serialized = serialize_baseline(&b);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(path, serialized).map_err(|e| format!("cannot write baseline {}: {}", path.display(), e))
}

fn unix_to_ymdhms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    // civil from days (Howard Hinnant)
    let days = (secs / 86400) as i64;
    let rem = (secs % 86400) as u32;
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365*yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153;
    let d = doy - (153*mp+2)/5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32, h, mi, s)
}

pub fn suppress_findings(findings: &[Finding], baseline: &Baseline) -> (Vec<Finding>, usize) {
    let mut known: std::collections::HashSet<String> = std::collections::HashSet::new();
    for e in &baseline.entries { known.insert(e.fingerprint.clone()); }
    let mut out = Vec::new();
    let mut suppressed = 0usize;
    for f in findings {
        if known.contains(&fingerprint_finding(f)) {
            suppressed += 1;
        } else {
            out.push(f.clone());
        }
    }
    (out, suppressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_text_detects_password() {
        let mut f = Vec::new();
        scan_text(concat!("password = hunter2", "secret"), "test.txt", &mut f, &[]);
        assert!(!f.is_empty(), "expected a finding");
        assert!(f.iter().any(|x| x.rule.contains("password")), "expected password rule");
    }

    #[test]
    fn allowlist_filters_snippet() {
        let mut f = Vec::new();
        scan_text(concat!("password = hunter2", "secret"), "test.txt", &mut f, &[concat!("hunter2", "secret").to_string()]);
        assert!(f.is_empty(), "allowlist should filter by snippet");
    }

    #[test]
    fn allowlist_filters_file() {
        let mut f = Vec::new();
        scan_text(concat!("password = hunter2", "secret"), "secret.txt", &mut f, &["secret.txt".to_string()]);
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
        scan_text(concat!("token = xoxb-", "1234567890-abcdefghij"), "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "slack-token"), "expected slack-token");
    }

    #[test]
    fn detects_slack_variants() {
        for t in [concat!("xoxp-", "abc1234567890"), concat!("xoxa-", "abc1234567890")] {
            let mut f = Vec::new();
            scan_text(t, "t.txt", &mut f, &[]);
            assert!(f.iter().any(|x| x.rule == "slack-token"), "expected slack-token for {}", t);
        }
    }

    #[test]
    fn detects_stripe_key() {
        for t in [concat!("sk_", "live_abcdefghijklmnopqrst"), concat!("pk_", "live_abcdefghijklmnopqrst"), concat!("rk_", "live_abcdefghijklmnopqrst")] {
            let mut f = Vec::new();
            scan_text(t, "t.txt", &mut f, &[]);
            assert!(f.iter().any(|x| x.rule == "stripe-key"), "expected stripe-key for {}", t);
        }
    }

    #[test]
    fn detects_google_api_key() {
        let key = concat!("AIza", "SyA1234567890abcdefghijklmnopqrstuv");
        // ensure length >= 39
        let mut k = key.to_string();
        while k.len() < 39 { k.push('x'); }
        let mut f = Vec::new();
        scan_text(&k, "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "google-api-key"), "expected google-api-key");
    }

    #[test]
    fn detects_jwt() {
        let jwt = concat!("eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", "abc123signature");
        let mut f = Vec::new();
        scan_text(jwt, "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "jwt"), "expected jwt");
    }

    #[test]
    fn detects_heroku_api_key() {
        let line = concat!("heroku_api_key = 12345678-1234-1234-1234-", "123456789abc");
        let mut f = Vec::new();
        scan_text(line, "t.txt", &mut f, &[]);
        assert!(f.iter().any(|x| x.rule == "heroku-api-key" || x.rule.contains("heroku")), "expected heroku finding, got {:?}", f);
    }

    #[test]
    fn walk_dir_parallel_sorted() {
        let dir = std::env::temp_dir().join(format!("ss-parallel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("b.txt"), concat!("password = hunter2", "secret\n")).unwrap();
        std::fs::write(dir.join("a.txt"), concat!("password = hunter2", "secret\n")).unwrap();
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
    fn fingerprint_stable_across_line_shift() {
        let f1 = Finding { file: "a.txt".into(), line: 2, rule: "password".into(), snippet: concat!("password = hunter2", "secret").into() };
        let f2 = Finding { file: "a.txt".into(), line: 5, rule: "password".into(), snippet: concat!("password = hunter2", "secret").into() };
        assert_eq!(fingerprint_finding(&f1), fingerprint_finding(&f2));
    }

    #[test]
    fn baseline_roundtrip() {
        let findings = vec![Finding { file: "a.txt".into(), line: 3, rule: "password".into(), snippet: concat!("password = hunter2", "secret").into() }];
        let dir = std::env::temp_dir().join(format!("ss-bl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("baseline.json");
        write_baseline(&p, &findings).unwrap();
        let b = load_baseline(&p).unwrap();
        assert_eq!(b.version, 1);
        assert_eq!(b.entries.len(), 1);
        let (kept, sup) = suppress_findings(&findings, &b);
        assert!(kept.is_empty());
        assert_eq!(sup, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inline_ignore_suppresses_keyword() {
        let mut f = Vec::new();
        scan_text(concat!("password = hunter2", "secret # secret-scan:ignore"), "t.txt", &mut f, &[]);
        assert!(f.is_empty(), "expected suppressed, got {:?}", f);
    }

    #[test]
    fn inline_ignore_gitleaks_allow_alias() {
        let mut f = Vec::new();
        scan_text(concat!("password = hunter2", "secret # gitleaks:allow"), "t.txt", &mut f, &[]);
        assert!(f.is_empty(), "expected suppressed, got {:?}", f);
    }

    #[test]
    fn inline_ignore_case_insensitive() {
        let mut f = Vec::new();
        scan_text(concat!("password = hunter2", "secret # SECRET-SCAN:IGNORE"), "t.txt", &mut f, &[]);
        assert!(f.is_empty(), "expected suppressed, got {:?}", f);
    }

    #[test]
    fn inline_ignore_suppresses_entropy() {
        let mut f = Vec::new();
        let line = "token = \"aB3dEf7hIjKlMnOpQrStUvWxYz012345\" # secret-scan:ignore";
        scan_text(line, "t.txt", &mut f, &[]);
        assert!(f.is_empty(), "expected suppressed, got {:?}", f);
    }

    #[test]
    fn text_without_marker_unaffected() {
        let mut f = Vec::new();
        scan_text(concat!("password = hunter2", "secret"), "t.txt", &mut f, &[]);
        assert!(!f.is_empty(), "expected finding");
    }

    #[test]
    fn parse_exclude_toml() {
        let c = "exclude = [\"vendor/\", \"*.min.js\"]\n";
        let v = parse_exclude(c);
        assert_eq!(v, vec!["vendor/".to_string(), "*.min.js".to_string()]);
    }

    #[test]
    fn parse_exclude_json() {
        let c = "{\"exclude\": [\"dist/\", \"testdata/\"]}";
        let v = parse_exclude(c);
        assert_eq!(v, vec!["dist/".to_string(), "testdata/".to_string()]);
    }

    #[test]
    fn parse_config_exclude() {
        let c = "exclude = [\"vendor/\"]\n";
        let cfg = parse_config(c);
        assert_eq!(cfg.exclude, vec!["vendor/".to_string()]);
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
