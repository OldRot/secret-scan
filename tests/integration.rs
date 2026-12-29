use secret_scan::{load_allowlist, load_config, scan_text, walk_dir, walk_dir_with_config};
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("secret-scan-int-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn scan_dir_with_secret_finds() {
    let dir = temp_dir("secret");
    fs::write(dir.join("a.txt"), concat!("password = hunter2", "secret\n")).unwrap();
    let allow = load_allowlist(&dir);
    let mut findings = Vec::new();
    walk_dir(&dir, &mut findings, &allow);
    assert!(!findings.is_empty(), "expected findings");
    let _ = scan_text;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn allowlist_filters_dir() {
    let dir = temp_dir("allow");
    fs::write(dir.join(".secret-scan.toml"), concat!("allowlist = [\"", "hunter2", "secret", "\"]\n")).unwrap();
    fs::write(dir.join("a.txt"), concat!("password = hunter2", "secret\n")).unwrap();
    let allow = load_allowlist(&dir);
    assert_eq!(allow, vec![concat!("hunter2", "secret").to_string()]);
    let mut findings = Vec::new();
    walk_dir(&dir, &mut findings, &allow);
    assert!(findings.is_empty(), "allowlist should filter");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clean_dir_no_findings() {
    let dir = temp_dir("clean");
    fs::write(dir.join("a.txt"), "hello world\nno secrets here\n").unwrap();
    let allow = load_allowlist(&dir);
    let mut findings = Vec::new();
    walk_dir(&dir, &mut findings, &allow);
    assert!(findings.is_empty(), "expected no findings");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn entropy_integration() {
    let dir = temp_dir("entropy");
    fs::write(dir.join("a.txt"), "token = \"aB3dEf7hIjKlMnOpQrStUvWxYz012345\"\n").unwrap();
    let cfg = load_config(&dir);
    let mut findings = Vec::new();
    walk_dir_with_config(&dir, &mut findings, &cfg);
    assert!(!findings.is_empty(), "expected entropy finding");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_rule_integration() {
    let dir = temp_dir("custom");
    fs::write(dir.join(".secret-scan.toml"), "[rules.internal]\ncontains = [\"secrettoken\"]\nprefix = \"xyz_\"\nmin_len = 8\n").unwrap();
    fs::write(dir.join("a.txt"), "xyz_abcdefghij\n").unwrap();
    let cfg = load_config(&dir);
    assert_eq!(cfg.custom_rules.len(), 1);
    let mut findings = Vec::new();
    walk_dir_with_config(&dir, &mut findings, &cfg);
    assert!(!findings.is_empty(), "expected custom finding");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exclude_filters_files() {
    let dir = temp_dir("exclude");
    fs::write(dir.join(".secret-scan.toml"), "exclude = [\"vendor/\", \"dist/\"]\n").unwrap();
    fs::create_dir_all(dir.join("vendor")).unwrap();
    fs::write(dir.join("vendor").join("a.txt"), concat!("password = hunter2", "secret\n")).unwrap();
    fs::write(dir.join("a.txt"), concat!("password = hunter2", "secret\n")).unwrap();
    let cfg = load_config(&dir);
    let mut findings = Vec::new();
    walk_dir_with_config(&dir, &mut findings, &cfg);
    assert_eq!(findings.len(), 1, "expected 1 finding, got {:?}", findings);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exclude_nested_subdir_semantics() {
    let dir = temp_dir("exclude2");
    fs::write(dir.join(".secret-scan.toml"), "exclude = [\".min.js\"]\n").unwrap();
    fs::write(dir.join("app.min.js"), concat!("password = hunter2", "secret\n")).unwrap();
    fs::write(dir.join("app.js"), concat!("password = hunter2", "secret\n")).unwrap();
    let cfg = load_config(&dir);
    let mut findings = Vec::new();
    walk_dir_with_config(&dir, &mut findings, &cfg);
    assert_eq!(findings.len(), 1, "expected 1 finding, got {:?}", findings);
    let _ = fs::remove_dir_all(&dir);
}
