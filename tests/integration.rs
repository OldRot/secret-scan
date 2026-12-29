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
    fs::write(dir.join("a.txt"), "password = hunter2secret\n").unwrap();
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
    fs::write(dir.join(".secret-scan.toml"), "allowlist = [\"hunter2secret\"]\n").unwrap();
    fs::write(dir.join("a.txt"), "password = hunter2secret\n").unwrap();
    let allow = load_allowlist(&dir);
    assert_eq!(allow, vec!["hunter2secret".to_string()]);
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
