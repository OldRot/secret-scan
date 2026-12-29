use secret_scan::{load_config, parse_config, print_findings, print_sarif, scan_git_history, scan_text_with_config, walk_dir_with_config};
use std::env;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut path = PathBuf::from(".");
    let mut json = false;
    let mut sarif = false;
    let mut git_history = false;
    let mut config_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--sarif" => sarif = true,
            "--git-history" => git_history = true,
            "--config" => {
                i += 1;
                if i < args.len() {
                    config_path = Some(PathBuf::from(&args[i]));
                }
            }
            "-h" | "--help" => {
                println!("secret-scan: detect secrets in code and git history");
                println!("Usage: secret-scan [PATH] [--json] [--sarif] [--git-history] [--config <path>]");
                return;
            }
            other => { path = PathBuf::from(other); }
        }
        i += 1;
    }

    let config = if let Some(cp) = &config_path {
        fs::read_to_string(cp).map(|c| parse_config(&c)).unwrap_or_default()
    } else if path.is_dir() {
        load_config(&path)
    } else {
        path.parent().map(load_config).unwrap_or_default()
    };
    let mut findings = Vec::new();
    if path.is_dir() {
        walk_dir_with_config(&path, &mut findings, &config);
        if git_history {
            scan_git_history(&path, &mut findings, &config.allowlist);
        }
    } else if path.is_file() {
        let mut buf = Vec::new();
        if fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
            if let Ok(text) = String::from_utf8(buf) {
                scan_text_with_config(&text, &path.display().to_string(), &mut findings, &config);
            }
        }
    } else {
        eprintln!("Path not found: {}", path.display());
        std::process::exit(2);
    }

    if sarif {
        print_sarif(&findings);
    } else {
        print_findings(&findings, json);
    }
    if !findings.is_empty() {
        std::process::exit(1);
    }
}
