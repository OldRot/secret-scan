use secret_scan::{
    load_baseline, load_config, parse_config, print_findings, print_sarif,
    scan_git_history, scan_text_with_config, suppress_findings, walk_dir_with_config,
    write_baseline,
};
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
    let mut baseline_path: Option<PathBuf> = None;
    let mut write_baseline_path: Option<PathBuf> = None;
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
            "--baseline" => {
                i += 1;
                if i < args.len() {
                    baseline_path = Some(PathBuf::from(&args[i]));
                }
            }
            "--write-baseline" => {
                i += 1;
                if i < args.len() {
                    write_baseline_path = Some(PathBuf::from(&args[i]));
                }
            }
            "-h" | "--help" => {
                println!("secret-scan: detect secrets in code and git history");
                println!("Usage: secret-scan [PATH] [--json] [--sarif] [--git-history] [--config <path>] [--baseline <file>] [--write-baseline <file>]");
                return;
            }
            other => {
                if other.starts_with("--") {
                    eprintln!("Unknown flag: {}", other);
                    std::process::exit(2);
                }
                path = PathBuf::from(other);
            }
        }
        i += 1;
    }

    if baseline_path.is_some() && write_baseline_path.is_some() {
        eprintln!("Error: --baseline and --write-baseline cannot be used together.");
        std::process::exit(2);
    }

    let config = if let Some(cp) = &config_path {
        fs::read_to_string(cp).map(|c| parse_config(&c)).unwrap_or_default()
    } else if path.is_dir() {
        load_config(&path)
    } else {
        path.parent().map(load_config).unwrap_or_default()
    };
    let mut findings = Vec::new();
    let mut inline_ignored = 0usize;
    if path.is_dir() {
        inline_ignored += walk_dir_with_config(&path, &mut findings, &config);
        if git_history {
            inline_ignored += scan_git_history(&path, &mut findings, &config.allowlist);
        }
    } else if path.is_file() {
        let mut buf = Vec::new();
        if fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut buf)).is_ok() {
            if let Ok(text) = String::from_utf8(buf) {
                let src = path.display().to_string().replace('\\', "/");
                inline_ignored += scan_text_with_config(&text, &src, &mut findings, &config);
            }
        }
    } else {
        eprintln!("Path not found: {}", path.display());
        std::process::exit(2);
    }

    // write baseline mode
    if let Some(wb) = &write_baseline_path {
        if let Err(e) = write_baseline(wb, &findings) {
            eprintln!("Error: {}", e);
            std::process::exit(2);
        }
        if inline_ignored > 0 {
            eprintln!("Inline-ignored findings: {}", inline_ignored);
        }
        eprintln!("Wrote baseline with {} entries to {}", findings.len(), wb.display());
        std::process::exit(0);
    }

    // baseline suppression
    let mut new_findings = findings;
    let mut suppressed = 0usize;
    if let Some(bp) = &baseline_path {
        let baseline = match load_baseline(bp) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Error: {}", e);
                std::process::exit(2);
            }
        };
        let (kept, sup) = suppress_findings(&new_findings, &baseline);
        new_findings = kept;
        suppressed = sup;
        if suppressed > 0 {
            eprintln!("Baseline: {} known findings suppressed", suppressed);
        }
    }
    let _ = suppressed;

    if inline_ignored > 0 {
        eprintln!("Inline-ignored findings: {}", inline_ignored);
    }
    if sarif {
        print_sarif(&new_findings);
    } else {
        print_findings(&new_findings, json);
    }
    if !new_findings.is_empty() {
        std::process::exit(1);
    }
}