use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

fn find_binary() -> Option<PathBuf> {
    if let Ok(p) = env::var("SECRET_SCAN_BIN") {
        let pb = PathBuf::from(p);
        if pb.exists() { return Some(pb); }
    }
    // Check current working directory first
    if let Ok(cwd) = std::env::current_dir() {
        for rel in ["target/release/secret-scan.exe", "target/release/secret-scan", "target/debug/secret-scan.exe", "target/debug/secret-scan"] {
            let cand = cwd.join(rel);
            if cand.is_file() { return Some(cand); }
        }
    }
    let exe = std::env::current_exe().ok()?;
    let mut dir = exe.parent()?;
    for _ in 0..10 {
        for name in ["secret-scan.exe", "secret-scan"] {
            let cand = dir.join(name);
            if cand.is_file() { return Some(cand); }
        }
        match dir.parent() {
            Some(p) => dir = p,
            None => break,
        }
    }
    None
}

fn gen_data(root: &Path, n: usize) {
    // reuse simple generator inline
    struct Rng { state: u64 }
    impl Rng {
        fn new(s: u64) -> Self { Self { state: s.max(1) } }
        fn next(&mut self) -> u64 {
            let mut x = self.state; x ^= x << 13; x ^= x >> 7; x ^= x << 17; self.state = x; x
        }
        fn range(&mut self, n: usize) -> usize { (self.next() as usize) % n }
    }
    let words = ["the","quick","brown","fox","jumps","over","lazy","dog","lorem","ipsum","dolor","sit","amet","function","return","value","config","password","secret","token","key"];
    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(root).unwrap();
    let mut rng = Rng::new(0xC0FFEE);
    for i in 0..n {
        let subdir = root.join(format!("dir{}", i % 10));
        fs::create_dir_all(&subdir).unwrap();
        let path = subdir.join(format!("file{}.txt", i));
        let mut content = String::new();
        for _ in 0..(20 + rng.range(40)) {
            let nw = 5 + rng.range(12);
            for w in 0..nw {
                if w > 0 { content.push(' '); }
                content.push_str(words[rng.range(words.len())]);
            }
            content.push('\n');
        }
        if rng.range(20) == 0 {
            match rng.range(5) {
                0 => content.push_str(concat!("aws_key = AKIA", "IOSFODNN7EXAMPLE", "\n")),
                1 => content.push_str(concat!("github_token = ghp_", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123", "\n")),
                2 => content.push_str(concat!("openai_key = sk-", "abcdefghijklmnopqrstuvwxyz0123456789", "\n")),
                3 => content.push_str(concat!("-----BEGIN ", "RSA PRIVATE KEY", "-----\nMIIE...\n-----END SYNTHETIC KEY-----\n")),
                _ => content.push_str("password = supersecretvalue123\n"),
            }
        }
        fs::write(&path, content).unwrap();
    }
}

fn main() {
    let data_dir = std::env::temp_dir().join("secret-scan-bench-data");
    println!("Generating 1000 test files in {}...", data_dir.display());
    gen_data(&data_dir, 1000);

    let bin = match find_binary() {
        Some(b) => b,
        None => {
            eprintln!("Could not find secret-scan binary. Build with cargo build --release first.");
            std::process::exit(2);
        }
    };
    println!("Using binary: {}", bin.display());

    let start = Instant::now();
    let out = Command::new(&bin).arg(&data_dir).output();
    let elapsed = start.elapsed();

    match out {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let stderr = String::from_utf8_lossy(&o.stderr);
            let lines = stdout.lines().count();
            println!("Scan exit code: {}", o.status);
            println!("Output lines: {}", lines);
            if !stderr.is_empty() { eprintln!("stderr: {}", stderr); }
        }
        Err(e) => {
            eprintln!("Failed to run binary: {}", e);
            std::process::exit(2);
        }
    }

    println!("Elapsed: {:.3} ms ({:.4} s)", elapsed.as_secs_f64() * 1000.0, elapsed.as_secs_f64());
}