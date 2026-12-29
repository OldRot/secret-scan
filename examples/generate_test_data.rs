use std::env;
use std::fs;
use std::path::PathBuf;

// Simple deterministic PRNG (xorshift) so output is reproducible.
struct Rng { state: u64 }
impl Rng {
    fn new(seed: u64) -> Self { Self { state: seed.max(1) } }
    fn next(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
    fn range(&mut self, n: usize) -> usize { (self.next() as usize) % n }
}

const WORDS: &[&str] = &[
    "the", "quick", "brown", "fox", "jumps", "over", "lazy", "dog",
    "lorem", "ipsum", "dolor", "sit", "amet", "consectetur", "adipiscing",
    "function", "return", "value", "config", "settings", "user", "data",
    "request", "response", "token", "key", "password", "secret", "credential",
    "database", "connection", "host", "port", "username", "admin", "test",
];

fn random_text(rng: &mut Rng, lines: usize) -> String {
    let mut out = String::new();
    for _ in 0..lines {
        let nwords = 5 + rng.range(12);
        for w in 0..nwords {
            if w > 0 { out.push(' '); }
            out.push_str(WORDS[rng.range(WORDS.len())]);
        }
        out.push('\n');
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let out_dir = if args.len() > 1 { PathBuf::from(&args[1]) } else { PathBuf::from("testdata") };
    let n_files: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);

    fs::create_dir_all(&out_dir).expect("create out dir");

    let mut rng = Rng::new(0xC0FFEE);

    for i in 0..n_files {
        let subdir = out_dir.join(format!("dir{}", i % 10));
        fs::create_dir_all(&subdir).unwrap();
        let path = subdir.join(format!("file{}.txt", i));

        let nlines = 20 + rng.range(40);
        let mut content = random_text(&mut rng, nlines);

        // Inject secrets into ~5% of files
        if rng.range(20) == 0 {
            let r = rng.range(5);
            match r {
                0 => content.push_str(concat!("aws_key = AKIA", "IOSFODNN7EXAMPLE", "\n")),
                1 => content.push_str(concat!("github_token = ghp_", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123", "\n")),
                2 => content.push_str(concat!("openai_key = sk-", "abcdefghijklmnopqrstuvwxyz0123456789", "\n")),
                3 => content.push_str(concat!("-----BEGIN ", "RSA PRIVATE KEY", "-----\nMIIE...\n-----END SYNTHETIC KEY-----\n")),
                _ => content.push_str("password = supersecretvalue123\n"),
            }
        }

        fs::write(&path, content).expect("write file");
    }

    println!("Generated {} files in {}", n_files, out_dir.display());
}