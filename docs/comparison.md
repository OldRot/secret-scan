# secret-scan vs gitleaks / trufflehog

## Why secret-scan

- **Single binary.** One Rust binary, no runtime, no Python/Node, no config required to start. Drop it into any CI image or container.
- **Offline.** No network calls, no telemetry, no cloud account. Works air-gapped and in restricted environments.
- **Rust speed.** Native compiled code with low overhead; scans thousands of files in milliseconds. No GC pauses.
- **CI integration.** Simple exit codes (0 clean, 1 secrets found, 2 error) and `--json` output for machine parsing. Works in GitHub Actions, GitLab CI, pre-commit hooks.
- **Git history scanning.** `--git-history` scans `git log -p --all` for leaked secrets in history.

## Trade-offs

gitleaks and trufflehog offer broader rule sets, entropy checks, verified credential validation, and SaaS integrations. secret-scan focuses on speed, simplicity, and offline use. Choose secret-scan when you want a fast, dependency-free gate in CI; choose gitleaks/trufflehog when you need deep verification or managed dashboards.

## How to benchmark

1. Build release binary:
   ```bash
   cargo build --release
   ```
2. Generate test data (optional, bench does it automatically):
   ```bash
   cargo run --release --example generate_test_data -- ./testdata 1000
   ```
3. Run benchmark:
   ```bash
   cargo bench --bench bench
   ```
   Or run the release binary directly against any directory:
   ```bash
   ./target/release/secret-scan ./testdata
   ```
4. Results print elapsed time in milliseconds. Redirect to a file if needed.
