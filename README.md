# secret-scan

Rust-based secret/credential scanner for codebases and git history.
Fast, single-binary, offline-friendly. Designed for CI pipelines.

## Build

```bash
cargo build --release
# binary: target/release/secret-scan (or .exe on Windows)
```

## Usage

```bash
secret-scan [PATH] [--json] [--git-history]
```

- `PATH` defaults to current directory.
- `--json` outputs machine-readable JSON.
- `--git-history` also scans `git log -p --all`.
- Exit code `0` = clean, `1` = secrets found, `2` = error.

## Example

```bash
secret-scan ./src --json
```

## CI (GitHub Actions)

```yaml
- name: Scan for secrets
  run: |
    cargo install --path .
    secret-scan . --git-history
```

## Detected rules

- AWS access keys (`AKIA...`)
- GitHub personal access tokens (`ghp_...`)
- OpenAI-style keys (`sk-...`)
- Private key headers
- Keyword assignments (`password`, `secret`, `api_key`, `access_token`, ...)

## Benchmark

Generate test data and time a scan:

```bash
cargo run --release --example generate_test_data -- ./testdata 1000
cargo bench --bench bench
```

The benchmark generates 1000 files (with a few injected secrets) and reports elapsed scan time. See `docs/comparison.md` for methodology and comparison with gitleaks/trufflehog.

## License

MIT (planned)