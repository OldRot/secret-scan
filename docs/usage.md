# Usage

secret-scan is a fast, single-binary secret/credential scanner for codebases and git history.

## Installation

Build from source:

```bash
cargo build --release
# binary: target/release/secret-scan (or .exe on Windows)
```

Install to cargo bin:

```bash
cargo install --path .
```

## Basic usage

```bash
secret-scan [PATH] [--json] [--sarif] [--git-history] [--config <path>] [--baseline <file>] [--write-baseline <file>]
```

- `PATH` defaults to the current directory.
- `--json` outputs machine-readable JSON.
- `--sarif` outputs SARIF 2.1.0 JSON to stdout.
- `--git-history` also scans `git log -p --all`.
- `--config <path>` overrides config location (default auto-detects `.secret-scan.toml`).
- `-h` / `--help` prints help.

### Examples

Scan current directory:

```bash
secret-scan .
```

Scan a specific folder with JSON output:

```bash
secret-scan ./src --json
```

Scan including git history:

```bash
secret-scan . --git-history
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | No secrets found (clean). |
| 1    | Secrets found. |
| 2    | Error (e.g. path not found, scan failure). |

## CI examples

### GitHub Actions

```yaml
name: secret-scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo build --release
      - run: ./target/release/secret-scan . --git-history
```

### Pre-commit

```yaml
repos:
  - repo: local
    hooks:
      - id: secret-scan
        name: secret-scan
        entry: secret-scan
        language: system
        types: [text]
        pass_filenames: false
        args: ["."]
```

### GitLab CI

```yaml
secret_scan:
  image: rust:latest
  script:
    - cargo build --release
    - ./target/release/secret-scan . --git-history
```

## Inline suppression

A line containing `secret-scan:ignore` or `gitleaks:allow` (case-insensitive ASCII)
suppresses all findings originating from that line, in both filesystem and
git-history scans. The marker may appear anywhere on the line, typically in a
comment:

```text
password = "hunter2secret" # secret-scan:ignore
```

Suppressed findings are counted and reported to stderr as
`Inline-ignored findings: N`; stdout stays machine-clean for `--json`/`--sarif`.

## Detected rules

- AWS access keys (`AKIA...`)
- GitHub personal access tokens (`ghp_...`)
- OpenAI-style keys (`sk-...`)
- Private key headers
- Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`)
- Stripe keys (`sk_live_`, `pk_live_`, `rk_live_`)
- Google API keys (`AIza...`)
- JWTs (`eyJ...`)
- Heroku API keys
- Keyword assignments (`password`, `secret`, `api_key`, `access_token`, ...)
- High-entropy tokens on suspicious lines (`high-entropy`)
- Custom rules via `[rules.<name>]` in `.secret-scan.toml`

## JSON output format

```json
[
  {"file":"src/main.rs","line":42,"rule":"aws-access-key","snippet":"..."}
]
```

## Notes

- Skips `.git`, `target`, `node_modules`, and binary files.
- Offline-friendly; no network access required.
