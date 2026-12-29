# secret-scan

[![CI](https://github.com/OldRot/secret-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/OldRot/secret-scan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/OldRot/secret-scan)](https://github.com/OldRot/secret-scan/releases/tag/v1.3.0)
[![Site](https://img.shields.io/badge/site-GitHub%20Pages-blue)](https://oldrot.github.io/secret-scan/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Rust-based secret/credential scanner for codebases and git history.
Fast, single-binary, offline-friendly. Designed for CI pipelines.

## Install

### cargo install

```bash
cargo install --path .
# or, once published:
cargo install secret-scan
```

### Binary download

Download the prebuilt binary for your platform from the [Releases](https://github.com/OldRot/secret-scan/releases) page, then:

```bash
chmod +x secret-scan   # Unix
./secret-scan .
```

Release assets (v1.3.0): `secret-scan-linux-x64.zip`, `secret-scan-macos-x64.zip`, `secret-scan-windows-x64.zip` (each contains the platform binary plus `README.md`, `LICENSE`, `CHANGELOG.md`), and `SHA256SUMS.txt`.

### Docker

```bash
docker build -t secret-scan .
docker run --rm -v "$PWD:/src" secret-scan /src
```

## Quick start

Build, scan, and wire into CI in three steps:

```bash
# 1. Build the release binary
cargo build --release

# 2. Scan the current directory (exit 1 if secrets found)
./target/release/secret-scan .            # (secret-scan.exe on Windows)

# 3. CI (GitHub Actions)
```

```yaml
- uses: dtolnay/rust-toolchain@stable
- run: cargo build --release
- run: ./target/release/secret-scan . --git-history
```

Optional allowlist: copy `examples/.secret-scan.toml` to your repo root and edit the `allowlist` array.

## Build

```bash
cargo build --release
# binary: target/release/secret-scan (or .exe on Windows)
```

## Usage

```bash
secret-scan [PATH] [--json] [--sarif] [--git-history] [--config <path>] [--baseline <file>] [--write-baseline <file>]
```

- `PATH` defaults to current directory.
- `--json` outputs machine-readable JSON.
- `--sarif` outputs SARIF 2.1.0 JSON to stdout.
- `--git-history` also scans `git log -p --all`.
- `--config <path>` overrides config location (default auto-detects `.secret-scan.toml`).
- Exit code `0` = clean, `1` = secrets found, `2` = error.

## Example

```bash
secret-scan ./src --json
```

## SARIF example

```bash
secret-scan . --sarif > results.sarif
```

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": { "driver": { "name": "secret-scan", "version": "1.3.0" } },
      "results": [
        {
          "ruleId": "password",
          "message": { "text": "Detected secret: password" },
          "locations": [
            { "physicalLocation": { "artifactLocation": { "uri": "src/main.rs" }, "region": { "startLine": 42 } } }
          ]
        }
      ]
    }
  ]
}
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
- Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`)
- Stripe keys (`sk_live_`, `pk_live_`, `rk_live_`)
- Google API keys (`AIza...`)
- JWTs (`eyJ...`)
- Heroku API keys
- Keyword assignments (`password`, `secret`, `api_key`, `access_token`, ...)
- High-entropy tokens on suspicious lines (`high-entropy`)
- Custom rules via `[rules.<name>]` in `.secret-scan.toml`
- Inline suppression via `secret-scan:ignore` / `gitleaks:allow` comments (see docs/usage.md)
- Path excludes via `exclude = [...]` in config (filesystem scan only, see docs/config.md)

## Benchmark

Generate test data and time a scan:

```bash
cargo run --release --example generate_test_data -- ./testdata 1000
cargo bench --bench bench
```

The benchmark generates 1000 files (with a few injected secrets) and reports elapsed scan time. See `docs/comparison.md` for methodology and comparison with gitleaks/trufflehog.

## Baseline for existing findings

Teams with legacy findings can adopt CI gating without fixing everything first:
only NEW secrets fail the build.

1. Generate a baseline once (exit code 0 even if findings exist):
   ```bash
   secret-scan . --write-baseline .secret-scan.baseline.json
   ```
2. Commit `.secret-scan.baseline.json` to your repository.
3. CI uses the baseline; only unsuppressed (new) findings are reported:
   ```bash
   secret-scan . --baseline .secret-scan.baseline.json
   ```

Fingerprinting: each finding is fingerprinted with FNV-1a 64-bit over
`rule`, `relative_file_path` and `normalized_snippet`, joined by NUL (`0x00`)
bytes (normalized snippet = trimmed line content). The line number is stored as informational
metadata only and is NOT part of the fingerprint, so inserting lines above a
finding does not make it "new". If the secret value changes or moves to a
different file it is treated as new. Rotation is still recommended.

Security caution: the baseline JSON stores snippets which may contain secret
material. Store it securely and restrict access like source code.

## License

MIT