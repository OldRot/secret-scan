# Changelog

## [1.3.0] - 2026-12-29

### Features
- Inline suppression: lines containing `secret-scan:ignore` or `gitleaks:allow` (case-insensitive ASCII) suppress all findings from that line in filesystem and git-history scans; suppressed count reported to stderr as `Inline-ignored findings: N`.
- Config `exclude = [...]`: case-sensitive substring filters against file paths (filesystem scan only); simple, no globbing ambiguity.

### Notes
- Excluded files produce no findings.
- Baseline matching unaffected.

## [1.2.0] - 2026-12-29

### Features
- Baseline mode: `--write-baseline <file>` writes a baseline JSON of all current findings (exit 0 even if findings exist); `--baseline <file>` suppresses known findings so only new secrets fail the build.
- FNV-1a 64-bit fingerprints over `rule + "\\0" + relative_file_path + "\\0" + normalized_snippet` (line number is metadata only, not part of fingerprint).
- Baseline JSON schema v1 with sorted entries; malformed/missing/unknown-version baselines produce clear exit-2 errors.
- `--baseline` works with `--json`, `--sarif`, `--git-history`, `--config`, file/directory paths; suppressed count printed to stderr; only new findings appear in output.

### Notes
- If a secret value changes or moves to a different file it is treated as new; rotation still recommended.
- Baseline JSON stores snippets which may contain secret material; store securely.

## [1.1.0] - 2026-12-29

### Detection quality
- Added `is_placeholder_value` filter: ignores placeholder/templated values (`${...}`, `{{...}}`, `<...>`, `YOUR_*`, `xxx`, `changeme`, `example`, `TODO`, etc.) in keyword rule.
- Entropy rule skips placeholder runs and UUIDs; skips when keyword rule already matched (no duplicate findings per line).
- Improved hard-negative handling: git SHA hex, UUIDs, base64 of ordinary text, minified bundles, placeholders no longer flag.

### Evaluation
- Added `eval/` harness with synthetic labeled corpus (62 cases) and metrics script.
- Baseline: precision 0.774, recall 1.000, F1 0.873. After fixes: precision 1.000, recall 1.000, F1 1.000.

### Tests
- Added regression tests for placeholder filtering and helper.

## [1.0.0] - 2026-12-29

### Features
- Rust secret/credential scanner for codebases and git history; single static binary, std only, offline-friendly.
- Recursive directory walk with sensible skips (`.git`, `target`, `node_modules`, binary files); parallel scan.
- Built-in detection rules: AWS access keys, GitHub PATs, OpenAI-style keys, private key headers, Slack tokens, Stripe keys, Google API keys, JWTs, Heroku API keys, keyword assignments.
- Entropy-based detection (`high-entropy`) for long high-entropy tokens on suspicious lines; ignores plain sentences and checksum-like hex (sha256).
- Custom rules via `[rules.<name>]` tables (`contains`, `prefix`, `min_len`, `case_sensitive`).
- `--json` machine-readable output and `--sarif` SARIF 2.1.0 output to stdout.
- `--git-history` scans `git log -p --all`.
- `--config <path>` overrides config location; auto-detects `.secret-scan.toml` etc.
- Allowlist filtering by snippet or file path.
- Exit codes: 0 clean, 1 secrets found, 2 error.
- Library API: `ScanConfig`, `parse_config`, `load_config`, `walk_dir_with_config`, `scan_text_with_config`, plus backward-compatible `scan_text`/`walk_dir`.
- GitHub Actions workflow, pre-commit config, Dockerfile.

### Notes
- First stable 1.0.0 release. API/CLI considered stable.

## [1.0.0-rc.2] - 2026-12-29 (release candidate)

### Features
- Entropy-based detection: `high-entropy` rule for long high-entropy tokens on suspicious lines.
- Custom rules via `[rules.<name>]` tables (`contains`, `prefix`, `min_len`, `case_sensitive`).
- `ScanConfig`, `parse_config`, `load_config`, `walk_dir_with_config`, `scan_text_with_config`.

### Notes
- Backward compatible with existing `allowlist` and `scan_text` API.

All notable changes to secret-scan are documented here.

## [1.0.0-rc.1] - 2026-12-29 (release candidate)

### Features
- `--sarif` outputs SARIF 2.1.0 JSON to stdout (runs, results with ruleId, message, locations with uri+region).
- `--config <path>` overrides config location; default still auto-detects `.secret-scan.toml` etc.
- Version bumped to 1.0.0-rc.1.

### Notes
- Release candidate for 1.0.0. API/CLI considered stable.

## [0.2.0] - 2026-12-29 (pre-release candidate)

### Features
- Fast Rust secret/credential scanner for codebases and git history.
- Recursive directory walk with sensible skips (`.git`, `target`, `node_modules`, binary files).
- Built-in detection rules:
  - AWS access keys (`AKIA...`).
  - GitHub personal access tokens (`ghp_...`).
  - OpenAI-style keys (`sk-...`).
  - Private key headers (`-----BEGIN ... PRIVATE KEY-----`).
  - Keyword assignments (`password`, `passwd`, `secret`, `api_key`, `apikey`, `access_token`, `auth_token`, `credential`).
- `--json` machine-readable output.
- `--git-history` scans `git log -p --all`.
- Exit codes: `0` clean, `1` secrets found, `2` error.
- Single static binary, offline-friendly, CI-ready.
- GitHub Actions CI workflow and pre-commit hook config.
- Dockerfile for containerized usage.

### Notes
- Pre-release candidate. API/CLI may change before 1.0.
