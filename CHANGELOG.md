# Changelog

All notable changes to secret-scan are documented here.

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
