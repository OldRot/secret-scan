# Show HN Draft - secret-scan

## Title (pick one)

- Show HN: secret-scan – a fast, offline Rust secret scanner for CI
- Show HN: I built a Rust secret scanner that's faster than gitleaks (offline, single binary)

## Post body

Hi HN,

I built secret-scan: a small Rust CLI that scans your codebase (and git
history) for leaked secrets. It's a single static binary, runs fully
offline, and is meant to be dropped into CI with no setup.

Why another scanner? gitleaks and trufflehog are great, but for a lot of
teams the friction is the runtime (Go binary is fine, but config/verification
pipelines are heavy) and the cloud coupling. I wanted something I could
`cargo build --release`, commit a one-line GitHub Action, and have a gate
that runs in milliseconds on a laptop.

What it does today:
- Detects AWS keys, GitHub PATs, OpenAI-style keys, private key headers, and
  keyword assignments (password/secret/api_key/...).
- `--git-history` scans `git log -p --all`.
- `--json` for machine parsing; exit codes 0/1/2.
- Allowlist via `.secret-scan.toml` / `.secret-scan.json`.
- Skips binaries, `.git`, `target`, `node_modules`.

Numbers: on the bundled benchmark (1000 generated files) a verified local
run took ~0.2 s (~200 ms); see docs/comparison.md for methodology. I'm not claiming to beat
gitleaks on rule coverage - it has far more rules and verification. I'm
claiming less friction for the common "gate my PR" case.

Roadmap: Pro SaaS (team dashboard, policy/allowlist sync, audit log) is
planned; open-source core stays free and offline. See
docs/pro-saas-architecture.md.

Repo: https://github.com/example/secret-scan (placeholder — replace with the real repository URL after creation; MIT)

I'd love feedback on: rule coverage gaps, false-positive rate on real
repos, and whether a hosted policy sync is something you'd pay for.

## Key talking points (for comments)

1. Offline-first: no network, no telemetry, no account. Air-gapped friendly.
2. Single binary: drop into any CI image; no Python/Node/Go runtime.
3. Speed: native Rust, low memory; thousands of files in ms.
4. Simple contract: exit 0/1/2 + `--json`. Easy to wire into any CI.
5. Git history scanning built in, not a separate tool.
6. Allowlist is a plain file; no SaaS required for the core workflow.
7. Honest trade-off: narrower rule set than gitleaks/trufflehog; choose us
   for speed/simplicity, them for deep verification.
8. Pro SaaS (planned) adds team dashboard, policy sync, audit log, allowlist
   sync - core stays free.
9. Roadmap is public in STRATEGY.md; Phase 3 is Pro SaaS MVP.
10. Contributions welcome: new rules are small blocks in scan_text_with_config() (src/lib.rs).

## Anticipated questions & answers

Q: Why not just use gitleaks?
A: If rule coverage/verification matters, use gitleaks. If you want a
   zero-config gate that runs anywhere offline in ms, try this.

Q: Does it verify secrets are live?
A: No, MVP is pattern-based only. Verification is on the roadmap for Pro.

Q: How do I add custom rules?
A: Add a [rules.<name>] table to .secret-scan.toml (see docs/config.md); built-in rules live in scan_text_with_config() in src/lib.rs.

Q: License?
A: MIT. See LICENSE.