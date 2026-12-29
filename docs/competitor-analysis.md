# Competitor Analysis — secret-scan

**Project:** secret-scan (Rust CLI secret/credential scanner)
**Version:** 0.2.0
**Date:** 2026-12-29
**Scope:** Open-source core + planned Pro SaaS. Analysis is based on publicly
documented feature sets of the four competitors; numbers for secret-scan are
design characteristics of the current binary, not third-party benchmarks.

---

## 1. Comparison table

| Dimension | secret-scan | gitleaks | trufflehog | detect-secrets | git-secrets |
|---|---|---|---|---|---|
| Language / runtime | Rust (single static binary) | Go (single binary) | Go (single binary) | Python (runtime required) | Bash + AWS CLI wrappers |
| Primary use case | Fast CI gate, offline, air-gapped | Broad rule-based secret detection | Verified credential detection + deep scan | Baseline-aware secret detection in Python repos | AWS-focused pre-commit gate |
| Rule coverage | Narrow (AWS, GitHub PAT, OpenAI, private keys, keyword assignments) | Very broad (hundreds of rules, entropy) | Very broad (800+ detectors) | Moderate (plugins) | Narrow (AWS-focused) |
| Verification of live secrets | No (pattern only) | No (pattern/entropy) | Yes (live verification) | No | No |
| Git history scan | Yes (`--git-history`) | Yes (`--log-opts`) | Yes (full history) | Limited | No |
| Scan speed (design) | Very fast (native, no GC, ms on 1k files) | Fast (compiled Go) | Moderate (verification adds latency) | Slow (Python interpreter) | Slow (shell + git) |
| Memory footprint | Low (streaming, no runtime) | Low-moderate | Moderate-high | High (Python + deps) | Low |
| Offline / air-gapped | Yes (no network, no telemetry) | Yes (offline capable) | Partial (verification needs network) | Yes | Yes |
| CI integration | Exit codes 0/1/2 + `--json`; GitHub Action template | GitHub Action, many CI templates | GitHub Action, Docker | pre-commit, CI via Python env | pre-commit hook |
| SaaS / managed dashboard | Planned (Pro, $29-99/mo) | Gitleaks Cloud (paid) | TruffleHog Enterprise (paid) | No (Yelp internal tooling) | No |
| Pricing (OSS core) | Free (MIT planned) | Free (MIT) | Free (AGPL) + Enterprise | Free (Apache 2.0) | Free (Apache 2.0) |
| License | MIT (planned) | MIT | AGPL-3.0 (core) / commercial | Apache 2.0 | Apache 2.0 |
| Strengths | Zero setup, single binary, offline, ms-scale, simple contract | Mature, huge rule set, entropy, broad ecosystem | Live verification reduces false positives, deep history | Baseline workflow fits Python teams, low noise | Simple AWS gate, pre-commit friendly |
| Weaknesses | Narrow rules, no verification, no baseline file yet | Config/heavy pipeline for some teams, cloud coupling in SaaS | Heavier, AGPL, network for verification | Python runtime friction in CI, slower | AWS-only, bash-based, limited scope |

---

## 2. Detailed notes

### gitleaks
- **Position:** the de-facto standard. Massive rule library, entropy detection,
  SARIF output, GitHub Action maintained by the project.
- **Where secret-scan loses:** rule coverage, entropy checks, ecosystem maturity,
  SARIF/reporting, community trust.
- **Where secret-scan wins:** zero config, no rule tuning to get started, single
  static binary with no runtime, lower memory, fully offline by default, simpler
  exit-code contract.

### trufflehog
- **Position:** deep scanner with live credential verification, which dramatically
  cuts false positives on real repos.
- **Where secret-scan loses:** verification is a genuine differentiator; trufflehog
  also scans far more secret types and handles high-entropy generic secrets.
- **Where secret-scan wins:** speed (no network calls), simpler CLI, no AGPL
  licensing friction for commercial embedding, lighter memory.

### detect-secrets
- **Position:** Yelp's baseline-aware scanner popular in Python shops; great for
  "only new secrets" workflows.
- **Where secret-scan loses:** baseline file / incremental scanning is a real
  feature secret-scan lacks; Python ecosystem integration.
- **Where secret-scan wins:** no Python runtime in CI, single binary, faster,
  language-agnostic drop-in.

### git-secrets
- **Position:** legacy AWS-focused pre-commit hook.
- **Where secret-scan wins on almost every axis:** language coverage, speed,
  maintenance, history scanning. git-secrets is effectively a niche tool now.

---

## 3. Differentiation strategy

1. **Speed + simplicity as the wedge.** The common case is "gate my PR in CI
   in milliseconds, offline, with no config." Win that case decisively rather
   than chasing rule-count parity.
2. **Single static binary, zero runtime.** Distribute one file; works in any CI
   image, container, or air-gapped environment. No Python/Node/Go required.
3. **Offline-first contract.** No network, no telemetry, no account. This is a
   hard differentiator vs cloud-coupled scanners and matters for regulated/enterprise.
4. **Simple machine contract.** Exit codes 0/1/2 + `--json`. Trivial to wire
   into any CI, pre-commit, or shell pipeline.
5. **Git history built in.** `--git-history` is one flag, not a separate tool.
6. **Pro SaaS on top, not instead.** Open-source core stays free and offline;
   paid tier adds team dashboard, policy/allowlist sync, audit log. Never gate
   the core scanning capability.
7. **Honest positioning.** Do not claim to beat gitleaks on rule coverage or
   trufflehog on verification. Compete on friction and speed; document trade-offs
   openly (see docs/comparison.md and marketing-show-hn.md).

### Gaps to close (to be competitive on more than speed)
- Baseline file / incremental scan (detect-secrets-style "only new findings").
- Configurable rule set via file (currently hardcoded in scan_text).
- SARIF output for GitHub code scanning integration.
- Entropy-based generic secret detection.
- Verified credential validation (Pro tier candidate).

---

## 4. Positioning statement

> **For dev teams and CI pipelines that need a fast, zero-config secret gate,**
> **secret-scan is an offline Rust CLI that scans code and git history in**
> **milliseconds as a single static binary — unlike gitleaks/trufflehog, which**
> **trade setup friction and (in trufflehog's case) network verification for**
> **broader rule coverage.** We win the "gate my PR anywhere, offline, in ms"
> case; we honestly defer to gitleaks for rule depth and trufflehog for live
> verification. Pro SaaS adds team policy sync and audit on top of the free core.

### One-line (for README/HN)
"Fast, offline, single-binary Rust secret scanner for CI — drop it in, gate in ms."

### Tagline candidates
- "Gate your PR in milliseconds. Offline. One binary."
- "The secret scanner that runs anywhere, with no setup."
- "Rust speed, zero config, fully offline."

---

## 5. Decision log
- 2026-12-29: Chose speed/simplicity/offline wedge over rule-count parity.
  Rationale: cannot out-resource gitleaks/trufflehog on rules; can out-friction them.
- 2026-12-29: Pro SaaS positioned as collaboration layer, never gating core scan.
  Rationale: keeps OSS credibility and community trust (STRATEGY.md).