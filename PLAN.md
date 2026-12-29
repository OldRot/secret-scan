# PLAN.md — secret-scan 8-Week Roadmap

**Project:** secret-scan (Rust secret/credential scanner)
**Start:** 2026-12-29 (Week 1)
**Owner:** solo (autonomous decisions; user = observer/approver)
**Source of truth:** STRATEGY.md, docs/pro-saas-architecture.md, docs/competitor-analysis.md

Goal: ship a credible v1.0 open-source release (Weeks 1-4) and a Pro SaaS MVP
(Weeks 5-8) without scope creep. Weekly milestones are sized for one person.

---

## Success metrics (overall)
- OSS: ≥ 100 GitHub stars / ≥ 5 external issues or PRs within 4 weeks of v1.0;
  scan of 10k-file repo < 1s on a laptop; memory < 50 MB on that scan.
- Pro: ≥ 3 paying teams (Team tier) within 2 weeks of launch; MRR ≥ $150.
- Quality: 0 P0 bugs open at release; CI green on Linux/macOS/Windows.

---

## Week 1 — Stabilize & measure (OSS hardening)
**Milestone:** Reproducible benchmark + honest numbers published.
**Deliverables:**
- [ ] `cargo build --release` green on all 3 OS (CI matrix).
- [ ] Benchmark harness reports ms + MB for 1k/10k files; save to docs/benchmarks.md.
- [ ] Add LICENSE file (MIT), CONTRIBUTING.md, issue/PR templates.
- [ ] README: install via cargo, binary download, one-line CI.
**Success metric:** numbers committed; CI matrix green.
**Risk:** benchmark env variance. Mitigation: report median of 5 runs.

## Week 2 — Rule config & baseline (parity with detect-secrets)
**Milestone:** Configurable rules + baseline file.
**Deliverables:**
- [ ] `.secret-scan.toml` schema: enable/disable rules, custom regex rules.
- [ ] Baseline file (`.secret-scan.baseline.json`) + `--baseline` flag: only new findings fail.
- [ ] `secret-scan baseline` command to (re)generate baseline.
- [ ] Tests: config parse, baseline diff, regression tests for each rule.
**Success metric:** baseline workflow documented; ≥ 90% test coverage on new code.
**Risk:** schema churn. Mitigation: version the config (`version = 1`).

## Week 3 — Output formats & integrations
**Milestone:** GitHub code-scanning ready.
**Deliverables:**
- [ ] SARIF output (`--format sarif`) for GitHub code scanning.
- [ ] Pre-commit hook config + docs.
- [ ] GitLab CI template.
- [ ] Entropy-based generic secret detection (opt-in, high-entropy strings).
**Success metric:** SARIF uploads cleanly to GitHub; pre-commit works offline.
**Risk:** false positives from entropy. Mitigation: threshold tunable, off by default.

## Week 4 — v1.0 release & launch
**Milestone:** Public v1.0.
**Deliverables:**
- [ ] Version bump to 1.0.0; CHANGELOG finalized.
- [ ] GitHub Release with prebuilt binaries (Linux/macOS/Windows) via CI.
- [ ] crates.io publish (`cargo publish`).
- [ ] GitHub Action published to Marketplace.
- [ ] Show HN post + dev.to article (use docs/marketing-show-hn.md).
**Success metric:** v1.0 tagged and downloadable; ≥ 50 stars in first week.
**Risk:** launch timing. Mitigation: post Tue-Thu morning US time.

## Week 5 — Extract core crate (SaaS foundation)
**Milestone:** `secret-scan-core` library crate.
**Deliverables:**
- [ ] Workspace: `secret-scan-core` (scan logic) + `secret-scan-cli` (binary).
- [ ] Core crate has stable public API; CLI unchanged behaviorally.
- [ ] Unit tests moved into core; CLI integration tests.
- [ ] Axum backend skeleton + DB migrations (SQLite dev / Postgres prod).
**Success metric:** `cargo test --workspace` green; CLI output identical to v1.0.
**Risk:** refactor regressions. Mitigation: snapshot tests on CLI output.

## Week 6 — Auth, org, repo CRUD
**Milestone:** Multi-tenant auth working.
**Deliverables:**
- [ ] Signup (org + owner) transaction; login/logout; session cookies (argon2).
- [ ] RBAC: owner/admin/member.
- [ ] Repo CRUD (name, git_url, default_branch).
- [ ] Password reset via email token (Resend/SMTP).
- [ ] Rate limiting on auth (tower-governor).
**Success metric:** end-to-end signup→login→create repo manually tested.
**Risk:** email deliverability. Mitigation: SMTP fallback; log token in dev.

## Week 7 — Scan runner + dashboard + policy sync
**Milestone:** Scans run server-side and show in UI.
**Deliverables:**
- [ ] Scan runner (clone + scan using core crate) + `scans` queue table.
- [ ] Findings with fingerprints; dedupe across scans.
- [ ] HTMX dashboard: org overview, repo page, scan history, findings list.
- [ ] Finding actions: resolved / false positive.
- [ ] Policy sync API (`GET /api/v1/policy` with ETag) + CLI `--token` pull.
- [ ] Allowlist sync (`secret-scan sync`).
**Success metric:** manual scan of a real repo shows findings in dashboard.
**Risk:** server-side clone complexity. Mitigation: support manual trigger only first.

## Week 8 — Audit log, billing, launch Pro
**Milestone:** Pro SaaS live.
**Deliverables:**
- [ ] Append-only audit log + CSV/JSON export.
- [ ] Stripe billing: checkout + webhook → org.plan update; tier limits enforced.
- [ ] Pricing page + onboarding flow.
- [ ] Security review (TLS, HSTS, rate limits, parameterized queries).
- [ ] Deploy: single Docker image to Fly.io/VPS; backup/restore doc.
- [ ] Launch: announce to existing OSS users, r/rust, HN.
**Success metric:** ≥ 1 paying Team customer; MRR ≥ $29.
**Risk:** billing edge cases. Mitigation: test with Stripe test mode + webhooks.

---

## Tracking convention
- Weekly review every Friday: update checkboxes, append to docs/work-routine.md log.
- Blockers logged immediately with date + one-line cause.
- Scope changes require updating this file + a decision-log entry in competitor-analysis.md §5.
- No task is "done" without verification command output saved to loglar/.