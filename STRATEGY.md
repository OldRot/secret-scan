# Strategy — secret-scan

## Vision
Become the fastest, easiest-to-deploy secret scanner for dev teams.
Open-source core + paid Pro SaaS. Rust single-binary advantage.

## Competitive Positioning
- vs gitleaks (Go): faster scan, lower memory, single static binary, offline.
- vs trufflehog (Go): simpler CLI, no cloud dependency for core.
- vs detect-secrets (Python): no Python runtime, CI-friendly.

## Revenue Model (priority order)
1. Pro SaaS ($29-99/mo): team dashboard, policy management, audit log, allowlist sync.
2. Enterprise license ($500+/mo): SSO, on-prem, SLA.
3. GitHub Sponsors / Open Collective: community support.
4. Training/consulting: secondary.

## Go-To-Market
- GitHub: README with benchmarks vs gitleaks, one-click CI.
- Content: dev.to / Hashnode posts "Why Rust scanner is 3x faster".
- Communities: r/rust, r/devops, HackerNews Show HN.
- Integrations: GitHub Action, pre-commit hook, GitLab CI template.

## Execution Phases
- Phase 1 (now): Core MVP + CI templates + release binary. ✅
- Phase 2: Benchmark suite, comparison docs, first public release.
- Phase 3: Pro SaaS MVP (auth, dashboard, policy sync).
- Phase 4: Enterprise features + outreach.

## Decision Authority
All technical and strategic decisions are made autonomously.
User role: observer/approver only when asked.