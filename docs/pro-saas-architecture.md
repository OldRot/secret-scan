# Pro SaaS MVP Architecture - secret-scan

MVP-scoped. Goal: turn the open-source scanner into a paid team product
($29-99/mo) with a small, realistic surface. No scope creep; ship the
smallest thing that a 5-20 person team will pay for.

## Positioning

- Open-source core stays free and offline. Pro adds collaboration, policy
  management, and history/audit, delivered as a hosted SaaS.
- Single-tenant-ish multi-tenant: one Rust backend, one DB, org-scoped rows.
- Self-host option later (Enterprise). MVP is hosted only.

## Pricing tiers (MVP)

| Tier | Price | Limits | Features |
|------|-------|--------|----------|
| Free | $0 | 1 user, 3 repos, manual scans | CLI + GitHub Action, local allowlist |
| Team | $29/mo | 10 users, 25 repos, 1k scans/mo | Dashboard, policy sync, audit log, allowlist sync, email support |
| Business | $99/mo | 50 users, unlimited repos, 10k scans/mo | SSO (OIDC), priority support, 90-day audit retention |
| Enterprise | custom | unlimited | On-prem, SLA, custom rules, dedicated support |

Billing: Stripe subscriptions. Webhooks update `org.plan` + `org.limits`.

## Tech stack

- Backend: Rust (Axum) + SQLx. Reuse scanner core as a library crate
  (`secret-scan-core`) shared with the CLI.
- DB: SQLite for dev/single-node; Postgres for prod. Migrations via sqlx.
- Auth: email+password with argon2 + session cookies (axum-login) for MVP;
  OIDC (Google/GitHub) added in Business tier.
- Web UI: server-rendered HTML (Askama/HTMX) or a tiny React SPA. MVP
  chooses HTMX + Askama to avoid a build pipeline; keep bundle small.
- Jobs: in-process tokio tasks + a `scans` queue table; no Redis in MVP.
- Storage: findings stored as JSONB/text rows; no object storage needed.
- Deploy: single Docker image (backend + static assets), Fly.io or a VPS.
  Horizontal scale later; MVP is one instance.

## Core domain model

```
org(id, name, plan, created_at)
user(id, email, password_hash, org_id, role[owner|admin|member])
repo(id, org_id, name, git_url, default_branch, last_scan_at)
scan(id, repo_id, status, started_at, finished_at, findings_count, trigger[manual|ci|schedule])
finding(id, scan_id, file, line, rule, snippet, status[open|resolved|false_positive], fingerprint)
policy(id, org_id, version, rules_json, allowlist_json, updated_at)
audit_event(id, org_id, actor_user_id, action, target, metadata_json, created_at)
```

Fingerprint = hash(rule + file + normalized snippet) so re-scans dedupe.

## Feature: Auth

- Signup creates org + owner user in one transaction.
- Login sets HttpOnly, Secure, SameSite=Lax session cookie (30-day).
- Password reset via email token (Resend/SMTP). MVP: magic-link optional.
- RBAC: owner (billing+members), admin (policy+repos), member (read+trigger scan).
- All routes org-scoped via middleware extracting `org_id` from session.

## Feature: Team dashboard

- Org overview: repos, open findings count, last scan, trend (7/30 days).
- Repo page: scan history, findings list with status, diff vs previous scan.
- Finding actions: mark resolved / false positive, add to allowlist (writes policy).
- Trigger manual scan (CI or server-side clone+scan).
- Minimal: no real-time websockets; HTMX polling every 5s on scan detail.

## Feature: Policy sync

- Policy = rules enabled + allowlist patterns, versioned per org.
- CLI/GitHub Action fetches policy by `SECRET_SCAN_TOKEN` (org API key) from
  `GET /api/v1/policy` and merges with local `.secret-scan.toml` (remote wins
  on conflict, local-only patterns preserved).
- On policy change, bump version; clients poll ETag/If-None-Match.
- Server-side scans use latest policy automatically.

## Feature: Audit log

- Append-only `audit_event` for: login, member invite/remove, role change,
  policy update, allowlist change, finding status change, billing change.
- Retention: Team 30 days, Business 90 days, Enterprise configurable.
- Export CSV/JSON for owners. Read-only UI with filters (actor, action, date).

## Feature: Allowlist sync

- Allowlist lives in policy (server) and is cached locally by CLI.
- `secret-scan sync --token $TOKEN` pulls allowlist to `.secret-scan.toml`
  (or prints to stdout with `--stdout`).
- CI: action runs `secret-scan . --git-history` which auto-pulls policy if
  `SECRET_SCAN_TOKEN` env is set (opt-in; offline mode skips).
- Conflict resolution: server allowlist is source of truth; local edits push
  via `POST /api/v1/policy/allowlist` (admin only) and create audit event.

## API surface (MVP)

```
POST   /api/v1/auth/signup
POST   /api/v1/auth/login
POST   /api/v1/auth/logout
GET    /api/v1/org
GET    /api/v1/repos
POST   /api/v1/repos
GET    /api/v1/repos/:id/scans
POST   /api/v1/repos/:id/scans          (trigger)
GET    /api/v1/scans/:id
GET    /api/v1/scans/:id/findings
PATCH  /api/v1/findings/:id             (status)
GET    /api/v1/policy                   (ETag)
PUT    /api/v1/policy                   (admin)
GET    /api/v1/audit?from=&to=&actor=  (owner)
POST   /api/v1/billing/checkout
POST   /api/v1/billing/webhook
```

Auth for API: `Authorization: Bearer <org_api_key>` for CI/CLI; session cookie
for browser.

## Security

- All secrets (user passwords, API keys) hashed; API keys shown once.
- TLS everywhere (platform-provided). HSTS in prod.
- Rate limit auth endpoints (tower-governor).
- SQLx parameterized queries; no string concat.
- Findings snippets truncated to 120 chars; never store full secret value? MVP
  stores truncated snippet (matches CLI). Enterprise can disable snippet storage.

## Out of scope (MVP)

- Verified credential validation (trufflehog-style).
- Custom rule authoring UI (use policy JSON).
- Multi-region / HA.
- Mobile app.
- Slack/Jira integrations.

## Milestones

1. M0: `secret-scan-core` crate extracted; CLI unchanged. (1 week)
2. M1: Auth + org + repo CRUD + DB migrations. (2 weeks)
3. M2: Scan runner + findings + dashboard read views. (2 weeks)
4. M3: Policy sync + allowlist sync + CLI integration. (1.5 weeks)
5. M4: Audit log + billing + launch. (1.5 weeks)
Total ~8 weeks solo.