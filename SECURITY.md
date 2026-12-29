# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.3.x   | Yes       |
| < 1.3   | No (upgrade to 1.3.x) |

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** using GitHub's
"Report a vulnerability" button on the repository's Security tab (Security
Advisories). Do not open a public issue for a vulnerability.

Once the repository is published, the link will be:
`https://github.com/example/secret-scan/security/advisories/new` (placeholder
until the repository exists).

## Response

This is a best-effort, volunteer-maintained project. There is no guaranteed
response time or SLA. Reports are triaged as time permits.

## Scope

**In scope:**
- Memory safety / crash / panic issues in the scanner.
- Path traversal or unsafe file handling during scanning.
- Logic that could cause secrets to be leaked in output (e.g. excessive
  snippet disclosure).
- Supply-chain issues in build/release workflows.

**Out of scope:**
- False negatives: secret-scan is a static pattern/entropy tool and cannot
  guarantee detection of all secrets. Missed detections are quality issues,
  not security vulnerabilities; file a regular issue.
- False positives and tuning requests.
- Vulnerabilities in dependencies (none beyond the standard library).
- Social engineering or phishing.

## Safe harbor

We will not pursue legal action against researchers who act in good faith,
avoid privacy violations and service disruption, and report privately first.
Coordinated disclosure timeframe is best-effort; please allow reasonable time
before public disclosure.
