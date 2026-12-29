# Release notes — v1.1.0

Released 2026-12-29. Local commit `84edfcd`.

## What changed vs 1.0.0

v1.0.0 already shipped entropy-based detection (`high-entropy`) and custom rules
via `[rules.<name>]`. v1.1.0 focuses on **detection-quality fixes**:

### Detection quality
- Added `is_placeholder_value` filter: ignores placeholder/templated values
  (`${...}`, `{{...}}`, `<...>`, `YOUR_*`, `xxx`, `changeme`, `example`,
  `TODO`, etc.) in the keyword rule.
- Entropy rule skips placeholder runs and UUIDs; skips when the keyword rule
  already matched (no duplicate findings per line).
- Improved hard-negative handling: git SHA hex, UUIDs, base64 of ordinary text,
  minified bundles, and placeholders no longer flag.

### Evaluation
- Added `eval/` harness with a synthetic labeled corpus (62 cases) and a
  metrics script.
- Baseline: precision 0.774, recall 1.000, F1 0.873.
- After fixes: precision 1.000, recall 1.000, F1 1.000.
- See `docs/evaluation.md` for reproduction.

### Tests
- Added regression tests for placeholder filtering and the helper.

## Upgrade notes
- No breaking API or CLI changes. `cargo install --path .` / binary drop-in.
- License: MIT (see `LICENSE`).

## Artifacts
- Windows: `dist/secret-scan-v1.1.0-windows-x64.zip` (see `scripts/package-release.ps1`).
- SHA256 sums: `dist/SHA256SUMS.txt`.
