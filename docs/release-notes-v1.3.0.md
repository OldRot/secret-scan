# secret-scan v1.3.0 — Release notes

Released 2026-12-29. Windows x64 binary: `dist/secret-scan-v1.3.0-windows-x64.zip`.

## What's new

### Inline suppression

Lines containing `secret-scan:ignore` or `gitleaks:allow` (case-insensitive ASCII)
suppress all findings originating from that line, in both filesystem and git-history
scans. The marker may appear anywhere on the line, typically in a comment:

```text
password = "hunter2secret" # secret-scan:ignore
```

Suppressed findings are counted and reported to stderr as
`Inline-ignored findings: N`; stdout stays machine-clean for `--json`/`--sarif`.

### Config `exclude = [...]`

Optional case-sensitive substring filters against normalized relative file paths
(filesystem scan only). Excluded files produce no findings:

```toml
exclude = ["vendor/", "node_modules/", ".min.js", "dist/"]
```

Semantics:
- Substring match against the file path (not regex/globs), case-sensitive.
- Applies to filesystem scan only; git-history mode scans diff text without
  per-file paths.
- Baseline matching unaffected.

## Usage examples

Inline suppression:

```bash
echo 'password = "hunter2secret" # secret-scan:ignore' > demo.txt
secret-scan . --json   # no finding for demo.txt; stderr: Inline-ignored findings: 1
```

Path excludes:

```toml
# .secret-scan.toml
exclude = ["vendor/"]
```

```bash
secret-scan . --json   # files under vendor/ are skipped entirely
```

Baseline still available:

```bash
secret-scan . --write-baseline .secret-scan.baseline.json
secret-scan . --baseline .secret-scan.baseline.json
```

## Caveats

- Inline markers suppress the whole line, not a single finding.
- `exclude` is filesystem-only; it does not filter git-history diffs.
- `exclude` entries are case-sensitive substrings, not globs.
- Baseline JSON stores snippets which may contain secret material; store securely.

## Tests

37 tests pass (30 unit + 7 integration), including inline suppression and
exclude semantics. Verified packaged binary smoke test (path with spaces):
only non-ignored finding reported, exit code 1; vendor/ excluded with config.