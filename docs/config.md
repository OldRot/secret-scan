# Configuration: `.secret-scan.toml`

secret-scan auto-loads a configuration file from the scan root. Supported names
(in priority order): `.secret-scan.toml`, `.secret-scan.json`, `secret-scan.toml`,
`secret-scan.json`.

## Schema (version 1)

```toml
version = 1

# Substrings matched against the finding snippet AND the file path.
# A finding is suppressed if any allowlist entry is contained in either.
allowlist = [
    "EXAMPLE_",
    "test/fixtures/",
    "docs/examples/",
]

# Built-in entropy rule (always on): high-entropy (24-64 char base64/url-safe tokens on suspicious lines).

# Optional custom rules: [rules.<name>] with contains and/or prefix, min_len, case_sensitive.
# [rules.internal-token]
# contains = ["secrettoken"]
# prefix = "xyz_"
# min_len = 8
# case_sensitive = false

# Optional: custom rules.
# [rules.internal-token]
# contains = ["INT-"]
# prefix = "INT-"
# min_len = 8
# case_sensitive = false
```

## Examples

### Minimal

```toml
allowlist = ["EXAMPLE_", "fixtures/"]
```

### Suppressing test fixtures only

```toml
allowlist = [
    "tests/data/",
    "testdata/",
]
```

### JSON form

```json
{
  "allowlist": ["EXAMPLE_", "fixtures/"]
}
```

## Excludes

Optional `exclude` array: file paths (relative to scan root, normalized to forward
slashes) are skipped entirely when any exclude entry is a case-sensitive
substring of the path.

```toml
exclude = ["vendor/", "node_modules/", ".min.js", "dist/", "testdata/", "package-lock.json"]
```

Semantics:
- Substring match against the file path (not regex/globs), case-sensitive.
- `vendor/` excludes any path containing `vendor/`.
- `.min.js` excludes minified files.
- Applies to filesystem scan only; git-history mode scans diff text without per-file paths.

### JSON form

```json
{
  "exclude": ["vendor/", "node_modules/", ".min.js", "dist/", "testdata/"]
}
```

## Notes

- Allowlist entries are plain substrings, not regex.
- Exclude entries are case-sensitive substrings matched against the path.
- Matching is case-sensitive.
- Findings are sorted by file then line for deterministic output.
- Baseline workflow: generate with `secret-scan . --write-baseline .secret-scan.baseline.json`, then CI with `secret-scan . --baseline .secret-scan.baseline.json`. Baseline JSON may contain secret snippets; store securely.
