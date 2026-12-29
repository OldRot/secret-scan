# Release notes: v1.2.0

## Baseline mode for existing findings

Teams with legacy findings can adopt CI gating without fixing everything first.
Only NEW secrets fail the build.

- `--write-baseline <file>` writes a baseline JSON of all current findings and
  exits 0 even if findings exist.
- `--baseline <file>` suppresses known findings; only unsuppressed (new)
  findings are reported to stdout/JSON/SARIF and cause exit 1.

## Fingerprint design

Each finding is fingerprinted with FNV-1a 64-bit over

```
rule + "\0" + relative_file_path + "\0" + normalized_snippet
```

where `normalized_snippet` is the trimmed line content. The line number is stored
as informational metadata only and is NOT part of the fingerprint, so inserting
lines above a finding does not make it "new".

If a secret value changes or moves to a different file it is treated as new.
Baseline JSON stores snippets which may contain secret material; store securely.

## Usage

```bash
# one-time
secret-scan . --write-baseline .secret-scan.baseline.json
# commit .secret-scan.baseline.json

# CI
secret-scan . --baseline .secret-scan.baseline.json
```

Works with `--json`, `--sarif`, `--git-history`, `--config`, and file/directory
paths. Suppressed count is printed to stderr.

## Combined flags / errors

- `--baseline` and `--write-baseline` together: exit 2.
- Missing or malformed baseline, or unknown schema version: exit 2 with a clear
  message.

## Tests

27 tests pass (22 unit + 5 integration), including `baseline_roundtrip` and
`fingerprint_stable_across_line_shift`.
