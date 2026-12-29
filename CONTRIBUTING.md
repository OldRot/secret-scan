# Contributing to secret-scan

Thanks for considering a contribution.

## Development setup

- Rust stable toolchain (rustup). Edition 2024.
- Clone the repository and build:

```bash
cargo build
cargo test
```

No external crates are used; the project is intentionally std-only. Please
discuss any new dependency before adding it.

## Running checks

```bash
cargo test            # 30 unit + 7 integration tests
cargo build --release
cargo bench --bench bench   # optional, local performance
```

## Detection quality / evaluation harness

```powershell
cargo build --release
python eval\gen_corpus.py
python eval\eval.py
```

The evaluation harness is currently Windows-oriented: `eval/eval.py` invokes
`target/release/secret-scan.exe`. Regenerating the corpus is deterministic
(62 cases) and should leave `eval/corpus/` and `eval/manifest.json` unchanged.

See `docs/evaluation.md` for metrics and methodology. Custom rules and
allowlists are exercised under `eval/custom`.

## Code style

- Follow `rustfmt` defaults (`cargo fmt`).
- Keep changes small and focused.
- Prefer clarity over cleverness; this is a security-adjacent tool.
- No `unsafe` without clear justification.

## Adding or changing a detection rule

A rule change should include:
1. Code change in `src/`.
2. Tests (unit and/or integration) covering true positives and false positives.
3. Documentation update (`README.md`, `docs/usage.md`).
4. Eval corpus update if applicable (`eval/corpus`, `eval/manifest.json`).
5. Changelog entry in `CHANGELOG.md`.

## Commit and PR norms

- Use imperative, scoped commit messages, e.g. `feat: add X`, `fix: ...`,
  `docs: ...`, `chore(release): ...`.
- One logical change per PR.
- Ensure CI passes (build + test on Linux/Windows/macOS).
- Do not commit real secrets; use placeholders in tests/examples.

## Reporting bugs

Use the issue templates. For vulnerabilities, see `SECURITY.md`.
