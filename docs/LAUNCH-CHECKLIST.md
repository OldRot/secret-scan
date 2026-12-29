# Launch checklist (when internet is available)

Local state verified 2026-12-29 (Rust 1.100.1, Windows): nothing has been pushed
or published. The repo is on local branch `master`, with no remote configured and
no tags. Verification evidence is kept outside the repo in the project workspace
at `loglar/secret-scan-oss-hazirlik.txt` (not published).

## Pre-flight (local, verified 2026-12-29)
- [x] `cargo test` passes: 30 unit + 7 integration = 37 passed, 0 failed.
- [x] `cargo build --release` succeeds.
- [x] `cargo bench --bench bench` runs: 1000 generated files, 42 findings, ~202 ms on this machine (indicative only; not a cross-machine claim).
- [x] Evaluation reproduces: `python eval\gen_corpus.py` (62 cases) then `python eval\eval.py` gives TP=24 FP=0 FN=0, precision/recall/F1 = 1.0000 on the synthetic corpus.
- [x] LICENSE present (MIT).
- [x] Community files present (SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, issue templates, PR template, FUNDING.yml).
- [x] `dist/secret-scan-v1.3.0-windows-x64.zip` exists and its SHA256 matches `dist/SHA256SUMS.txt`.

## Blockers found locally (resolve before announcing launch)
- [ ] **CI self-scan is currently red.** Running the exact `scan` job command locally (`target\release\secret-scan.exe . --git-history`) exits 1 with 155 findings: 73 in the working tree (test fixtures in `src/lib.rs` and `tests/`, generator/benchmark strings, `eval/corpus/`, `README.md`, `CHANGELOG.md`, and tracked `loglar/sarif-test.txt`) and 82 from git history. `.github/workflows/ci.yml` has no allowlist/config or `continue-on-error` for this job, so the first push/PR should show a failing `scan` job even when `build` passes. Choose one: add a reviewed root `.secret-scan.toml` allowlist for the synthetic fixtures (note: `exclude` is filesystem-only and git-history mode uses `allowlist` only), narrow or remove the self-scan job, or mark it non-blocking. Re-run the exact job command before claiming CI is green.
- [ ] **Code of Conduct reporting contact is not configured.** `CODE_OF_CONDUCT.md` says so explicitly; add a monitored private contact channel and replace that paragraph before relying on the policy.

## GitHub repository creation
1. Create a new public repository on GitHub (suggested name `secret-scan`). No remote exists yet.
2. Set description: "Fast Rust secret/credential scanner for codebases and git history (offline, single binary)."
3. Set topics: `secret-scan`, `rust`, `security`, `secrets`, `scanner`, `git`, `ci`, `gitleaks-alternative`, `sarif`.
4. Replace the placeholder repository URLs with the real base URL (do NOT invent or fake it before the repo exists):
   - `Cargo.toml:7` - `repository`.
   - `README.md:3` - build badge target URL; `README.md:21` - Releases link.
   - `site/index.html:22, 34, 41, 128, 261, 355, 356, 357` - Releases/GitHub/Docs links. Line 128 is the `docs/evaluation.md` link (previously missing from this list); line 41 is the visible placeholder note (replace with the real link or delete). Also remove the footer placeholder note at line 367.
   - `site/README.md:14` - instruction text mentioning the placeholder (no live link).
   - `.github/ISSUE_TEMPLATE/config.yml:4, 7` - security advisory and docs contact links; also remove the "Placeholder URL..." wording from the `about` fields on lines 5 and 8.
   - `SECURITY.md:17` - advisory URL; reword the "(placeholder until the repository exists)" note.
   - `src/lib.rs:675` - SARIF `informationUri` emitted in every report. This is code, not documentation: update it in a separate code commit, then rebuild and repackage `dist` before tagging.
   - `docs/marketing-show-hn.md:39` - `Repo:` line in the Show HN draft.
   - For reference only (not live links): `docs/LAUNCH-CHECKLIST.md` (this list), `.github/FUNDING.yml:6-18` (commented fake handles and `example.com` sponsor link), and `site/README.md`/`site/index.html` placeholder notes.
5. Push the default branch. Locally the branch is `master`, while `ci.yml` triggers on pushes to `main`, so rename first (or update the workflow trigger to match):
   ```bash
   git branch -M main
   git remote add origin <real-repo-url>
   git push -u origin main
   ```
   The `CI` workflow (`.github/workflows/ci.yml`) runs on push to `main` and on pull requests: matrix `cargo build --release` + `cargo test` on Ubuntu/Windows/macOS, plus the `scan` job on Ubuntu (see blocker above).
6. Create and push tag `v1.3.0` to trigger the release workflow (`.github/workflows/release.yml`, trigger `on.push.tags: ["v*"]`). No `v1.3.0` tag exists locally yet:
   ```bash
   git tag -a v1.3.0 -m "v1.3.0"
   git push origin v1.3.0
   ```
   The workflow builds `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc` and `x86_64-apple-darwin`, then `softprops/action-gh-release@v2` creates the GitHub Release with generated notes and merged `dist/**` files (raw binaries plus README/LICENSE/CHANGELOG; the local zip is not used by the workflow).
7. Verify release artifacts and checksums. Confirm the Actions run is green and the release has all three platform binaries. The local `dist/SHA256SUMS.txt` entry was checked against `dist/secret-scan-v1.3.0-windows-x64.zip`: `c50a59b54439fa8a1de2accc0b20dab974a4a1341f1673f96c10fedcc8a4f05c`. However, `release.yml` currently neither generates nor uploads `SHA256SUMS.txt`. Before advertising checksums, either add a checksum step to the workflow or download each release asset, compute `sha256sum`/`Get-FileHash`, and publish the sums alongside the release; then verify downloads against them.
8. Enable private vulnerability reporting: repository Settings -> Security -> Private vulnerability reporting -> Enable. Open the Security tab and confirm "Report a vulnerability" reaches the advisory form, then check `SECURITY.md:17` and `.github/ISSUE_TEMPLATE/config.yml:4` once the real URLs are in.
9. Confirm/enable Dependabot: Settings -> Code security -> Dependabot alerts and Dependabot security updates. Optional version updates require `.github/dependabot.yml`, which does not exist yet; if wanted, add `cargo` and `github-actions` ecosystem entries.
10. After GitHub Sponsors approves the account, edit `.github/FUNDING.yml`: uncomment line 6 and replace `your-github-username` with the approved username (optionally enable one other platform and replace its placeholder). Every entry is currently commented out on purpose, so no funding button or fake account is shown. The commented `custom:` example on line 18 is a fake placeholder; replace or delete it before uncommenting.
11. Create the `triage` label (both issue forms request `bug`/`enhancement` plus `triage`; GitHub ignores labels that do not exist, so this is cosmetic but intended).

## Marketing / GTM (from orkestrasyon merkezi/pazarlama/secret-scan)
Source drafts: `pazarlama/secret-scan/lansman-plan.md` and `pazarlama/secret-scan/sosyal-medya.md` under `orkestrasyon merkezi`. Both are stale in places: `lansman-plan.md` still says LICENSE will be added, names `v1.0.0-rc.1` as the release and says the benchmark number is missing; `sosyal-medya.md` attributes new rules to `scan_text()` without naming `src/lib.rs`. Refresh them against v1.3.0 before publishing.
- [ ] Update `docs/marketing-show-hn.md`: replace the placeholder Repo URL at line 39, re-run `cargo bench --bench bench` if a fresh number is wanted (local verification: ~202 ms for 1000 files, 42 findings), and drop the unverified "faster than gitleaks" title option unless a like-for-like benchmark exists.
- [ ] Publish Show HN post (see `docs/marketing-show-hn.md`).
- [ ] Publish dev.to article.
- [ ] Publish social/Reddit posts from the GTM kitchen drafts (only after refreshing them).
- [ ] Update the site waitlist form to a real backend/mailing list (currently an `alert()` placeholder at `site/index.html:312`).
- [ ] Decide the crates.io install story before deploying: the hero install box at `site/index.html:38-39` shows `cargo install secret-scan`, which only works after the crate is published to crates.io (README.md:15-16 qualifies it with "once published"). Either publish the crate or qualify the site command.
- [ ] Deploy `site/` to GitHub Pages / Netlify / Cloudflare Pages.

## Post-launch verification
- [ ] CI workflow runs green on all three OSes after the self-scan blocker is fixed.
- [ ] Release artifacts downloadable on all three platforms; published checksums verified.
- [ ] Site live with real links, placeholder notes removed (`site/index.html:41, 367`) and waitlist signups stored.
- [ ] `cargo install secret-scan` works after crates.io publish (optional, later).

## Other follow-ups flagged during verification (non-blocking)
- [ ] `README.md:3` uses static shields.io text `build-passing`, not live CI status. Consider switching to an Actions workflow status badge after the first green CI run on `main`.
- [ ] `site/index.html:255, 327` describe the CLI as MIT and free while the Free pricing card lists `1 user · 3 repos · manual scans`. Clarify that any limits apply only to the planned hosted tier, or remove them.
- [ ] The repo tracks old local build/test logs under `loglar/` (including `loglar/sarif-test.txt`, which the self-scan flags). Consider removing them from the public tree.
- [ ] `docs/evaluation.md:20` and `eval/eval.py:7` embed a local Windows path outside the repo. Consider making the harness path relative/configurable before inviting contributors.
- [ ] `site/index.html:361-362` footer links "MIT License" and "Privacy" point to `#`. Wire them up or label them as unavailable before driving traffic.
- [ ] `docs/config.md:22-34` has two commented custom-rule examples with the same `[rules.internal-token]` name but different values; keep only one to avoid confusion.
