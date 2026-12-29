# Launch checklist (when internet is available)

## Pre-flight (local, already done)
- [ ] `cargo test` passes (30 unit + 7 integration = 37).
- [ ] `cargo build --release` succeeds.
- [ ] LICENSE present (MIT).
- [ ] Community files present (SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, templates).

## GitHub repository creation
1. Create a new public repository on GitHub (suggested name `secret-scan`).
2. Set description: "Fast Rust secret/credential scanner for codebases and git history (offline, single binary)."
3. Set topics: `secret-scan`, `rust`, `security`, `secrets`, `scanner`, `git`, `ci`, `gitleaks-alternative`, `sarif`.
4. Add the repository URL to placeholders (do NOT fake URLs before this step):
   - `Cargo.toml` line 7: `repository = "https://github.com/example/secret-scan"`
   - `README.md` line 3 (build badge), line 21 (Releases link)
   - `site/index.html` lines 22, 34, 41, 261, 355, 356, 357
   - `site/README.md` line 14 (instructions)
   - `.github/ISSUE_TEMPLATE/config.yml` (contact links)
   - `SECURITY.md` (advisory link)
5. Push `main` branch.
6. Create and push tag `v1.3.0` to trigger the release workflow; verify `dist` artifacts and SHA256.
7. Enable GitHub Security Advisories / private vulnerability reporting.
8. Enable Dependabot (config may be added later).
9. Configure GitHub Sponsors username in `.github/FUNDING.yml` (uncomment `github:` line).

## Marketing / GTM (from orkestrasyon merkezi/pazarlama/secret-scan)
- [ ] Publish Show HN post (see `docs/marketing-show-hn.md`).
- [ ] Publish dev.to article.
- [ ] Update site waitlist form to a real backend/mailing list.
- [ ] Deploy `site/` to GitHub Pages / Netlify / Cloudflare Pages.

## Post-launch verification
- [ ] CI workflow runs green on all three OSes.
- [ ] Release artifacts downloadable.
- [ ] `cargo install secret-scan` works after crates.io publish (optional, later).
- [ ] Replace placeholder note in `site/index.html` line 41.
