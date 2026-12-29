# Work Routine — secret-scan

**Project:** secret-scan
**Owner:** solo, autonomous
**Last updated:** 2026-12-29

This document defines how work is tracked for secret-scan inside the
"orkestrasyon merkezi" (orchestration center). It mirrors the conventions in
`C:\Users\balta\Desktop\Orkestrasyon Merkezi\00-kurallar\CALISMA-ALANI.md`.

---

## 1. Daily routine (Mon–Fri)

1. **Start (5 min):** Read `PLAN.md` current week; pick the smallest unchecked
   deliverable that unblocks others. No new work before checking PLAN.
2. **Work block (≤ 90 min):** One deliverable at a time. Commit early/often
   with conventional-ish messages (`feat:`, `fix:`, `docs:`, `chore:`).
3. **Verify before claiming done:** run the verification command for that task
   (build, test, or smoke run). Save output to `loglar/` (see §3).
4. **Log (2 min):** Append a line to today's daily log (§2 format).
5. **End of day:** push? No — local commits only unless explicitly approved;
   force push never. Archive nothing until week close.

Rule: "Dur" (stop) from user overrides everything; leave state documented.

## 2. Weekly routine

- **Monday:** review last week's checkboxes in PLAN.md; carry over unfinished
  items with a one-line reason; set this week's focus.
- **Wednesday:** mid-week check — are we on track for the milestone? If not,
  cut scope (not quality) and note in decision log.
- **Friday:** weekly review:
  - Update PLAN.md checkboxes.
  - Write a short weekly summary into the orchestration center report
    (`02-raporlar\`) and into `loglar/weekly-YYYY-WW.txt`.
  - Move completed task files to `99-arsiv\` (archive, never delete).
  - Confirm CI green on all 3 OS.

## 3. Logging convention

All verification output goes to the orchestration center log folder:
`C:\Users\balta\Desktop\Orkestrasyon Merkezi\loglar\`

Naming: `<topic>-<result>.txt`, lowercase, hyphenated. Examples already in use:
- `competitor-build.txt` — cargo build --release output (this task).
- `release-build.txt`, `final-build.txt`, `test-sonuc.txt`, `benchmark-sonuc.txt`,
  `e2e-sonuc.txt`, `pro-saas-build.txt`.

Rules:
- Save raw command output (stdout + stderr), not summaries. Include the command
  and timestamp in the first lines.
- Never overwrite an existing log without reason; append `-2`, `-v2` suffix if re-running.
- A task is not "done" until its log file exists and shows success.

Daily log file: `loglar\daily-YYYY-MM-DD.txt`, one line per completed micro-task:
```
[HH:MM] <verb> <object> — <result> (log: <file>)
```
Example:
```
[09:15] build release — ok (log: competitor-build.txt)
[10:40] docs competitor-analysis — written, 5 sections
[14:00] plan roadmap — 8 weeks, 4 milestones
```

Weekly log file: `loglar\weekly-YYYY-WW.txt` with: planned vs done, blockers,
decisions, next week focus.

## 4. Task tracking in orkestrasyon merkezi

- **PLAN.md** (project root) = single source of truth for roadmap + checkboxes.
  Updated in place; never duplicated elsewhere.
- **Decision log** = competitor-analysis.md §5 (and STRATEGY.md for product
  decisions). Every scope/strategy change gets a dated one-line entry + rationale.
- **Task text files** for sub-agent/parallel work go to
  `03-gorev-metinleri\` (per CALISMA-ALANI.md). Name: `<date>-<short>.txt`.
- **Screenshots / evidence** go to `04-ekran-goruntuleri\<YYYY-MM-DD>\`.
- **Finished work** archived to `99-arsiv\<period>\` (move, don't delete).
- **No remote invented, no force push, no paid tools** (CALISMA-ALANI.md limits).
  Downloads stay under 2 GB total.

## 5. Verification commands (quick reference)

```bash
# Build
cargo build --release

# Tests
cargo test

# Lint/format (when added)
cargo fmt --check
cargo clippy -- -D warnings

# Bench
cargo bench --bench bench

# Smoke scan
./target/release/secret-scan . --json
```

Output of each must be saved to `loglar\` before marking done.

## 6. Blocker protocol

When blocked:
1. Stop changing code.
2. Write the blocker (date, cause, attempted fix) into today's daily log.
3. If it needs user input (account, 2FA, paid tool), leave state documented and
   ask the single next step — do not retry blindly.
4. Do not mark the task done.