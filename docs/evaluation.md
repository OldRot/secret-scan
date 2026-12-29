# Detection Quality Evaluation

Synthetic labeled corpus under `eval/corpus/` (62 cases), manifest `eval/manifest.json`.
Metrics computed by `eval/eval.py` over (file, rule) pairs.

## Baseline (v1.0.0 logic) — reconstructed
Precision 0.774, Recall 1.000, F1 0.873 (TP=24, FP=7, FN=0).

## After fixes (v1.1.0)
Precision 1.000, Recall 1.000, F1 1.000 (TP=24, FP=0, FN=0).

## Reproduction
```powershell
cargo build --release
python eval\gen_corpus.py
python eval\eval.py
target\release\secret-scan.exe eval\corpus --json
```

Raw scanner output: `C:\Users\balta\Desktop\orkestrasyon merkezi\loglar\secret-scan-eval-run.txt`.

## Notes
Metrics are on synthetic corpus only; not market claims. Hard negatives include placeholders, hashes, UUIDs, prose. Custom rules and allowlists evaluated separately via `eval/custom`.
