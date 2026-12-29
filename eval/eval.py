import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(ROOT, "corpus")
MANIFEST = os.path.join(ROOT, "manifest.json")
BIN = os.path.join(ROOT, "..", "target", "release", "secret-scan.exe")
LOG = r"C:\Users\balta\Desktop\orkestrasyon merkezi\loglar\secret-scan-eval-run.txt"

with open(MANIFEST) as f:
    manifest = json.load(f)

# run
res = subprocess.run([BIN, CORPUS, "--json"], capture_output=True, text=True)
findings = json.loads(res.stdout) if res.stdout.strip() else []
# group by basename
pred = {}
for fd in findings:
    base = os.path.basename(fd["file"])
    pred.setdefault(base, set()).add(fd["rule"])

tp=fp=fn=0
details=[]
for case in manifest:
    exp = set(case["expected"])
    got = pred.get(case["file"], set())
    for r in exp:
        if r in got:
            tp+=1
        else:
            fn+=1
            details.append(("FN", case["id"], r))
    for r in got:
        if r not in exp:
            fp+=1
            details.append(("FP", case["id"], r))

prec = tp/(tp+fp) if tp+fp else 0
rec = tp/(tp+fn) if tp+fn else 0
f1 = 2*prec*rec/(prec+rec) if prec+rec else 0
print(f"TP={tp} FP={fp} FN={fn}")
print(f"Precision={prec:.4f} Recall={rec:.4f} F1={f1:.4f}")
print("\nDetails:")
for d in details:
    print(d)
# per rule
from collections import defaultdict
exp_rules=defaultdict(lambda:[0,0,0]) # tp fp fn? We'll compute
# simpler: print fp/fn list
print("\nFP list:")
for d in details:
    if d[0]=="FP": print(d)
print("\nFN list:")
for d in details:
    if d[0]=="FN": print(d)
