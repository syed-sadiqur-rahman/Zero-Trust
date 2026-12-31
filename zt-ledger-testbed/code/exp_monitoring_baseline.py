"""R2-C3: a stronger baseline. IAM+MFA plus risk-based monitoring (UEBA-style alerting) that uses the SAME risk
signals as ATRE but only raises an alert (post-hoc detection) instead of blocking. Compared, on the identical
2,500 ablation instances (exp_ablation.py, seed 20261225), with C1 (risk gating), which blocks.
Alert rule: R(q) > tau_m (alert on medium or high risk). API abuse, lateral movement and tampering are not modelled
for monitoring (no detection claimed), so they are reported as in C0."""
import json, os, random
import numpy as np
from scipy.stats import binomtest
import exp_ablation as A
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R2C3"); os.makedirs(OUT, exist_ok=True)
inst = A.gen_instances(random.Random(A.SEED))
per = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results/R1C3/ablation.json")))
rows = [l.rstrip("\n").split(",") for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results/R1C3/per_instance.csv"))][1:]
assert len(rows) == len(inst) and all(r[1] == x["cat"] and r[2] == x["sub"] for r, x in zip(rows, inst)), "instance mismatch"
C1 = [r[4].split(":")[0] != "success" for r in rows]   # column order: C0, C1, ...
res = {}
for cat in ("credential_theft", "insider"):
    idx = [i for i, x in enumerate(inst) if x["cat"] == cat]
    alert, by_sub = [], {}
    for i in idx:
        x = inst[i]; R = A.atre.decide({"id": "m", "u": "u", "role": x["role"], "seg": x["seg"], "op": x["op"],
                                        **({"poster": "u"} if x["sub"] == "self_approval" else {})}, x["ctx"], A.EPOCH, 0.0, True)[2]
        a = R > A.P.tau_m; alert.append(a)
        s = by_sub.setdefault(x["sub"], {"n": 0, "alerted": 0, "gated_stopped": 0}); s["n"] += 1; s["alerted"] += a; s["gated_stopped"] += C1[i]
    g = [C1[i] for i in idx]
    n01 = sum(1 for a, b in zip(alert, g) if not a and b); n10 = sum(1 for a, b in zip(alert, g) if a and not b)
    res[cat] = {"n": len(idx), "monitoring_alerted": int(sum(alert)), "gating_stopped": int(sum(g)),
                "alert_only": n10, "gating_only": n01, "mcnemar_p": float(binomtest(n01, n01 + n10, .5).pvalue) if n01 + n10 else 1.0,
                "by_sub": by_sub}
json.dump(res, open(os.path.join(OUT, "monitoring_baseline.json"), "w"), indent=1); print(json.dumps(res, indent=1))
