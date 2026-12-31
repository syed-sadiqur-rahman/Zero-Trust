"""R2-C3 under risk model v2: UEBA-style monitoring that uses the v2 signals but only alerts (decision other than
ALLOW: step-up, dual control or deny) instead of blocking, compared with C1 (v2 risk gating) on the identical
2,500 instances (results/R1C3_v2)."""
import json, os, random
from scipy.stats import binomtest
import exp_ablation as A
from entities import ATRE, Params
H = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(H, "results", "R2C3"); os.makedirs(OUT, exist_ok=True)
at = ATRE(Params.revised(), lambda ev: None)
inst = A.gen_instances(random.Random(A.SEED))
rows = [l.rstrip("\n").split(",") for l in open(os.path.join(H, "results/R1C3_v2/per_instance.csv"))][1:]
assert len(rows) == len(inst) and all(r[1] == x["cat"] and r[2] == x["sub"] for r, x in zip(rows, inst))
C1 = [r[4].split(":")[0] != "success" for r in rows]
res = {}
for cat in ("credential_theft", "insider"):
    idx = [i for i, x in enumerate(inst) if x["cat"] == cat]; alert, by_sub = [], {}
    for i in idx:
        x = inst[i]
        # monitoring sees the risk signals only (no segregation-of-duties rule): alert if v2 would not simply ALLOW
        d = at.decide({"id": "m", "u": "u", "role": x["role"], "seg": x["seg"], "op": x["op"]}, x["ctx"], A.EPOCH, 0.0, True)[0]
        a = d != "ALLOW"; alert.append(a)
        s = by_sub.setdefault(x["sub"], {"n": 0, "alerted": 0, "gated_stopped": 0}); s["n"] += 1; s["alerted"] += a; s["gated_stopped"] += C1[i]
    g = [C1[i] for i in idx]
    n01 = sum(1 for a, b in zip(alert, g) if not a and b); n10 = sum(1 for a, b in zip(alert, g) if a and not b)
    res[cat] = {"n": len(idx), "monitoring_alerted": int(sum(alert)), "gating_stopped": int(sum(g)), "alert_only": n10, "gating_only": n01,
                "mcnemar_p": float(binomtest(n01, n01 + n10, .5).pvalue) if n01 + n10 else 1.0, "by_sub": by_sub}
json.dump(res, open(os.path.join(OUT, "monitoring_baseline_v2.json"), "w"), indent=1); print(json.dumps(res, indent=1))
