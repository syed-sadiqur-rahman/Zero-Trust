"""Tables for the revision under risk model v2: Table-9 replacement (C0 vs C5) from results/R1C3_v2/ablation.json,
and false-positive accounting (R1-C4) for the v2 benign workloads (ablation workload + R2-C8 20,000-request population)."""
import json, os
from stats_detection import table, wilson
H = os.path.dirname(os.path.abspath(__file__)); O = os.path.join(H, "results", "R2C1"); os.makedirs(O, exist_ok=True)
a = json.load(open(os.path.join(H, "results/R1C3_v2/ablation.json")))
s0, s5 = a["summary"]["C0 IAM+MFA baseline"], a["summary"]["C5 full (C4 + Merkle)"]
m = a["mcnemar"]["C0 IAM+MFA baseline -> C5 full (C4 + Merkle)"]
names = {"credential_theft": "Credential theft", "insider": "Insider threat", "data_tampering": "Data tampering",
         "api_abuse": "API abuse", "lateral_movement": "Lateral movement"}
rows = [(names[c], s0[c]["stopped"], s5[c]["stopped"], s0[c]["n"], m[c]["a_only"], m[c]["b_only"]) for c in names]
t = table(rows); json.dump(t, open(os.path.join(O, "testbed_table9_v2.json"), "w"), indent=1, default=float)
for r in t: print(r["category"], r["b0"], r["zta"], r.get("zta_ci"), r.get("h"), r["miss_reduction_pct"], r.get("mcnemar"))
fp = {}
for name, r in a["benign"].items():
    o = r["outcomes"]; n = r["n"]
    fp[name] = {"n": n, **o, "denial_rate": [round(x, 2) for x in (100*o["deny"]/n, *wilson(o["deny"], n))],
                "challenge_rate": [round(x, 2) for x in (100*(o["challenge"]+o.get("challenge_failed", 0))/n, *wilson(o["challenge"]+o.get("challenge_failed", 0), n))],
                "dual_held_rate": round(100*o.get("dual_held", 0)/n, 2)}
v2 = json.load(open(os.path.join(H, "results/R2C8/risk_v2.json")))["v2_default"]["benign"]
out = {"ablation_workload_v2": fp, "population_20000_v2": v2}
os.makedirs(os.path.join(H, "results/R1C4"), exist_ok=True)
json.dump(out, open(os.path.join(H, "results/R1C4/false_positives_v2.json"), "w"), indent=1)
print(json.dumps(fp["C5 full (C4 + Merkle)"]), json.dumps(v2))
