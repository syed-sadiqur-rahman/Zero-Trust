"""R1-C4: false-positive accounting from the testbed benign workloads (no new randomness).
Separates incorrect denials from unnecessary step-up challenges, by operation class.
Inputs: results/R1C2/risk_sensitivity.json (20,000 benign requests, base parameters, step-up assumed to succeed)
        results/R1C3/ablation.json (2,000 benign requests per configuration, step-up fails with prob. 0.1)."""
import json, math, os
H = os.path.dirname(os.path.abspath(__file__))
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z*z/n; c = (p + z*z/(2*n)) / d; h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return [round(100*p, 2), round(100*(c-h), 2), round(100*(c+h), 2)]
s = json.load(open(os.path.join(H, "results/R1C2/risk_sensitivity.json")))
b = s["base"]["benign"]; n = b["n"]
nw = sum(v["n"] for v in s["benign_write_denial_by_op"].values()); nr = n - nw
out = {"sensitivity_population": {
    "n_benign": n, "n_reads": nr, "n_writes": nw,
    "allowed": b["allow"], "challenged": b["challenge"], "denied_mid_band_write": b["deny_stepup"], "denied_above_tau_h": b["deny"],
    "denial_rate_all": wilson(b["deny_stepup"] + b["deny"], n), "challenge_rate_all": wilson(b["challenge"], n),
    "challenge_rate_reads": wilson(b["challenge"], nr), "denial_rate_writes": wilson(b["deny_stepup"], nw),
    "denial_by_op": {k: {**v, "rate": wilson(v["denied"], v["n"])} for k, v in s["benign_write_denial_by_op"].items()},
    "capped_E7_values": {"denied": s["base"]["benign_E7cap"]["deny_total"], "challenged": s["base"]["benign_E7cap"]["challenge"], "n": n}}}
a = json.load(open(os.path.join(H, "results/R1C3/ablation.json")))
out["ablation_workload"] = {}
for name, r in a["benign"].items():
    o = r["outcomes"]; m = r["n"]
    out["ablation_workload"][name] = {"n": m, **o, "denial_rate": wilson(o["deny"], m),
        "challenge_rate": wilson(o["challenge"] + o["challenge_failed"], m), "failed_challenge_rate": wilson(o["challenge_failed"], m)}
json.dump(out, open(os.path.join(H, "results/R1C4/false_positives.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
