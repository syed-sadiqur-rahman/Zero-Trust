"""R2-C2: can a 7 ms mean overhead on ledger queries include a CP-ABE cold-key path?
Uses only the measured per-request pools of exp_performance.py (results/R1C5/performance.json); no new measurement.
Mean read cost with cold share c: c * cold + (1 - c) * warm."""
import json, os
H = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(H, "results/R1C5/performance.json")))
pl = d["pools_ms"]; warm, cold_abe, cold_sym = pl["warm_read"]["mean"], pl["cold_read_cpabe"]["mean"], pl["cold_read_sym"]["mean"]
out = {"warm_read_mean_ms": warm, "cold_cpabe_mean_ms": cold_abe, "cold_sym_mean_ms": cold_sym,
       "max_cold_share_for_7ms_mean_cpabe_pct": round(100 * (7 - warm) / (cold_abe - warm), 2),
       "read_only_mean_by_scenario": []}
for r in d["scenarios"]:
    if r["mix"].startswith("read-heavy"):
        c = r["cold_share_of_reads_pct"] / 100
        out["read_only_mean_by_scenario"].append({"principals": r["principals"], "T_ep_s": r["T_ep_s"], "cold_share_pct": r["cold_share_of_reads_pct"],
            "cpabe_read_mean_ms": round(c * cold_abe + (1 - c) * warm, 2), "sym_read_mean_ms": round(c * cold_sym + (1 - c) * warm, 3)})
out["tail_ms"] = {k: {q: round(pl[k][q], 3) for q in ("p50", "p95", "p99", "max")} for k in ("warm_read", "cold_read_cpabe", "cold_read_sym", "posting")}
out["validation_end_to_end"] = d["validation"]["measured_end_to_end"]
json.dump(out, open(os.path.join(H, "results/R2C2/aws_latency_reconciliation.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
