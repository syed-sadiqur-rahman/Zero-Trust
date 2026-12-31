"""R2-C1: recompute the detection statistics of Table 9 from integer counts.

Usage: python3 stats_detection.py counts.csv   (columns: category,b0_detected,zta_detected,n[,b_only,z_only])
If per-instance pairing is available (b_only = detected only by B0, z_only = detected only by ZTA), exact McNemar
tests are reported; otherwise independent two-proportion z-tests (as in the original manuscript).
Without an argument it audits the published Table 9 (percentages only) and runs a rounding-sensitivity check.
"""
import csv, json, math, os, sys
from scipy.stats import norm, binomtest
N = 500
PUB = {  # Table 9 as published: B0 %, ZTA %, Delta, z, h, miss reduction %
    "Credential theft": (67.2, 89.3, 22.1, 8.47, 0.55, 67.4),
    "Insider threat":   (61.5, 85.6, 24.1, 8.64, 0.56, 62.6),
    "Data tampering":   (82.3, 94.2, 11.9, 5.84, 0.38, 67.2),
    "API abuse":        (66.8, 88.7, 21.9, 8.33, 0.54, 66.0),
    "Lateral movement": (59.4, 87.4, 28.0, 10.02, 0.66, 69.0)}
PUB_CI = {"Credential theft": ((63.0, 71.2), (86.3, 91.7)), "Insider threat": ((57.2, 65.7), (82.3, 88.4)),
          "Data tampering": ((78.7, 85.4), (91.8, 95.9)), "API abuse": ((62.6, 70.8), (85.6, 91.2)),
          "Lateral movement": ((55.0, 63.6), (84.2, 90.0))}

def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z*z/n; c = (p + z*z/(2*n)) / d; h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return (100*(c-h), 100*(c+h))
def ztest(k1, k2, n):
    p1, p2 = k1/n, k2/n; p = (k1+k2)/(2*n); se = math.sqrt(p*(1-p)*2/n); z = (p2-p1)/se
    return z, 2*norm.sf(abs(z))
def cohen_h(p1, p2): return 2*math.asin(math.sqrt(p2)) - 2*math.asin(math.sqrt(p1))
def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i]); adj = [0]*len(ps); run = 0
    for r, i in enumerate(order): run = max(run, min(1, (len(ps)-r)*ps[i])); adj[i] = run
    return adj

def table(rows):
    """rows: list of (category, k_b0, k_zta, n, b_only|None, z_only|None)."""
    out, ps = [], []
    for cat, k0, k1, n, bo, zo in rows:
        z, p = ztest(k0, k1, n); ps.append(p)
        r = {"category": cat, "n": n, "b0": k0, "zta": k1, "b0_pct": round(100*k0/n, 1), "zta_pct": round(100*k1/n, 1),
             "b0_ci": [round(v, 1) for v in wilson(k0, n)], "zta_ci": [round(v, 1) for v in wilson(k1, n)],
             "delta_pp": round(100*(k1-k0)/n, 1), "z": round(z, 2), "p": p, "h": round(cohen_h(k0/n, k1/n), 2),
             "miss_reduction_pct": round(100*((n-k0)-(n-k1))/(n-k0), 1)}
        if bo is not None:
            r["mcnemar"] = {"b0_only": bo, "zta_only": zo, "p_exact": binomtest(zo, bo+zo, .5).pvalue if bo+zo else 1.0}
        out.append(r)
    for r, a in zip(out, holm(ps)): r["p_holm"] = a
    k0s, k1s, ns = sum(r["b0"] for r in out), sum(r["zta"] for r in out), sum(r["n"] for r in out)
    out.append({"category": "Pooled", "n": ns, "b0": k0s, "zta": k1s, "b0_pct": round(100*k0s/ns, 2), "zta_pct": round(100*k1s/ns, 2),
                "miss_reduction_pct": round(100*((ns-k0s)-(ns-k1s))/(ns-k0s), 1)})
    return out

def audit_published():
    res = {"integer_check": {}, "recomputed_from_percentages": {}}
    for cat, (b, zt, d, zz, hh, mr) in PUB.items():
        res["integer_check"][cat] = {"b0_count": round(b*N/100, 2), "zta_count": round(zt*N/100, 2),
                                     "b0_possible": (b*N/100) % 1 == 0, "zta_possible": round((zt*N/100) % 1, 6) == 0}
        k0, k1 = b*N/100, zt*N/100; z, p = ztest(k0, k1, N)
        res["recomputed_from_percentages"][cat] = {"z_pub": zz, "z_recomputed": round(z, 2), "h_pub": hh, "h_recomputed": round(cohen_h(b/100, zt/100), 2),
            "miss_red_pub": mr, "miss_red_recomputed": round(100*((100-b)-(100-zt))/(100-b), 1),
            "ci_b0_pub": PUB_CI[cat][0], "ci_b0_recomputed": [round(v, 1) for v in wilson(k0, N)],
            "ci_zta_pub": PUB_CI[cat][1], "ci_zta_recomputed": [round(v, 1) for v in wilson(k1, N)]}
    # rounding sensitivity: every admissible integer pair within +/-1 of the implied count
    worst = {}
    for cat, (b, zt, *_ ) in PUB.items():
        cands = [(k0, k1) for k0 in (math.floor(b*5), math.ceil(b*5)) for k1 in (math.floor(zt*5), math.ceil(zt*5))]
        zs = [ztest(k0, k1, N)[0] for k0, k1 in cands]
        worst[cat] = {"candidate_pairs": cands, "z_min": round(min(zs), 2), "z_max": round(max(zs), 2)}
    res["rounding_sensitivity_NOT_DATA"] = worst
    return res

if __name__ == "__main__":
    OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R2C1")
    if len(sys.argv) > 1:
        rows = []
        for r in csv.DictReader(open(sys.argv[1])):
            rows.append((r["category"], int(r["b0_detected"]), int(r["zta_detected"]), int(r["n"]),
                         int(r["b_only"]) if r.get("b_only") else None, int(r["z_only"]) if r.get("z_only") else None))
        res = table(rows); json.dump(res, open(os.path.join(OUT, "table9_recomputed.json"), "w"), indent=1, default=float)
        print(json.dumps(res, indent=1, default=float))
    else:
        res = audit_published(); json.dump(res, open(os.path.join(OUT, "table9_audit.json"), "w"), indent=1)
        print(json.dumps(res, indent=1))
