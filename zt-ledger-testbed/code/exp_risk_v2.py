"""R2-C8: revised risk model that separates transaction VALUE from SUSPICION, and its evaluation.

Original model (entities.ATRE): r_t = max(F_s(v), g(c), h(o)) enters the weighted score R; postings/approvals in
the medium band are denied. Because F_s(v) is the percentile of v in the segment's own history, every legitimate
write above about the 83rd percentile is denied (R1-C2).

Revised model (v2):
  * Suspicion score R2 = w . (r_b, r_d, r_t2, r_th) with r_t2 = max(g(c), h(o)): the same components and weights,
    but the value percentile no longer adds to the score.
  * Decision on suspicion: R2 <= tau_m ALLOW; tau_m < R2 <= tau_h STEP-UP (reads AND writes); R2 > tau_h DENY.
  * Value escalates the required ASSURANCE for writes instead of raising the risk:
        F_s(v) >= v1  -> step-up required;
        F_s(v) >= v2  -> dual control: the entry is held until an independent second principal approves it.
  Explicit functions (as implemented in entities.ATRE): F_s = empirical CDF of the segment's historical amounts;
  g(c) = resource-class score (0.3 for all ledger segments in the testbed); h(o) = {read .1, report .3, post .6, approve .7}.
Outcome for attackers: credential thieves cannot complete step-up; insiders can; nobody can supply the independent
second approval alone (collusion is out of scope and stated as such).
"""
import json, os, random, math
import numpy as np
from entities import Params, ATRE
from exp_risk_sensitivity import benign, PROFILES, wilson, auc, N_BENIGN, N_ATTACK, SEED

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R2C8"); os.makedirs(OUT, exist_ok=True)
P0 = Params(); atre = ATRE(P0, lambda ev: None)
H_OP = {"read": .1, "report": .3, "post": .6, "approve": .7}  # h(o) exactly as in ATRE.components

def populations():
    rng = random.Random(SEED)  # identical populations to exp_risk_sensitivity.py
    raw = {"benign": [benign(rng) for _ in range(N_BENIGN)], "benign_E7cap": [benign(rng, 0.5) for _ in range(N_BENIGN)]}
    for name, p in PROFILES.items(): raw[name] = [p["f"](rng) for _ in range(N_ATTACK)]
    return raw

def scores(pop):
    comp, ops, val = [], [], []
    for op, c in pop:
        rb, rd, rt, rth = atre.components(c)
        rt2 = max(c["class_score"], H_OP[c["op"]])
        comp.append((rb, rd, rt, rt2, rth)); ops.append(op); val.append(c["value_pct"])
    comp = np.array(comp); isw = np.array([o in ("post", "approve") for o in ops])
    wr, ww = np.array(atre.weights("read")), np.array(atre.weights("post"))
    W = np.where(isw[:, None], ww, wr)
    R1 = (W * comp[:, [0, 1, 2, 4]]).sum(1); R2 = (W * comp[:, [0, 1, 3, 4]]).sum(1)
    return R1, R2, isw, np.array(val)

def outcome_v1(R, isw, tm=0.33, th=0.66):
    deny = R > th; mid = (R > tm) & ~deny
    return {"allow": ~(deny | mid), "stepup": mid & ~isw, "dual": np.zeros_like(isw), "deny": deny | (mid & isw)}

def outcome_v2(R, isw, val, tm=0.33, th=0.66, v1=0.80, v2=0.95, tm_w=None):
    """tm: step-up threshold for reads/reports; tm_w: for postings/approvals (defaults to tm). Writes have other
    weights (eta) and a higher h(o), so a single threshold cannot give both classes the same benign challenge rate."""
    tmv = np.where(isw, tm if tm_w is None else tm_w, tm)
    deny = R > th
    stepup = ((R > tmv) | (isw & (val >= v1))) & ~deny
    dual = isw & (val >= v2) & ~deny
    allow = ~(deny | stepup | dual)
    return {"allow": allow, "stepup": stepup & ~dual, "dual": dual, "deny": deny}

def blocked(o, can_stepup):
    b = o["deny"] | o["dual"]                       # dual control: one principal cannot complete the entry alone
    if not can_stepup: b = b | o["stepup"]
    return b

def summarize(raw, model, **kw):
    out = {}
    for name, pop in raw.items():
        R1, R2, isw, val = scores(pop)
        o = outcome_v1(R1, isw, kw.get("tm", .33), kw.get("th", .66)) if model == "v1" else outcome_v2(R2, isw, val, **kw)
        n = len(pop); row = {k: int(v.sum()) for k, v in o.items()}; row["n"] = n
        if name.startswith("benign"):
            row["writes"] = int(isw.sum()); row["writes_denied"] = int((o["deny"] & isw).sum()); row["writes_dual"] = int((o["dual"] & isw).sum())
            row["writes_stepup"] = int((o["stepup"] & isw).sum())
        else:
            row["blocked"] = int(blocked(o, PROFILES[name]["stepup"]).sum())
        out[name] = row
    return out

def main():
    raw = populations(); res = {"seed": SEED}
    res["v1_original"] = summarize(raw, "v1"); res["v2_uncalibrated_tau_m_0.33"] = summarize(raw, "v2")
    # calibration of tau_m for the suspicion score on an INDEPENDENT benign sample (different seed): same benign
    # challenge budget as the original model has for reads (542/16,701 = 3.25%)
    crng = random.Random(SEED + 99); cal = [benign(crng) for _ in range(N_BENIGN)]
    _, R2c, iswc, _ = scores(cal); target = 542 / 16701
    tm_cal = float(np.quantile(R2c[~iswc], 1 - target)); tmw_cal = float(np.quantile(R2c[iswc], 1 - target))
    res["calibration"] = {"sample": "independent benign, seed+99", "n": N_BENIGN, "target_benign_challenge_rate_per_class": round(target, 4),
        "tau_m_reads": round(tm_cal, 4), "tau_m_writes": round(tmw_cal, 4)}
    TM, TMW = round(tm_cal, 3), round(tmw_cal, 3); res["v2_default"] = summarize(raw, "v2", tm=TM, tm_w=TMW)
    # benign high-value writes: decision distribution by value decile, original vs revised
    R1, R2, isw, val = scores(raw["benign"]); dec = []
    o1, o2 = outcome_v1(R1, isw), outcome_v2(R2, isw, val, tm=TM, tm_w=TMW)
    for lo in np.arange(0, 1, 0.1):
        m = isw & (val >= lo) & (val < lo + 0.1)
        dec.append({"decile": f"{lo:.1f}-{lo+0.1:.1f}", "n": int(m.sum()),
                    "v1": {k: int((o1[k] & m).sum()) for k in ("allow", "stepup", "dual", "deny")},
                    "v2": {k: int((o2[k] & m).sum()) for k in ("allow", "stepup", "dual", "deny")}})
    res["benign_writes_by_value_decile"] = dec
    # sensitivity of v2: tau_m, v1, v2
    sens = []
    for tm in sorted({round(TM - 0.06, 3), round(TM - 0.03, 3), TM, round(TM + 0.03, 3), round(TM + 0.06, 3), 0.33}):
        s = summarize(raw, "v2", tm=tm, tm_w=round(TMW + (tm - TM), 3)); sens.append({"tau_m": tm, **{k: v for k, v in s.items()}})
    res["v2_tau_m"] = sens
    grid = []
    for v1 in (0.70, 0.80, 0.90):
        for v2 in (0.90, 0.95, 0.99):
            if v2 < v1: continue
            s = summarize(raw, "v2", tm=TM, tm_w=TMW, v1=v1, v2=v2)
            grid.append({"v1": v1, "v2": v2, "benign_writes_stepup": s["benign"]["writes_stepup"], "benign_writes_dual": s["benign"]["writes_dual"],
                         "benign_writes": s["benign"]["writes"], "ins_fraud_blocked": s["ins_fraud"]["blocked"], "ins_lowslow_blocked": s["ins_lowslow"]["blocked"]})
    res["v2_value_tiers"] = grid
    # threshold-free separability (ROC AUC), suspicion score R2 vs original R1, same operation class
    R1b, R2b, iswb, _ = scores(raw["benign"]); au = {}
    for name in PROFILES:
        R1a, R2a, iswa, _ = scores(raw[name]); m = iswb == iswa[0]
        au[name] = {"R1_original": round(float(auc(R1a, R1b[m])), 3), "R2_suspicion": round(float(auc(R2a, R2b[m])), 3)}
    res["auc"] = au
    # ROC points of R2 for the two credential-theft profiles (reads): FPR = benign reads above t, TPR = attacks above t
    roc = {}
    for name in ("ct_unmanaged", "ct_stealthy", "ins_exfil"):
        R1a, R2a, iswa, _ = scores(raw[name]); b = R2b[~iswb]
        roc[name] = [{"t": round(t, 2), "fpr": round(float((b > t).mean()), 4), "tpr": round(float((R2a > t).mean()), 4)} for t in np.arange(0.10, 0.71, 0.03)]
    res["roc_R2"] = roc
    json.dump(res, open(os.path.join(OUT, "risk_v2.json"), "w"), indent=1)
    def pr(tag, s):
        b = s["benign"]; print(tag, f"benign: allow {b['allow']} stepup {b['stepup']} dual {b['dual']} deny {b['deny']} | writes {b['writes']}: denied {b['writes_denied']} dual {b['writes_dual']} stepup {b['writes_stepup']}")
        print("   blocked:", {k: v["blocked"] for k, v in s.items() if not k.startswith("benign")})
    print(res["calibration"]); pr("V1", res["v1_original"]); pr("V2 uncal", res["v2_uncalibrated_tau_m_0.33"]); pr("V2 cal", res["v2_default"])
    for r in sens: print(r["tau_m"], "benign stepup", r["benign"]["stepup"], "dual", r["benign"]["dual"], {k: v["blocked"] for k, v in r.items() if isinstance(v, dict) and "blocked" in v})
    for d in dec: print(d)
    for g in grid: print(g)
    print(json.dumps(au))

if __name__ == "__main__":
    main()
