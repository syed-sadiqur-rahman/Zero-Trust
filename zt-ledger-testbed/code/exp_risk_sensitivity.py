"""R1-C2 / R2-C8: sensitivity of ATRE decisions to risk weights and thresholds (testbed, synthetic contexts).

Reuses the ORIGINAL risk model unchanged: ATRE.components (Eqs. 1-4) and ATRE.weights (Eq. 6) from entities.py.
Only the decision thresholds and the weight vector are varied.

What this experiment is: a model-level sensitivity analysis on synthetic request contexts whose distributions are
stated below (PROFILES). What it is not: a re-measurement of the AWS detection rates. Request outcomes depend on
these assumed distributions; they are reported as such.

Outcome rules (identical to Algorithm 1 / ATRE.decide for role-permitted, non-SoD requests):
  R <= tau_m                 -> ALLOW (low band)
  tau_m < R <= tau_h, write  -> DENY_STEPUP (postings/approvals need a low band)
  tau_m < R <= tau_h, read   -> STEP-UP challenge (granted only if the step-up succeeds)
  R > tau_h                  -> DENY
An attack instance is BLOCKED if it is denied, or challenged and the attacker cannot complete step-up.
"""
import json, math, os, random, sys, time, csv
import numpy as np
from entities import Params, ATRE, ROLE_PERMS

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R1C2")
os.makedirs(OUT, exist_ok=True)
SEED = 20261224
N_BENIGN, N_ATTACK = 20000, 5000

# ---------------------------------------------------------------- synthetic request profiles
# Benign: identical to the benign generator of E7 (exp_ledger.mkctx, risky=False) EXCEPT that the value percentile
# F_s(v) is Uniform(0,1): F_s is the percentile of v within the segment's own historical distribution, so for
# legitimate traffic it is uniform by definition. E7 capped it at 0.5 ("benign_E7cap" reproduces that).
# Resource-class score g(c) = 0.3 for every profile (it is a property of the resource, not of the requester).
def benign(rng, cap=1.0):
    role = rng.choice(["FA", "SA", "IA"])
    seg, op = rng.choice(sorted(ROLE_PERMS[role]))
    return op, {"z": [abs(rng.gauss(0, 1)) for _ in range(4)],
                "posture": [(0.25, 1), (0.25, 1), (0.25, 1), (0.25, rng.random() > .05)],
                "value_pct": rng.random() * cap, "class_score": 0.3, "op": op, "ti": [rng.random() * 0.05]}

def mk(rng, ops, zmu, posture_fail, ti, value=(0, 1)):
    op = rng.choice(ops)
    return op, {"z": [abs(rng.gauss(zmu, 1)) for _ in range(4)],
                "posture": [(0.25, rng.random() > posture_fail) for _ in range(4)],
                "value_pct": rng.uniform(*value), "class_score": 0.3, "op": op,
                "ti": [rng.random() * t for t in ti]}

# Attack profiles. ct_*: attacker lacks the victim's second factor -> cannot complete step-up.
# ins_*: insider owns the second factor -> completes step-up. Parameters of ct_unmanaged follow the
# "elevated-risk" generator of E7 (z ~ |N(3,1)|, each posture check fails w.p. 0.5, TI ~ U(0,.6), U(0,.3)).
PROFILES = {
    "ct_unmanaged": dict(f=lambda r: mk(r, ["read", "report"], 3.0, 0.5, [0.6, 0.3]), stepup=False,
                         desc="Credential theft, unmanaged device, anomalous behaviour (E7 elevated-risk profile)"),
    "ct_stealthy":  dict(f=lambda r: mk(r, ["read", "report"], 1.5, 0.0, [0.3]), stepup=False,
                         desc="Credential theft from a compliant device, moderately anomalous behaviour"),
    "ins_exfil":    dict(f=lambda r: mk(r, ["read", "report"], 2.0, 0.0, [0.05]), stepup=True,
                         desc="Insider bulk reads (volume anomaly), own device and second factor"),
    "ins_fraud":    dict(f=lambda r: mk(r, ["post"], 1.0, 0.0, [0.05], (0.9, 1.0)), stepup=True,
                         desc="Insider high-value unauthorized posting (top 10% value), mild behavioural anomaly"),
    "ins_lowslow":  dict(f=lambda r: mk(r, ["post"], 0.0, 0.0, [0.05]), stepup=True,
                         desc="Insider posting with normal behaviour and value (indistinguishable by design)"),
}

# ---------------------------------------------------------------- scoring with the original model
P0 = Params()
atre = ATRE(P0, lambda ev: None)

def components(pop):
    return np.array([atre.components(c) for _, c in pop])

def W(w0, eta, op, kappa=0):
    atre.P = Params(w0=tuple(w0), eta=eta); atre.threat_level = kappa
    w = atre.weights(op); atre.P = P0; atre.threat_level = 0
    return w

def score(comp, ops, w0=P0.w0, eta=P0.eta, kappa=0):
    isw = np.array([o in ("post", "approve") for o in ops])
    wr, ww = np.array(W(w0, eta, "read", kappa)), np.array(W(w0, eta, "post", kappa))
    return np.where(isw, comp @ ww, comp @ wr), isw

def outcomes(R, isw, tm, th):
    deny = R > th
    mid = (R > tm) & ~deny
    return {"allow": ~(deny | mid), "challenge": mid & ~isw, "deny_stepup": mid & isw, "deny": deny}

def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (100 * (c - h), 100 * (c + h))

def summarize(pops, tm, th, w0=P0.w0, eta=P0.eta, kappa=0):
    res = {}
    for name, (comp, ops) in pops.items():
        R, isw = score(comp, ops, w0, eta, kappa); o = outcomes(R, isw, tm, th); n = len(R)
        k = {a: int(b.sum()) for a, b in o.items()}
        row = {"n": n, **k}
        if name.startswith("benign"):
            row["deny_total"] = k["deny"] + k["deny_stepup"]
        else:
            su = PROFILES[name]["stepup"]
            row["blocked"] = k["deny"] + k["deny_stepup"] + (0 if su else k["challenge"])
        res[name] = row
    return res

def auc(pos, neg):  # Mann-Whitney U / (n1 n2), ties counted half
    allv = np.concatenate([pos, neg]); ranks = allv.argsort().argsort().astype(float) + 1
    # average ranks for ties
    s = np.sort(allv); u, inv, cnt = np.unique(allv, return_inverse=True, return_counts=True)
    first = np.cumsum(cnt) - cnt + 1; avg = first + (cnt - 1) / 2; ranks = avg[inv]
    r1 = ranks[:len(pos)].sum(); return (r1 - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))

# ---------------------------------------------------------------- run
def main():
    t0 = time.time(); log = []
    rng = random.Random(SEED)
    raw = {"benign": [benign(rng) for _ in range(N_BENIGN)],
           "benign_E7cap": [benign(rng, 0.5) for _ in range(N_BENIGN)]}
    for name, p in PROFILES.items():
        raw[name] = [p["f"](rng) for _ in range(N_ATTACK)]
    pops = {k: (components(v), [o for o, _ in v]) for k, v in raw.items()}

    # (0) consistency check against the original ATRE.decide (role-permitted requests, step-up succeeds)
    chk_rng = random.Random(1); mism = 0; NCHK = 3000
    for i in range(NCHK):
        role = chk_rng.choice(["FA", "SA", "IA"]); seg, op = chk_rng.choice(sorted(ROLE_PERMS[role]))
        _, ctx = mk(chk_rng, [op], chk_rng.uniform(0, 3), chk_rng.random() * .6, [chk_rng.random()], (0, 1))
        d, _, Rr = ATRE(P0, lambda ev: None).decide({"id": i, "u": "u", "role": role, "seg": seg, "op": op}, ctx, 1, 0.0, True)
        R, isw = score(np.array([atre.components(ctx)]), [op]); o = outcomes(R, isw, P0.tau_m, P0.tau_h)
        mine = "ALLOW" if o["allow"][0] else "STEPUP" if o["challenge"][0] else "DENY_STEPUP" if o["deny_stepup"][0] else "DENY"
        mism += mine != d
    log.append(f"consistency with ATRE.decide: {NCHK - mism}/{NCHK} identical decisions")

    out = {"seed": SEED, "n_benign": N_BENIGN, "n_attack": N_ATTACK,
           "profiles": {k: v["desc"] for k, v in PROFILES.items()}, "consistency_mismatches": mism}

    # (1) baseline configuration
    base = summarize(pops, P0.tau_m, P0.tau_h)
    out["base"] = base

    # (2) one-at-a-time threshold variation
    oat = []
    for tm in (0.23, 0.28, 0.33, 0.38, 0.43):
        oat.append({"tau_m": tm, "tau_h": 0.66, **{k: v for k, v in summarize(pops, tm, 0.66).items()}})
    for th in (0.56, 0.61, 0.71, 0.76):
        oat.append({"tau_m": 0.33, "tau_h": th, **{k: v for k, v in summarize(pops, 0.33, th).items()}})
    out["oat_thresholds"] = oat

    # (3) full threshold grid -> CSV
    with open(os.path.join(OUT, "threshold_grid.csv"), "w", newline="") as f:
        wr = csv.writer(f); names = list(pops)
        wr.writerow(["tau_m", "tau_h"] + [f"{n}_{m}" for n in names for m in (("deny_total", "challenge") if n.startswith("benign") else ("blocked",))])
        for tm in np.round(np.arange(0.15, 0.601, 0.01), 2):
            for th in np.round(np.arange(0.40, 0.901, 0.02), 2):
                if th <= tm: continue
                s = summarize(pops, tm, th)
                wr.writerow([tm, th] + [s[n][m] for n in names for m in (("deny_total", "challenge") if n.startswith("benign") else ("blocked",))])

    # (4) alternative weight vectors and eta, kappa
    alts = {"base (0.30,0.20,0.30,0.20)": (0.30, 0.20, 0.30, 0.20), "equal": (0.25, 0.25, 0.25, 0.25),
            "behaviour-heavy": (0.40, 0.20, 0.20, 0.20), "device-heavy": (0.20, 0.40, 0.20, 0.20),
            "transaction-heavy": (0.20, 0.20, 0.40, 0.20), "threat-heavy": (0.20, 0.20, 0.20, 0.40)}
    out["weights"] = {k: summarize(pops, 0.33, 0.66, w0=v) for k, v in alts.items()}
    out["eta"] = {str(e): summarize(pops, 0.33, 0.66, eta=e) for e in (0.0, 0.05, 0.10, 0.20)}
    out["kappa1"] = summarize(pops, 0.33, 0.66, kappa=1)

    # (5) random local perturbation of weights: Dirichlet around base, concentration 50
    nrng = np.random.default_rng(SEED); samples = nrng.dirichlet(np.array(P0.w0) * 50, 500)
    pert = {k: [] for k in pops}
    for w in samples:
        s = summarize(pops, 0.33, 0.66, w0=tuple(w))
        for k in pops:
            pert[k].append(100 * (s[k]["deny_total"] if k.startswith("benign") else s[k]["blocked"]) / s[k]["n"])
    out["weight_perturbation"] = {"samples": 500, "concentration": 50,
                                  "weight_sd": [float(x) for x in samples.std(0)],
                                  **{k: {"p5": float(np.percentile(v, 5)), "median": float(np.median(v)), "p95": float(np.percentile(v, 95))} for k, v in pert.items()}}

    # (6) threshold-free separability: AUC of R and of each single component, benign vs each attack profile,
    #     computed within the same operation class (reads vs reads, writes vs writes) because writes use other weights
    comp_b, ops_b = pops["benign"]; Rb, iswb = score(comp_b, ops_b)
    au = {}
    for name in PROFILES:
        comp_a, ops_a = pops[name]; Ra, iswa = score(comp_a, ops_a)
        wclass = iswa[0]; mb = iswb == wclass
        au[name] = {"class": "write" if wclass else "read", "R": float(auc(Ra, Rb[mb])),
                    **{c: float(auc(comp_a[:, i], comp_b[mb][:, i])) for i, c in enumerate(("r_b", "r_d", "r_t", "r_th"))}}
    out["auc"] = au

    # (7) benign writes: denial share by value-percentile decile (base thresholds and weights)
    Rb_w = Rb[iswb]; v = comp_b[iswb][:, 2]; val = np.array([c["value_pct"] for o, c in raw["benign"] if o in ("post", "approve")])
    ops_w = np.array([o for o in ops_b if o in ("post", "approve")])
    dec = []
    for lo in np.arange(0, 1, 0.1):
        m = (val >= lo) & (val < lo + 0.1)
        dec.append({"decile": f"{lo:.1f}-{lo+0.1:.1f}", "n": int(m.sum()), "denied": int((Rb_w[m] > P0.tau_m).sum())})
    out["benign_write_denial_by_value_decile"] = dec
    out["benign_write_denial_by_op"] = {op: {"n": int((ops_w == op).sum()), "denied": int((Rb_w[ops_w == op] > P0.tau_m).sum())} for op in ("post", "approve")}

    out["runtime_s"] = round(time.time() - t0, 1)
    json.dump(out, open(os.path.join(OUT, "risk_sensitivity.json"), "w"), indent=1)
    log.append(f"runtime {out['runtime_s']} s")
    open(os.path.join(OUT, "run_log.txt"), "w").write("\n".join(log) + "\n")
    print("\n".join(log))

if __name__ == "__main__":
    main()
