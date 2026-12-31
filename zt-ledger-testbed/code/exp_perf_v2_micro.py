"""Per-operation cost of the revised decision and release path (core implementation), next to the original:
risk decision v1 vs v2 (incl. token signing), and key release: symmetric (CASA.release, period-bounded regression)
vs CP-ABE (CASA.issue_key + header opening). In-process, one host, no network or KMS round trip."""
import json, os, random, time, statistics as st, contextlib, io
from entities import Params, ATRE, CASA, ROLE_ATTRS
from ztcrypto import open_header
from exp_risk_sensitivity import benign
quiet = lambda: contextlib.redirect_stdout(io.StringIO())
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R1C5"); SEED = 20270103
def pct(xs, p): xs = sorted(xs); return xs[min(len(xs) - 1, int(p * len(xs)))]
def summ(xs): return {"n": len(xs), "mean": round(st.mean(xs), 4), "p50": round(pct(xs, .5), 4), "p95": round(pct(xs, .95), 4), "p99": round(pct(xs, .99), 4)}
rng = random.Random(SEED); res = {"seed": SEED}
ctxs = [benign(rng) for _ in range(3000)]
for name, P in (("decision_v1", Params()), ("decision_v2", Params.revised())):
    a = ATRE(P, lambda ev: None); t = []
    for op, c in ctxs:
        req = {"id": "x", "u": "sa1", "role": "SA", "seg": "APR", "op": "read" if op in ("read", "report") else op, "poster": "o"}
        c = dict(c, op=req["op"]); t0 = time.perf_counter(); a.decide(req, c, 5, 0.0, True); t.append((time.perf_counter() - t0) * 1000)
    res[name] = summ(t)
PR = Params.revised(); a = ATRE(PR, lambda ev: None)
with quiet(): casa_s = CASA(PR, a, lambda ev: None)
t = []
for i in range(2000):
    tok = a._token({"u": "sa1", "role": "SA", "seg": "APR", "op": "read"}, "RBLOW", 200 + i % 90, 0.0)
    t0 = time.perf_counter(); casa_s.release(tok, 0.0, 200 + i % 90); t.append((time.perf_counter() - t0) * 1000)
res["release_symmetric_period_bounded"] = summ(t)
P1 = Params(); a1 = ATRE(P1, lambda ev: None)
with quiet(): casa_c = CASA(P1, a1, lambda ev: None, n_epochs=256)
t = []
for i in range(100):
    tok = a1._token({"u": "sa1", "role": "SA", "seg": "APR", "op": "read"}, "RBLOW", 5 + i, 0.0)
    t0 = time.perf_counter()
    with quiet(): _, sk, hdr = casa_c.issue_key(tok, 0.0, 5 + i); open_header(casa_c.abe, hdr, sk)
    t.append((time.perf_counter() - t0) * 1000)
res["release_cpabe_keygen_plus_header_open"] = summ(t)
json.dump(res, open(os.path.join(OUT, "perf_revised_micro.json"), "w"), indent=1); print(json.dumps(res, indent=1))
