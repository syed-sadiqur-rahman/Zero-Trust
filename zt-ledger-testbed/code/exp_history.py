"""R1-C7 / R2-C6: what a previously issued key can still read after a risk increase, role change or new
authorization, and the cost of two mitigations.

Part 1 (original design, real BSW07 + key regression from ztcrypto/entities, unchanged):
  T1 risk increase: principal holds SK for epoch e; risk then rises above tau_h.
  T2 new principal authorized in epoch e.
  T3 role change SA -> FA at epoch e (policy version incremented).
Part 2 (mitigations, implemented here as options; not part of the original design):
  M1 period-bounded key regression: an independent hash chain per period of L epochs, so a key-regression state
     reveals history only back to the start of its period; older periods need a separate, freshly authorized release.
  M2 history re-wrapping: on a role change or risk escalation, the record keys of a segment are re-wrapped under a
     new KEK (AES-KW), so old states no longer unwrap records that the attacker has not already copied.
"""
import contextlib, io, json, os, random, time, statistics as st
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap, InvalidUnwrap
from entities import Params, ATRE, CASA, ROLE_ATTRS, policy
from ztcrypto import KeyRegression, seal_record, open_record, open_header, seal_header, sha256
from exp_risk_sensitivity import PROFILES

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R1C7"); os.makedirs(OUT, exist_ok=True)
SEED = 20261228
quiet = lambda: contextlib.redirect_stdout(io.StringIO())
N_EP = 64

def can_read(abe, sk, hdr_epoch, rec_epoch, headers, recs):
    """Client path: open the header of hdr_epoch with sk, derive back to rec_epoch, open the record."""
    with quiet(): s = open_header(abe, headers[hdr_epoch], sk)
    if s is None or rec_epoch > hdr_epoch: return False
    try: return open_record(KeyRegression.kek(KeyRegression.derive_back(s, hdr_epoch - rec_epoch)), recs[rec_epoch]) == b"rec%d" % rec_epoch
    except Exception: return False

def part1(trials=20):
    rng = random.Random(SEED); P = Params(); atre = ATRE(P, lambda ev: None)
    with quiet(): casa = CASA(P, atre, lambda ev: None, n_epochs=N_EP)
    kr = casa.kr["APR"]; abe = casa.abe
    recs = {e: seal_record(KeyRegression.kek(kr.state(e)), b"rec%d" % e) for e in range(1, N_EP)}
    with quiet(): headers = {e: seal_header(abe, kr.state(e), policy("APR", e)) for e in range(1, N_EP)}
    res = {"T1_risk_increase": {"trials": 0, "pep_denied_after_increase": 0, "key_request_after_epoch_rejected": 0,
                                "reads_same_epoch_after_increase": 0, "reads_all_earlier_epochs": 0, "reads_next_epoch": 0,
                                "earlier_epochs_readable_total": 0, "earlier_epochs_total": 0},
           "T2_new_principal": {"trials": 0, "reads_all_history": 0},
           "T3_role_change": {"trials": 0, "old_key_reads_old_segment_history": 0, "old_key_reads_new_epoch": 0,
                              "new_role_key_reads_old_segment": 0}}
    for t in range(trials):
        e = rng.randrange(5, N_EP - 2)
        # T1: SA holds a low-band key for epoch e; then risk rises above tau_h
        r = res["T1_risk_increase"]; r["trials"] += 1
        tok = atre.decide({"id": "x", "u": "sa1", "role": "SA", "seg": "APR", "op": "read"},
                          {"z": [0.3] * 4, "posture": [(0.25, 1)] * 4, "value_pct": 0.2, "class_score": 0.3, "op": "read", "ti": [0.0]}, e, 0.0)[1]
        with quiet(): _, sk, _ = casa.issue_key(tok, 0.0, e)
        _, hi = PROFILES["ct_unmanaged"]["f"](random.Random(t)); hi["op"] = "read"; hi["z"] = [4.0] * 4
        hi["posture"] = [(0.25, 0)] * 4; hi["ti"] = [0.9]
        d, tok2, R = atre.decide({"id": "y", "u": "sa1", "role": "SA", "seg": "APR", "op": "read"}, hi, e, 10.0)
        r["pep_denied_after_increase"] += tok2 is None
        # an unused token issued in epoch e (before the increase) presented to CASA in epoch e+1
        tok_unused = atre.decide({"id": "z", "u": "sa1", "role": "SA", "seg": "APR", "op": "read"},
                                 {"z": [0.3] * 4, "posture": [(0.25, 1)] * 4, "value_pct": 0.2, "class_score": 0.3, "op": "read", "ti": [0.0]}, e, 0.0)[1]
        r["key_request_after_epoch_rejected"] += casa.check_token(tok_unused, 0.0, e + 1) == "STALE_EPOCH"
        r["reads_same_epoch_after_increase"] += can_read(abe, sk, e, e, headers, recs)
        earlier = [can_read(abe, sk, e, k, headers, recs) for k in range(1, e)]
        r["earlier_epochs_readable_total"] += sum(earlier); r["earlier_epochs_total"] += len(earlier)
        r["reads_all_earlier_epochs"] += all(earlier)
        with quiet(): s_next = open_header(abe, headers[e + 1], sk)
        r["reads_next_epoch"] += s_next is not None
        # T2: principal authorized for the first time in epoch e
        r2 = res["T2_new_principal"]; r2["trials"] += 1
        with quiet(): skn = abe.keygen(ROLE_ATTRS["SA"] + ["RBLOW", f"EP{e}"])
        r2["reads_all_history"] += all(can_read(abe, skn, e, k, headers, recs) for k in range(1, e + 1))
        # T3: SA moved to FA at epoch e (pv incremented); still holds the SA key of epoch e-1
        r3 = res["T3_role_change"]; r3["trials"] += 1
        with quiet(): sk_old = abe.keygen(ROLE_ATTRS["SA"] + ["RBLOW", f"EP{e-1}"]); sk_fa = abe.keygen(ROLE_ATTRS["FA"] + ["RBLOW", f"EP{e}"])
        r3["old_key_reads_old_segment_history"] += all(can_read(abe, sk_old, e - 1, k, headers, recs) for k in range(1, e))
        with quiet(): r3["old_key_reads_new_epoch"] += open_header(abe, headers[e], sk_old) is not None
        with quiet(): r3["new_role_key_reads_old_segment"] += open_header(abe, headers[e], sk_fa) is not None
    return res

class PeriodKeyRegression:
    """M1: independent key-regression chain per period of L epochs."""
    def __init__(self, L, n_periods, master=None):
        self.L, self.n = L, n_periods; self.master = master or os.urandom(32)
    def _seed(self, p): return sha256(b"period" + p.to_bytes(4, "big") + self.master)
    def state(self, e):
        p, j = divmod(e, self.L); s = self._seed(p)
        for _ in range(self.L - 1 - j): s = sha256(s)
        return s
    def derive_back(self, sigma, e_from, e_to):
        """Holder of sigma_{e_from} derives sigma_{e_to}; impossible across a period boundary."""
        if e_to // self.L != e_from // self.L or e_to > e_from: return None
        return KeyRegression.derive_back(sigma, e_from - e_to)

def part2():
    out = {}
    # M1 functional test: L = 96 epochs (one day of 15-minute epochs)
    pk = PeriodKeyRegression(96, 30); rng = random.Random(SEED + 1)
    recs = {e: seal_record(KeyRegression.kek(pk.state(e)), b"r") for e in range(0, 96 * 5)}
    same, cross, tested_same, tested_cross = 0, 0, 0, 0
    for _ in range(200):
        e = rng.randrange(96, 96 * 5); s = pk.state(e)
        k = rng.randrange(e - e % 96, e + 1); sb = pk.derive_back(s, e, k); tested_same += 1
        same += sb is not None and open_record(KeyRegression.kek(sb), recs[k]) == b"r"
        k2 = rng.randrange(0, e - e % 96); tested_cross += 1
        # holder tries every possible hash depth to reach a state of the previous period: must fail
        hit = False; x = s
        for _ in range(200):
            x = sha256(x)
            try:
                if open_record(KeyRegression.kek(x), recs[k2]) == b"r": hit = True; break
            except Exception: pass
        cross += hit
    out["M1_period_regression"] = {"L_epochs": 96, "same_period_reads": f"{same}/{tested_same}", "earlier_period_reads": f"{cross}/{tested_cross}"}
    # M1 cost: reading history that spans k periods needs k fresh releases; measured release costs
    P = Params(); atre = ATRE(P, lambda ev: None)
    with quiet(): casa = CASA(P, atre, lambda ev: None, n_epochs=64)
    with quiet(): hdr = casa.header("APR", 5)
    t_abe = []
    for i in range(30):
        t = time.perf_counter()
        with quiet():
            sk = casa.abe.keygen(ROLE_ATTRS["SA"] + ["RBLOW", "EP5"]); open_header(casa.abe, hdr, sk)
        t_abe.append((time.perf_counter() - t) * 1000)
    t_sym = []
    for i in range(1000):
        t = time.perf_counter(); pk.state(rng.randrange(96 * 30)); t_sym.append((time.perf_counter() - t) * 1000)
    mabe, msym = st.mean(t_abe), st.mean(t_sym)
    out["M1_release_cost_ms"] = {"cpabe_keygen_plus_header_open_mean": round(mabe, 1), "n_cpabe": 30,
                                 "symmetric_period_state_mean": round(msym, 4), "n_sym": 1000}
    out["M1_history_read_cost_s"] = {f"{days}_days_history_L1day": {"periods": days, "cpabe_s": round(days * mabe / 1000, 1), "symmetric_s": round(days * msym / 1000, 3)}
                                     for days in (1, 30, 365)}
    # M2 re-wrapping cost (100,000 record keys)
    old, new = os.urandom(32), os.urandom(32); N = 100000
    wrapped = [aes_key_wrap(old, os.urandom(32)) for _ in range(N)]
    t = time.perf_counter(); rewrapped = [aes_key_wrap(new, aes_key_unwrap(old, w)) for w in wrapped]; dt = time.perf_counter() - t
    try: aes_key_unwrap(old, rewrapped[0]); old_works = True
    except InvalidUnwrap: old_works = False
    out["M2_rewrap"] = {"records": N, "seconds": round(dt, 3), "us_per_record": round(1e6 * dt / N, 2), "old_kek_unwraps_rewrapped": old_works}
    return out

def main():
    t0 = time.time(); out = {"seed": SEED, "part1_original_design": part1(), "part2_mitigations": part2(), "runtime_s": None}
    out["runtime_s"] = round(time.time() - t0, 1)
    json.dump(out, open(os.path.join(OUT, "history.json"), "w"), indent=1); print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
