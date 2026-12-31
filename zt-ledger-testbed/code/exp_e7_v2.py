"""E7 on the REVISED architecture (Params.revised()): risk model v2 with step-up for writes and dual control,
risk-gated symmetric key release by CASA, period-bounded key regression (L = 96), every tree head anchored.
Same workload generator and seed as exp_e7_revised.py (original architecture), so the two runs are comparable."""
"""E4: Merkle scaling; E5: tamper injection; E6: staleness; E7: end-to-end workload and evidence completeness."""
import json, os, random, time, statistics as st, copy, io, contextlib, math
from merkle import MerkleLog, leaf_hash, node_hash, verify_inclusion, verify_consistency
from ztcrypto import Signer, seal_record, open_header, KeyRegression, ABE
from entities import Params, ATRE, CASA, Ledger, Anchor, Auditor, Client, canon, policy, ROLE_ATTRS, ROLE_PERMS

rng = random.Random(20261231)  # own seed: the original E7 shared the RNG stream of E4-E6
out = {}
quiet = lambda: contextlib.redirect_stdout(io.StringIO())


def stats(xs):
    xs = sorted(xs)
    return {"mean": st.mean(xs), "sd": st.stdev(xs) if len(xs) > 1 else 0.0, "median": st.median(xs),
            "p95": xs[min(len(xs) - 1, int(0.95 * len(xs)))], "max": xs[-1], "n": len(xs)}

# ---------------- E4: Merkle log scaling

# ---------------- E7: end-to-end workload and evidence completeness
P = Params.revised(batch_b=64, batch_dt=1.0, anchor_dt=30.0)
state = {"now": 0.0}
led_ref = {}
sink = lambda ev: led_ref["led"].append_evidence(ev, state["now"])
atre = ATRE(P, sink); casa = CASA(P, atre, sink); anc = Anchor(); led = Ledger(P, casa, anc); led_ref["led"] = led
aud = Auditor(casa, anc)
users = [("fa1", "FA"), ("fa2", "FA"), ("fa3", "FA"), ("sa1", "SA"), ("sa2", "SA"), ("sa3", "SA"), ("ia1", "IA"), ("sys1", "SYS")]
clients = {u: Client(u, r) for u, r in users}
sigma_cache = {}
ops_by_role = {"FA": ["read", "report", "post"], "SA": ["read", "post", "approve", "report"], "IA": ["read", "report"], "SYS": ["read"]}
segs = ["APR", "FR", "AUD"]
lat = {"read_cached": [], "read_newkey": [], "post": [], "deny": []}
sa_users = [u for u, r in users if r == "SA"]
dual = {"held": 0, "approved": 0, "rejected_stepup": 0}
state_cache = {}
requests, posted = [], []
NREQ = 2000
def mkctx(op, risky):
    if risky:
        return {"z": [abs(rng.gauss(3, 1)) for _ in range(4)], "posture": [(0.25, rng.random() > .5) for _ in range(4)],
                "value_pct": rng.random(), "class_score": 0.6, "op": op, "ti": [rng.random() * 0.6, rng.random() * 0.3]}
    return {"z": [abs(rng.gauss(0, 1)) for _ in range(4)], "posture": [(0.25, 1), (0.25, 1), (0.25, 1), (0.25, rng.random() > .05)],
            "value_pct": rng.random() * 0.5, "class_score": 0.3, "op": op, "ti": [rng.random() * 0.05]}
with quiet():
    for q in range(NREQ):
        state["now"] += rng.expovariate(1 / 1.5)
        now = state["now"]; e = int(now // P.T_ep) + 1
        if q in (700, 1400):
            atre.policy_change(now)
        u, role = rng.choice(users)
        if rng.random() < 0.9 and ROLE_PERMS[role]:
            seg, op = rng.choice(sorted(ROLE_PERMS[role]))
        else:
            op = rng.choice(ops_by_role[role]); seg = rng.choice(segs)
        req = {"id": f"q{q}", "u": u, "role": role, "seg": seg, "op": op}
        if op == "approve" and posted:
            req["poster"] = rng.choice(posted + [u])
        risky = rng.random() < 0.12
        t0 = time.perf_counter()
        d, tok, R = atre.decide(req, mkctx(op, risky), e, now, stepup_ok=rng.random() < 0.9)
        if d == "HOLD_DUAL":  # dual control: an independent SA approves; requester must complete step-up
            dual["held"] += 1
            hid = list(atre.holds)[-1]
            approver = rng.choice([x for x in sa_users if x != u])
            d2, tok = atre.second_approval(hid, approver, "SA", now, requester_stepup_ok=rng.random() < 0.9)
            d = "HOLD_DUAL+" + d2; dual["approved" if tok else "rejected_stepup"] += 1
        rec = {"id": req["id"], "d": d, "tok": tok["body"]["id"] if tok else None, "op": op, "seg": seg, "u": u, "role": role,
               "e": e, "rb": tok["body"]["rb"] if tok else None, "permitted": (seg, op) in ROLE_PERMS[role], "sys": role == "SYS"}
        if tok is None:
            lat["deny"].append((time.perf_counter() - t0) * 1000); requests.append(rec); continue
        if op == "post":
            # FIX (R1-C5): cache lookup used (u, e, rb) while keys are stored as (e, rb), so every posting re-issued a key
            ck = (u, seg, e, tok["body"]["rb"]); rec["newkey"] = ck not in state_cache
            if ck not in state_cache:
                st_, sig = casa.release(tok, now, e)
                if sig is None:
                    rec["res"] = st_; requests.append(rec); continue
                state_cache[ck] = sig
            kek = KeyRegression.kek(state_cache[ck])
            sealed = seal_record(kek, os.urandom(512))
            res, idx = led.post(tok, sealed, req["id"], now, e)
            rec["leaf"] = idx; rec["res"] = res
            if res == "OK":
                posted.append(u)
            lat["post"].append((time.perf_counter() - t0) * 1000)
        else:
            ck = (u, seg, e, tok["body"]["rb"])
            newkey = ck not in state_cache; rec["newkey"] = newkey
            if newkey:
                st_, sig = casa.release(tok, now, e)
                if sig is None:
                    rec["res"] = st_; requests.append(rec); continue
                state_cache[ck] = sig
            sigma = state_cache[ck]
            seg_rows = [r for r in led.rows[-300:] if r.get("type") == "rec" and r["s"] == seg and r["e"] <= e]
            if seg_rows and sigma is not None:
                r = seg_rows[-1]
                clients[u].read_record.__func__  # noqa
                assert Client.read_record_sym(casa.kr[seg], sigma, e, r["e"], r) is not None
            rec["res"] = "OK" if sigma is not None else "NO_DECRYPT"
            lat["read_newkey" if newkey else "read_cached"].append((time.perf_counter() - t0) * 1000)
        requests.append(rec)
    led.flush(state["now"] + 5)

# auditor: verify heads, then reconstruct decision -> key -> write -> inclusion chain for every request
final = led.sths[-1]
heads_ok = all(aud.check_head(s, led.log.consistency_proof(aud.last["size"], s["size"]) if aud.last else []) == "OK" for s in led.sths)
ev_rows = {}
for i, r in enumerate(led.rows):
    if r.get("type") == "ev":
        ev_rows.setdefault(r.get("req") or r.get("tok"), []).append(i)
        if r.get("tok"):
            ev_rows.setdefault(r["tok"], []).append(i)
def included(i):
    return Auditor.verify_row(led.rows[i], i, final, led.log.inclusion_proof(i, final["size"]))
complete = 0
for rq in requests:
    ok = False
    dec = [i for i in ev_rows.get(rq["id"], []) if led.rows[i]["sub"] == "decision"] if False else \
          [i for i in ev_rows.get(rq["id"], []) if led.rows[i].get("d") is not None]
    if dec and all(included(i) for i in dec):
        ok = True
        if rq["tok"] and rq["op"] == "post" and rq.get("res") == "OK":
            w = [i for i in ev_rows.get(rq["tok"], []) if led.rows[i].get("leaf") is not None]
            ok = bool(w) and included(rq["leaf"]) and all(included(i) for i in w)
    complete += ok
K_all = ["ACC", "SOD", "ENC", "MFA", "CHG", "INT", "MON"]
covered = {k: False for k in K_all}
for i, r in enumerate(led.rows):
    if r.get("type") == "ev":
        for k in r.get("K", []):
            if not covered.get(k):
                covered[k] = included(i)
n_ev = sum(1 for r in led.rows if r.get("type") == "ev")
ev_bytes = sum(len(canon(r)) for r in led.rows if r.get("type") == "ev")
dist = {}
for rq in requests:
    dist[rq["d"]] = dist.get(rq["d"], 0) + 1
out["E7"] = {"requests": NREQ, "decisions": dist, "heads_verified": heads_ok, "n_sth": len(led.sths), "anchored": len(anc.heads),
             "log_size": led.log.size, "evidence_records": n_ev, "evidence_bytes_per_request": ev_bytes / NREQ,
             "completeness": complete / NREQ, "complete": complete, "coverage": covered,
             "latency_ms": {k: stats(v) for k, v in lat.items() if len(v) > 1},
             "keys_released": len(state_cache), "dual_control": dual}

# ---------------- R2-C10 additions: denial causes and per-class completeness (revised Eq. 16)
role_den = [r for r in requests if r["d"] == "DENY_ROLE"]
exp_share = sum(1/8 * (1.0 if role == "SYS" else 0.1 * sum(1 for o in ops_by_role[role] for s in segs if (s, o) not in ROLE_PERMS[role]) / (len(ops_by_role[role]) * 3))
                for _, role in users)
causes = {"from_SYS_role (empty permission set)": sum(r["sys"] for r in role_den),
          "from_10pct_random_branch": sum(not r["sys"] for r in role_den)}
keyev = {}
for i, r in enumerate(led.rows):
    if r.get("type") == "ev" and r.get("sub") == "key_issued":
        keyev.setdefault((r["u"], r["e"], r["rb"]), []).append(i)
cls = {}
def add(c, ok): x = cls.setdefault(c, {"n": 0, "complete": 0}); x["n"] += 1; x["complete"] += bool(ok)
for rq in requests:
    dec = [i for i in ev_rows.get(rq["id"], []) if led.rows[i].get("d") is not None]
    dec_ok = bool(dec) and all(included(i) for i in dec)
    if rq["tok"] is None:
        add("denied: decision record", dec_ok); continue
    kk = keyev.get((rq["u"], rq["e"], rq["rb"]), [])
    key_ok = bool(kk) and all(included(i) for i in kk)
    if rq["op"] == "post":
        if rq.get("res") != "OK": add("granted posting rejected by ledger or key release: decision", dec_ok); continue
        w = [i for i in ev_rows.get(rq["tok"], []) if led.rows[i].get("leaf") is not None]
        add("granted posting: decision + key issuance + write + inclusion", dec_ok and key_ok and bool(w) and included(rq["leaf"]) and all(included(i) for i in w))
    else:
        if rq.get("res") != "OK": add("granted read without key: decision", dec_ok); continue
        add(("granted read, new key" if rq.get("newkey") else "granted read, cached key") + ": decision + key issuance for (u, e, band)", dec_ok and key_ok)
out["E7"]["role_denials"] = {"observed": len(role_den), "expected_from_design": round(NREQ * exp_share, 1), "causes": causes}
out["E7"]["completeness_by_class"] = cls
out["E7"]["seed"] = 20261231; out["E7"]["architecture"] = "revised (Params.revised())"
json.dump(out["E7"], open("results/R2C10/e7_revised_architecture.json", "w"), indent=1, default=str)
print(json.dumps({k: out["E7"][k] for k in ("decisions", "role_denials", "completeness_by_class", "completeness", "dual_control", "n_sth", "anchored", "coverage")}, indent=1, default=str))
