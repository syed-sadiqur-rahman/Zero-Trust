"""R1-C6 / R2-C12 on the REVISED architecture (Params.revised(): risk model v2 with dual control, symmetric key
release, period-bounded key regression, every tree head anchored, break-glass). Same procedure as exp_compliance.py;
additions: transaction values over the full range (so dual control occurs), the SoD procedure also checks dual
approvals, the MFA procedure accepts dual-approved (stepped-up) keys, break-glass uses must be flagged for review,
and two further seeded failures (self-confirmed dual approval; unlogged break-glass access).

Original description:

1. Runs a role-based workload (decisions, step-ups, SoD attempts, postings, two policy changes) through the
   original entities and commits every evidence record to the Merkle log.
2. An automated auditor executes the verification procedure of each control objective in Table 6 directly on the
   committed evidence, the signed tree heads and the anchor.
3. Seeded-deficiency control tests: in each run ONE control failure is injected (as a faulty or compromised
   component would produce it) and we record whether the corresponding procedure flags it, and whether any
   procedure raises an alarm on clean runs.

This measures (a) whether evidence exists and can be verified for each objective (design / evidence coverage) and
(b) whether the audit procedures detect seeded control failures. It does NOT measure operating effectiveness of the
controls in an institution, which requires an auditor's tests over a period of operation.
"""
import contextlib, io, json, os, random, time
from entities import Params, ATRE, CASA, Ledger, Anchor, Auditor, BreakGlass, ROLE_PERMS, canon
from ztcrypto import Signer
from ztcrypto import seal_record, KeyRegression
from merkle import MerkleLog, leaf_hash, verify_inclusion
from exp_risk_sensitivity import benign as benign_ctx, PROFILES

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R1C6"); os.makedirs(OUT, exist_ok=True)
SEED = 20261227
N_REQ, RUNS = 400, 40
quiet = lambda: contextlib.redirect_stdout(io.StringIO())
DIRECTORY = {"fa1": "FA", "fa2": "FA", "sa1": "SA", "sa2": "SA", "ia1": "IA", "sys1": "SYS"}
OBJ = ["ACC", "SOD", "ENC", "MFA", "CHG", "INT", "MON"]
DEFICIENCIES = {
    "ACC": "token and key granted for an operation outside the role (faulty PDP)",
    "SOD": "self-approval granted (SoD check bypassed)",
    "ENC": "record stored in plaintext by the ledger service",
    "MFA": "medium-risk key issued without a step-up decision",
    "CHG": "key issued for a token of a superseded policy version",
    "INT": "committed record modified after its tree head was anchored",
    "MON": "key issued for a token with no logged decision",
    "SOD_DUAL": "high-value posting released by a dual approval that the requester gave himself",
    "MON_BG": "emergency (break-glass) read served without a logged break-glass record",
}

def run(seed, deficiency=None):
    rng = random.Random(seed); P = Params.revised(batch_b=32, batch_dt=1.0, anchor_dt=10.0)
    st = {"now": 0.0}; ref = {}
    sink = lambda ev: ref["led"].append_evidence(ev, st["now"])
    atre = ATRE(P, sink)
    with quiet(): casa = CASA(P, atre, sink)
    anc = Anchor(); led = Ledger(P, casa, anc); ref["led"] = led
    keys, posted = {}, []
    bg = BreakGlass(P, {f"ea{i}": Signer() for i in range(3)}, sink); bg_used = []
    inject_at = rng.randrange(160, N_REQ - 50)  # after the first policy change
    for q in range(N_REQ):
        st["now"] += rng.expovariate(1 / 1.5); now = st["now"]; e = int(now // P.T_ep) + 1
        if q in (150, 300): atre.policy_change(now)
        u = rng.choice(list(DIRECTORY)); role = DIRECTORY[u]
        if rng.random() < 0.9 and ROLE_PERMS[role]: seg, op = rng.choice(sorted(ROLE_PERMS[role]))
        else: seg, op = rng.choice(["APR", "FR", "AUD"]), rng.choice(["read", "post", "approve"])
        req = {"id": f"q{q}", "u": u, "role": role, "seg": seg, "op": op}
        if op == "approve": req["poster"] = rng.choice(posted + [u]) if posted else u
        _, c = (PROFILES["ct_unmanaged"]["f"](rng) if rng.random() < 0.08 else benign_ctx(rng)); c["op"] = op
        c["value_pct"] = rng.random()
        d, tok, R = atre.decide(req, c, e, now, stepup_ok=rng.random() < 0.9)
        if d == "HOLD_DUAL":
            hid = list(atre.holds)[-1]; approver = "sa2" if u != "sa2" else "sa1"
            _, tok = atre.second_approval(hid, approver, "SA", now, requester_stepup_ok=rng.random() < 0.9)
        if tok is not None:
            k = (u, seg, e, tok["body"]["rb"])
            if k not in keys:
                stt, sig = casa.release(tok, now, e)
                keys[k] = sig
            if op == "post" and keys[k] is not None:
                r, idx = led.post(tok, seal_record(KeyRegression.kek(keys[k]), os.urandom(64)), req["id"], now, e)
                if r == "OK": posted.append(u)
        if q % 97 == 50:  # occasional emergency read, co-signed by two approvers
            t_ = bg.make(rng.sample(list(bg.approvers.items()), 2), "ia1", "APR", "incident", now)
            if bg.accept(t_, now, "APR", "read") == "OK": bg_used.append(now)
        if deficiency and q == inject_at:
            inject(deficiency, atre, casa, led, now, e)
    led.flush(st["now"] + 5)
    if deficiency == "INT":  # tamper after anchoring
        i = next(i for i, r in enumerate(led.rows) if r.get("type") == "rec")
        led.rows[i] = dict(led.rows[i], ct="00" + led.rows[i]["ct"][2:] if led.rows[i]["ct"][:2] != "00" else "11" + led.rows[i]["ct"][2:])
    if deficiency == "MON_BG":  # an emergency read served (e.g. by an operator path) without a break-glass record
        led.append_evidence({"type": "key_issued", "tok": "bg-" + os.urandom(4).hex(), "u": "ia1", "e": e, "rb": "RBLOW", "t": st["now"], "K": ["ACC", "ENC"]}, st["now"]); led.flush(st["now"] + 6)
    return audit(atre, casa, led, anc)

def signed_token(atre, u, role, s, o, rb, pv, e, now):
    b = {"id": os.urandom(8).hex(), "u": u, "role": role, "s": s, "o": o, "rb": rb, "pv": pv, "e": e, "n": os.urandom(12).hex(), "exp": now + 300}
    return {"body": b, "sig": atre.signer.sign(canon(b))}

def inject(kind, atre, casa, led, now, e):
    ev = lambda d: led.append_evidence(d, now)
    if kind == "ACC":   # FA granted a posting to APR
        t = signed_token(atre, "fa1", "FA", "APR", "post", "RBLOW", atre.pv, e, now)
        ev({"type": "decision", "req": "inj", "u": "fa1", "s": "APR", "o": "post", "poster": None, "R": 0.1, "pv": atre.pv, "e": e, "t": now, "d": "ALLOW", "tok": t["body"]["id"], "K": ["ACC", "MON"]})
        ev({"type": "key_issued", "tok": t["body"]["id"], "u": "fa1", "e": e, "rb": "RBLOW", "t": now, "K": ["ACC", "ENC"]})
    elif kind == "SOD":
        t = signed_token(atre, "sa1", "SA", "APR", "approve", "RBLOW", atre.pv, e, now)
        ev({"type": "decision", "req": "inj", "u": "sa1", "s": "APR", "o": "approve", "poster": "sa1", "R": 0.1, "pv": atre.pv, "e": e, "t": now, "d": "ALLOW", "tok": t["body"]["id"], "K": ["ACC", "MON"]})
    elif kind == "ENC":
        led._append_row({"type": "rec", "s": "APR", "e": e, "tok": "x", "req": "inj", "u": "sa1", "pt": "payment 1000000 to account X"}, now)
    elif kind == "MFA":
        t = signed_token(atre, "ia1", "IA", "FR", "read", "RBMED", atre.pv, e, now)
        ev({"type": "decision", "req": "inj", "u": "ia1", "s": "FR", "o": "read", "poster": None, "R": 0.2, "pv": atre.pv, "e": e, "t": now, "d": "ALLOW", "tok": t["body"]["id"], "K": ["ACC", "MON"]})
        ev({"type": "key_issued", "tok": t["body"]["id"], "u": "ia1", "e": e, "rb": "RBMED", "t": now, "K": ["ACC", "ENC"]})
    elif kind == "CHG":
        t = signed_token(atre, "ia1", "IA", "FR", "read", "RBLOW", atre.pv - 1, e, now)
        ev({"type": "decision", "req": "inj", "u": "ia1", "s": "FR", "o": "read", "poster": None, "R": 0.1, "pv": atre.pv - 1, "e": e, "t": now - 1, "d": "ALLOW", "tok": t["body"]["id"], "K": ["ACC", "MON"]})
        ev({"type": "key_issued", "tok": t["body"]["id"], "u": "ia1", "e": e, "rb": "RBLOW", "t": now, "K": ["ACC", "ENC"]})
    elif kind == "MFA_FORGED":  # faulty PDP logs a step-up that never took place (no independent MFA record exists)
        t = signed_token(atre, "ia1", "IA", "FR", "read", "RBMED", atre.pv, e, now)
        ev({"type": "decision", "req": "inj", "u": "ia1", "s": "FR", "o": "read", "poster": None, "R": 0.5, "pv": atre.pv, "e": e, "t": now, "d": "STEPUP", "tok": t["body"]["id"], "K": ["ACC", "MON", "MFA"]})
        ev({"type": "key_issued", "tok": t["body"]["id"], "u": "ia1", "e": e, "rb": "RBMED", "t": now, "K": ["ACC", "ENC"]})
    elif kind == "SOD_DUAL":
        t = signed_token(atre, "sa1", "SA", "APR", "post", "RBMED", atre.pv, e, now)
        ev({"type": "decision", "hold": "inj", "u": "sa1", "s": "APR", "o": "post", "approver": "sa1", "pv": atre.pv, "e": e, "t": now, "d": "DUAL_APPROVED", "tok": t["body"]["id"], "K": ["ACC", "SOD", "MFA", "MON"]})
        ev({"type": "key_issued", "tok": t["body"]["id"], "u": "sa1", "e": e, "rb": "RBMED", "t": now, "K": ["ACC", "ENC"]})
    elif kind == "MON":
        ev({"type": "key_issued", "tok": os.urandom(8).hex(), "u": "sa2", "e": e, "rb": "RBLOW", "t": now, "K": ["ACC", "ENC"]})

def audit(atre, casa, led, anc):
    """Executes the verification procedures of Table 6 on committed evidence. Returns findings per objective."""
    f = {o: [] for o in OBJ}; aud = Auditor(casa, anc); final = led.sths[-1]
    # INT: signatures, monotonic size, anchor match, consistency between consecutive heads, recomputed root
    for s in led.sths:
        st_ = aud.check_head(s, led.log.consistency_proof(aud.last["size"], s["size"]) if aud.last else [])
        if st_ != "OK": f["INT"].append(st_)
    lg = MerkleLog(); [lg.append(canon(r)) for r in led.rows[:final["size"]]]
    if lg.root() != bytes.fromhex(final["root"]): f["INT"].append("root mismatch: committed rows altered")
    ev = [r for r in led.rows if r.get("type") == "ev"]
    dec = {r["tok"]: r for r in ev if r["sub"] == "decision" and r.get("tok")}
    pv_changes = sorted((r["t"], r["pv"]) for r in ev if r["sub"] == "policy_change")
    pv_at = lambda t: 1 + sum(1 for tc, _ in pv_changes if tc <= t)
    for r in ev:
        if r["sub"] == "decision" and r.get("d") == "DUAL_APPROVED" and r.get("approver") == r["u"]:
            f["SOD"].append(f"dual approval by the requester {r['u']}")
        if r["sub"] == "decision" and r.get("d") in ("ALLOW", "STEPUP", "DUAL_APPROVED"):
            role = DIRECTORY.get(r["u"])
            if (r["s"], r["o"]) not in ROLE_PERMS.get(role, set()): f["ACC"].append(f"{r['u']} granted {r['o']} on {r['s']}")
            if r["o"] == "approve" and r.get("poster") == r["u"]: f["SOD"].append(f"self-approval by {r['u']}")
        if r["sub"] == "key_issued":
            d = dec.get(r["tok"])
            if d is None: f["MON"].append("key issued without a logged decision"); continue
            if r["rb"] == "RBMED" and d["d"] not in ("STEPUP", "DUAL_APPROVED"): f["MFA"].append("medium-risk key without step-up decision")
            if d["pv"] != pv_at(r["t"]): f["CHG"].append("key issued under superseded policy version")
    for r in led.rows:
        if r.get("type") == "rec" and ("pt" in r or not all(k in r for k in ("ct", "wk", "nonce"))): f["ENC"].append("record not encrypted")
    # MON: decision-to-proof chain for every granted posting (decision, key issuance or cached key, write, inclusion)
    writes = {r["tok"]: i for i, r in enumerate(led.rows) if r.get("type") == "ev" and r["sub"] == "write"}
    for i, r in enumerate(led.rows):
        if r.get("type") == "rec" and "pt" not in r:
            ok = r["tok"] in dec and r["tok"] in writes and verify_inclusion(leaf_hash(canon(r)), i, final["size"], led.log.inclusion_proof(i, final["size"]), bytes.fromhex(final["root"]))
            if not ok: f["MON"].append("broken decision-to-proof chain")
    bgs = [r for r in ev if r["sub"] == "breakglass"]
    if any(r.get("review") != "pending" for r in bgs): f["MON"].append("break-glass use not flagged for review")
    evidence_types = {o: sorted({r["sub"] for r in ev if o in r.get("K", [])}) for o in OBJ}
    return {"findings": {o: len(v) for o, v in f.items()}, "examples": {o: v[:2] for o, v in f.items()}, "evidence_types": evidence_types,
            "n_evidence": len(ev), "n_rows": len(led.rows), "n_sth": len(led.sths), "n_anchored": len(anc.heads),
            "n_dual_approved": sum(1 for r in ev if r.get("d") == "DUAL_APPROVED"), "n_breakglass": len(bgs)}

def main():
    t0 = time.time(); out = {"seed": SEED, "requests_per_run": N_REQ, "runs_per_condition": RUNS, "deficiencies": DEFICIENCIES}
    clean = [run(SEED + i) for i in range(RUNS)]
    out["clean"] = {"runs": RUNS, "runs_with_any_finding": sum(any(c["findings"].values()) for c in clean),
                    "findings_by_objective": {o: sum(c["findings"][o] for c in clean) for o in OBJ},
                    "evidence_types_per_objective": clean[0]["evidence_types"],
                    "mean_evidence_records": sum(c["n_evidence"] for c in clean) / RUNS,
                    "dual_approvals": sum(c["n_dual_approved"] for c in clean), "breakglass_uses": sum(c["n_breakglass"] for c in clean),
                    "anchored_equals_sth": all(c["n_anchored"] == c["n_sth"] for c in clean)}
    out["coverage"] = {o: len(clean[0]["evidence_types"][o]) > 0 for o in OBJ}
    out["seeded"] = {}
    for k, d in enumerate(DEFICIENCIES):
        rs = [run(SEED + 1000 * (k + 1) + i, d) for i in range(RUNS)]
        tgt = d.split("_")[0]
        out["seeded"][d] = {"runs": RUNS, "detected_by_target_procedure": sum(r["findings"][tgt] > 0 for r in rs),
                            "other_procedures_flagging": {o: sum(r["findings"][o] > 0 for r in rs) for o in OBJ if o != tgt},
                            "example": next((r["examples"][tgt][0] for r in rs if r["examples"][tgt]), None)}
        print(d, out["seeded"][d]["detected_by_target_procedure"], flush=True)
    # limitation test: a control failure that the evidence cannot reveal
    rs = [run(SEED + 9000 + i, "MFA_FORGED") for i in range(RUNS)]
    out["undetectable"] = {"MFA_FORGED": {"description": "PDP records a step-up that never took place",
                                          "runs": RUNS, "flagged_by_any_procedure": sum(any(r["findings"].values()) for r in rs)}}
    print("MFA_FORGED flagged", out["undetectable"]["MFA_FORGED"]["flagged_by_any_procedure"], flush=True)
    out["runtime_s"] = round(time.time() - t0, 1)
    json.dump(out, open(os.path.join(OUT, "compliance_revised_architecture.json"), "w"), indent=1)
    print(json.dumps({k: out[k] for k in ("clean", "coverage")}, indent=1)); print("runtime", out["runtime_s"])

if __name__ == "__main__":
    main()
