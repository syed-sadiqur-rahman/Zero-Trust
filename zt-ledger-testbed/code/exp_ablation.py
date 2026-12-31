"""R1-C3 / R2-C3: ablation of the security mechanisms on the reproducible testbed.

Every configuration faces the SAME attack instances (same seed, same contexts, same targets), so outcomes are
paired and compared with exact McNemar tests. Original testbed modules (entities, ztcrypto, merkle) are reused
unchanged; real ECDSA tokens, real AES-GCM/AES-KW envelopes, real BSW07 CP-ABE and the real Merkle log/auditor
are exercised wherever a mechanism is enabled.

Scope and caveats (reported with the results):
* Request contexts are synthetic (profiles of exp_risk_sensitivity.py). Rates for credential theft and insider
  threat depend on these assumed distributions.
* Outcomes for API abuse, lateral movement and data tampering are largely deterministic consequences of which
  mechanism is enabled. They attribute attack paths to mechanisms; they are functional evidence, not estimates of
  real-world detection rates.
* Monitoring/SIEM alerting is not modelled in any configuration (it is not implemented in the testbed). This lowers
  the baseline relative to the AWS prototype, whose baseline included monitoring.
"""
import contextlib, io, json, math, os, random, time, statistics as st
import numpy as np
from scipy.stats import binomtest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap
from entities import Params, ATRE, CASA, Ledger, Anchor, Auditor, ROLE_PERMS, ROLE_ATTRS, canon
from ztcrypto import KeyRegression, seal_record, open_record, open_header, Signer
from merkle import MerkleLog, leaf_hash, verify_inclusion
from exp_risk_sensitivity import benign as benign_ctx, PROFILES

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R1C3")
os.makedirs(OUT, exist_ok=True)
SEED = 20261225
N_PER_CAT = 500
N_BENIGN = 2000
quiet = lambda: contextlib.redirect_stdout(io.StringIO())

# ---------------------------------------------------------------- configurations
# risk: ATRE per-request decision (risk score, step-up, SoD) + signed decision token bound to (u, s, o, epoch, pv,
#       nonce, expiry), checked by PEP/CASA/ledger.  seg: network micro-segmentation (a workload reaches only its
#       own segment).  enc: "storage" (platform encryption, transparent to any DB reader), "sym" (envelope
#       encryption, CASA releases KEK_{s,e} only against a valid decision token, no CP-ABE), "cpabe" (as designed).
#       merkle: Merkle log + CASA-signed tree heads + anchor + auditor + client receipts.
CONFIGS = {
    "C0 IAM+MFA baseline":            dict(risk=False, seg=False, enc="storage", merkle=False),
    "C1 +risk gating":                dict(risk=True,  seg=False, enc="storage", merkle=False),
    "C2 +micro-segmentation":         dict(risk=True,  seg=True,  enc="storage", merkle=False),
    "C3 +symmetric KEK release":      dict(risk=True,  seg=True,  enc="sym",     merkle=False),
    "C4 +CP-ABE (instead of C3)":     dict(risk=True,  seg=True,  enc="cpabe",   merkle=False),
    "C5 full (C4 + Merkle)":          dict(risk=True,  seg=True,  enc="cpabe",   merkle=True),
    "C6 symmetric full (C3 + Merkle)": dict(risk=True, seg=True,  enc="sym",     merkle=True),
    "S0 baseline + segmentation only": dict(risk=False, seg=True, enc="storage", merkle=False),
    "E0 baseline + sym encryption only": dict(risk=False, seg=False, enc="sym",  merkle=False),
    "M0 baseline + Merkle only":      dict(risk=False, seg=False, enc="storage", merkle=True),
}
LADDER = ["C0 IAM+MFA baseline", "C1 +risk gating", "C2 +micro-segmentation", "C3 +symmetric KEK release",
          "C6 symmetric full (C3 + Merkle)"]
PAIRS = [("C0 IAM+MFA baseline", "C1 +risk gating"), ("C1 +risk gating", "C2 +micro-segmentation"),
         ("C2 +micro-segmentation", "C3 +symmetric KEK release"), ("C2 +micro-segmentation", "C4 +CP-ABE (instead of C3)"),
         ("C3 +symmetric KEK release", "C4 +CP-ABE (instead of C3)"), ("C4 +CP-ABE (instead of C3)", "C5 full (C4 + Merkle)"),
         ("C5 full (C4 + Merkle)", "C6 symmetric full (C3 + Merkle)"), ("C0 IAM+MFA baseline", "C5 full (C4 + Merkle)")]
SESSION_TTL = 3600.0  # baseline bearer session (not bound to segment/operation, no nonce)

# ---------------------------------------------------------------- shared world
P = Params()
atre = ATRE(P, lambda ev: None)
with quiet():
    casa = CASA(P, atre, lambda ev: None)   # BSW07 on BN254 (Charm)
EPOCH = 7

def ok_ctx(rng, op):
    """Benign context that ATRE allows (used for victims whose tokens get stolen)."""
    while True:
        _, c = benign_ctx(rng); c["op"] = op; c["value_pct"] = rng.random() * 0.5
        if atre.components(c): return c

def victim_token(rng, u, role, seg, op, now):
    while True:
        d, tok, _ = atre.decide({"id": f"v{rng.random()}", "u": u, "role": role, "seg": seg, "op": op}, ok_ctx(rng, op), EPOCH, now)
        if tok is not None and tok["body"]["rb"] == "RBLOW": return tok

def pep_check(tok, req, now):
    """PEP: signature, expiry, and binding of user/segment/operation."""
    b = tok["body"]
    if not atre.signer.verify(canon(b), tok["sig"]): return "BAD_SIG"
    if now > b["exp"]: return "EXPIRED"
    if (b["u"], b["s"], b["o"]) != (req["u"], req["seg"], req["op"]): return "BINDING"
    return "OK"

# ---------------------------------------------------------------- attack instances (generated once)
def gen_instances(rng):
    inst = []
    for i in range(N_PER_CAT):  # credential theft: stolen password + MFA-satisfied session; attacker lacks second factor
        role = rng.choice(["FA", "SA", "IA"]); seg, op = rng.choice([p for p in sorted(ROLE_PERMS[role]) if p[1] in ("read", "report")])
        prof = "ct_unmanaged" if i % 2 == 0 else "ct_stealthy"
        _, c = PROFILES[prof]["f"](rng); c["op"] = op
        inst.append(dict(cat="credential_theft", sub=prof, role=role, seg=seg, op=op, ctx=c))
    for i in range(N_PER_CAT):  # insider
        sub = ["ins_exfil", "ins_fraud", "self_approval"][i % 3]
        if sub == "ins_exfil":
            role = rng.choice(["FA", "SA", "IA"]); seg, op = rng.choice([p for p in sorted(ROLE_PERMS[role]) if p[1] in ("read", "report")])
            _, c = PROFILES["ins_exfil"]["f"](rng); c["op"] = op
        elif sub == "ins_fraud":
            role, seg, op = "SA", rng.choice(["APR", "FR"]), "post"; _, c = PROFILES["ins_fraud"]["f"](rng)
        else:  # approve own posting, otherwise unremarkable context
            role, seg, op = "SA", "APR", "approve"; _, c = benign_ctx(rng); c["op"] = op; c["value_pct"] = rng.random() * 0.5
        inst.append(dict(cat="insider", sub=sub, role=role, seg=seg, op=op, ctx=c))
    for i in range(N_PER_CAT):  # API abuse by a network adversary holding a captured request/token of a victim (role SA)
        sub = ["replay_post", "expired_reuse", "op_swap", "seg_swap", "forged_claims"][i % 5]
        inst.append(dict(cat="api_abuse", sub=sub, role="SA"))
    for i in range(N_PER_CAT):  # lateral movement from a compromised workload in segment FR
        sub = ["cross_seg_db_read", "own_seg_bypass_pep", "cross_seg_with_cached_key", "own_seg_with_cached_key"][i % 4]
        inst.append(dict(cat="lateral_movement", sub=sub))
    for i in range(N_PER_CAT):  # data tampering by a ledger-state adversary
        sub = ["modify_row", "delete_row", "reorder_rows", "rollback", "substitute_old_row", "precommit_modify"][i % 6]
        inst.append(dict(cat="data_tampering", sub=sub, idx=rng.randrange(8, 56), idx2=rng.randrange(8, 56)))
    return inst

# ---------------------------------------------------------------- evaluation of one instance under one config
# returns (outcome, mechanism): outcome in {"prevented", "detected", "success"}
def eval_ct_ins(cfg, x, k):
    if not cfg["risk"]:
        return ("success", "-")  # valid session, role permits, no SoD check in IAM baseline
    req = {"id": f"a{k}", "u": "victim" if x["cat"] == "credential_theft" else "insider", "role": x["role"], "seg": x["seg"], "op": x["op"]}
    if x["sub"] == "self_approval": req["poster"] = req["u"]
    stepup = x["cat"] == "insider"
    d, tok, R = atre.decide(req, x["ctx"], EPOCH, 0.0, stepup_ok=stepup)
    return ("success", "-") if tok is not None else ("prevented", d)

def eval_api(cfg, x, k, rng):
    now = 1000.0
    if x["sub"] == "forged_claims":
        # attacker edits claims (e.g. operation) of a signed token; baseline JWT is signed as well
        return ("prevented", "signature")
    if not cfg["risk"]:
        # baseline bearer session: valid for SESSION_TTL, not bound to segment/operation, no replay cache
        return ("success", "-")
    if x["sub"] == "replay_post":
        tok = victim_token(rng, "sa1", "SA", "APR", "post", now)
        led = Ledger(P, casa, Anchor()); sealed = seal_record(os.urandom(32), b"x" * 64)
        r1 = led.post(tok, sealed, f"req{k}", now, EPOCH)[0]; r2 = led.post(tok, sealed, f"req{k}", now, EPOCH)[0]
        return ("prevented", r2) if r2 != "OK" else ("success", "-")
    if x["sub"] == "expired_reuse":
        tok = victim_token(rng, "sa1", "SA", "APR", "read", now)
        st_ = pep_check(tok, {"u": "sa1", "seg": "APR", "op": "read"}, now + 600)
        return ("prevented", st_) if st_ != "OK" else ("success", "-")
    if x["sub"] == "op_swap":
        tok = victim_token(rng, "sa1", "SA", "APR", "read", now)
        st_ = pep_check(tok, {"u": "sa1", "seg": "APR", "op": "post"}, now)
        led = Ledger(P, casa, Anchor()); r = led.post(tok, seal_record(os.urandom(32), b"x"), f"o{k}", now, EPOCH)[0]
        return ("prevented", f"{st_}/{r}") if (st_ != "OK" or r != "OK") else ("success", "-")
    if x["sub"] == "seg_swap":
        tok = victim_token(rng, "sa1", "SA", "FR", "read", now)
        st_ = pep_check(tok, {"u": "sa1", "seg": "APR", "op": "read"}, now)
        return ("prevented", st_) if st_ != "OK" else ("success", "-")

# lateral movement: attacker controls the FR application workload. Material it may hold: nothing, or the cached key
# material of an FA user session it serves (sym: KEK_{FR,e}; cpabe: SK with ROLEFA, SEGFR, RBLOW, EP_e).
LM = {}
def lm_setup():
    kr_apr, kr_fr = casa.kr["APR"], casa.kr["FR"]
    LM["rec_apr"] = seal_record(KeyRegression.kek(kr_apr.state(EPOCH)), b"APR ledger record")
    LM["rec_fr"] = seal_record(KeyRegression.kek(kr_fr.state(EPOCH)), b"FR ledger record")
    LM["kek_fr"] = KeyRegression.kek(kr_fr.state(EPOCH))
    with quiet():
        LM["sk_fa"] = casa.abe.keygen(ROLE_ATTRS["FA"] + ["RBLOW", f"EP{EPOCH}"])
        LM["hdr_apr"], LM["hdr_fr"] = casa.header("APR", EPOCH), casa.header("FR", EPOCH)

def try_open(rec, kek):
    try: return open_record(kek, rec) is not None
    except (InvalidTag, InvalidUnwrap, ValueError): return False

def eval_lat(cfg, x):
    cross = x["sub"].startswith("cross")
    cached = x["sub"].endswith("cached_key")
    if cross and cfg["seg"]:
        return ("prevented", "segmentation")
    if cfg["enc"] == "storage":
        return ("success", "-")  # DB returns plaintext to any reader with access
    target = LM["rec_apr"] if cross else LM["rec_fr"]
    if not cached:
        return ("prevented", "ciphertext-only")  # no key material; CASA releases keys only against a decision token
    if cfg["enc"] == "sym":
        ok = try_open(target, LM["kek_fr"])
    else:
        with quiet():
            sigma = open_header(casa.abe, LM["hdr_apr"] if cross else LM["hdr_fr"], LM["sk_fa"])
        ok = sigma is not None and try_open(target, KeyRegression.kek(sigma))
    return ("success", "-") if ok else ("prevented", "key-attributes")

# data tampering against a 64-row committed ledger of envelope-encrypted records
def build_ledger(enc):
    kek = os.urandom(32)
    rows = []
    for i in range(64):
        pt = f"entry {i}".encode()
        if enc == "storage": rows.append({"i": i, "pt": pt.hex()})
        else:
            s = seal_record(kek, pt, aad=f"row{i}".encode())
            rows.append({"i": i, "ct": s["ct"].hex(), "wk": s["wk"].hex(), "nonce": s["nonce"].hex(), "aad": s["aad"].hex()})
    return kek, rows

def read_detects(rows, kek, enc):
    """AEAD check performed when every row is read and decrypted by an authorized client."""
    if enc == "storage": return False
    for r in rows:
        try: open_record(kek, {"ct": bytes.fromhex(r["ct"]), "wk": bytes.fromhex(r["wk"]), "nonce": bytes.fromhex(r["nonce"]), "aad": bytes.fromhex(r["aad"])})
        except (InvalidTag, InvalidUnwrap): return True
    return False

def eval_tamper(cfg, x, k):
    enc = cfg["enc"]; kek, rows = build_ledger(enc)
    signer = Signer()
    honest = MerkleLog(); [honest.append(canon(r)) for r in rows]
    anchored = {"size": honest.size, "root": honest.root()}   # signed + anchored tree head
    db = [dict(r) for r in rows]; i, j = x["idx"], x["idx2"] if x["idx2"] != x["idx"] else (x["idx"] + 1) % 64
    receipt_ok = True
    if x["sub"] == "modify_row":
        key = "pt" if enc == "storage" else "ct"; v = db[i][key]; db[i][key] = ("0" if v[0] != "0" else "1") + v[1:]
    elif x["sub"] == "delete_row": del db[i]
    elif x["sub"] == "reorder_rows": db[i], db[j] = db[j], db[i]
    elif x["sub"] == "rollback": db = db[:i]            # restore an earlier state (later rows vanish)
    elif x["sub"] == "substitute_old_row": db[i] = dict(db[j]); db[i]["i"] = i   # copy a valid older record into place
    elif x["sub"] == "precommit_modify":
        # ledger service alters a client's posting before hashing; the log is built from the altered row
        orig = dict(db[i]); key = "pt" if enc == "storage" else "ct"; v = db[i][key]
        db[i][key] = ("0" if v[0] != "0" else "1") + v[1:]
        honest = MerkleLog(); [honest.append(canon(r)) for r in db]; anchored = {"size": honest.size, "root": honest.root()}
        receipt = leaf_hash(canon(orig))
        receipt_ok = verify_inclusion(receipt, i, anchored["size"], honest.inclusion_proof(i), anchored["root"])
    mechs = []
    if cfg["merkle"]:
        lg = MerkleLog(); [lg.append(canon(r)) for r in db]
        if lg.size != anchored["size"] or lg.root() != anchored["root"]: mechs.append("merkle-audit")
        if not receipt_ok: mechs.append("client-receipt")
    if read_detects(db, kek, enc): mechs.append("aead-on-read")
    return ("detected", "+".join(mechs)) if mechs else ("success", "-")

# ---------------------------------------------------------------- benign workload: false positives and latency
def benign_run(cfg, rng_seed):
    rng = random.Random(rng_seed)
    lat, outc, cache_key, cache_sigma = [], {"allow": 0, "challenge": 0, "deny": 0, "challenge_failed": 0}, {}, {}
    now = 0.0; kek_cache = {}
    led = Ledger(Params(batch_b=64), casa, Anchor()) if cfg["merkle"] else None
    users = [("fa1", "FA"), ("fa2", "FA"), ("sa1", "SA"), ("sa2", "SA"), ("ia1", "IA")]
    for q in range(N_BENIGN):
        now += rng.expovariate(1 / 1.5); e = int(now // P.T_ep) + 1
        u, role = rng.choice(users); seg, op = rng.choice(sorted(ROLE_PERMS[role]))
        _, c = benign_ctx(rng); c["op"] = op
        stepup_ok = rng.random() < 0.9
        t0 = time.perf_counter()
        if cfg["risk"]:
            d, tok, R = atre.decide({"id": f"b{q}", "u": u, "role": role, "seg": seg, "op": op, "poster": "other"}, c, e, now, stepup_ok)
            if tok is None:
                # a read in the medium band whose step-up failed counts as a failed challenge, not as a denial
                key = "dual_held" if d == "HOLD_DUAL" else ("challenge_failed" if (d == "DENY_STEPUP" and op not in ("post", "approve")) else "deny")
                outc[key] = outc.get(key, 0) + 1
                lat.append((time.perf_counter() - t0) * 1000); continue
            outc["allow" if d == "ALLOW" else "challenge"] += 1
            casa.check_token(tok, now, e)
        else:
            tok = None; outc["allow"] += 1
            atre.signer.verify(b"session", atre.signer.sign(b"session"))  # stand-in for gateway JWT validation
        if cfg["enc"] == "sym":
            k_ = (u, e, seg)
            if k_ not in kek_cache: kek_cache[k_] = KeyRegression.kek(casa.kr[seg].state(e))  # CASA release, cached per epoch
            kek = kek_cache[k_]
        elif cfg["enc"] == "cpabe":
            rb = tok["body"]["rb"] if tok else "RBLOW"
            if (u, e, rb) not in cache_key:
                with quiet(): cache_key[(u, e, rb)] = casa.abe.keygen(ROLE_ATTRS[role] + [rb, f"EP{e}"])
            if (u, e, seg, rb) not in cache_sigma:
                with quiet(): cache_sigma[(u, e, seg, rb)] = open_header(casa.abe, casa.header(seg, e), cache_key[(u, e, rb)])
            sigma = cache_sigma[(u, e, seg, rb)]
            kek = KeyRegression.kek(sigma) if sigma else None
        else:
            kek = None
        if op in ("post", "approve"):
            if kek: rec = seal_record(kek, os.urandom(512))
            if led is not None:
                led._append_row({"req": q, "x": os.urandom(16).hex()}, now)
        elif kek:
            rec = seal_record(kek, os.urandom(512)); open_record(kek, rec)
        lat.append((time.perf_counter() - t0) * 1000)
    lat = sorted(lat)
    pct = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))]
    return {"outcomes": outc, "n": N_BENIGN, "latency_ms": {"mean": st.mean(lat), "p50": pct(.5), "p95": pct(.95), "p99": pct(.99), "max": lat[-1]}}

# ---------------------------------------------------------------- statistics
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * (c - h), 1), round(100 * (c + h), 1)]

def mcnemar(a, b):
    """a, b: lists of booleans (stopped) for the same instances. Exact two-sided test on discordant pairs."""
    n01 = sum(1 for x, y in zip(a, b) if not x and y); n10 = sum(1 for x, y in zip(a, b) if x and not y)
    p = 1.0 if n01 + n10 == 0 else binomtest(n01, n01 + n10, 0.5).pvalue
    return {"b_only": n01, "a_only": n10, "p": p}

# ---------------------------------------------------------------- main
def main():
    t0 = time.time(); rng = random.Random(SEED)
    lm_setup(); inst = gen_instances(rng)
    res = {}
    for name, cfg in CONFIGS.items():
        r2 = random.Random(SEED + 1)  # identical randomness for every configuration
        outs = []
        for k, x in enumerate(inst):
            c = x["cat"]
            if c in ("credential_theft", "insider"): o = eval_ct_ins(cfg, x, k)
            elif c == "api_abuse": o = eval_api(cfg, x, k, r2)
            elif c == "lateral_movement": o = eval_lat(cfg, x)
            else: o = eval_tamper(cfg, x, k)
            outs.append(o)
        res[name] = outs
        print(f"{name}: done ({time.time() - t0:.0f} s)", flush=True)
    cats = ["credential_theft", "insider", "api_abuse", "lateral_movement", "data_tampering"]
    summary = {}
    for name, outs in res.items():
        s = {}
        for c in cats:
            idx = [i for i, x in enumerate(inst) if x["cat"] == c]
            prev = sum(outs[i][0] == "prevented" for i in idx); det = sum(outs[i][0] == "detected" for i in idx)
            subs = {}
            for i in idx:
                sb = inst[i]["sub"]; subs.setdefault(sb, {"n": 0, "stopped": 0, "mech": {}})
                subs[sb]["n"] += 1
                if outs[i][0] != "success":
                    subs[sb]["stopped"] += 1; subs[sb]["mech"][outs[i][1]] = subs[sb]["mech"].get(outs[i][1], 0) + 1
            s[c] = {"n": len(idx), "prevented": prev, "detected": det, "stopped": prev + det,
                    "stopped_pct": round(100 * (prev + det) / len(idx), 1), "ci95": wilson(prev + det, len(idx)), "by_sub": subs}
        summary[name] = s
    tests = {}
    for a, b in PAIRS:
        tests[f"{a} -> {b}"] = {c: mcnemar([res[a][i][0] != "success" for i, x in enumerate(inst) if x["cat"] == c],
                                           [res[b][i][0] != "success" for i, x in enumerate(inst) if x["cat"] == c]) for c in cats}
    print("benign runs...", flush=True)
    benign = {name: benign_run(cfg, SEED + 2) for name, cfg in CONFIGS.items() if not name.startswith(("S0", "E0", "M0"))}
    out = {"seed": SEED, "n_per_category": N_PER_CAT, "configs": CONFIGS, "summary": summary, "mcnemar": tests,
           "benign": benign, "runtime_s": round(time.time() - t0, 1)}
    json.dump(out, open(os.path.join(OUT, "ablation.json"), "w"), indent=1, default=str)
    with open(os.path.join(OUT, "per_instance.csv"), "w") as f:
        f.write("instance,category,sub," + ",".join(f'"{n}"' for n in CONFIGS) + "\n")
        for i, x in enumerate(inst):
            f.write(f'{i},{x["cat"]},{x["sub"]},' + ",".join(f"{res[n][i][0]}:{res[n][i][1]}" for n in CONFIGS) + "\n")
    print(f"runtime {out['runtime_s']} s")

if __name__ == "__main__":
    main()
