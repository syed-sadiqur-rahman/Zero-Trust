# SUPERSEDED: the revised risk model is now part of entities.ATRE (Params.revised()). Kept because the first
# v2 ablation run used it; exp_ablation_v2.py reproduces that run with the core implementation (identical outcomes).
"""Risk model v2 (R2-C8) as a drop-in ATRE for the testbed experiments.
Suspicion R2 = w . (r_b, r_d, max(g(c), h(o)), r_th)  (value no longer in the score).
R2 > tau_h -> DENY; R2 > tau_m(class) -> STEP-UP (reads and writes);
writes: F_s(v) >= 0.80 -> step-up required; F_s(v) >= 0.95 -> HOLD_DUAL (entry held until an independent second
principal approves; no token is issued to the requester alone).
tau_m per class from the independent calibration in results/R2C8/risk_v2.json (rounded as in exp_risk_v2.py)."""
import json, os, math
from entities import ATRE, ROLE_PERMS, canon
from ztcrypto import Signer
from entities import sha256
_cal = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R2C8", "risk_v2.json")))["calibration"]
TAU_M_READ, TAU_M_WRITE = round(_cal["tau_m_reads"], 3), round(_cal["tau_m_writes"], 3)
H_OP = {"read": .1, "report": .3, "post": .6, "approve": .7}
V1, V2 = 0.80, 0.95

class ATREv2(ATRE):
    def decide(self, req, ctx, epoch, now, stepup_ok=True):
        rb_, rd_, _, rth_ = self.components(ctx)
        r = (rb_, rd_, max(ctx["class_score"], H_OP[ctx["op"]]), rth_)
        R = sum(a * b for a, b in zip(self.weights(req["op"]), r))
        isw = req["op"] in ("post", "approve"); val = ctx["value_pct"]
        base = {"req": req["id"], "u": req["u"], "s": req["seg"], "o": req["op"], "poster": req.get("poster"), "R": round(R, 4),
                "ctx": sha256(canon(ctx)).hex()[:32], "pv": self.pv, "e": epoch, "t": now, "model": "v2"}
        if (req["seg"], req["op"]) not in ROLE_PERMS[req["role"]]: return self._deny(base, "DENY_ROLE")
        if req["op"] == "approve" and req.get("poster") == req["u"]: return self._deny(base, "DENY_SOD")
        if R > self.P.tau_h: return self._deny(base, "DENY")
        if isw and val >= V2:
            self.ev({**base, "type": "decision", "d": "HOLD_DUAL", "tok": None, "K": ["ACC", "MON", "SOD"]})
            return "HOLD_DUAL", None, R
        need_step = R > (TAU_M_WRITE if isw else TAU_M_READ) or (isw and val >= V1)
        if need_step and not stepup_ok: return self._deny(base, "DENY_STEPUP")
        rb, d = ("RBMED", "STEPUP") if need_step else ("RBLOW", "ALLOW")
        import os as _o
        tok = {"id": _o.urandom(8).hex(), "u": req["u"], "role": req["role"], "s": req["seg"], "o": req["op"],
               "rb": rb, "pv": self.pv, "e": epoch, "n": _o.urandom(12).hex(), "exp": now + self.P.tok_ttl}
        token = {"body": tok, "sig": self.signer.sign(canon(tok))}
        self.ev({**base, "type": "decision", "d": d, "tok": tok["id"], "K": ["ACC", "MON"] + (["MFA"] if d == "STEPUP" else [])})
        return d, token, R
