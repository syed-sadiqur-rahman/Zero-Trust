"""Protocol entities of the testbed: ATRE (PDP), CASA, Ledger, Anchor, Auditor, Client."""
import json, math, os, hashlib
from dataclasses import dataclass, field
from ztcrypto import ABE, KeyRegression, PeriodKeyRegression, Signer, seal_record, open_record, seal_header, open_header, sha256, aes_key_wrap, aes_key_unwrap
from merkle import MerkleLog, leaf_hash, verify_inclusion, verify_consistency

ROLE_ATTRS = {
    "FA": ["ROLEFA", "SEGFR"],
    "SA": ["ROLESA", "SEGAPR", "SEGFR"],
    "IA": ["ROLEIA", "SEGALL"],
    "SYS": ["ROLESYS"],
}
ROLE_PERMS = {  # (segment, operation) pairs permitted by role policy pv
    "FA": {("FR", "read"), ("FR", "report")},
    "SA": {("APR", "read"), ("APR", "post"), ("APR", "approve"), ("FR", "read"), ("FR", "report"), ("FR", "post")},
    "IA": {(s, o) for s in ("APR", "FR", "AUD") for o in ("read", "report")},
    "SYS": set(),
}
RB_ANY = "(RBLOW or RBMED)"


def policy(seg, e):
    ep = f"EP{e}"
    if seg == "FR":
        return f"((SEGFR and (ROLEFA or ROLESA) and {RB_ANY} and {ep}) or (ROLEIA and {RB_ANY} and {ep}))"
    if seg == "APR":
        return f"((SEGAPR and ROLESA and {RB_ANY} and {ep}) or (ROLEIA and {RB_ANY} and {ep}))"
    return f"(ROLEIA and RBLOW and {ep})"


def canon(d) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class Params:
    w0: tuple = (0.30, 0.20, 0.30, 0.20)  # (w_b, w_d, w_t, w_th)
    eta: float = 0.10
    tau_m: float = 0.33
    tau_h: float = 0.66
    lam: float = 2.0      # slope of behavioural logistic
    z0: float = 2.0       # midpoint of behavioural logistic
    rho_miss: float = 0.5
    tok_ttl: float = 300.0     # seconds
    T_ep: float = 900.0        # seconds (15 min)
    batch_b: int = 256
    batch_dt: float = 1.0      # seconds
    anchor_dt: float = 60.0    # seconds
    # ---- REVISION: configuration of the revised architecture (defaults reproduce the ORIGINAL testbed) ----
    risk_model: str = "v1"          # "v1": Eq. (4)/Alg. 1 as submitted; "v2": suspicion score + value tiers (R2-C8)
    tau_m_read: float = 0.175       # v2 step-up threshold, reads/reports (calibrated, results/R2C8)
    tau_m_write: float = 0.321      # v2 step-up threshold, postings/approvals
    v_stepup: float = 0.80          # v2: write value percentile from which step-up is required
    v_dual: float = 0.95            # v2: write value percentile from which dual control is required
    key_release: str = "cpabe"      # "cpabe" (BSW07) or "sym" (risk-gated symmetric release, R2-C4 default)
    period_L: int = 0               # >0: period-bounded key regression with L epochs per period (R1-C7)
    anchor_every_sth: bool = False  # True: every signed tree head is anchored (R2-C11)
    bg_ttl: float = 900.0           # break-glass token lifetime (R2-C13)

    @classmethod
    def revised(cls, **kw):
        """Parameters of the revised architecture."""
        base = dict(risk_model="v2", key_release="sym", period_L=96, anchor_every_sth=True)
        base.update(kw)
        return cls(**base)


class ATRE:
    def __init__(self, P: Params, evidence_sink):
        self.P, self.signer, self.ev = P, Signer(), evidence_sink
        self.threat_level = 0
        self.pv = 1
        self.holds = {}  # REVISION: writes held for dual control

    def components(self, ctx):
        P = self.P
        z = ctx.get("z")
        rb = P.rho_miss if z is None else 1 / (1 + math.exp(-P.lam * (sum(z) / len(z) - P.z0)))
        chk = ctx.get("posture")  # list of (weight, ok)
        rd = P.rho_miss if chk is None else sum(w * (1 - ok) for w, ok in chk)
        rt = max(ctx["value_pct"], ctx["class_score"], {"read": .1, "report": .3, "post": .6, "approve": .7}[ctx["op"]])
        ind = ctx.get("ti")
        rth = P.rho_miss if ind is None else 1 - math.prod(1 - p for p in ind)
        return (rb, rd, rt, rth)

    def weights(self, op):
        w = list(self.P.w0)
        add_t = 1 if op in ("post", "approve") else 0
        w[3] += self.P.eta * self.threat_level
        w[2] += self.P.eta * add_t
        s = 1 + self.P.eta * self.threat_level + self.P.eta * add_t
        return [x / s for x in w]

    H_OP = {"read": .1, "report": .3, "post": .6, "approve": .7}

    def decide(self, req, ctx, epoch, now, stepup_ok=True):
        if self.P.risk_model == "v2":
            return self._decide_v2(req, ctx, epoch, now, stepup_ok)
        r = self.components(ctx)
        R = sum(a * b for a, b in zip(self.weights(req["op"]), r))
        # REVISION (R1-C6): record the poster of an approved entry so that segregation of duties can be audited
        base = {"req": req["id"], "u": req["u"], "s": req["seg"], "o": req["op"], "poster": req.get("poster"), "R": round(R, 4),
                "ctx": sha256(canon(ctx)).hex()[:32], "pv": self.pv, "e": epoch, "t": now}
        if (req["seg"], req["op"]) not in ROLE_PERMS[req["role"]]:
            return self._deny(base, "DENY_ROLE")
        if req["op"] == "approve" and req.get("poster") == req["u"]:
            return self._deny(base, "DENY_SOD")
        if R > self.P.tau_h:
            return self._deny(base, "DENY")
        if R > self.P.tau_m:
            if req["op"] in ("post", "approve") or not stepup_ok:
                return self._deny(base, "DENY_STEPUP")
            rb, d = "RBMED", "STEPUP"
        else:
            rb, d = "RBLOW", "ALLOW"
        tok = {"id": os.urandom(8).hex(), "u": req["u"], "role": req["role"], "s": req["seg"], "o": req["op"],
               "rb": rb, "pv": self.pv, "e": epoch, "n": os.urandom(12).hex(), "exp": now + self.P.tok_ttl}
        tok_b = canon(tok)
        token = {"body": tok, "sig": self.signer.sign(tok_b)}
        self.ev({**base, "type": "decision", "d": d, "tok": tok["id"], "K": ["ACC", "MON"] + (["MFA"] if d == "STEPUP" else [])})
        return d, token, R

    def _token(self, req, rb, epoch, now):
        tok = {"id": os.urandom(8).hex(), "u": req["u"], "role": req["role"], "s": req["seg"], "o": req["op"],
               "rb": rb, "pv": self.pv, "e": epoch, "n": os.urandom(12).hex(), "exp": now + self.P.tok_ttl}
        return {"body": tok, "sig": self.signer.sign(canon(tok))}

    def _decide_v2(self, req, ctx, epoch, now, stepup_ok):
        """REVISION (R2-C8): suspicion score without the value percentile; step-up for medium suspicion (reads and
        writes); value escalates assurance: step-up from v_stepup, dual control (HOLD_DUAL) from v_dual."""
        rb_, rd_, _, rth_ = self.components(ctx)
        r = (rb_, rd_, max(ctx["class_score"], self.H_OP[ctx["op"]]), rth_)
        R = sum(a * b for a, b in zip(self.weights(req["op"]), r))
        isw = req["op"] in ("post", "approve"); val = ctx["value_pct"]
        base = {"req": req["id"], "u": req["u"], "s": req["seg"], "o": req["op"], "poster": req.get("poster"), "R": round(R, 4),
                "ctx": sha256(canon(ctx)).hex()[:32], "pv": self.pv, "e": epoch, "t": now, "model": "v2"}
        if (req["seg"], req["op"]) not in ROLE_PERMS[req["role"]]:
            return self._deny(base, "DENY_ROLE")
        if req["op"] == "approve" and req.get("poster") == req["u"]:
            return self._deny(base, "DENY_SOD")
        if R > self.P.tau_h:
            return self._deny(base, "DENY")
        if isw and val >= self.P.v_dual:
            hid = os.urandom(8).hex()
            self.holds[hid] = {"req": dict(req), "e": epoch, "t": now, "need_stepup": True}
            self.ev({**base, "type": "decision", "d": "HOLD_DUAL", "tok": None, "hold": hid, "K": ["ACC", "MON", "SOD"]})
            return "HOLD_DUAL", None, R
        need = R > (self.P.tau_m_write if isw else self.P.tau_m_read) or (isw and val >= self.P.v_stepup)
        if need and not stepup_ok:
            return self._deny(base, "DENY_STEPUP")
        rb, d = ("RBMED", "STEPUP") if need else ("RBLOW", "ALLOW")
        token = self._token(req, rb, epoch, now)
        self.ev({**base, "type": "decision", "d": d, "tok": token["body"]["id"], "K": ["ACC", "MON"] + (["MFA"] if d == "STEPUP" else [])})
        return d, token, R

    def second_approval(self, hold_id, approver_u, approver_role, now, requester_stepup_ok=True):
        """REVISION (R2-C8): dual control. An independent second principal with approval rights on the segment
        releases a held write; the requester must also have completed step-up."""
        h = self.holds.get(hold_id)
        if h is None:
            return "NO_HOLD", None
        req = h["req"]
        base = {"type": "decision", "hold": hold_id, "u": req["u"], "s": req["seg"], "o": req["op"], "approver": approver_u,
                "pv": self.pv, "e": h["e"], "t": now, "model": "v2"}
        if approver_u == req["u"] or (req["seg"], "approve") not in ROLE_PERMS.get(approver_role, set()):
            self.ev({**base, "d": "DUAL_REJECTED", "tok": None, "K": ["ACC", "SOD", "MON"]}); return "DUAL_REJECTED", None
        if not requester_stepup_ok:
            self.ev({**base, "d": "DENY_STEPUP", "tok": None, "K": ["ACC", "MFA", "MON"]}); return "DENY_STEPUP", None
        del self.holds[hold_id]
        token = self._token(req, "RBMED", h["e"], now)
        self.ev({**base, "d": "DUAL_APPROVED", "tok": token["body"]["id"], "K": ["ACC", "SOD", "MFA", "MON"]})
        return "DUAL_APPROVED", token

    def _deny(self, base, d):
        K = ["ACC", "MON"] + (["SOD"] if d == "DENY_SOD" else []) + (["MFA"] if d == "DENY_STEPUP" else [])
        self.ev({**base, "type": "decision", "d": d, "tok": None, "K": K})
        return d, None, base["R"]

    def policy_change(self, now):
        self.pv += 1
        self.ev({"type": "policy_change", "pv": self.pv, "t": now, "K": ["CHG"]})


class CASA:
    def __init__(self, P: Params, atre: ATRE, evidence_sink, scheme="BSW07", n_epochs=4096):
        self.P, self.atre, self.ev = P, atre, evidence_sink
        self.abe = ABE(scheme)
        if P.period_L:  # REVISION (R1-C7): period-bounded key regression
            self.kr = {s: PeriodKeyRegression(P.period_L) for s in ("APR", "FR", "AUD")}
        else:
            self.kr = {s: KeyRegression(n_epochs) for s in ("APR", "FR", "AUD")}
        self.grants = {}  # REVISION (R2-C6): (u, seg) -> set of periods the principal may read
        self.headers = {}
        self.signer = Signer()
        self.nonces = set()
        self.last_sth = None

    def header(self, seg, e):
        if (seg, e) not in self.headers:
            self.headers[(seg, e)] = seal_header(self.abe, self.kr[seg].state(e), policy(seg, e))
        return self.headers[(seg, e)]

    def kek(self, seg, e):  # used by writer path inside CASA-trusted sealing in tests
        return KeyRegression.kek(self.kr[seg].state(e))

    def check_token(self, token, now, epoch):
        b = token["body"]
        if not self.atre.signer.verify(canon(b), token["sig"]):
            return "BAD_SIG"
        if now > b["exp"]:
            return "EXPIRED"
        if b["n"] in self.nonces:
            return "REPLAY"
        if b["pv"] != self.atre.pv:
            return "STALE_PV"
        if b["e"] != epoch:
            return "STALE_EPOCH"
        return "OK"

    def issue_key(self, token, now, epoch):
        st = self.check_token(token, now, epoch)
        b = token["body"]
        if st != "OK":
            self.ev({"type": "key_rejected", "tok": b["id"], "why": st, "t": now, "K": ["ACC", "MON"]})
            return st, None, None
        self.nonces.add(b["n"])
        attrs = ROLE_ATTRS[b["role"]] + [b["rb"], f"EP{epoch}"]
        sk = self.abe.keygen(attrs)
        self.ev({"type": "key_issued", "tok": b["id"], "u": b["u"], "e": epoch, "rb": b["rb"], "t": now, "K": ["ACC", "ENC"]})
        return "OK", sk, self.header(b["s"], epoch)

    # REVISION (R2-C4): access matrix enforced by CASA when releasing keys symmetrically. It reproduces the CP-ABE
    # policies exactly (exp_policy_matrix.py): the risk band matters only for the AUD segment (IA needs RBLOW).
    @staticmethod
    def permitted(role, seg, rb):
        if seg == "FR":
            return role in ("FA", "SA", "IA")
        if seg == "APR":
            return role in ("SA", "IA")
        return role == "IA" and rb == "RBLOW"

    def grant_periods(self, u, seg, periods):
        self.grants[(u, seg)] = set(periods)

    def release(self, token, now, epoch, period=None):
        """REVISION (R2-C4/C6): risk-gated symmetric release of the key-regression state of (segment, epoch), or of
        the last state of an earlier period, if the token is valid, the matrix permits it and, when read windows are
        configured, the period is granted to the principal."""
        st = self.check_token(token, now, epoch)
        b = token["body"]
        if st == "OK" and not self.permitted(b["role"], b["s"], b["rb"]):
            st = "NOT_PERMITTED"
        e_rel = epoch
        if st == "OK" and period is not None:
            if not self.P.period_L or period > epoch // self.P.period_L:
                st = "BAD_PERIOD"
            else:
                g = self.grants.get((b["u"], b["s"]))
                if g is not None and period not in g:
                    st = "OUTSIDE_WINDOW"
                e_rel = min(epoch, (period + 1) * self.P.period_L - 1)
        if st != "OK":
            self.ev({"type": "key_rejected", "tok": b["id"], "why": st, "t": now, "K": ["ACC", "MON"]})
            return st, None
        self.nonces.add(b["n"])
        self.ev({"type": "key_issued", "tok": b["id"], "u": b["u"], "e": epoch, "e_rel": e_rel, "rb": b["rb"], "mode": "sym", "t": now, "K": ["ACC", "ENC"]})
        return "OK", self.kr[b["s"]].state(e_rel)

    def sign_tree_head(self, size, root, proof, now):
        if self.last_sth is not None:
            m, r1 = self.last_sth["size"], bytes.fromhex(self.last_sth["root"])
            if size < m or not verify_consistency(m, size, r1, root, proof):
                return None
        idx = 0 if self.last_sth is None else self.last_sth["k"] + 1
        body = {"k": idx, "size": size, "root": root.hex(), "t": now}
        sth = {**body, "sig": self.signer.sign(canon(body)).hex()}
        self.last_sth = sth
        return sth

    def verify_sth(self, sth):
        body = {k: sth[k] for k in ("k", "size", "root", "t")}
        return self.signer.verify(canon(body), bytes.fromhex(sth["sig"]))


class Anchor:
    def __init__(self):
        self.heads = {}

    def publish(self, sth):
        if sth["k"] in self.heads:  # write-once
            return False
        self.heads[sth["k"]] = dict(sth)
        return True


class Ledger:
    def __init__(self, P: Params, casa: CASA, anchor: Anchor):
        self.P, self.casa, self.anchor = P, casa, anchor
        self.rows = []        # database rows (what an operator could tamper with)
        self.log = MerkleLog()
        self.committed = 0    # size covered by the last STH
        self.batch_start = 0.0
        self.last_anchor = -1e9
        self.req_ids, self.nonces = set(), set()
        self.sths = []

    def _append_row(self, row, now):
        self.rows.append(row)
        self.log.append(canon(row))
        if self.log.size - self.committed >= self.P.batch_b or now - self.batch_start >= self.P.batch_dt:
            self.commit(now)
        return len(self.rows) - 1

    def append_evidence(self, ev, now):
        row = {"type": "ev", "sub": ev["type"], **{k: v for k, v in ev.items() if k != "type"}}
        return self._append_row(row, now)

    def post(self, token, sealed, req_id, now, epoch):
        b = token["body"]
        if not self.casa.atre.signer.verify(canon(b), token["sig"]):
            return "BAD_SIG", None
        allowed_rb = ("RBLOW", "RBMED") if self.casa.atre.P.risk_model == "v2" else ("RBLOW",)  # REVISION (R2-C8)
        if b["o"] != "post" or b["rb"] not in allowed_rb:
            return "NOT_AUTHORIZED", None
        if now > b["exp"] or b["pv"] != self.casa.atre.pv or b["e"] != epoch:
            return "STALE", None
        if req_id in self.req_ids or b["n"] in self.nonces:
            return "REPLAY", None
        self.req_ids.add(req_id); self.nonces.add(b["n"])
        row = {"type": "rec", "s": b["s"], "e": epoch, "tok": b["id"], "req": req_id, "u": b["u"],
               "ct": sealed["ct"].hex(), "wk": sealed["wk"].hex(), "nonce": sealed["nonce"].hex()}
        idx = self._append_row(row, now)
        self.append_evidence({"type": "write", "tok": b["id"], "leaf": idx, "t": now, "K": ["INT", "ENC", "MON"]}, now)
        return "OK", idx

    def commit(self, now):
        n = self.log.size
        if n == self.committed:
            return None
        proof = self.log.consistency_proof(self.committed, n) if self.committed else []
        sth = self.casa.sign_tree_head(n, self.log.root(n), proof, now)
        if sth is None:
            return None
        self.sths.append(sth)
        self.committed = n
        self.batch_start = now
        if self.P.anchor_every_sth or now - self.last_anchor >= self.P.anchor_dt:  # REVISION (R2-C11)
            self.anchor.publish(sth); self.last_anchor = now
        return sth

    def rewrap(self, seg, kek_of_row, new_kek_of_row, now):
        """REVISION (R1-C7): re-wrap the record keys of a segment under new KEKs after a risk or role event."""
        n = 0
        for i, r in enumerate(self.rows):
            if r.get("type") == "rec" and r["s"] == seg:
                dk = aes_key_unwrap(kek_of_row(r), bytes.fromhex(r["wk"]))
                r["wk"] = aes_key_wrap(new_kek_of_row(r), dk).hex(); n += 1
        self.append_evidence({"type": "rewrap", "s": seg, "n": n, "t": now, "K": ["ENC", "CHG"]}, now)
        return n

    def flush(self, now):
        sth = self.commit(now)
        last = self.casa.last_sth
        if last and last["k"] not in self.anchor.heads:
            self.anchor.publish(last)
        return sth


class Auditor:
    def __init__(self, casa: CASA, anchor: Anchor):
        self.casa, self.anchor, self.last = casa, anchor, None

    def check_head(self, sth, proof_from_last):
        if not self.casa.verify_sth(sth):
            return "BAD_SIGNATURE"
        if self.last and sth["size"] < self.last["size"]:
            return "ROLLBACK"
        a = self.anchor.heads.get(sth["k"])
        if a is not None and (a["root"] != sth["root"] or a["size"] != sth["size"]):
            return "EQUIVOCATION"
        if self.last and not verify_consistency(self.last["size"], sth["size"], bytes.fromhex(self.last["root"]),
                                                bytes.fromhex(sth["root"]), proof_from_last):
            return "TAMPERED"
        self.last = sth
        return "OK"

    @staticmethod
    def verify_row(row, idx, sth, proof):
        return verify_inclusion(leaf_hash(canon(row)), idx, sth["size"], proof, bytes.fromhex(sth["root"]))


class Client:
    def __init__(self, u, role):
        self.u, self.role, self.keys = u, role, {}  # (e, rb) -> sk

    def read_record(self, casa_abe, sk, header, row_epoch, cur_epoch, row):
        sigma = open_header(casa_abe, header, sk)
        if sigma is None:
            return None
        sigma_row = KeyRegression.derive_back(sigma, cur_epoch - row_epoch)
        kek = KeyRegression.kek(sigma_row)
        rec = {"ct": bytes.fromhex(row["ct"]), "wk": bytes.fromhex(row["wk"]), "nonce": bytes.fromhex(row["nonce"]), "aad": b""}
        return open_record(kek, rec)

    @staticmethod
    def read_record_sym(kr, sigma, sigma_epoch, row_epoch, row):
        """REVISION: read with a symmetrically released state; fails across a period boundary."""
        s = kr.derive(sigma, sigma_epoch, row_epoch) if hasattr(kr, "derive") else KeyRegression.derive_back(sigma, sigma_epoch - row_epoch)
        if s is None:
            return None
        rec = {"ct": bytes.fromhex(row["ct"]), "wk": bytes.fromhex(row["wk"]), "nonce": bytes.fromhex(row["nonce"]), "aad": b""}
        return open_record(KeyRegression.kek(s), rec)


class BreakGlass:
    """REVISION (R2-C13): emergency read access. A token signed by two distinct approvers from the emergency list,
    read-only, one segment, lifetime P.bg_ttl; every use is logged as evidence and flagged for post-hoc review."""

    def __init__(self, P: Params, approvers: dict, evidence_sink):
        self.P, self.approvers, self.ev = P, approvers, evidence_sink  # approvers: name -> Signer

    def make(self, signers, u, seg, why, now, op="read"):
        body = {"u": u, "s": seg, "o": op, "why": why, "iat": now, "exp": now + self.P.bg_ttl}
        return {"body": body, "sigs": [(name, s.sign(canon(body))) for name, s in signers]}

    def accept(self, tok, now, seg, op):
        b = tok["body"]; names = set()
        for name, sig in tok["sigs"]:
            if name in self.approvers and self.approvers[name].verify(canon(b), sig):
                names.add(name)
        if len(names) < 2:
            return "NEED_TWO_APPROVERS"
        if now > b["exp"]:
            return "EXPIRED"
        if (seg, op) != (b["s"], b["o"]) or b["o"] != "read":
            return "OUT_OF_SCOPE"
        self.ev({"type": "breakglass", "u": b["u"], "s": b["s"], "approvers": sorted(names), "why": b["why"], "t": now,
                 "review": "pending", "K": ["ACC", "MON"]})
        return "OK"
