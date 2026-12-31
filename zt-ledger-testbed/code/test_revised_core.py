"""Functional tests of the revised components in the testbed core (entities.py, ztcrypto.py). Run: python3 test_revised_core.py"""
import os, contextlib, io, json
from entities import Params, ATRE, CASA, Ledger, Anchor, Client, BreakGlass
from ztcrypto import KeyRegression, seal_record, Signer
quiet = lambda: contextlib.redirect_stdout(io.StringIO())
R = {}
P = Params.revised(batch_b=8); ev = []
atre = ATRE(P, ev.append)
with quiet(): casa = CASA(P, atre, ev.append)
anc = Anchor(); led = Ledger(P, casa, anc)
ctx = lambda op, v=0.1: {"z": [0.1] * 4, "posture": [(0.25, 1)] * 4, "value_pct": v, "class_score": 0.3, "op": op, "ti": [0.01]}
# 1 period-bounded regression via symmetric release
d, tok, _ = atre.decide({"id": "1", "u": "sa1", "role": "SA", "seg": "APR", "op": "read"}, ctx("read"), 150, 0.0)
st_, s150 = casa.release(tok, 0.0, 150)
row = lambda e: {k: v.hex() for k, v in seal_record(KeyRegression.kek(casa.kr["APR"].state(e)), b"r").items() if k != "aad"}
R["same_period_read"] = Client.read_record_sym(casa.kr["APR"], s150, 150, 100, row(100)) == b"r"
R["earlier_period_read_refused"] = Client.read_record_sym(casa.kr["APR"], s150, 150, 90, row(90)) is None
# 2 read windows
casa.grant_periods("sa1", "APR", {1})
d, tok, _ = atre.decide({"id": "2", "u": "sa1", "role": "SA", "seg": "APR", "op": "read"}, ctx("read"), 150, 0.0)
R["window_period_0_refused"] = casa.release(tok, 0.0, 150, period=0)[0] == "OUTSIDE_WINDOW"
d, tok, _ = atre.decide({"id": "3", "u": "sa1", "role": "SA", "seg": "APR", "op": "read"}, ctx("read"), 150, 0.0)
R["window_period_1_released"] = casa.release(tok, 0.0, 150, period=1)[0] == "OK"
# 3 access matrix: FA cannot obtain APR; IA needs RBLOW for AUD
R["matrix_FA_APR_refused"] = not CASA.permitted("FA", "APR", "RBLOW") and not CASA.permitted("IA", "AUD", "RBMED") and CASA.permitted("IA", "AUD", "RBLOW")
# 4 dual control
d, tok, _ = atre.decide({"id": "4", "u": "sa1", "role": "SA", "seg": "APR", "op": "post"}, ctx("post", 0.97), 150, 0.0)
hid = list(atre.holds)[-1]
R["high_value_post_held"] = d == "HOLD_DUAL" and tok is None
R["self_second_approval_rejected"] = atre.second_approval(hid, "sa1", "SA", 1.0)[0] == "DUAL_REJECTED"
R["FA_second_approval_rejected"] = atre.second_approval(hid, "fa1", "FA", 1.0)[0] == "DUAL_REJECTED"
d2, tok2 = atre.second_approval(hid, "sa2", "SA", 1.0)
R["independent_second_approval_releases"] = d2 == "DUAL_APPROVED" and tok2 is not None
st_, s = casa.release(tok2, 1.0, 150)
R["dual_approved_post_accepted_by_ledger"] = led.post(tok2, seal_record(KeyRegression.kek(s), b"x"), "p4", 1.0, 150)[0] == "OK"
# 5 step-up write (medium value) is posted with an RBMED token under v2
d, tok, _ = atre.decide({"id": "5", "u": "sa1", "role": "SA", "seg": "APR", "op": "post"}, ctx("post", 0.85), 150, 2.0)
R["stepup_write_posted"] = d == "STEPUP" and led.post(tok, seal_record(KeyRegression.kek(casa.release(tok, 2.0, 150)[1]), b"y"), "p5", 2.0, 150)[0] == "OK"
# 6 every tree head anchored
for i in range(40): led.append_evidence({"type": "x", "i": i, "t": 3.0}, 3.0 + i * 0.01)
led.flush(10.0)
R["every_sth_anchored"] = len(led.sths) > 1 and len(anc.heads) == len(led.sths)
# 7 re-wrap
rows = [r for r in led.rows if r.get("type") == "rec"]
old = lambda r: KeyRegression.kek(casa.kr[r["s"]].state(r["e"])); newk = os.urandom(32)
n = led.rewrap("APR", old, lambda r: newk, 11.0)
from ztcrypto import open_record
r0 = rows[0]; rec = {"ct": bytes.fromhex(r0["ct"]), "wk": bytes.fromhex(r0["wk"]), "nonce": bytes.fromhex(r0["nonce"]), "aad": b""}
try: open_record(old(r0), rec); old_ok = True
except Exception: old_ok = False
R["rewrap_old_kek_fails_new_works"] = n == len(rows) and not old_ok and open_record(newk, rec) is not None
# 8 original configuration unchanged
R["default_params_are_original"] = Params().risk_model == "v1" and Params().period_L == 0 and not Params().anchor_every_sth
print(json.dumps(R, indent=1)); assert all(R.values()), "FAILED"; print(f"ALL {len(R)} TESTS PASSED")
json.dump(R, open("results/core_revised_tests.json", "w"), indent=1)
