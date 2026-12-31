"""R2-C11: integrity-protocol gaps.

A. Position binding. Algorithm 3 as printed verifies a path of (sibling, isLeft) pairs supplied with the proof, with
   no leaf index or tree size. The testbed code (merkle.verify_inclusion) follows RFC 9162 and takes index and size.
   Attack: the ledger service reorders committed rows and, for a client holding a receipt of its record at index i,
   returns an inclusion proof for the record's NEW position. We test which verifier accepts.
B. Rollback window with periodic anchoring, using the real Ledger / CASA / Anchor / Auditor objects. The attacker
   rolls the log back to an earlier signed head. Auditors: (i) one that trusts only anchored heads, (ii) one that
   also kept the latest signed head it fetched, (iii) clients that verified a receipt for a removed posting.
"""
import contextlib, io, json, os, random
from merkle import MerkleLog, leaf_hash, node_hash, verify_inclusion
from entities import Params, ATRE, CASA, Ledger, Anchor, Auditor, canon
from ztcrypto import seal_record

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R2C11"); os.makedirs(OUT, exist_ok=True)
SEED = 20270101; rng = random.Random(SEED)
quiet = lambda: contextlib.redirect_stdout(io.StringIO())

def directed_proof(index, size, proof):
    """Convert an RFC 9162 audit path into the (sibling, isLeft) form consumed by Algorithm 3."""
    fn, sn, out = index, size - 1, []
    for p in proof:
        if fn & 1 or fn == sn:
            out.append((p, True))
            if not fn & 1:
                while True:
                    fn >>= 1; sn >>= 1
                    if fn & 1 or fn == 0: break
        else:
            out.append((p, False))
        fn >>= 1; sn >>= 1
    return out

def verify_alg3(leaf_h, dproof, root):
    """Algorithm 3 as printed in the submitted manuscript: no index, no size."""
    h = leaf_h
    for sib, is_left in dproof:
        h = node_hash(sib, h) if is_left else node_hash(h, sib)
    return h == root

def part_a(trials=200, n=1000):
    acc_alg3 = acc_rfc_claimed = acc_rfc_receipt = root_changed = 0
    for _ in range(trials):
        leaves = [os.urandom(32) for _ in range(n)]
        i, j = rng.sample(range(n), 2)
        honest = MerkleLog(); [honest.append(x) for x in leaves]; anchored_root = honest.root()
        sw = list(leaves); sw[i], sw[j] = sw[j], sw[i]
        lg = MerkleLog(); [lg.append(x) for x in sw]; root = lg.root()
        root_changed += root != anchored_root
        # client's receipt: record leaves[i] at index i. Service answers with a proof for the new position j.
        pr = lg.inclusion_proof(j); lh = leaf_hash(leaves[i])
        acc_alg3 += verify_alg3(lh, directed_proof(j, n, pr), root)
        acc_rfc_claimed += verify_inclusion(lh, j, n, pr, root)           # verifier trusts the index the service states
        acc_rfc_receipt += verify_inclusion(lh, i, n, pr, root)           # verifier uses the index from its own receipt
    return {"trials": trials, "log_size": n,
            "algorithm3_accepts_reordered_record": f"{acc_alg3}/{trials}",
            "rfc9162_with_index_stated_by_service_accepts": f"{acc_rfc_claimed}/{trials}",
            "rfc9162_with_index_from_client_receipt_accepts": f"{acc_rfc_receipt}/{trials}",
            "root_differs_from_anchored_root": f"{root_changed}/{trials}"}

def part_b(anchor_dt, runs=40, nreq=600):
    res = {"anchor_dt_s": anchor_dt, "runs": runs, "detected_anchor_only": 0, "detected_with_latest_head": 0,
           "detected_by_receipt": 0, "rolled_back_entries": [], "anchored_heads": [], "signed_heads": []}
    for r in range(runs):
        P = Params(batch_b=64, batch_dt=1.0, anchor_dt=anchor_dt); atre = ATRE(P, lambda ev: None)
        with quiet(): casa = CASA(P, atre, lambda ev: None, n_epochs=16)
        anc = Anchor(); led = Ledger(P, casa, anc); now = 0.0; receipts = {}
        for q in range(nreq):
            now += rng.expovariate(1 / 0.25)
            led._append_row({"q": q, "x": os.urandom(8).hex()}, now)
            if rng.random() < 0.3: receipts[led.log.size - 1] = leaf_hash(canon(led.rows[-1]))   # a posting with a receipt
        led.commit(now + 2)   # sign the last batch; no forced anchoring (the attack happens between anchors)
        heads = led.sths; latest = heads[-1]
        # attacker: present an earlier signed head (rollback) chosen uniformly among the last 60 s of heads
        recent = [h for h in heads[:-1] if h.get("t", 0) >= heads[-1].get("t", 0) - 60] or heads[:-1]
        target = rng.choice(recent)
        last_anchor = max((h for h in anc.heads.values()), key=lambda h: h["size"], default=None)
        a1 = Auditor(casa, anc); a1.last = last_anchor
        det1 = last_anchor is not None and a1.check_head(target, []) == "ROLLBACK"
        a2 = Auditor(casa, anc); a2.last = latest
        det2 = a2.check_head(target, []) == "ROLLBACK"
        det3 = any(i >= target["size"] for i in receipts)   # a removed posting whose client holds a receipt and a later head
        res["detected_anchor_only"] += det1; res["detected_with_latest_head"] += det2; res["detected_by_receipt"] += det3
        res["rolled_back_entries"].append(latest["size"] - target["size"]); res["anchored_heads"].append(len(anc.heads)); res["signed_heads"].append(len(heads))
    for k in ("rolled_back_entries", "anchored_heads", "signed_heads"):
        v = res[k]; res[k] = {"mean": round(sum(v) / len(v), 1), "max": max(v)}
    return res

def main():
    out = {"seed": SEED, "A_position_binding": part_a()}
    out["B_rollback"] = [part_b(dt) for dt in (30.0, 10.0, 1.0)]
    json.dump(out, open(os.path.join(OUT, "integrity.json"), "w"), indent=1); print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
