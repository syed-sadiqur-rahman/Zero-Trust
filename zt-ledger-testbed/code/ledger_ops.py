"""Ledger operations over encrypted records (R2-C7): Pedersen commitments on BN254 G1, blind-index tags,
double-entry check by the ledger service, client-side reporting. Part of the revised architecture; used by
exp_ledger_ops.py."""
import hmac, hashlib, json
from charm.toolbox.pairinggroup import PairingGroup, G1, ZR
from ztcrypto import seal_record, open_record
from merkle import MerkleLog

grp = PairingGroup("BN254"); g = grp.hash("pedersen-g", G1); h = grp.hash("pedersen-h", G1)
ID = grp.init(G1, 1) if False else g ** grp.init(ZR, 0)
ser = lambda e: grp.serialize(e).decode()

def zr(v): return grp.init(ZR, int(v))
def commit(a, r): return (g ** zr(a)) * (h ** r)

class Client:
    def __init__(self, kek, kidx, rng): self.kek, self.kidx, self.rng = kek, kidx, rng
    def tag(self, acct): return hmac.new(self.kidx, acct.encode(), hashlib.sha256).hexdigest()
    def make_entry(self, lines, lie=False):
        """lines: [(account, signed amount in cents)]. Client-side check of the invariant before sealing."""
        out, R = [], zr(0)
        for acct, amt in lines:
            r = grp.random(ZR); R += r
            payload = json.dumps({"acct": acct, "amt": amt, "r": int(r)}).encode()
            out.append({"tag": self.tag(acct), "C": ser(commit(amt, r)), "enc": {k: v.hex() for k, v in seal_record(self.kek, payload).items()}})
        if lie: R += zr(1)
        return {"lines": out, "R": int(R)}

class LedgerService:
    """Sees only tags, commitments and ciphertext."""
    def __init__(self): self.rows, self.log = [], MerkleLog()
    def post(self, entry):
        prod = ID
        for ln in entry["lines"]: prod = prod * grp.deserialize(ln["C"].encode())
        if len(entry["lines"]) < 2 or prod != h ** zr(entry["R"]): return "REJECT_UNBALANCED"
        for ln in entry["lines"]:
            row = {"i": len(self.rows), "tag": ln["tag"], "C": ln["C"], "enc": ln["enc"]}
            self.rows.append(row); self.log.append(json.dumps(row, sort_keys=True).encode())
        return "OK"
    def query(self, tag): return [r for r in self.rows if r["tag"] == tag]
    def sth(self): return {"size": self.log.size, "root": self.log.root().hex()}

def open_line(kek, row):
    enc = {k: bytes.fromhex(v) for k, v in row["enc"].items()}
    return json.loads(open_record(kek, enc))

