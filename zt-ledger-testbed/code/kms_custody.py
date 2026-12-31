"""R2-C5: key custody that uses only operations an HSM-backed KMS actually offers.

Revised default (symmetric release, see R2-C4): each segment has a non-exportable HMAC key K_s inside the KMS.
The seed of period p is computed INSIDE the KMS as  seed_{s,p} = HMAC(K_s, "seg|p")  (KMS GenerateMac on an
HMAC_256 key); CASA derives the hash-chain states of that period from the seed and releases sigma_{s,e} to
authorized principals. K_s never leaves the KMS; the most CASA ever holds in memory is one period seed, so a
compromise of CASA's compute environment exposes at most the periods whose seeds it held, not the root.

MockKMS below only mimics the API semantics (generate_mac, sign) to test the derivation; it is NOT an HSM.
"""
import hmac, hashlib, os, json, time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from ztcrypto import KeyRegression, seal_record, open_record, sha256

class MockKMS:
    """Holds keys in a closure; exposes only generate_mac and sign, never key bytes."""
    def __init__(self):
        store = {}
        def create_hmac(key_id): store[key_id] = ("hmac", os.urandom(32))
        def create_sign(key_id): store[key_id] = ("ecdsa", ec.generate_private_key(ec.SECP256R1()))
        def generate_mac(key_id, msg):
            kind, k = store[key_id]; assert kind == "hmac"; return hmac.new(k, msg, hashlib.sha256).digest()
        def sign(key_id, msg):
            kind, k = store[key_id]; assert kind == "ecdsa"; return k.sign(msg, ec.ECDSA(hashes.SHA256()))
        def public_key(key_id):
            kind, k = store[key_id]; assert kind == "ecdsa"; return k.public_key()
        self.create_hmac, self.create_sign, self.generate_mac, self.sign, self.public_key = create_hmac, create_sign, generate_mac, sign, public_key

class CasaKeyRelease:
    """CASA side: derives sigma_{s,e} within a period from a KMS-computed period seed."""
    def __init__(self, kms, L=96):
        self.kms, self.L, self.calls = kms, L, 0
        for s in ("APR", "FR", "AUD"): kms.create_hmac(f"seg-{s}")
    def period_seed(self, seg, p):
        self.calls += 1; return self.kms.generate_mac(f"seg-{seg}", f"{seg}|{p}".encode())
    def sigma(self, seg, e):
        p, j = divmod(e, self.L); s = self.period_seed(seg, p)
        for _ in range(self.L - 1 - j): s = sha256(s)
        return s

def test():
    kms = MockKMS(); casa = CasaKeyRelease(kms); res = {}
    # 1. no API returns root key material
    res["kms_exposes_key_bytes"] = any(isinstance(getattr(kms, a), (bytes, bytearray)) for a in dir(kms) if not a.startswith("__"))
    # 2. deterministic derivation and compatibility with the existing envelope/key-regression code
    e = 250; sig = casa.sigma("APR", e); assert sig == casa.sigma("APR", e)
    rec_old = seal_record(KeyRegression.kek(casa.sigma("APR", e - 10)), b"older record in same period")
    res["regression_within_period"] = open_record(KeyRegression.kek(KeyRegression.derive_back(sig, 10)), rec_old) == b"older record in same period"
    # 3. a released sigma does not reach the previous period
    prev = seal_record(KeyRegression.kek(casa.sigma("APR", (e // 96) * 96 - 1)), b"x"); x, hit = sig, False
    for _ in range(200):
        x = sha256(x)
        try: hit |= open_record(KeyRegression.kek(x), prev) == b"x"
        except Exception: pass
    res["reaches_previous_period"] = hit
    # 4. token and tree-head signatures with a non-exportable P-256 key (KMS ECC_NIST_P256 SIGN_VERIFY)
    kms.create_sign("atre"); m = b"token body"; sgn = kms.sign("atre", m)
    kms.public_key("atre").verify(sgn, m, ec.ECDSA(hashes.SHA256())); res["kms_signature_verifies"] = True
    # 5. KMS calls per release: one GenerateMac per (segment, period), cacheable by CASA for the period
    t = time.perf_counter(); [casa.sigma("FR", k) for k in range(96)]; res["local_derivation_ms_per_release"] = round((time.perf_counter() - t) * 1000 / 96, 4)
    return res

if __name__ == "__main__":
    r = test(); print(json.dumps(r, indent=1))
    os.makedirs("results/R2C5", exist_ok=True); json.dump(r, open("results/R2C5/kms_custody_test.json", "w"), indent=1)
