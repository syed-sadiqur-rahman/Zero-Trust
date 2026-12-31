"""R2-C4: which (role, risk band) can open which segment header under the access structures of Section 3.7?
Real BSW07 decryption for every combination; shows where the risk-band attribute changes the outcome."""
import contextlib, io, json, os
from entities import Params, ATRE, CASA, ROLE_ATTRS, policy
from ztcrypto import open_header
quiet = lambda: contextlib.redirect_stdout(io.StringIO())
P = Params(); atre = ATRE(P, lambda ev: None)
with quiet(): casa = CASA(P, atre, lambda ev: None, n_epochs=16)
E = 3; res = {}
for seg in ("APR", "FR", "AUD"):
    with quiet(): h = casa.header(seg, E)
    for role in ("FA", "SA", "IA", "SYS"):
        for rb in ("RBLOW", "RBMED"):
            with quiet():
                sk = casa.abe.keygen(ROLE_ATTRS[role] + [rb, f"EP{E}"]); ok = open_header(casa.abe, h, sk) is not None
            res[f"{seg}|{role}|{rb}"] = ok
out = {"policies": {s: policy(s, E) for s in ("APR", "FR", "AUD")}, "matrix": res,
       "risk_band_changes_outcome": sorted({k.split('|')[0] + '|' + k.split('|')[1] for k in res
                                           if k.endswith("RBLOW") and res[k] != res[k.replace("RBLOW", "RBMED")]})}
json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results/R2C4/policy_matrix.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
