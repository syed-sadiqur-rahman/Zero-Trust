"""R2-C6: least-privilege read rights with period-bounded key regression (option M1 of exp_history.py).
A principal is granted read access to an explicit window of periods; CASA releases only the final state of each
granted period (from which earlier epochs of that period are derived). Tests: reads inside the window succeed,
reads outside fail; a newly authorized principal granted only the current period cannot read earlier periods."""
import json, random
from exp_history import PeriodKeyRegression
from ztcrypto import KeyRegression, seal_record, open_record, sha256
L = 96; pk = PeriodKeyRegression(L, 10); rng = random.Random(20261229)
recs = {e: seal_record(KeyRegression.kek(pk.state(e)), b"r%d" % e) for e in range(L * 6)}
def readable(released, e):
    """released: dict period -> state of the period's last epoch."""
    p = e // L
    if p not in released: # try deriving from any released state by hashing (must fail across periods)
        for s in released.values():
            x = s
            for _ in range(L):
                x = sha256(x)
                try:
                    if open_record(KeyRegression.kek(x), recs[e]) == b"r%d" % e: return True
                except Exception: pass
        return False
    s = KeyRegression.derive_back(released[p], (p + 1) * L - 1 - e)
    return open_record(KeyRegression.kek(s), recs[e]) == b"r%d" % e
res = {}
win = {p: pk.state((p + 1) * L - 1) for p in (2, 3)}           # time-limited grant: periods 2 and 3 only
inside = [e for e in rng.sample(range(2 * L, 4 * L), 60)]; outside = [e for e in rng.sample(list(range(0, 2 * L)) + list(range(4 * L, 6 * L)), 60)]
res["window_grant_inside_readable"] = f"{sum(readable(win, e) for e in inside)}/{len(inside)}"
res["window_grant_outside_readable"] = f"{sum(readable(win, e) for e in outside)}/{len(outside)}"
hist = rng.sample(range(0, 5 * L), 60)                          # new principal authorized in epoch 520 (period 5)
# direct check: from the current-epoch state, hash forward up to L steps never opens an earlier-period record
x_hits = 0
for e in hist:
    x = pk.state(5 * L + 40)
    for _ in range(L + 50):
        x = sha256(x)
        try: x_hits += open_record(KeyRegression.kek(x), recs[e]) == b"r%d" % e
        except Exception: pass
res["new_principal_earlier_periods_readable"] = f"{x_hits}/{len(hist)}"
json.dump(res, open("results/R2C6/time_window.json", "w"), indent=1); print(json.dumps(res, indent=1))
