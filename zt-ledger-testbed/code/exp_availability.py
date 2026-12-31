"""R2-C13: availability under component failure, and a break-glass procedure (testbed).

Part 1 - failure modes. Request stream of the reference workload of exp_performance.py (balanced 70/30, 100
principals, 900-s epochs, 20 req/s). A 10-minute outage of ATRE, CASA or KMS starts at a random time. Fail-closed
rules of the design:
  ATRE down : no decision tokens -> the PEP refuses every request.
  CASA down : decisions continue; a read needs a key-regression state already cached for (principal, segment, epoch);
              postings need the KEK released by CASA for (segment, epoch) -> served only if the writer cached it.
  KMS  down : CASA cannot obtain new period seeds (R2-C5); it keeps the seeds already held -> requests are affected
              only if the outage spans a period boundary (period = 96 epochs = 1 day).
Part 2 - break-glass. Emergency token = request + justification, signed by two distinct approvers from an
emergency-approver list, TTL 900 s, scope one segment, read-only; every use is logged as evidence tagged BREAKGLASS
and flagged by the auditor for mandatory post-hoc review.
"""
import json, os, random, time
from ztcrypto import Signer
from merkle import MerkleLog
from entities import canon

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R2C13"); os.makedirs(OUT, exist_ok=True)
SEED = 20270102
COMBOS = [("FA", "FR"), ("SA", "APR"), ("SA", "FR"), ("IA", "APR"), ("IA", "FR"), ("IA", "AUD")]

def part1(runs=200, n=40000, rate=20.0, users=100, T_ep=900, outage=600.0, L=96):
    rng = random.Random(SEED); res = {k: [] for k in ("ATRE", "CASA", "KMS")}
    for _ in range(runs):
        now, cache_r, cache_w, stream = 0.0, set(), set(), []
        for _ in range(n):
            now += rng.expovariate(rate); e = int(now // T_ep); u = rng.randrange(users); c = rng.choice(COMBOS)
            isread = rng.random() < 0.7
            stream.append((now, e, u, c, isread))
        t0 = rng.uniform(n / rate * 0.3, n / rate * 0.7); t1 = t0 + outage
        for comp in res:
            cache_r, cache_w = set(), set(); served = total = 0
            for (t, e, u, c, isread) in stream:
                k = (u, c, e) if isread else (u, c[1], e)
                cache = cache_r if isread else cache_w
                down = t0 <= t < t1
                if not down:
                    cache.add(k); continue
                total += 1
                if comp == "ATRE": ok = False
                elif comp == "CASA": ok = k in cache
                else: ok = (e // L) == (int(t0 // T_ep) // L) or k in cache   # seed of the current period already held
                served += ok
            res[comp].append(served / total if total else 1.0)
    return {k: {"mean_served_pct": round(100 * sum(v) / len(v), 1), "min_pct": round(100 * min(v), 1), "max_pct": round(100 * max(v), 1)} for k, v in res.items()} | \
           {"setup": {"runs": runs, "outage_s": outage, "workload": "balanced 70/30, 100 principals, T_ep 900 s, 20 req/s", "period_epochs": L}}

def part2(trials=100):
    """Break-glass, using the core implementation entities.BreakGlass."""
    from entities import BreakGlass, Params
    rng = random.Random(SEED + 1); log = MerkleLog(); evidence = []
    sink = lambda ev: (evidence.append(ev), log.append(canon(ev)))
    bg = BreakGlass(Params.revised(), {f"ea{i}": Signer() for i in range(4)}, sink); outsider = Signer()
    cnt = {"two_approvers_ok": 0, "single_approver_rejected": 0, "outsider_cosigner_rejected": 0, "expired_rejected": 0,
           "write_rejected": 0, "other_segment_rejected": 0}
    for i in range(trials):
        t = rng.uniform(0, 1e5); a, b = rng.sample(list(bg.approvers.items()), 2)
        mk = lambda sg, op="read": bg.make(sg, "ia1", "APR", "incident-123", t, op)
        cnt["two_approvers_ok"] += bg.accept(mk([a, b]), t + 10, "APR", "read") == "OK"
        cnt["single_approver_rejected"] += bg.accept(mk([a, a]), t + 10, "APR", "read") == "NEED_TWO_APPROVERS"
        cnt["outsider_cosigner_rejected"] += bg.accept(mk([a, ("ea9", outsider)]), t + 10, "APR", "read") == "NEED_TWO_APPROVERS"
        cnt["expired_rejected"] += bg.accept(mk([a, b]), t + 901, "APR", "read") == "EXPIRED"
        cnt["write_rejected"] += bg.accept(mk([a, b], "post"), t + 10, "APR", "post") == "OUT_OF_SCOPE"
        cnt["other_segment_rejected"] += bg.accept(mk([a, b]), t + 10, "AUD", "read") == "OUT_OF_SCOPE"
    out = {"trials": trials, **{k: f"{v}/{trials}" for k, v in cnt.items()}}
    out["uses_logged_and_flagged_for_review"] = f"{sum(1 for e in evidence if e.get('review') == 'pending')}/{cnt['two_approvers_ok']}"
    return out

def main():
    t = time.time(); r = {"seed": SEED, "failure_modes": part1(), "break_glass": part2(), "runtime_s": None}
    r["runtime_s"] = round(time.time() - t, 1)
    json.dump(r, open(os.path.join(OUT, "availability.json"), "w"), indent=1); print(json.dumps(r, indent=1))

if __name__ == "__main__":
    main()
