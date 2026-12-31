"""R1-C5 / R2-C2: throughput and tail latency on the reproducible testbed.

Three parts, all using the original modules unchanged (entities, ztcrypto, merkle):
 A. Per-request service-time pools, measured directly (real ECDSA, AES-GCM/KW, BSW07 CP-ABE, Merkle):
    decision, warm read, cold read (CP-ABE), cold read (symmetric KEK release), posting, receipt verification.
 B. Workload scenarios: read/write mix x number of principals x epoch length. A request stream is generated to
    determine which reads are cold (first access per principal, segment, epoch); per-request service times are then
    drawn from the measured pools (bootstrap). One scenario is ALSO run end to end with real operations to validate
    the composition.
 C. Throughput and load: measured closed-loop throughput with 1 and 2 worker processes (2 vCPUs), and response-time
    percentiles under Poisson arrivals at increasing utilisation from a discrete-event M/G/c simulation driven by the
    measured service times (c = 1, 2).
Scope: single-host, in-process computation only. No network, gateway, Lambda or KMS round trips are included; these
dominate a cloud deployment and are not measured here. Not comparable with the AWS means in Table 10.
"""
import contextlib, io, json, math, os, random, statistics as st, time, heapq
import multiprocessing as mp
from entities import Params, ATRE, CASA, Ledger, Anchor, ROLE_PERMS, ROLE_ATTRS, canon
from ztcrypto import KeyRegression, seal_record, open_record, open_header
from merkle import leaf_hash, verify_inclusion
from exp_risk_sensitivity import benign as benign_ctx

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R1C5"); os.makedirs(OUT, exist_ok=True)
SEED = 20261226
quiet = lambda: contextlib.redirect_stdout(io.StringIO())
P = Params()

def pct(xs, p):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(p * len(xs)))]
def summ(xs):
    return {"n": len(xs), "mean": st.mean(xs), "p50": pct(xs, .5), "p95": pct(xs, .95), "p99": pct(xs, .99), "max": max(xs)}

def world():
    atre = ATRE(P, lambda ev: None)
    with quiet(): casa = CASA(P, atre, lambda ev: None)
    return atre, casa

def low_ctx(rng, op):
    while True:
        _, c = benign_ctx(rng); c["op"] = op; c["value_pct"] = rng.random() * 0.5
        return c

def granted(atre, rng, u, role, seg, op, e, now):
    while True:
        d, tok, _ = atre.decide({"id": f"{rng.random()}", "u": u, "role": role, "seg": seg, "op": op, "poster": "x"}, low_ctx(rng, op), e, now)
        if tok is not None and tok["body"]["rb"] == "RBLOW": return tok

# ---------------------------------------------------------------- A. service-time pools
READ_COMBOS = [("FA", "FR"), ("SA", "APR"), ("SA", "FR"), ("IA", "APR"), ("IA", "FR"), ("IA", "AUD")]

def pools(n_fast=3000, n_cold=300, n_sym=1000):
    rng = random.Random(SEED); atre, casa = world(); E = 5
    rec = seal_record(KeyRegression.kek(casa.kr["APR"].state(E - 2)), os.urandom(1024))
    recs = {g: seal_record(KeyRegression.kek(casa.kr[g].state(E - 2)), os.urandom(1024)) for g in ("APR", "FR", "AUD")}
    with quiet():
        sk = casa.abe.keygen(ROLE_ATTRS["SA"] + ["RBLOW", f"EP{E}"]); hdr = casa.header("APR", E)
        sigma = open_header(casa.abe, hdr, sk)
    out = {}
    def timed(f, n):
        ts = []
        for _ in range(n):
            t = time.perf_counter(); f(); ts.append((time.perf_counter() - t) * 1000)
        return ts
    out["decision"] = timed(lambda: atre.decide({"id": "d", "u": "sa1", "role": "SA", "seg": "APR", "op": "read"}, low_ctx(rng, "read"), E, 0.0), n_fast)
    def warm():
        tok = granted(atre, rng, "sa1", "SA", "APR", "read", E, 0.0)
        atre.signer.verify(canon(tok["body"]), tok["sig"])                     # PEP token check
        open_record(KeyRegression.kek(KeyRegression.derive_back(sigma, 2)), rec)  # cached sigma, record two epochs old
    out["warm_read"] = timed(warm, n_fast)
    cnt = [0]
    def cold_abe():  # role/segment drawn uniformly from the role-permitted read combinations
        role, seg = READ_COMBOS[cnt[0] % len(READ_COMBOS)]
        tok = granted(atre, rng, f"u{cnt[0]}", role, seg, "read", E, 0.0); cnt[0] += 1
        _, k, h = casa.issue_key(tok, 0.0, E)                                    # token checks + BSW07 KeyGen
        with quiet(): s = open_header(casa.abe, h, k)                             # BSW07 decrypt of H_{s,e}
        assert s is not None
        open_record(KeyRegression.kek(KeyRegression.derive_back(s, 2)), recs[seg])
    out["cold_read_cpabe"] = timed(cold_abe, n_cold)
    def cold_sym():
        role, seg = READ_COMBOS[cnt[0] % len(READ_COMBOS)]
        tok = granted(atre, rng, f"v{cnt[0]}", role, seg, "read", E, 0.0); cnt[0] += 1
        casa.check_token(tok, 0.0, E); casa.nonces.add(tok["body"]["n"])
        s = casa.kr[seg].state(E)                                               # CASA derives sigma_{s,e}, releases it
        open_record(KeyRegression.kek(KeyRegression.derive_back(s, 2)), recs[seg])
    out["cold_read_sym"] = timed(cold_sym, n_sym)
    led = Ledger(Params(batch_b=64), casa, Anchor()); kek_w = KeyRegression.kek(casa.kr["APR"].state(E)); q = [0]
    def post():
        tok = granted(atre, rng, "sa1", "SA", "APR", "post", E, 0.0)
        sealed = seal_record(kek_w, os.urandom(1024)); q[0] += 1
        r, _ = led.post(tok, sealed, f"p{q[0]}", 0.001 * q[0], E)
        assert r == "OK", r
    out["posting"] = timed(post, n_fast)
    led.flush(10.0); sth = led.sths[-1]; size = sth["size"]; root = bytes.fromhex(sth["root"])
    def receipt():
        i = rng.randrange(size); pr = led.log.inclusion_proof(i, size)
        assert verify_inclusion(leaf_hash(canon(led.rows[i])), i, size, pr, root)
    out["receipt_verify"] = timed(receipt, n_fast)
    out["header_seal"] = timed(lambda: casa.abe.encap(f"(SEGAPR and ROLESA and (RBLOW or RBMED) and EP{E})"), 50)
    out["_meta"] = {"log_size_for_receipts": size, "record_bytes": 1024}
    return out

# ---------------------------------------------------------------- B. workload scenarios
def stream(rng, n, users, read_share, rate, T_ep):
    """Yields request types; a read is cold if (user, segment, epoch) is seen for the first time."""
    seen, now, types = set(), 0.0, []
    for _ in range(n):
        now += rng.expovariate(rate); e = int(now // T_ep)
        u = rng.randrange(users); seg = rng.choice(READ_COMBOS)
        if rng.random() < read_share:
            k = (u, seg, e); types.append("cold" if k not in seen else "warm"); seen.add(k)
        else:
            types.append("post")
    return types

def compose(types, pool, cold_key, rng):
    m = {"warm": pool["warm_read"], "cold": pool[cold_key], "post": pool["posting"]}
    return [rng.choice(m[t]) for t in types]

# ---------------------------------------------------------------- C1. closed-loop throughput, 1 vs 2 processes
def _worker(kind, secs, seed, q):
    rng = random.Random(seed); atre, casa = world(); E = 5
    rec = seal_record(KeyRegression.kek(casa.kr["APR"].state(E)), os.urandom(1024))
    with quiet():
        sk = casa.abe.keygen(ROLE_ATTRS["SA"] + ["RBLOW", f"EP{E}"]); sigma = open_header(casa.abe, casa.header("APR", E), sk)
    led = Ledger(Params(batch_b=64), casa, Anchor()); kek = KeyRegression.kek(sigma); n = 0
    t_end = time.perf_counter() + secs
    while time.perf_counter() < t_end:
        if kind == "warm_read":
            tok = granted(atre, rng, "sa1", "SA", "APR", "read", E, 0.0); atre.signer.verify(canon(tok["body"]), tok["sig"]); open_record(kek, rec)
        else:
            tok = granted(atre, rng, "sa1", "SA", "APR", "post", E, 0.0); led.post(tok, seal_record(kek, os.urandom(1024)), f"r{n}", 0.001 * n, E)
        n += 1
    q.put(n)

def throughput(kind, procs, secs=8):
    q = mp.Queue(); ps = [mp.Process(target=_worker, args=(kind, secs, SEED + i, q)) for i in range(procs)]
    [p.start() for p in ps]; [p.join() for p in ps]
    return sum(q.get() for _ in ps) / secs

# ---------------------------------------------------------------- C2. M/G/c discrete-event simulation
def mgc(service, c, lam, n, rng):
    free = [0.0] * c; heapq.heapify(free); t = 0.0; resp = []
    for _ in range(n):
        t += rng.expovariate(lam); s = rng.choice(service)
        start = max(t, heapq.heappop(free)); heapq.heappush(free, start + s); resp.append(start + s - t)
    return resp

def main():
    t0 = time.time(); out = {"seed": SEED, "scope": "single-host in-process computation; excludes network/KMS"}
    pool = pools(); out["pools_ms"] = {k: summ(v) for k, v in pool.items() if not k.startswith("_")}; out["pools_meta"] = pool["_meta"]
    print("pools done", round(time.time() - t0), flush=True)

    rng = random.Random(SEED + 1); scen = []
    for mix, rs in (("read-heavy 90/10", 0.9), ("balanced 70/30", 0.7), ("write-heavy 50/50", 0.5)):
        for users in (10, 100, 1000):
            for T_ep in (300, 900, 3600):
                types = stream(rng, 20000, users, rs, 20.0, T_ep)
                reads = sum(t != "post" for t in types); cold = types.count("cold")
                row = {"mix": mix, "principals": users, "T_ep_s": T_ep, "rate_req_s": 20, "requests": len(types),
                       "cold_reads": cold, "cold_share_of_reads_pct": round(100 * cold / reads, 2)}
                for key in ("cold_read_cpabe", "cold_read_sym"):
                    lat = compose(types, pool, key, rng)
                    row[key.replace("cold_read_", "")] = {**{k: round(v, 3) for k, v in summ(lat).items()}, "capacity_req_s_1core": round(1000 / st.mean(lat), 1)}
                scen.append(row)
    out["scenarios"] = scen

    # validation: real end-to-end run of one scenario (balanced, 20 principals, T_ep 300 s, 20 req/s, 1500 requests)
    vr = random.Random(SEED + 2); atre, casa = world(); led = Ledger(Params(batch_b=64), casa, Anchor())
    types = stream(random.Random(SEED + 3), 1500, 20, 0.7, 20.0, 300); now = 0.0; cache = {}; lat = []; rec_cache = {}
    srng = random.Random(SEED + 3)
    for qi in range(1500):  # replay the same stream generator to get user/segment/epoch
        now += srng.expovariate(20.0); e = int(now // 300) + 1; u = srng.randrange(20); role, seg = srng.choice(READ_COMBOS)
        isread = srng.random() < 0.7
        t = time.perf_counter()
        if isread:
            tok = granted(atre, vr, f"u{u}{role}", role, seg, "read", e, now)
            k = (u, role, seg, e)
            if k not in cache:
                _, sk, h = casa.issue_key(tok, now, e)
                with quiet(): cache[k] = open_header(casa.abe, h, sk)
            else:
                atre.signer.verify(canon(tok["body"]), tok["sig"])
            if seg not in rec_cache: rec_cache[seg] = (e, seal_record(KeyRegression.kek(casa.kr[seg].state(e)), os.urandom(1024)))
            re, rr = rec_cache[seg]; open_record(KeyRegression.kek(KeyRegression.derive_back(cache[k], e - re)), rr)
        else:
            tok = granted(atre, vr, f"s{u}", "SA", "APR", "post", e, now)
            led.post(tok, seal_record(KeyRegression.kek(casa.kr["APR"].state(e)), os.urandom(1024)), f"q{qi}", now, e)
        lat.append((time.perf_counter() - t) * 1000)
    comp = compose(types, pool, "cold_read_cpabe", random.Random(SEED + 4))
    out["validation"] = {"scenario": "balanced 70/30, 20 principals, T_ep 300 s, 20 req/s, 1500 requests",
                         "measured_end_to_end": summ(lat), "composed_from_pools": summ(comp), "cold_reads": types.count("cold")}
    print("validation done", round(time.time() - t0), flush=True)

    out["throughput_req_s"] = {k: {str(p): round(throughput(k, p), 1) for p in (1, 2)} for k in ("warm_read", "posting")}
    print("throughput done", round(time.time() - t0), flush=True)

    # load sweep on the reference scenario (balanced, 100 principals, T_ep 900 s), CP-ABE and symmetric
    qs = {}; ref = stream(random.Random(SEED + 5), 20000, 100, 0.7, 20.0, 900)
    for key in ("cold_read_cpabe", "cold_read_sym"):
        svc = compose(ref, pool, key, random.Random(SEED + 6)); mean_s = st.mean(svc) / 1000
        for c in (1, 2):
            for rho in (0.3, 0.6, 0.8, 0.9):
                lam = rho * c / mean_s
                r = [x * 1000 for x in mgc([s / 1000 for s in svc], c, lam, 50000, random.Random(SEED + 7))]
                qs[f"{key.replace('cold_read_', '')}|c={c}|rho={rho}"] = {"arrival_req_s": round(lam, 1), **{k: round(v, 2) for k, v in summ(r).items()}}
    out["load_sweep_mgc"] = {"scenario": "balanced 70/30, 100 principals, T_ep 900 s", "results": qs}
    out["runtime_s"] = round(time.time() - t0, 1)
    json.dump(out, open(os.path.join(OUT, "performance.json"), "w"), indent=1)
    print("runtime", out["runtime_s"])

if __name__ == "__main__":
    main()
