"""R2-C7: ledger operations over encrypted records (testbed implementation and tests).

Design (added to the architecture):
* A journal entry has >= 2 lines. Each line is stored as
    - an AES-256-GCM payload (account, amount, blinding factor, memo) under KEK_{s,e} (existing envelope scheme),
    - a blind index tag  t = HMAC(K_idx_{s,e}, account)  for filtering (released to authorized principals with KEK),
    - a Pedersen commitment  C = g^amount * h^r  on BN254 G1 (amount signed: debit > 0, credit < 0).
* Double-entry invariant, enforced by the LEDGER SERVICE without decrypting: the poster reveals R = sum(r_i);
  the service accepts the entry only if prod(C_i) == h^R, i.e. sum(amount_i) = 0.
* Filtering: the ledger returns lines whose tag matches the tag supplied by an authorized client.
* Reporting / aggregation: performed by an authorized reporting principal (client side), who decrypts the lines,
  computes balances and publishes (balance_a, R_a) per account, bound to a signed tree head.
* Verification / reconciliation: anyone can check each published balance against the public commitments in the
  Merkle log: prod_{lines of a}(C) == g^balance_a * h^R_a, and that the trial balance sums to zero.
Limitations (reported): no range proofs (amounts are only balanced modulo the group order); blind index tags
reveal which lines share an account and their counts; the reporting principal sees plaintext of its segment.
"""
import hmac, hashlib, json, os, random, time, contextlib, io, statistics as st
from charm.toolbox.pairinggroup import PairingGroup, G1, ZR
from ztcrypto import seal_record, open_record
from merkle import MerkleLog, leaf_hash, verify_inclusion

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R2C7"); os.makedirs(OUT, exist_ok=True)
SEED = 20261230
from ledger_ops import grp, g, h, ID, ser, zr, commit, Client, LedgerService, open_line, G1, ZR

def main():
    rng = random.Random(SEED); kek, kidx = os.urandom(32), os.urandom(32)
    accounts = [f"ACC-{i:03d}" for i in range(20)]
    cl, led = Client(kek, kidx, rng), LedgerService(); truth = {a: 0 for a in accounts}; res = {"seed": SEED}
    t_c, t_v = [], []
    # 1. postings: 1000 balanced entries (2-4 lines), 100 unbalanced, 100 with a false blinding sum
    ok = rej_unbal = rej_lie = 0
    for k in range(1200):
        n = rng.choice([2, 3, 4]); accs = rng.sample(accounts, n)
        amts = [rng.randint(1, 10**7) for _ in range(n - 1)]; amts.append(-sum(amts))
        kind = "ok" if k < 1000 else ("unbal" if k < 1100 else "lie")
        if kind == "unbal": amts[0] += rng.randint(1, 10**4)
        t = time.perf_counter(); e = cl.make_entry(list(zip(accs, amts)), lie=(kind == "lie")); t_c.append((time.perf_counter() - t) * 1000 / n)
        t = time.perf_counter(); r = led.post(e); t_v.append((time.perf_counter() - t) * 1000)
        if kind == "ok":
            ok += r == "OK"
            for a, m in zip(accs, amts): truth[a] += m
        elif kind == "unbal": rej_unbal += r != "OK"
        else: rej_lie += r != "OK"
    res["postings"] = {"balanced_accepted": f"{ok}/1000", "unbalanced_rejected": f"{rej_unbal}/100", "false_blinding_rejected": f"{rej_lie}/100",
                       "lines_stored": len(led.rows)}
    # 2. filtering by blind index
    correct = 0
    for a in accounts:
        rows = led.query(cl.tag(a)); correct += all(open_line(kek, r)["acct"] == a for r in rows) and \
            len(rows) == sum(1 for r in led.rows if open_line(kek, r)["acct"] == a)
    res["filtering_accounts_exact"] = f"{correct}/{len(accounts)}"
    # 3. reporting by an authorized principal, bound to a tree head
    sth = led.sth(); t = time.perf_counter(); report = {"sth": sth, "accounts": {}}
    for a in accounts:
        rows = led.query(cl.tag(a)); bal, R = 0, zr(0)
        for r in rows: d = open_line(kek, r); bal += d["amt"]; R += zr(d["r"])
        report["accounts"][a] = {"balance": bal, "R": int(R), "rows": [r["i"] for r in rows]}
    t_report = (time.perf_counter() - t) * 1000
    res["report_matches_ground_truth"] = f"{sum(report['accounts'][a]['balance'] == truth[a] for a in accounts)}/{len(accounts)}"
    res["trial_balance_sum"] = sum(v["balance"] for v in report["accounts"].values())
    # 4. independent verification by an auditor (no decryption): inclusion of rows + commitment check
    def verify(rep):
        bad = []
        for a, v in rep["accounts"].items():
            # completeness: the report must list every logged line carrying this account's tag up to the tree head
            if sorted(v["rows"]) != [r["i"] for r in led.rows[:rep["sth"]["size"]] if r["tag"] == cl.tag(a)]: bad.append(a); continue
            prod = ID
            for i in v["rows"]:
                row = led.rows[i]
                if not verify_inclusion(leaf_hash(json.dumps(row, sort_keys=True).encode()), i, rep["sth"]["size"], led.log.inclusion_proof(i, rep["sth"]["size"]), bytes.fromhex(rep["sth"]["root"])): bad.append(a); break
                if row["tag"] != cl.tag(a): bad.append(a); break  # auditor is given the account tags
                prod = prod * grp.deserialize(row["C"].encode())
            else:
                if prod != (g ** zr(v["balance"])) * (h ** zr(v["R"])): bad.append(a)
        return bad, sum(v["balance"] for v in rep["accounts"].values()) == 0
    t = time.perf_counter(); bad, tb = verify(report); t_verify = (time.perf_counter() - t) * 1000
    res["auditor_verification"] = {"accounts_verified": f"{len(accounts) - len(bad)}/{len(accounts)}", "trial_balance_zero": tb}
    # 5. falsified reports: change one balance; omit one row; ledger-side alteration of a commitment
    det = {"balance_altered": 0, "row_omitted": 0, "row_omitted_with_consistent_balance_and_R": 0}
    for k in range(20):
        a = accounts[k]; rep = json.loads(json.dumps(report))
        rep["accounts"][a]["balance"] += 100; det["balance_altered"] += a in verify(rep)[0]
        rep = json.loads(json.dumps(report)); rep["accounts"][a]["rows"] = rep["accounts"][a]["rows"][1:]
        det["row_omitted"] += a in verify(rep)[0]
        # coordinated omission: the reporter also removes the line's amount and blinding factor
        rep = json.loads(json.dumps(report)); i0 = rep["accounts"][a]["rows"][0]; d0 = open_line(kek, led.rows[i0])
        rep["accounts"][a]["rows"] = rep["accounts"][a]["rows"][1:]; rep["accounts"][a]["balance"] -= d0["amt"]
        rep["accounts"][a]["R"] = int(zr(rep["accounts"][a]["R"]) - zr(d0["r"]))
        det["row_omitted_with_consistent_balance_and_R"] += a in verify(rep)[0]
    res["falsified_reports_detected"] = {k: f"{v}/20" for k, v in det.items()}
    row0 = led.rows[0]; orig = row0["C"]; row0["C"] = ser(grp.deserialize(orig.encode()) * g)
    res["ledger_commitment_tampering_detected"] = len(verify(report)[0]) > 0; row0["C"] = orig
    res["cost_ms"] = {"client_commit_and_seal_per_line_mean": round(st.mean(t_c), 3), "ledger_balance_check_per_entry_mean": round(st.mean(t_v), 3),
                      "report_20_accounts_total": round(t_report, 1), "auditor_verify_20_accounts_total": round(t_verify, 1), "lines": len(led.rows)}
    res["storage_bytes_per_line"] = {"commitment": len(led.rows[0]["C"]), "tag": 64}
    json.dump(res, open(os.path.join(OUT, "ledger_ops.json"), "w"), indent=1); print(json.dumps(res, indent=1))

if __name__ == "__main__":
    main()
