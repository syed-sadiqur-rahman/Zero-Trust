# R1-C7 / R2-C6: Historical records after a risk increase (testbed)

Script: `exp_history.py` (seed 20261228, runtime 267 s). Raw output: `history.json`. Log: `logs/R1C7_run.log`.
Part 1 uses the original design unchanged (BSW07 on BN254, hash-chain key regression, ATRE and CASA). Each test was repeated 20 times with a random epoch e between 5 and 61.

## Part 1: original design
| Test | Result |
|---|---|
| **T1.** A principal holds a low-band key for epoch e; its risk then rises above τ_h | |
| New decision after the increase (PEP / ATRE) | denied 20/20 |
| Unused token from epoch e presented to CASA in epoch e+1 | rejected (STALE_EPOCH) 20/20 |
| Held key opens records of epoch e, including those written after the increase | 20/20 |
| Held key opens **all earlier epochs** via key regression | 20/20 trials; 592/592 epoch records |
| Held key opens epoch e+1 | 0/20 |
| **T2.** Principal authorized for the first time in epoch e reads the full history of epochs 1…e | 20/20 |
| **T3.** SA moved to FA in epoch e still holds the SA key of epoch e−1 | |
| Old key reads APR history of epochs 1…e−1 | 20/20 |
| Old key opens the epoch-e header | 0/20 |
| New FA key opens the APR header | 0/20 |

**What this means.** A risk increase stops new authorizations immediately, and stops online access as soon as the held token expires (Δ_tok). It never revokes a key already issued. That key decrypts every record of its segment up to its epoch, offline and with no time limit. Protection of historical records after a risk increase therefore depends on the PEP and the ledger refusing to serve ciphertext without a fresh token, and on the attacker not having copied the ciphertext already. The bound max(Δ_tok, T_ep) in SP2 holds for new data and for online access. It does not hold for historical confidentiality. The same applies after a role change and to newly authorized principals, who receive the complete history.

## Part 2: mitigations (implemented as options; not in the original design)
**M1: period-bounded key regression.** Each period of L epochs gets an independent chain, here L = 96 (one day of 15-minute epochs).

| Check | Result |
|---|---|
| Reads within the period of the held state | 200/200 |
| Reads of an earlier period (exhaustive hashing up to 200 steps) | 0/200 |

The history exposed by one released state is therefore at most L epochs. Reading older periods needs a separate, freshly authorized release per period. Measured release cost per period:

| Release | Cost per period | 30 days of history | 365 days of history |
|---|---|---|---|
| CP-ABE (key generation + header opening) | 150.1 ms (n = 30) | 4.5 s | 54.8 s |
| Symmetric (period state) | 0.012 ms (n = 1000), excluding the KMS round trip | — | 0.004 s |

**M2: re-wrapping history on a risk or role event.** The record keys of a segment are re-wrapped under a new KEK.

| Check | Result |
|---|---|
| 100,000 record keys | 0.18 s (1.8 µs per record) |
| Old KEK unwraps a re-wrapped key | no |

M2 protects records the attacker has not already copied. Nothing can protect data whose ciphertext and key were both obtained before the event: retroactive confidentiality is impossible for any encryption scheme.
