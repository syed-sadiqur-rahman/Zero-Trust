# R2-C10: Results that are true by construction

Script: `exp_e7_revised.py`. It is the E7 section of `exp_ledger.py` re-run with the fixed writer-key cache and its own seed (20261231). The original E7 shared the RNG stream of E4–E6, so its exact draws cannot be reproduced separately. Output: `e7_revised.json`.

## E7 role denials
| | Original E7 | Re-run |
|---|---|---|
| DENY_ROLE observed | 343 | 341 |
| Expected from the workload design | 345.8 | 345.8 |
| From the SYS role (no permissions; 1/8 of requests) | — | 254 |
| From the 10% random branch (FA: 7/9 of combinations, SA: 6/12, IA: 0/6 outside the permissions) | — | 87 |

The manuscript's description ("10% of requests outside role permissions, about 200") was wrong. The design yields 2000 × (1/8 + 3/8 × 0.1 × 7/9 + 3/8 × 0.1 × 6/12) = 345.8.

## Completeness by request class (revised Eq. 16), re-run
| Class | Required evidence | Complete |
|---|---|---|
| Denied | decision record (included in the log) | 494/494 |
| Granted read, new key | decision + key issuance for (u, e, band) | 49/49 |
| Granted read, cached key | decision + earlier key issuance for (u, e, band) | 1243/1243 |
| Granted posting | decision + key issuance + write record + inclusion of the row | 212/212 |
| Granted read, key not obtained | decision | 2/2 |

These are functional correctness checks of the instrumentation, not evidence of effectiveness. The seeded-deficiency tests in R1-C6 show that the audit procedures do flag missing or inconsistent evidence (40/40 per type, 0/40 false alarms), but those tests are constructed as well.

## E6
The simulated mean cryptographic exposure equals the closed form E[T_ep − t*] = T_ep/4 for t_issue ~ U(0, T_ep) and t* ~ U(t_issue, T_ep):

| T_ep | Simulated mean | Closed form T_ep/4 |
|---|---|---|
| 300 s | 75.2 / 74.7 s | 75 s |
| 900 s | 225.2 / 224.5 s | 225 s |
| 3600 s | 900.1 / 904.8 s | 900 s |

E6 is therefore an analytic result, and the simulation only checks the formula. The empirical part of E6 is the 50-trial functional check with real CP-ABE.

## Classification of all testbed results
| Result | Class |
|---|---|
| E1, E1b, E2, E3 timings; E4 proof sizes and timings; E7 latencies; R1-C5 performance | empirical measurement (cost) |
| E4 Merkle correctness against brute force; E5 full-audit detection; E5 client receipts; E5 protocol checks; E6 functional check; E7 completeness and coverage; R1-C7 and R2-C6 history and window tests; R2-C4 policy matrix; R2-C5 custody test; R2-C7 ledger-operation tests | functional correctness (true by construction if the code is correct) |
| E5 spot-audit detection rates | sampling simulation of a known probability (analytic: about 1 − (1 − f)^k) |
| E6 exposure statistics | analytic (simulation checks the closed form) |
| R1-C2 sensitivity; R2-C8 revised model; R2-C3 monitoring baseline | model analysis on synthetic request distributions |
| R1-C3 / R2-C3 ablation | mechanism attribution. Credential-theft and insider rates depend on the synthetic contexts; API, lateral and tampering outcomes are deterministic |
| R1-C6 seeded-deficiency tests | control tests of the audit procedures; failures are injected by design |
| Independent evidence of real-world effectiveness | none from the testbed; the AWS observation is preliminary (R2-C1, R2-C2) |
