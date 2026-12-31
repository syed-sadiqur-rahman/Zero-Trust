# R1-C3 / R2-C3: Ablation of the security mechanisms (testbed)

Script: `exp_ablation.py` (seed 20261225, runtime 68 s). Raw outputs: `ablation.json` (summary, exact McNemar tests, benign runs) and `per_instance.csv` (2,500 instances × 10 configurations, with outcome and stopping mechanism). Log: `logs/R1C3_run.log`.
The original modules are used unchanged: `ATRE.decide`, `Ledger.post` (replay and authorization checks), real ECDSA tokens, AES-256-GCM + AES-KW, BSW07 CP-ABE (Charm, BN254), the RFC 6962 Merkle log and the client-receipt check.

**Design.** There are 5 attack categories × 500 instances. All ten configurations face the **same** instances (same seed, contexts and targets), so the results are paired and compared with exact McNemar tests. A benign workload of 2,000 requests (seed fixed, the same for every configuration) measures false positives and in-process latency.

**Scope.**
- Credential-theft and insider contexts are synthetic, using the profiles in `exp_risk_sensitivity.py`, so their rates depend on those assumed distributions.
- API-abuse, lateral-movement and tampering outcomes follow deterministically from which mechanisms are enabled. They attribute attack paths to mechanisms; they are not estimates of real detection rates.
- Monitoring/SIEM is modelled in no configuration, because it is not implemented in the testbed.
- These are not the AWS results.

## Configurations
| ID | Risk gating (ATRE + bound tokens + SoD) | Micro-segmentation | Data encryption | Merkle log + STH + anchor + receipts |
|---|---|---|---|---|
| C0 baseline IAM + MFA | – (1 h bearer session, signed, not bound to segment or operation) | – | storage-level (transparent) | – |
| C1 | ✓ | – | storage | – |
| C2 | ✓ | ✓ | storage | – |
| C3 | ✓ | ✓ | envelope, CASA releases KEK_{s,e} only against a valid token (no CP-ABE) | – |
| C4 | ✓ | ✓ | envelope + CP-ABE header (as designed) | – |
| C5 full | ✓ | ✓ | CP-ABE | ✓ |
| C6 symmetric full | ✓ | ✓ | symmetric release | ✓ |
| S0, E0, M0 | baseline plus one mechanism only: segmentation, symmetric encryption, Merkle | | | |

## Attacks stopped (prevented or detected), % of 500 [Wilson 95% CI]
| Config | Credential theft | Insider | API abuse | Lateral movement | Data tampering |
|---|---|---|---|---|---|
| C0 | 0.0 [0.0, 0.8] | 0.0 | 20.0 [16.7, 23.7] | 0.0 | 0.0 |
| C1 | 64.8 [60.5, 68.9] | 66.6 [62.4, 70.6] | 100 [99.2, 100] | 0.0 | 0.0 |
| C2 | 64.8 | 66.6 | 100 | 50.0 [45.6, 54.4] | 0.0 |
| C3 | 64.8 | 66.6 | 100 | 75.0 [71.0, 78.6] | 33.4 [29.4, 37.6] |
| C4 | 64.8 | 66.6 | 100 | 75.0 | 33.4 |
| C5 full | 64.8 | 66.6 | 100 | 75.0 | 100 [99.2, 100] |
| C6 symmetric full | 64.8 | 66.6 | 100 | 75.0 | 100 |
| S0 | 0.0 | 0.0 | 20.0 | 50.0 | 0.0 |
| E0 | 0.0 | 0.0 | 20.0 | 75.0 | 33.4 |
| M0 | 0.0 | 0.0 | 20.0 | 0.0 | 100 |

## Which mechanism stops which sub-scenario (C5)
- **Credential theft:** unmanaged device 249/250 (risk deny 72, failed step-up 177); stealthy, compliant device 75/250 (failed step-up). → risk gating
- **Insider:** bulk reads 0/167 (insider completes step-up; τ_h is never reached); high-value posting 167/167 (write denied in the medium band, the same rule that denies legitimate high-value writes, see R1-C2); self-approval 166/166 (SoD check). → risk gating
- **API abuse:** replay 100/100 (nonce and request-ID cache); reuse after 600 s 100/100 (token expiry); read token used to post 100/100 (binding and ledger operation check); FR token used for APR 100/100 (PEP binding); forged claims 100/100 (signature, also stopped in C0). → signed, bound decision tokens
- **Lateral movement:** cross-segment DB read 125/125 (segmentation); own-segment read bypassing the PEP 125/125 (ciphertext only, no key); cross-segment with a cached FA key 125/125 (segmentation; also key attributes in E0); **own segment with a cached key 0/125**. → segmentation + encryption; neither stops a compromised workload that holds a valid cached key for its own segment.
- **Data tampering:** modification 84/84 (Merkle audit; also AEAD failure when the row is read); deletion 84/84, reordering 83/83, rollback 83/83 and substitution of an older valid row 83/83 (Merkle audit only; AEAD does not notice these); pre-commit modification 83/83 (client receipt; also AEAD on read). → Merkle log; envelope encryption alone detects only content changes.

## Exact McNemar tests (discordant pairs: stopped only by the first / only by the second configuration)
| Step | Cred. theft | Insider | API | Lateral | Tampering |
|---|---|---|---|---|---|
| C0 → C1 (risk gating) | 0 / 324, p = 6e-98 | 0 / 333, p = 1e-100 | 0 / 400, p = 8e-121 | 0 / 0 | 0 / 0 |
| C1 → C2 (segmentation) | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 250, p = 1e-75 | 0 / 0 |
| C2 → C3 (symmetric release) | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 125, p = 5e-38 | 0 / 167, p = 1e-50 |
| C2 → C4 (CP-ABE) | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 125, p = 5e-38 | 0 / 167, p = 1e-50 |
| **C3 vs C4 (CP-ABE vs symmetric)** | **0 / 0** | **0 / 0** | **0 / 0** | **0 / 0** | **0 / 0** |
| C4 → C5 (Merkle) | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 333, p = 1e-100 |
| C5 vs C6 | 0 / 0 in all categories | | | | |

## Benign workload (2,000 requests, identical in all configurations)
| Config | Allowed | Challenged (passed) | Challenge failed | Denied | p50 ms | p95 ms | p99 ms | max ms |
|---|---|---|---|---|---|---|---|---|
| C0 | 2000 | 0 | 0 | 0 | 0.083 | 0.109 | 0.134 | 0.40 |
| C1, C2 | 1858 | 57 | 2 | 83 | 0.11 | 0.14 | 0.18 | 1.9 |
| C3 | 1858 | 57 | 2 | 83 | 0.117 | 0.147 | 1.17 | 1.23 |
| C4 | 1858 | 57 | 2 | 83 | 0.121 | 0.304 | 150.8 | 181.3 |
| C5 full | 1858 | 57 | 2 | 83 | 0.173 | 0.400 | 229.5 | 245.2 |
| C6 symmetric full | 1858 | 57 | 2 | 83 | 0.179 | 0.227 | 1.98 | 2.18 |

Latency is single-process computation only. It excludes network hops and real KMS round trips, so symmetric release is understated by the KMS call latency of a real deployment. The CP-ABE tail reflects cold keys: key generation plus a header opening once per principal, segment and epoch. All 83 benign denials are write operations (see R1-C2).

## Findings
1. **Risk gating with bound tokens** accounts for all gains against credential theft (64.8%), insider threat (66.6%) and API abuse (20% → 100%).
2. **Micro-segmentation** stops cross-segment lateral movement (50%).
3. **Data-layer encryption** stops lateral movement that bypasses the PEP within a segment (+25 points). Through AEAD it also detects content modification (33.4% of tampering).
4. **The Merkle log** is the only mechanism that detects deletion, reordering, rollback and substitution (33.4% → 100%).
5. **CP-ABE and risk-gated symmetric key release give identical security outcomes** on every one of the 2,500 instances (0 discordant pairs). CP-ABE adds about 150 ms at p99 (cold keys). Under the current trust model (CASA trusted, risk band relevant only to AUD), the testbed provides no evidence that CP-ABE adds a security property. This bears directly on R2-C4.
6. **Remaining gaps:** insider bulk reads (0%), stealthy credential theft (70% missed), and a compromised workload holding a cached key for its own segment (0%).
