# R1-C6 / R2-C12: Compliance evidence vs. control effectiveness (testbed)

Script: `exp_compliance.py` (seed 20261227, runtime 117 s). Raw output: `compliance.json`. Log: `logs/R1C6_run.log`.

**Code change.** The original decision evidence did not record who posted an entry, so the segregation-of-duties procedure in Table 6 ("confirm poster ≠ approver") could not be carried out from the evidence. `revised_version/entities.py` now adds a `poster` field to decision evidence. Decisions themselves are unchanged.

**Design.** Each run is a workload of 400 requests: 6 principals in 4 roles (including SYS), about 10% out-of-role requests, about 8% elevated-risk contexts, step-ups, self-approval attempts, postings and two policy changes. Every evidence record is committed to the Merkle log, and tree heads are signed and anchored. An automated auditor then runs the verification procedure of each Table 6 objective on the committed evidence:
- **ACC:** granted (role, segment, operation) against the directory and role policy
- **SOD:** no approval granted to the poster of the entry
- **ENC:** every record row holds ciphertext, wrapped key and nonce, and no plaintext
- **MFA:** every medium-band key is preceded by a STEP-UP decision
- **CHG:** every key was issued under the policy version current at that time
- **INT:** tree-head signatures, monotonic sizes, match with the anchor, consistency between heads, and the recomputed root
- **MON:** every record has a decision, a write record and a verified inclusion proof; every key issuance has a logged decision

## Results
| Condition | Runs | Result |
|---|---|---|
| Clean runs (no injected failure) | 40 | 0 runs with any finding (no false alarms) |
| Evidence coverage (objectives with at least one evidence type and an executable procedure) | — | 7/7 |

**Seeded control failures** (one per run; injected as a faulty or compromised component would produce it):

| Objective | Injected failure | Detected by its procedure | Also flagged by |
|---|---|---|---|
| ACC | token and key granted for an operation outside the role | 40/40 | — |
| SOD | self-approval granted | 40/40 | — |
| ENC | record stored in plaintext | 40/40 | — |
| MFA | medium-band key issued without a step-up decision | 40/40 | — |
| CHG | key issued for a token of a superseded policy version | 40/40 | — |
| INT | committed record modified after anchoring | 40/40 | MON 40/40 (broken inclusion) |
| MON | key issued with no logged decision | 40/40 | — |
| *Limitation:* MFA | PDP logs a step-up that never took place | **0/40** | none |

## Interpretation
- Each procedure is designed for the failure seeded into it, so 40/40 shows that the evidence is sufficient and the procedures can be executed. It does not estimate how often real failures would be caught.
- The forged step-up test marks the boundary. The evidence is only as trustworthy as the component that writes it. A step-up that is asserted but never performed cannot be detected without an independent record from the identity provider.
- These results show evidence generation and auditability. They do **not** show the operating effectiveness of SOX controls, which an external auditor assesses through tests over a period of operation.
- The 97.6% SOX figure from the AWS prototype came from manual mapping. It has no documented numerator or denominator and no inter-rater measure, so it cannot be reproduced from the available material.
