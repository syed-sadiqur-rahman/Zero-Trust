# R2-C8: Revised risk model (value separated from suspicion)

Script: `exp_risk_v2.py`, which uses the same populations as `exp_risk_sensitivity.py` (seed 20261224) and calibrates on an independent benign sample (seed + 99). Raw output: `risk_v2.json`.

## Functions, made explicit (as in `ATRE.components`)
- F_s(v): empirical CDF (percentile) of the transaction value within the segment's history.
- g(c): resource-class score, 0.3 for all ledger segments in the testbed.
- h(o): read 0.1, report 0.3, post 0.6, approve 0.7.

## Model v1 (original) vs v2 (revised)
- **v1:** r_t = max(F_s, g, h) enters R. Medium-band writes are denied.
- **v2:** the suspicion score R2 uses r_t2 = max(g, h), with no value percentile. A medium band means step-up for reads and writes alike. The value escalates the required assurance for writes: F_s ≥ 0.80 requires step-up, and F_s ≥ 0.95 requires dual control (the entry is held for an independent second approver).
- **Step-up thresholds for v2** were calibrated on an independent benign sample, to the original benign challenge budget of 3.25% per operation class: τ_m = 0.1755 for reads and 0.3209 for writes. τ_h stays at 0.66.

## Results (20,000 benign requests, of which 3,299 are writes; 5,000 per attack profile)
| | v1 original | v2 revised |
|---|---|---|
| Benign denied | 656 (3.3%), all writes: 19.9% of legitimate writes | **0** |
| Benign step-up | 542 | 1,182 (618 reads = 3.7%; 564 writes) |
| Benign held for dual control | 0 | 190 (5.8% of writes, top 5% by value) |
| Credential theft, unmanaged device: blocked | 99.8% | 100% |
| Credential theft, stealthy: blocked | 32.4% | **73.4%** |
| Insider bulk reads: blocked | 0% | 0% |
| Insider high-value posting: blocked or held | 100% (by denying every high-value write) | 49.2% (dual control at the top 5%); 100% with dual control at the top 10% |
| Insider normal posting: blocked or held | 18.3% | 5.0% |

**Benign writes by value decile (v1 → v2):**
- 0.7–0.8: denied 43 → 0
- 0.8–0.9: denied 210 of 314 → all 314 served after step-up
- 0.9–1.0: denied 359 of 359 → 169 served after step-up, 190 held for dual control

**Value tiers (trade-off), all at the calibrated τ_m:**

| Step-up from / dual control from | Benign writes with step-up | Benign writes held for dual control | Insider fraud stopped |
|---|---|---|---|
| 0.80 / 0.90 | 395 | 359 (10.9%) | 100% |
| 0.80 / 0.95 | 564 | 190 (5.8%) | 49.2% |
| 0.80 / 0.99 | 720 | 34 (1.0%) | 9.5% |

**ROC AUC (benign vs attack, same operation class):**

| Profile | Original R1 | Suspicion score R2 |
|---|---|---|
| Stealthy credential theft | 0.775 | 0.958 |
| Insider bulk reads | 0.838 | 0.976 |
| Insider high-value posting | 0.962 | 0.592 |
| Unmanaged credential theft | 1.0 | 1.0 |

The insider high-value posting drops to 0.592 because value no longer counts as suspicion; dual control handles it instead. The ROC points for R2 are in the JSON file.

## Interpretation
- Removing the value percentile from the score eliminates all false denials. It also makes the score a better detector of suspicious behaviour, because value noise had been masking the behavioural signals.
- High-value fraud by an insider who can complete step-up is not a risk-scoring problem. It is handled by dual control, whose threshold is an explicit business trade-off between approval burden and fraud coverage.
- Insider bulk reads remain unstopped by gating; monitoring is required (R2-C3).
- All contexts are synthetic, and the τ_m values are calibrated on synthetic benign traffic. A deployment would calibrate on labeled institutional data using the same procedure.
