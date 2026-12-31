# R1-C2: Sensitivity of the risk model to weights and thresholds (testbed)

Script: `exp_risk_sensitivity.py` (seed 20261224, runtime ≈4 s). Raw outputs: `risk_sensitivity.json`, `threshold_grid.csv` (1,075 threshold pairs), `run_log.txt`.
Risk model: the original `ATRE.components` and `ATRE.weights` from `entities.py`, unchanged. Decision rule check: 3000/3000 decisions identical to `ATRE.decide`.

**Scope.** All request contexts are synthetic, with the distributions defined in the script. The results describe how the model behaves; they are **not** a re-measurement of the AWS detection or false-positive rates.

## Populations
| Population | n | Definition |
|---|---|---|
| benign | 20,000 | E7 benign generator (FA/SA/IA, role-permitted operations), value percentile F_s ~ U(0,1) |
| benign_E7cap | 20,000 | same, value percentile capped at 0.5 as in E7 |
| ct_unmanaged | 5,000 | credential theft, E7 elevated-risk profile; attacker cannot complete step-up |
| ct_stealthy | 5,000 | credential theft from a compliant device, z ~ \|N(1.5,1)\|; cannot complete step-up |
| ins_exfil | 5,000 | insider bulk reads, z ~ \|N(2,1)\|; completes step-up |
| ins_fraud | 5,000 | insider posting in the top 10% of value, z ~ \|N(1,1)\|; completes step-up |
| ins_lowslow | 5,000 | insider posting with normal behaviour and value; completes step-up |

## Base configuration (τ_m = 0.33, τ_h = 0.66, w⁰ = (0.30, 0.20, 0.30, 0.20), η = 0.10)
| Population | Allow % | Challenge % | Deny (write, mid band) % | Deny (R > τ_h) % | Blocked % |
|---|---|---|---|---|---|
| benign | 94.0 | 2.7 | 3.3 | 0.0 | — |
| benign_E7cap | 99.8 | 0.0 | 0.2 | 0.0 | — |
| ct_unmanaged | 0.2 | 72.6 | 0.0 | 27.3 | 99.8 |
| ct_stealthy | 67.6 | 32.4 | 0.0 | 0.0 | 32.4 |
| ins_exfil | 55.7 | 44.3 | 0.0 | 0.0 | 0.0 |
| ins_fraud | 0.0 | 0.0 | 100.0 | 0.0 | 100.0 |
| ins_lowslow | 81.7 | 0.0 | 18.3 | 0.0 | 18.3 |

All 656 benign denials are postings or approvals: 656/3299 legitimate writes = 19.9% [18.6, 21.3] (post 431/2217, approve 225/1082). By value decile: 0.7–0.8: 43/335; 0.8–0.9: 210/314; 0.9–1.0: 359/359.

## τ_m (τ_h = 0.66), counts with Wilson 95% CI
| τ_m | Benign denied | Benign challenged | CT stealthy blocked | CT unmanaged blocked | Insider fraud blocked |
|---|---|---|---|---|---|
| 0.23 | 3263 (16.3 [15.8, 16.8]) | 5863 (29.3) | 3521 (70.4) | 5000 (100.0) | 5000 (100.0) |
| 0.28 | 1586 (7.9 [7.6, 8.3]) | 3151 (15.8) | 2555 (51.1) | 4997 (99.9) | 5000 (100.0) |
| **0.33** | **656 (3.3 [3.0, 3.5])** | **542 (2.7)** | **1620 (32.4)** | **4992 (99.8)** | **5000 (100.0)** |
| 0.38 | 147 (0.7 [0.6, 0.9]) | 46 (0.2) | 844 (16.9) | 4946 (98.9) | 3421 (68.4) |
| 0.43 | 14 (0.1 [0.0, 0.1]) | 3 (0.0) | 352 (7.0) | 4802 (96.0) | 842 (16.8) |

## τ_h (τ_m = 0.33)
Benign outcomes are unchanged for τ_h ≥ 0.44. Insider bulk reads (step-up completed) are blocked only by τ_h: 1037/5000 (20.7%) at τ_h = 0.40, 605 (12.1%) at 0.44, 148 (3.0%) at 0.50, 0 at 0.60 and above.

## Weights (τ_m = 0.33, τ_h = 0.66); blocked % or benign denied %
| Weights | Benign | CT unmanaged | CT stealthy | Ins. exfil | Ins. fraud | Ins. low-slow |
|---|---|---|---|---|---|---|
| base (.30,.20,.30,.20) | 3.3 | 99.8 | 32.4 | 0.0 | 100.0 | 18.3 |
| equal (.25 each) | 1.0 | 99.4 | 17.1 | 0.0 | 73.3 | 4.9 |
| behaviour-heavy (.40,.20,.20,.20) | 0.3 | 99.9 | 23.1 | 0.0 | 40.3 | 1.2 |
| device-heavy | 0.2 | 97.3 | 2.5 | 0.0 | 9.2 | 0.1 |
| transaction-heavy | 9.1 | 99.5 | 41.1 | 0.0 | 100.0 | 33.5 |
| threat-heavy | 0.1 | 98.5 | 8.5 | 0.0 | 11.7 | 0.1 |

Random perturbation (500 Dirichlet draws around w⁰, concentration 50, per-weight SD 0.05–0.07), 5th–95th percentile: benign denied 0.3–10.3%; CT stealthy blocked 14.1–48.8%; insider fraud 33.6–100%; insider low-slow 0.7–39.6%; CT unmanaged 98.9–99.9%; insider exfil 0.0–0.2%.

η (write weight step): benign denied 0.6% (η = 0), 2.1% (0.05), 3.3% (0.10), 5.5% (0.20); insider fraud blocked 58.5 / 95.5 / 100 / 100%. Elevated threat level (κ = 1): benign 2.0%, CT stealthy 26.6%, insider fraud 94.8%.

## Threshold-free separability (AUC, benign vs attack, same operation class)
| Profile | R | r_b | r_d | r_t | r_th |
|---|---|---|---|---|---|
| ct_unmanaged (read) | 1.000 | 1.000 | 0.962 | 0.503 | 0.998 |
| ct_stealthy (read) | 0.775 | 0.919 | 0.474 | 0.498 | 0.920 |
| ins_exfil (read) | 0.838 | 0.983 | 0.474 | 0.498 | 0.497 |
| ins_fraud (write) | 0.962 | 0.768 | 0.474 | 0.944 | 0.504 |
| ins_lowslow (write) | 0.411 | 0.504 | 0.474 | 0.418 | 0.498 |

For ct_stealthy and ins_exfil, r_b alone separates better than the combined score R: averaging dilutes the informative signal.

## Interpretation
1. τ_m is the operative threshold. Moving it by ±0.05 changes benign denials by a factor of 2.4–4.5 and stealthy credential-theft blocking from 32.4% to 16.9–51.1%.
2. At 0.66, τ_h almost never acts: it denies only requests that step-up would already stop, and it never stops an insider who can complete step-up.
3. The outcomes depend strongly on the weights, so the values are not robust. They were hand-set, not calibrated.
4. Structural blocking of legitimate high-value writes is confirmed (R2-C8). The 100% "blocking" of insider fraud is the same value rule, not discrimination between fraud and legitimate activity. E7 hid this because it capped benign values at 0.5.
