# Re-run with risk model v2 (2026-12-30)

Decisions adopted by the authors: risk model v2; CP-ABE claim narrowed (symmetric release default); history fixes, ledger operations and break-glass added; title changed; 97.6% figure removed. All evidence is from the testbed. No AWS raw records are available.

Model: `risk_v2_model.py` (ATREv2).
- Suspicion score without the value percentile.
- Calibrated τ_m: 0.175 for reads, 0.321 for writes. τ_h = 0.66.
- Writes: step-up from the 80th value percentile; dual control from the 95th.

## Ablation (exp_ablation_v2.py, seed 20261225; same 2,500 instances)
| Config | Cred. theft | Insider | API | Lateral | Tampering |
|---|---|---|---|---|---|
| C0 baseline | 0 | 0 | 100 | 0 | 0 |
| C1 + risk gating | 424 | 240 | 500 | 0 | 0 |
| C5 full | 424 | 240 | 500 | 375 | 500 |

- Original model, for comparison: credential theft 324, insider 333.
- Insider breakdown (v2): bulk reads 0/167; high-value postings 74/167, stopped by dual control; self-approval 166/166.
- Pooled C5: 2,039/2,500 = 81.6%. All McNemar tests C0→C5: p < 1e-72.
- CP-ABE vs symmetric release: 0 discordant pairs. Benign p99: 150.7 ms vs 1.20 ms.

## Benign (2,000 requests)
- v2: 0 denied by the rule; 138 challenged, of which 12 failed (simulated 10% step-up failure); 19 held for a second approval.
- Original model: 83 denied, 59 challenged.

Population of 20,000 (exp_risk_v2.py):
- 0 benign writes denied (original model: 656/3,299).
- 1,182 step-ups; 190 held for dual control (5.8% of writes).

## Monitoring baseline (exp_monitoring_baseline_v2.py)
- Credential theft: monitoring alerts on exactly the 424 attacks that gating stops.
- Insider: monitoring alerts on 330 (151 bulk reads, 167 high-value postings, 12 self-approvals); gating stops 240. McNemar p = 7e-6.
