# R2-C1: Impossible detection rates in Table 9

Script: `stats_detection.py`. Audit output: `table9_audit.json`. When the real integer counts are supplied (`python3 stats_detection.py counts.csv`), it recomputes the whole table: Wilson 95% CIs, two-proportion z with Holm correction, Cohen's h, miss reduction, the pooled rates, and exact McNemar tests if per-instance pairing is available. Unit check: the only fully integer row (lateral movement, 297/500 and 437/500) reproduces the published CIs, z, h and miss reduction exactly (PASS).

## Audit of the published table
| Category | B0 % → count | ZTA % → count |
|---|---|---|
| Credential theft | 67.2 → 336 | **89.3 → 446.5** |
| Insider threat | **61.5 → 307.5** | 85.6 → 428 |
| Data tampering | **82.3 → 411.5** | 94.2 → 471 |
| API abuse | 66.8 → 334 | **88.7 → 443.5** |
| Lateral movement | 59.4 → 297 | 87.4 → 437 |

- The reviewer is correct: four of the ten cells cannot come from 500 trials.
- All published CIs, z statistics, effect sizes and miss reductions were computed from the **percentages**, i.e. from fractional counts. Recomputing them from the published percentages reproduces every published value exactly. The statistics are therefore arithmetically consistent with the percentages, but they inherit the impossible counts.
- **Pattern to check in the original records.** The half-counts cancel in the totals: 307.5 + 411.5 = 719 and 446.5 + 443.5 = 890. The pooled totals are therefore whole numbers (1686/2500 = 67.44% and 2226/2500 = 89.04%), even though four cells are not. This suggests the per-category values were rounded, edited or derived separately from the totals. The original records are needed to establish which.
- **Rounding sensitivity (not data).** For every admissible pair of whole numbers within ±0.5 of the implied counts, z stays between 5.80 and 10.02, and every difference remains significant. This shows only that the conclusion does not hinge on the rounding. It does not replace the real counts and must not be reported as results.

## What is needed
For each category and configuration, the integer count of detected attacks out of 500. Ideally also the per-instance outcomes (which instances each configuration detected), because the same attacks were presumably run against both configurations and a paired McNemar test would then be appropriate (R2-C9).

## Replacement evaluation (testbed, integer counts)
Source: `exp_ablation.py` (seed 20261225). The same 2,500 instances were run against C0 (IAM+MFA baseline) and C5 (full framework). Output: `testbed_table9.json`; per-instance outcomes in `results/R1C3/per_instance.csv`.

| Category | B0 detected / 500 | ZTA detected / 500 | Δ (pp) | h | Miss red. (%) | Only B0 / only ZTA | Exact McNemar p | Outcome type |
|---|---|---|---|---|---|---|---|---|
| Credential theft | 0 [0.0, 0.8] | 324 (64.8%) [60.5, 68.9] | +64.8 | 1.87 | 64.8 | 0 / 324 | 6e-98 | prevention |
| Insider threat | 0 | 333 (66.6%) [62.4, 70.6] | +66.6 | 1.91 | 66.6 | 0 / 333 | 1e-100 | prevention |
| Data tampering | 0 | 500 (100%) [99.2, 100] | +100 | 3.14 | 100 | 0 / 500 | 6e-151 | post-event detection |
| API abuse | 100 (20.0%) [16.7, 23.7] | 500 (100%) | +80.0 | 2.21 | 100 | 0 / 400 | 8e-121 | prevention |
| Lateral movement | 0 | 375 (75.0%) [71.0, 78.6] | +75.0 | 2.09 | 75.0 | 0 / 375 | 3e-113 | prevention |
| Pooled | 100 / 2,500 (4.0%) | 2,032 / 2,500 (81.3%) | +77.3 | — | 80.5 | — | — | — |

These figures are not comparable with the AWS rates:
- The testbed baseline has no monitoring.
- The credential-theft and insider contexts are synthetic.
- API, lateral and tampering outcomes follow from which mechanisms are enabled.
