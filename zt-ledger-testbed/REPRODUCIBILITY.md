# Reproducibility manifest (revised testbed)

All scripts are in `code/` and must be run from that folder; output paths below are relative to `code/`.
The outputs of E1–E7 of the original submission are in `data/raw/`.

## Environment (measured on the machine used for all runs)

- python: 3.13.18
- os: Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39
- cpu: Intel(R) Xeon(R) Processor @ 2.30GHz
- vcpus: 2
- mem_gb: 7.8
- cryptography: 50.0.1
- numpy: 2.5.3
- scipy: 1.18.1
- charm-crypto-framework: 0.62
- PBC library: built from source, github.com/blynn/pbc

## Two configurations of the testbed core
`entities.Params()` reproduces the ORIGINAL architecture of the submitted manuscript (risk model v1, CP-ABE key
release, one key-regression chain per segment, anchoring every Δ_a). `entities.Params.revised()` is the REVISED
architecture: risk model v2 (suspicion score, calibrated τ_m 0.175/0.321, step-up for writes, dual control from the
95th value percentile; `ATRE.second_approval`), risk-gated symmetric key release with the access matrix
(`CASA.release`, `CASA.permitted`), period-bounded key regression with L = 96 (`ztcrypto.PeriodKeyRegression`, KMS seed
function supported), read windows (`CASA.grant_periods`), re-wrapping (`Ledger.rewrap`), every signed tree head
anchored, and break-glass (`entities.BreakGlass`). Ledger operations over encrypted records are in `ledger_ops.py`.
`test_revised_core.py` checks these components (14/14 pass, `results/core_revised_tests.json`).

Regression check after the integration: every experiment of the original configuration was re-run and gave
identical non-timing results (`compare_results.py <copy of results before> results`); the v2 ablation computed with the core implementation is
identical, instance by instance, to the first run with the stand-alone `risk_v2_model.py`.

## Experiments

| Script | Seed | Outputs | Addresses |
|---|---|---|---|
| `exp_risk_sensitivity.py` | 20261224 | `results/R1C2/` | R1-C2, R2-C8 |
| `exp_ablation.py` | 20261225 | `results/R1C3/` | R1-C3, R2-C1, R2-C3 |
| `analysis_false_positives.py` | (reuses R1C2, R1C3) | `results/R1C4/` | R1-C4 |
| `exp_performance.py` | 20261226 | `results/R1C5/` | R1-C5, R2-C2 |
| `exp_compliance.py` | 20261227 | `results/R1C6/` | R1-C6, R2-C12 |
| `exp_history.py` | 20261228 | `results/R1C7/` | R1-C7, R2-C6 |
| `stats_detection.py` | — | `results/R2C1/` | R2-C1 |
| `analysis_aws_latency.py` | (reuses R1C5) | `results/R2C2/` | R2-C2 |
| `exp_monitoring_baseline.py` | (reuses R1C3) | `results/R2C3/` | R2-C3 |
| `exp_policy_matrix.py` | — | `results/R2C4/` | R2-C4 |
| `kms_custody.py` | — | `results/R2C5/` | R2-C5 |
| `exp_time_window.py` | 20261229 | `results/R2C6/` | R2-C6 |
| `exp_ledger_ops.py` | 20261230 | `results/R2C7/` | R2-C7 |
| `exp_risk_v2.py` | 20261224 (+99 calibration) | `results/R2C8/` | R2-C8 |
| `exp_e7_revised.py` | 20261231 | `results/R2C10/e7_revised.json` | R2-C10 (original architecture) |
| `exp_integrity.py` | 20270101 | `results/R2C11/` | R2-C11 |
| `exp_availability.py` | 20270102 | `results/R2C13/` | R2-C13 |
| **Revised architecture (`Params.revised()`)** | | | |
| `exp_ablation_v2.py` | 20261225 | `results/R1C3_v2/` | R1-C3, R2-C1, R2-C3 |
| `exp_monitoring_baseline_v2.py` | (reuses R1C3_v2) | `results/R2C3/monitoring_baseline_v2.json` | R2-C3 |
| `make_v2_tables.py` | (reuses R1C3_v2, R2C8) | `results/R2C1/testbed_table9_v2.json`, `results/R1C4/false_positives_v2.json` | R2-C1, R1-C4 |
| `exp_e7_v2.py` | 20261231 | `results/R2C10/e7_revised_architecture.json` | E7, R2-C10 |
| `exp_compliance_v2.py` | 20261227 | `results/R1C6/compliance_revised_architecture.json` | R1-C6, R2-C12 |
| `exp_perf_v2_micro.py` | 20270103 | `results/R1C5/perf_revised_micro.json` | R1-C5 |
| `test_revised_core.py` | — | `results/core_revised_tests.json` | functional tests |

Run any script from this folder with `python3 <script>`. All randomness uses fixed seeds. Wall-clock timings vary by machine; counts and decisions are deterministic.

## Original files
Original testbed and manuscript are unchanged in `../original/`, with SHA-256 checksums in `../ORIGINAL_SHA256.txt`. Code changes in this folder are listed in `../CHANGELOG.md` (entities.py: poster field in evidence and the revised components behind `Params.revised()`; ztcrypto.py: `PeriodKeyRegression`; exp_ledger.py: writer key-cache fix).

## Not reproducible
The AWS prototype runs. Only the aggregate figures reported in the submitted manuscript exist; configuration
parameters (weights, token lifetime, epoch, batch, anchor interval), benign-traffic volume, attack scripts, raw logs
and per-instance outcomes are not available. All quantitative results of the revised manuscript come from the testbed.
