# R1-C5: Throughput and tail latency (testbed)

Script: `exp_performance.py` (seed 20261226, runtime 102 s). Raw output: `performance.json`. Log: `logs/R1C5_run.log`.
Original modules are used unchanged. Machine: 2 vCPU Intel Xeon @ 2.30 GHz, 7.8 GB, Python 3.13.18, Charm 0.62 + PBC. This is not the machine of the original E1–E7 runs (2.10 GHz, 7 GB), so absolute timings are not directly comparable with them; see REPRODUCIBILITY.md.

**Scope.** All figures are single-host, in-process computation. No network, API gateway, Lambda or KMS round trips are included, so they are **not comparable** with the AWS means in Table 10. The AWS prototype did not record tail latency.

## A. Per-request service time (ms, measured directly)
| Operation | n | mean | p50 | p95 | p99 |
|---|---|---|---|---|---|
| Risk decision + token signing | 3000 | 0.045 | 0.040 | 0.058 | 0.071 |
| Warm read (decision, PEP token check, cached σ, key regression, AES-GCM open 1 KB) | 3000 | 0.128 | 0.118 | 0.158 | 0.253 |
| Cold read, CP-ABE (decision, CASA token checks, BSW07 KeyGen + header open, record open) | 300 | 145.6 | 150.1 | 222.6 | 240.6 |
| Cold read, symmetric KEK release (no CP-ABE) | 1000 | 1.217 | 1.208 | 1.275 | 1.392 |
| Posting (decision, AES-GCM seal 1 KB, ledger append, evidence, batch signing) | 3000 | 0.150 | 0.142 | 0.184 | 0.222 |
| Client receipt verification (inclusion proof, 6000-entry log) | 3000 | 0.026 | 0.025 | 0.034 | 0.049 |
| Header sealing per segment and epoch (CASA, BSW07) | 50 | 17.8 | 17.7 | 18.4 | 19.6 |

Cold reads are sampled uniformly over the six role/segment read combinations.

**Correction to E7.** E7 reported a 13.3 ms median for postings. That figure included a CP-ABE key generation on every posting, caused by a cache-lookup mismatch in `exp_ledger.py`: the lookup key was `(u, e, rb)` but keys were stored as `(e, rb)`. With the key cached per principal and epoch as intended, a posting takes 0.142 ms (median); only the first posting of a principal in an epoch pays the cold-key cost. The cache lookup is fixed in `revised_version/exp_ledger.py`; E7 has not yet been re-run.

## B. Workload scenarios (20 req/s; 20,000 requests each; per-request latency composed from pool A)
Read share 90/70/50%; 10, 100 or 1000 principals; epoch length 300, 900 or 3600 s. A read is cold on the first access per (principal, role/segment, epoch). Principals and role/segment combinations are drawn uniformly, which is pessimistic for key caching. The full grid of 27 scenarios is in the JSON file. Selected rows (balanced 70/30):

| Principals | T_ep (s) | Cold reads (% of reads) | CP-ABE mean / p95 / p99 (ms) | CP-ABE 1-core capacity (req/s) | Symmetric mean / p95 / p99 (ms) | Symmetric 1-core capacity (req/s) |
|---|---|---|---|---|---|---|
| 10 | 900 | 0.86 | 1.01 / 0.18 / 0.29 | 990 | 0.14 / 0.18 / 0.35 | 7056 |
| 100 | 900 | 8.15 | 8.35 / 118.3 / 158.4 | 120 | 0.20 / 1.19 / 1.23 | 5079 |
| 1000 | 300 | 73.6 | 74.6 / 181.7 / 237.8 | 13 | 0.69 / 1.25 / 1.33 | 1448 |
| 1000 | 900 | 47.2 | 48.2 / 158.8 / 235.6 | 21 | 0.50 / 1.24 / 1.30 | 2022 |
| 1000 | 3600 | 38.3 | 39.4 / 156.1 / 230.3 | 25 | 0.43 / 1.23 / 1.29 | 2332 |

The read/write mix changes these values little. The number of principals and the epoch length decide the share of cold reads, and the cold-read share decides the tail.

**Validation by a real end-to-end run** (balanced, 20 principals, T_ep 300 s, 1500 requests, 120 cold reads):

| | mean | p50 | p95 | p99 |
|---|---|---|---|---|
| Measured end to end | 12.9 ms | 0.23 ms | 144.0 ms | 194.0 ms |
| Composed from pools | 11.5 ms | 0.13 ms | 120.9 ms | 170.0 ms |

The composition underestimates the tail by about 15%, because the real run also includes header sealing and tree-head signing on the request path.

## C. Throughput
Closed loop, measured, 8 s per run:

| Path | 1 process | 2 processes | Scaling |
|---|---|---|---|
| Warm read | 8,375 req/s | 14,082 req/s | 1.68× |
| Posting | 6,321 req/s | 11,222 req/s | 1.78× |

**Response time under Poisson load.** Discrete-event M/G/c simulation, 50,000 requests, driven by the service times of the reference scenario (balanced, 100 principals, T_ep 900 s):

| Release | Workers | Utilisation | Arrival rate (req/s) | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|---|---|
| CP-ABE | 1 | 0.3 / 0.6 / 0.8 / 0.9 | 36 / 72 / 96 / 108 | 0.14 / 58 / 172 / 343 | 189 / 414 / 868 / 1435 | 320 / 727 / 1220 / 1953 |
| CP-ABE | 2 | 0.3 / 0.6 / 0.8 / 0.9 | 72 / 144 / 192 / 216 | 0.14 / 0.16 / 75 / 158 | 121 / 210 / 426 / 702 | 186 / 355 / 602 / 990 |
| Symmetric | 1 | 0.3 / 0.6 / 0.8 / 0.9 | 1526 / 3052 / 4069 / 4578 | 0.14 / 0.22 / 0.77 / 1.58 | 1.22 / 1.96 / 3.73 / 7.37 | 1.73 / 3.16 / 5.95 / 10.5 |
| Symmetric | 2 | 0.3 / 0.6 / 0.8 / 0.9 | 3052 / 6104 / 8138 / 9156 | 0.14 / 0.16 / 0.32 / 0.81 | 1.19 / 1.22 / 1.95 / 3.69 | 1.26 / 1.72 / 3.01 / 5.27 |

## Findings
1. The warm path (decision, token check, cached key, record decryption) stays below 0.26 ms at p99, and postings below 0.23 ms. Throughput reaches 8.4k reads/s and 6.3k postings/s per core, and scales 1.7–1.8× on two cores.
2. Tail latency is governed entirely by cold CP-ABE reads (about 150 ms each). With 100 principals and 15-minute epochs, about 8% of reads are cold: p99 reaches 158 ms and one core serves about 120 req/s. With 1000 principals, 38–74% of reads are cold, and capacity falls to 13–25 req/s per core.
3. Under load, the CP-ABE tail grows quickly with queueing: p99 is 1.2 s at 80% utilisation of one core. Symmetric key release keeps p99 at or below 10.5 ms up to 90% utilisation.
4. Scalability is therefore limited by key issuance and header opening per principal, segment and epoch. It is not limited by the decision path, the envelope encryption or the Merkle log.
