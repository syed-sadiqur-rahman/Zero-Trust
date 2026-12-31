# Risk-Adaptive, Cryptographically Enforced Zero Trust Architecture for Cloud Financial Ledgers — Testbed and Data

This repository holds the code and data behind the article:

> *A Risk-Adaptive, Cryptographically Enforced Zero Trust Architecture for Cloud Financial Ledgers with Verifiable Integrity and Compliance Traceability.* Submitted to MDPI *information*, 2026 (revised version).

No external or public dataset was used. All data were generated with the testbed in this repository.

## What is here

```
zt-ledger-testbed/
├── code/                       All modules and experiment scripts (run them from this folder)
│   ├── ztcrypto.py             CP-ABE KEM (BSW07 / FAME on BN254), key regression, period-bounded key regression,
│   │                           AES-256-GCM + AES-KW, ECDSA P-256
│   ├── merkle.py               RFC 6962 Merkle tree; RFC 9162 inclusion/consistency verification
│   ├── entities.py             ATRE (risk-based PDP), CASA, Ledger, Anchor, Auditor, Client, BreakGlass
│   ├── ledger_ops.py           Ledger operations over encrypted records (Pedersen commitments, blind-index tags)
│   ├── exp_crypto.py           Experiments E1–E3 of the original submission
│   ├── exp_ledger.py           Experiments E4–E7 of the original submission
│   ├── exp_*.py, analysis_*.py Experiments added in the revision (listed in REPRODUCIBILITY.md)
│   ├── test_revised_core.py    Functional tests of the revised components
│   ├── compare_results.py      Compares the non-timing results of two result folders
│   └── results/                Outputs of every revision experiment (JSON, per-instance CSV), one folder per
│                               reviewer comment
├── data/
│   └── raw/                    Outputs of E1–E7 of the original submission
├── REPRODUCIBILITY.md          Scripts, seeds, outputs and environment of every experiment
├── requirements.txt
├── CITATION.cff
└── LICENSE
```

## Two configurations

- `Params()` reproduces the architecture of the original submission:
  - the original risk model;
  - CP-ABE key release;
  - one key-regression chain per segment;
  - periodic anchoring.
- `Params.revised()` is the architecture of the revised article:
  - risk model v2, with step-up for medium-risk writes and dual control for high-value postings;
  - risk-gated symmetric key release by CASA, with CP-ABE kept as an option;
  - period-bounded key regression with read windows;
  - re-wrapping after risk or role changes;
  - anchoring of every signed tree head;
  - break-glass emergency access.

After the revised components were integrated, every experiment of the original configuration was re-run and gave identical counts and decisions.

## The data

- Every count and decision follows from fixed random seeds and is reproducible.
- Timings depend on the hardware. Two machines were used:
  - original submission (E1–E7): 2 vCPU Intel Xeon @ 2.10 GHz, 7 GB RAM;
  - revision experiments: 2 vCPU Intel Xeon @ 2.30 GHz, 7.8 GB RAM.
- Software for both: Python 3.13, `cryptography` 50.0.1, `charm-crypto-framework` 0.62 with PBC and GMP.

### Earlier AWS prototype

The original submission also reported aggregate results from an AWS prototype. Its raw logs, configuration and per-instance outcomes are not available, so those results cannot be reproduced or verified, and the revised article does not use them for quantitative claims. All quantitative results in the revised article come from this testbed.

## Reproducing the results

### 1. System libraries (Debian/Ubuntu)

```bash
sudo apt-get install -y libgmp-dev libssl-dev flex bison autoconf automake libtool autoconf-archive
git clone https://github.com/Zero-Trust.git
cd pbc && ./setup && ./configure && make && sudo make install && sudo ldconfig && cd ..
```

### 2. Python packages

```bash
pip install -r requirements.txt
```

### 3. Run

```bash
cd code
python3 test_revised_core.py          # functional tests of the revised components
python3 <experiment>.py               # any experiment; seeds and output files are listed in REPRODUCIBILITY.md
REPS=20 python3 exp_crypto.py         # E1–E3 (original); writes results_crypto.json in code/
python3 exp_ledger.py                 # E4–E7 (original); writes results_ledger.json in code/, about 1.5 GB RAM
```

- Running a script overwrites its output files. Keep a copy if you want to compare with the published values, for example with `python3 compare_results.py <copy> results`.
- Charm prints `Policy not satisfied.` whenever a key that does not satisfy a policy is tried. This is expected in the stale-key tests.

## Notes

- Attack and benign request contexts are synthetic, so detection rates for credential theft and insider threat depend on the stated distributions.
- The outcomes for API abuse, lateral movement and tampering show which mechanism closes which attack path. They are not estimates of real-world detection rates.
- The KMS is represented by a mock interface that exposes only generate-MAC and sign.
- The testbed is a research prototype, not production software.

## Citation

If you use this code or data, please cite the article (see `CITATION.cff`).

## License

MIT — see `LICENSE`.
