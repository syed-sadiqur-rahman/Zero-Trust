# R2-C13: Literature search log (revision, 2026-12-28)

**Status.** These are targeted searches, run with a web search engine to locate and verify the specific works the reviewer named. They are **not** a systematic review. The authors still need to run the systematic protocol below in bibliographic databases and record the hit counts before the novelty statements can rest on it.

## Targeted searches run and works verified (with DOI or official record)
| Topic | Query (summary) | Work verified |
|---|---|---|
| Revocable ABE | Sahai Seyalioglu Waters dynamic credentials ciphertext delegation | Sahai, Seyalioglu, Waters, CRYPTO 2012, LNCS 7417, 199–217, doi:10.1007/978-3-642-32009-5_13 (revocable storage, ciphertext delegation) |
| Revocable ABE | Hur Noh attribute-based access control efficient revocation | Hur, Noh, IEEE TPDS 22(7), 2011, doi:10.1109/TPDS.2010.203 |
| Time-bound ABE | TAFC time and attribute factors combined access control | Hong et al., IEEE TSC 13(1):158–171, 2020, doi:10.1109/TSC.2017.2682090 |
| ABE in healthcare (incl. revocation, break-glass) | scalable secure sharing personal health records ABE | Li, Yu, Zheng, Ren, Lou, IEEE TPDS 24(1):131–143, 2013, doi:10.1109/TPDS.2012.97 |
| ABE in healthcare | comparison of ABE schemes healthcare | Walid, Joshi, Choi, Sci. Rep. 14:7147, 2024, doi:10.1038/s41598-024-57692-w |
| Zero Trust in healthcare | zero trust context-aware access healthcare cloud | Al-hammuri, Gebali, Kanan, AI 5:1111–1131, 2024, doi:10.3390/ai5030055 (ZTCloudGuard) |
| Zero Trust + ABE in IoT | zero trust attribute-based encryption IoT | Son et al., IEEE Access 12:154066–154079, 2024, doi:10.1109/ACCESS.2024.3484522; Awan et al., Information 14(2):129, 2023, doi:10.3390/info14020129 (ZAIB) |
| Verifiable ledger services | Confidential Consortium Framework | Howard et al., PVLDB 17(2):225–240, 2023, doi:10.14778/3626292.3626304 |
| Encrypted databases | CryptDB | Popa et al., SOSP 2011, 85–100, doi:10.1145/2043556.2043566 |
| Enclave databases | EnclaveDB | Priebe, Vaswani, Costa, IEEE S&P 2018, 264–278, doi:10.1109/SP.2018.00025 (confirmed via dblp) |
| Emergency access | break-glass access control | Brucker, Petritsch, SACMAT 2009, 197–206, doi:10.1145/1542207.1542239 |

Already in the reference list and relevant: Bethencourt et al. 2007; Yu et al. 2010; FAME; SQL Ledger (Antonopoulos et al.); Hyperledger Fabric; SGX (Costan and Devadas); RFC 6962/9162; Crosby and Wallach.

## Proposed systematic protocol (to be run by the authors)
- **Databases:** Scopus, IEEE Xplore, ACM Digital Library, Web of Science, IACR ePrint (cryptography), arXiv (cs.CR).
- **Period:** 2007 (BSW07) to the date of the search.
- **Query blocks**, combined with AND across blocks and OR within a block:
  - (B1) "zero trust" OR "risk-adaptive" OR "risk-based access control" OR "continuous authorization"
  - (B2) "attribute-based encryption" OR "CP-ABE" OR "key release" OR "envelope encryption" OR "cryptographic access control"
  - (B3) ledger OR "financial" OR "accounting" OR "audit log" OR "Merkle" OR "transparency log"
  - Searches: B1∧B2, B2∧B3, B1∧B3 and B1∧B2∧B3.
- **Inclusion:** peer-reviewed; proposes or evaluates an architecture or scheme that releases decryption capability or data subject to an authorization decision, or provides verifiable integrity for financial or ledger data.
- **Exclusion:** no technical design; no evaluation; not in English.
- **Record:** hits per database and query, after deduplication, after title/abstract screening, after full-text screening (PRISMA-style counts). Two authors screen independently; disagreements resolved by discussion.
- **Report:** the counts and the final included set in an appendix; novelty statements are then phrased relative to that set.
