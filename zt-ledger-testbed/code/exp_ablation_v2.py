"""Re-run of the R1-C3 ablation (same seed, same 2,500 attack instances, same 2,000 benign requests) with the
revised risk model of the testbed core (entities.ATRE with Params.revised()). Everything else is unchanged.
(First run used the stand-alone risk_v2_model.ATREv2; the core implementation must give identical outcomes.)"""
import os, exp_ablation as A
from entities import ATRE, Params
PR = Params.revised()
A.atre = ATRE(PR, lambda ev: None); A.casa.atre = A.atre
A.OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "R1C3_v2"); os.makedirs(A.OUT, exist_ok=True)
print("risk model v2 (core), tau_m reads", PR.tau_m_read, "writes", PR.tau_m_write)
A.main()
