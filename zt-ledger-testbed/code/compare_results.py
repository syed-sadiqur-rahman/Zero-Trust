import json, os, sys, re
A, B = sys.argv[1], sys.argv[2]
TIMING = re.compile(r'(ms|latency|runtime|seconds|_s$|us_per|time|throughput|cost|mean|p50|p95|p99|max|median|std|per_s|rps)', re.I)
def strip(x):
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if not TIMING.search(k)}
    if isinstance(x, list): return [strip(v) for v in x]
    return x
for root, _, fs in os.walk(A):
    for f in fs:
        if not f.endswith('.json'): continue
        pa = os.path.join(root, f); pb = os.path.join(B, os.path.relpath(pa, A))
        if not os.path.exists(pb): print('MISSING', pb); continue
        try: a, b = strip(json.load(open(pa))), strip(json.load(open(pb)))
        except Exception as e: print('ERR', pa, e); continue
        print(('SAME ' if a == b else 'DIFF ') + os.path.relpath(pa, A))
