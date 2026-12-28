"""E19: Pedersen VSS and share-delivery micro-costs (deal, delivery bundle, open one entry, verify one share,
reconstruct, complaint proof and its check), normal and constrained (both pinned to one core; the
constrained label masks AES-NI and PCLMULQDQ from OpenSSL)."""
import json, os, sys, time, statistics as st
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import pedersen_vss as vss  # noqa: E402
import share_delivery as sd  # noqa: E402
N = 2000
label = sys.argv[1]
keys = [sd.NodeKey() for _ in range(3)]
pubs = [k.P for k in keys]
did = os.urandom(32)
res = {"deal": [], "bundle": [], "open_entry": [], "verify": [], "reconstruct": [], "complaint": [], "complaint_check": []}
for _ in range(N):
    k = vss.new_key()
    t0 = time.perf_counter(); c, sh = vss.deal(k); t1 = time.perf_counter()
    b = sd.make_bundle(pubs, did, c, sh); t2 = time.perf_counter()
    e = sd.entries(b)[0]
    yz, _ = sd.open_entry(keys[0], e, did, c, 1); t3 = time.perf_counter()
    ok = vss.verify_share(c, 1, *yz); t4 = time.perf_counter()
    K, r0 = vss.reconstruct(sh[:2]); t5 = time.perf_counter()
    ev = sd.complaint(keys[0], e, did, c, 1); t6 = time.perf_counter()
    held = sd.complaint_holds(keys[0].P, e, ev, did, c, 1); t7 = time.perf_counter()
    assert ok and K == k and not held
    for name, dt in zip(res, [t1 - t0, t2 - t1, t3 - t2, t4 - t3, t5 - t4, t6 - t5, t7 - t6]):
        res[name].append(dt * 1e3)
out = {"label": label, "n": N, "cpus": len(os.sched_getaffinity(0)), "header_bytes_vc": 66, "header_bytes_dh": 32, "bundle_bytes": len(b),
       "ms": {k: {"mean": st.mean(v), "median": st.median(v), "p95": sorted(v)[int(0.95 * N) - 1]} for k, v in res.items()}}
json.dump(out, open(os.path.join(ROOT, "results", "journal", f"e19_vss_{label}.json"), "w"), indent=1)
print(label, {k: round(v["mean"], 4) for k, v in out["ms"].items()})
