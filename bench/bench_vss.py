"""E19: Pedersen VSS micro-costs (deal, verify one share, reconstruct), normal and constrained (run under
taskset -c 0 with OPENSSL_ia32cap masked for the constrained label)."""
import json, os, sys, time, statistics as st
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import pedersen_vss as vss  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
N = 2000
label = sys.argv[1]
sk = Ed25519PrivateKey.generate(); pk = sk.public_key()
res = {"deal": [], "verify": [], "reconstruct": [], "sign3": [], "verify_sig": []}
for _ in range(N):
    k = vss.new_key()
    t0 = time.perf_counter(); c, sh = vss.deal(k); t1 = time.perf_counter()
    ok = vss.verify_share(c, *sh[0]); t2 = time.perf_counter()
    K, r0 = vss.reconstruct(sh[:2]); t3 = time.perf_counter()
    sigs = [sk.sign(c + bytes([s[0]]) + s[1].to_bytes(32, "big") + s[2].to_bytes(32, "big")) for s in sh]; t4 = time.perf_counter()
    pk.verify(sigs[0], c + bytes([sh[0][0]]) + sh[0][1].to_bytes(32, "big") + sh[0][2].to_bytes(32, "big")); t5 = time.perf_counter()
    assert ok and K == k
    for name, dt in zip(res, [t1 - t0, t2 - t1, t3 - t2, t4 - t3, t5 - t4]):
        res[name].append(dt * 1e3)
out = {"label": label, "n": N, "cpus": len(os.sched_getaffinity(0)), "header_bytes_vc": 66,
       "ms": {k: {"mean": st.mean(v), "median": st.median(v), "p95": sorted(v)[int(0.95 * N) - 1]} for k, v in res.items()}}
json.dump(out, open(os.path.join(ROOT, "results", "journal", f"e19_vss_{label}.json"), "w"), indent=1)
print(label, {k: round(v["mean"], 4) for k, v in out["ms"].items()})
