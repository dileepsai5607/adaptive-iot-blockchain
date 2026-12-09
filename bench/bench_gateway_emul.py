"""E17: gateway write cost per protection mode on an emulated constrained gateway.

The gateway's local work per record (edge analysis, protection, Pedersen dealing of the key, signing
the three share deposits, sealing, hashing) is timed without the chain or the KRS network. Run it
twice: normally, and pinned to one core with AES-NI and PCLMULQDQ masked from OpenSSL
(`taskset -c 0`, `OPENSSL_ia32cap=~0x200000200000000`), the setting used for constrained devices.

Usage: python3 bench_gateway_emul.py LABEL      -> results/journal/e17_gateway_<LABEL>.json
"""
import json
import os
import statistics as st
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import crypto_modes as cm  # noqa: E402
import edge  # noqa: E402
from framework import Gateway, sha256  # noqa: E402
import share_delivery as sd  # noqa: E402
from storage import SQLStore  # noqa: E402

N = int(os.environ.get("N_GW", 2000))


class _Node:
    def __init__(self):
        self.enc = sd.NodeKey()


class _NoKRS:
    nodes = [_Node() for _ in range(3)]


def main(label):
    phe_pub, _ = cm.paillier_keygen(2048)
    gw = Gateway(None, None, _NoKRS(), phe_pub, SQLStore(":memory:"), None, load_fn=lambda: (0.8, 0.9, 1.0),
                 ipfs_threshold=10 ** 9)
    recs = edge.generate(N, seed=77)
    per = {}
    for r in recs:
        t0 = time.perf_counter()
        S, R, C, E = gw.analyse(r)
        t1 = time.perf_counter()
        env, dek = gw.protect(r, C, E)
        t2 = time.perf_counter()
        if dek is not None:
            gw.dealings.pop(r.data_id)        # Pedersen dealing and the delivery bundle are built in protect
        t3 = time.perf_counter()
        ref = gw.store(env)
        sha256(env, ref.encode())
        t4 = time.perf_counter()
        per.setdefault(cm.MODE_NAMES[E], []).append({"analyse": (t1 - t0) * 1e3, "protect": (t2 - t1) * 1e3,
                                                      "store_hash": (t4 - t3) * 1e3,
                                                      "total": (t4 - t0) * 1e3, "bytes": len(env)})
    out = {"label": label, "n": N, "cpus": len(os.sched_getaffinity(0)),
           "openssl_ia32cap": os.environ.get("OPENSSL_ia32cap", ""), "modes": {}}
    for m, rows in per.items():
        tot = sorted(x["total"] for x in rows)
        out["modes"][m] = {"n": len(rows), **{k: st.mean(x[k] for x in rows) for k in rows[0]},
                           "total_p95": tot[int(0.95 * len(tot)) - 1]}
    with open(os.path.join(ROOT, "results", "journal", f"e17_gateway_{label}.json"), "w") as f:
        json.dump(out, f, indent=1)
    for m, v in out["modes"].items():
        print(label, m, {k: round(x, 3) for k, x in v.items()})


if __name__ == "__main__":
    main(sys.argv[1])
