"""Before/after cost of masking the tag bit with ok (and H, M in GCM-opt): the pre-fix circuits
(*_v0.mpc, commit 1c248b6) and the current ones are run alternately, batches of 256 records,
malicious-rep-bin on loopback, so that drift of the host affects both alike.
Usage: python3 bench/bench_mask_ab.py out.jsonl [reps]"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
import conformance_mpc as cmpc  # noqa: E402
from bench_payload import records  # noqa: E402

orig = cmpc._compile
VARIANT = {"v": "new"}


def comp(name, *args):
    if VARIANT["v"] == "old" and name in ("gcm_full", "ascon_loop", "gcm_tag"):
        name = name + "_v0"
    return orig(name, *args)


cmpc._compile = comp
out, reps = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 5
checks = [("gcm", "full", cmpc.check_gcm_full), ("ascon", "full", cmpc.check_ascon_loop), ("gcm", "opt", cmpc.check_gcm)]
for size in (16, 256, 4096):
    for rep in range(reps):
        for fam, meth, fn in checks:
            order = ("old", "new") if rep % 2 == 0 else ("new", "old")
            for v in order:
                VARIANT["v"] = v
                items, exp = records(fam, 256, size)
                verdicts, st = fn(items)
                t = st["time_s"] + st.get("clear_s", 0.0)
                row = {"variant": v, "family": fam, "method": meth, "payload": size, "rep": rep, "n": 256,
                       "batch_s": t, "ms_per_record": 1e3 * t / 256, "KB_per_record": 1e3 * st["MB"] / 256,
                       "rounds": st["rounds"], "correct": sum(a == b for a, b in zip(verdicts, exp))}
                print(json.dumps(row), flush=True)
                with open(out, "a") as f:
                    f.write(json.dumps(row) + "\n")
