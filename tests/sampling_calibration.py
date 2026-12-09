"""Calibration of the sampling coin: realized rate on High-floor records at p = 0.2, with the beacon
checked for every record (no 3PC; selection only)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402

dep, krs, pub, sql, ipfs = bring_up(port=8569)
gw = make_gateway(dep, krs, pub, sql, ipfs)
krs.sampling = {0: 0.2, 1: 0.2, 2: 0.2}
recs = [r for r in edge.generate(6000, seed=12345) if edge.MIN_CLASS[r.dtype] == edge.HIGH]
recs = list({r.data_id: r for r in recs}.values())[:1500]
n = sel = none = 0
blocks = set()
for r in recs:
    if not gw.ingest(r)["accepted"]:
        continue
    n += 1
    b = krs.beacon(r.data_id)
    none += b is None
    blocks.add(b)
    sel += krs.selected(r.data_id)
out = {"records": n, "selected": sel, "rate": sel / n, "beacon_missing": none, "distinct_blocks": len(blocks)}
print(out)
json.dump(out, open(os.path.join(os.path.dirname(__file__), "..", "results", "journal", "e20b_sampling_calibration.json"), "w"), indent=1)
