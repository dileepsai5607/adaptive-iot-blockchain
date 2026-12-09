"""Gas of the on-chain abort report (one KRS node), and of the votes under per-reason counting."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402

dep, krs, pub, sql, ipfs = bring_up(port=8567)
gw = make_gateway(dep, krs, pub, sql, ipfs)
r = [x for x in edge.generate(50, seed=5) if x.dtype == "icu_monitor"][0]
assert gw.ingest(r)["accepted"]
g = []
for nd in krs.nodes:
    rc = dep.c.tx(nd.acct, "reportCheckAbort", r.data_id)
    g.append(int(rc["gasUsed"], 16))
out = {"reportCheckAbort_first": g[0], "reportCheckAbort_next": g[1]}
print(out)
json.dump(out, open(os.path.join(os.path.dirname(__file__), "..", "results", "journal", "e23_abort_gas.json"), "w"), indent=1)
