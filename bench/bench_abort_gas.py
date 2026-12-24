"""Gas of the on-chain abort report (per node and attempt) and of the timeout report."""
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
g = {}
for att in (1, 2):
    for nd in krs.nodes:
        rc = dep.c.tx(nd.acct, "reportCheckAbort", r.data_id, att)
        g[(att, nd.idx)] = int(rc["gasUsed"], 16)
t = [int(dep.c.tx(nd.acct, "reportCheckTimeout", r.data_id)["gasUsed"], 16) for nd in krs.nodes]
out = {"reportCheckAbort_first": g[(1, 1)], "reportCheckAbort_next_node": g[(1, 2)],
       "reportCheckAbort_next_attempt": g[(2, 1)], "reportCheckTimeout": t[0]}
print(out)
json.dump(out, open(os.path.join(os.path.dirname(__file__), "..", "results", "journal", "e23_abort_gas.json"), "w"), indent=1)
