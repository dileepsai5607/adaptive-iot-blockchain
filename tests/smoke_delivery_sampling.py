"""Smoke test: verifiable share delivery, tamper reason, abort reporting and audit sampling."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402
from framework import Client, NC_TAMPER  # noqa: E402

dep, krs, pub, sql, ipfs = bring_up(port=8561)
gw = make_gateway(dep, krs, pub, sql, ipfs)
doc = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
pool = [r for r in edge.generate(400, seed=909) if r.dtype in ("icu_monitor", "wearable_daily")]
pool = list({r.data_id: r for r in pool}.values())


def case(name, expect_status, **kw):
    r = pool.pop()
    x = gw.ingest(r, **kw)
    assert x["accepted"], name
    sel, v = krs.on_anchor([r.data_id])
    st = dep.record(r.data_id)["status"]
    rd = doc.retrieve(r.data_id)[0]
    print(f"{name:34s} status={st} keyed={v.get(r.data_id)} read={rd}")
    assert st == expect_status, (name, st)
    return r


case("honest", 0)
case("withheld_from_node2 (honest)", 0, withhold=(2,))
case("withheld_from_node2 + other key", 1, withhold=(2,), commit_other_key=True)
case("garbled entry node3", 1, garble_share=(3,))
case("inconsistent shares (M5)", 1, deposit_key=b"x")
case("disguised framing (M4)", 1, encrypt_as=3 - 2, disguise=True)  # ASCON body, GCM framing
# storage tamper: honest record, then the stored object is replaced before the check
r = pool.pop()
assert gw.ingest(r)["accepted"]
ref = gw.index[r.data_id]
sql.put_at(ref, b"{}") if hasattr(sql, "put_at") else None
gw.storage_view_orig = gw.storage_view
krs.nodes[0].storage = krs.nodes[1].storage = krs.nodes[2].storage = lambda d: (gw.index[d], b'{"x":1}') \
    if d == r.data_id else gw.storage_view_orig(d)
krs.on_anchor([r.data_id])
print("tamper status", dep.record(r.data_id)["status"], "(expect 2)")
assert dep.record(r.data_id)["status"] == 2
for nd in krs.nodes:
    nd.storage = gw.storage_view_orig
# abort: node 3 lies in the 3PC -> abort, reported on chain
r = pool.pop()
assert gw.ingest(r)["accepted"]
krs.write_check(r.data_id)
import conformance_mpc as cmpc  # noqa: E402
orig = krs.nodes[2]._share
krs.nodes[2]._share = lambda d: (lambda s: (s[0], (s[1] + 1), s[2]))(orig(d))
v = krs.keyed_check([r.data_id])  # aborts: stays pending
krs.nodes[2]._share = orig
print("abort verdict", v, "abortReports", int.from_bytes(dep.c.view("abortReports", r.data_id)[0], "big"))
# sampling: 10% uniform -> realized rate
krs.sampling = {0: 0.1, 1: 0.1, 2: 0.1}
recs = [x for x in edge.generate(600, seed=4242)]
recs = list({x.data_id: x for x in recs}.values())[:300]
ids = []
for x in recs:
    if gw.ingest(x)["accepted"]:
        ids.append(x.data_id)
krs.keyed_enabled = False
sel, _ = krs.on_anchor(ids)
print("sampled", len(sel), "of", len(ids))
