"""Smoke test of the revised release policy and delivery window (journal revision).

PASS -> released; FAIL -> quarantined; ABORT -> pending, retried, nothing released; deadline ->
timeout recorded on-chain, still pending; a late bundle within the window -> no accusation; no
bundle at the honest nodes after the window -> NC_UNDELIVERED.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402
from framework import Client  # noqa: E402

dep, krs, pub, sql, ipfs = bring_up(port=8563)
gw = make_gateway(dep, krs, pub, sql, ipfs)
doc = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
vt = [0.0]
krs.clock = lambda: vt[0]
pool = [r for r in edge.generate(400, seed=919) if r.dtype in ("icu_monitor", "wearable_daily")]
pool = list({r.data_id: r for r in pool}.values())


def status(d):
    return dep.record(d)["status"]


def advance(dt, step=1.0):
    t_end = vt[0] + dt
    while vt[0] < t_end:
        vt[0] += step
        krs.tick()


# 1. honest
r = pool.pop(); gw.ingest(r); krs.on_anchor([r.data_id])
print("honest:", krs.status(r.data_id), doc.retrieve(r.data_id)[0]); assert doc.retrieve(r.data_id)[0] == "OK"

# 2. misdeclared (wrong key) -> fail -> quarantined
r = pool.pop(); gw.ingest(r, commit_other_key=True); krs.on_anchor([r.data_id])
print("wrong key:", krs.status(r.data_id), status(r.data_id)); assert status(r.data_id) == 1

# 3. abort: node 3 lies for two attempts, then behaves -> pending, then pass
r = pool.pop(); gw.ingest(r)
lies = [2]


def lie(chunk):
    if lies[0] > 0:
        lies[0] -= 1
        return [dict(it, y=[it["y"][0], it["y"][1], (it["y"][2] + 1)]) for it in chunk]
    return chunk


krs.lie_hook = lie
krs.on_anchor([r.data_id])
rd = doc.retrieve(r.data_id)[0]           # read during pending: one more attempt, still aborts
print("abort x2: after anchor", krs.status(r.data_id), "read:", rd, krs.pending[r.data_id])
assert rd == "KEY_PENDING"
advance(10)
print("  after retries:", krs.status(r.data_id), "read:", doc.retrieve(r.data_id)[0])
assert krs.status(r.data_id) == "pass"
aborts = int.from_bytes(dep.c.view("abortReports", r.data_id)[0], "big")
print("  abortReports on chain:", aborts)

# 4. persistent abort -> timeout recorded, still pending, nothing released
r = pool.pop(); gw.ingest(r)
lies[0] = 10 ** 6
krs.on_anchor([r.data_id])
advance(krs.policy["deadline_s"] + 5, step=5.0)
ev = [e for e in krs.events if e[2] == r.data_id and e[1] == "timeout"]
print("persistent abort:", krs.status(r.data_id), "timeout events:", len(ev), "read:", doc.retrieve(r.data_id)[0])
assert ev and doc.retrieve(r.data_id)[0] == "KEY_PENDING"
lies[0] = 0
krs.lie_hook = None

# 5. delayed bundle within the window: no accusation, then pass
krs.net = lambda nd: 12.0 if nd.idx == 2 else 0.0
r = pool.pop(); gw.ingest(r)
krs.net = None
krs.on_anchor([r.data_id])
print("late bundle (12 s):", krs.status(r.data_id), "status", status(r.data_id))
advance(15)
print("  after arrival:", krs.status(r.data_id), "status", status(r.data_id), "read:", doc.retrieve(r.data_id)[0])
assert status(r.data_id) == 0 and krs.status(r.data_id) == "pass"

# 6. bundle lost to node 2 once: resend on request
krs.net = lambda nd: None if nd.idx == 2 else 0.0
r = pool.pop(); gw.ingest(r, withhold=(1, 3))      # only node 2 is addressed, and the copy is lost
krs.net = None
krs.on_anchor([r.data_id])
advance(10)
print("lost then resent:", krs.status(r.data_id), "status", status(r.data_id))
assert status(r.data_id) == 0 or krs.status(r.data_id) in ("pass",)

# 7. gateway delivers only to a colluding node 3 and never resends: undelivered after the window
krs.nodes[2].colluding = True
r = pool.pop(); gw.ingest(r, withhold=(1, 2))
krs.on_anchor([r.data_id])
advance(krs.delivery["grace_s"] + 2)
print("delivered only to colluder:", krs.status(r.data_id), "status", status(r.data_id), "read:", doc.retrieve(r.data_id)[0])
assert status(r.data_id) == 1
krs.nodes[2].colluding = False
print("all release-policy smoke checks passed")
