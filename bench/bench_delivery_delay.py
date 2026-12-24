"""E28: delayed and lost share bundles from an honest gateway (journal revision).

Delivery model (virtual clock): every bundle send to a node is delayed by a common uplink delay
D ~ lognormal(median MEDIAN_S, sigma 1.0), the same for all nodes of one record, plus per-node jitter
U(0, 0.5) s, and is lost with probability LOSS; nodes that lack a matching bundle ask the gateway to
resend every retry_s = 5 s. The record is anchored one block (1 s) after the deposit.
Policies compared: the earlier rule (grace 0: a node without a matching bundle at its keyless check
votes at once) and delivery windows of 10, 30 and 60 s. Measured: false accusations of the honest
gateway (records quarantined), time until every node holds its share, resend requests.
The keyed check is off here (it does not affect delivery)."""
import json
import math
import os
import random
import statistics as st
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402

OUT = os.path.join(os.path.dirname(__file__), "..", "results", "journal", "e28_delivery_delay.json")
N = int(os.environ.get("RECORDS", 200))
GRACES = [float(x) for x in os.environ.get("GRACES", "0,10,30,60").split(",")]
SCEN = {"typical": (0.3, 0.01), "congested": (3.0, 0.05), "outage": (20.0, 0.10)}   # median s, loss


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8577)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    krs.keyed_enabled = False
    vt = [0.0]
    krs.clock = lambda: vt[0]
    pool = [r for r in edge.generate(N * len(GRACES) * len(SCEN) * 6, seed=2828) if r.dtype != "env_sensor"]
    pool = list({r.data_id: r for r in pool}.values())
    rows = []
    for sname, (median, loss) in SCEN.items():
        for grace in GRACES:
            rng = random.Random(hash((sname, grace)) & 0xFFFF)
            krs.delivery = {"grace_s": grace, "retry_s": 5.0}
            fa = enc = 0
            done_t, requests = [], []
            for _ in range(N):
                r = pool.pop()
                D = rng.lognormvariate(math.log(median), 1.0)
                krs.net = lambda nd: None if rng.random() < loss else D + rng.uniform(0, 0.5)
                t0 = vt[0]
                x = gw.ingest(r)
                assert x["accepted"]
                if x["E"] == 0:
                    continue
                enc += 1
                # resends follow the same model, each with its own delay
                krs.net = lambda nd: None if rng.random() < loss else \
                    rng.lognormvariate(math.log(median), 1.0) + rng.uniform(0, 0.5)
                vt[0] += 1.0
                if grace == 0:                                       # earlier rule: accuse at the first check
                    krs.delivery["grace_s"] = 0.0
                krs.on_anchor([r.data_id])
                if grace == 0:
                    krs.tick()                                       # window already closed
                t_end = vt[0] + max(grace, 1.0) + 2
                while r.data_id in krs.awaiting and vt[0] < t_end:
                    vt[0] += 0.5
                    krs.tick()
                ev = [e for e in krs.events if e[2] == r.data_id and e[1] in ("delivered", "undelivered")]
                if all(nd.checked.get(r.data_id) is None for nd in krs.nodes):
                    done_t.append(vt[0] - t0 if ev else 1.0)
                requests.append(ev[-1][3] if ev else 0)
                fa += dep.record(r.data_id)["status"] != 0
                vt[0] += 10.0
            row = {"scenario": sname, "median_delay_s": median, "loss": loss, "grace_s": grace, "records": enc,
                   "false_accusations": fa, "false_accusation_rate": fa / max(1, enc),
                   "complete_delivery": len(done_t),
                   "time_to_all_shares_s_median": st.median(done_t) if done_t else None,
                   "time_to_all_shares_s_p95": sorted(done_t)[max(0, int(.95 * len(done_t)) - 1)] if done_t else None,
                   "resend_requests_mean": st.mean(requests) if requests else 0}
            rows.append(row)
            print(json.dumps(row), flush=True)
            with open(OUT, "w") as f:
                json.dump({"retry_s": 5.0, "rows": rows}, f, indent=1)


if __name__ == "__main__":
    main()
