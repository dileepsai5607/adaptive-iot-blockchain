"""E26: repeated aborts under the revised release policy (journal revision).

A corrupted KRS node aborts the keyed 3PC check by inputting a wrong share. In each execution it
does so with probability q (q = 1: on every attempt). Policy: ABORT keeps the record pending, the
check is retried with exponential backoff (2, 4, 8, ... s, at most 6 attempts) and on a read; after
a 120-s deadline the timeout is recorded on-chain and the record stays pending.
Per run: R honest records anchored at t = 0 (one batch), each read once at a uniform random time in
[0, 180] s by an authorized reader (virtual clock; real 3PC executions on Anvil).
Measured: availability (records passed by the deadline; reads served), recovery delay (anchor to
pass), premature key releases (a read answered with a key while the check had not passed; must be
0), attempts and on-chain abort/timeout reports."""
import json
import os
import random
import statistics as st
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402
from framework import Client  # noqa: E402

OUT = os.path.join(os.path.dirname(__file__), "..", "results", "journal", "e26_aborts.json")
R = int(os.environ.get("RECORDS", 48))
QS = [float(x) for x in os.environ.get("QS", "0,0.25,0.5,0.75,1").split(",")]
SEEDS = [int(x) for x in os.environ.get("SEEDS", "1,2,3").split(",")]
HORIZON = 180.0


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8575)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    doctor = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
    vt = [0.0]
    krs.clock = lambda: vt[0]
    pool = [r for r in edge.generate(R * len(QS) * len(SEEDS) * 14, seed=2626)
            if r.dtype in ("icu_monitor", "wearable_daily")]
    pool = list({r.data_id: r for r in pool}.values())
    runs = []
    shares_out = {"premature": 0, "total": 0}
    for nd in krs.nodes:                      # independent monitor of every share a node returns
        def wrap(orig):
            def rel(d, *a, **k):
                out = orig(d, *a, **k)
                if out is not None and "share" in out:
                    shares_out["total"] += 1
                    shares_out["premature"] += krs.keyed.get(d) != "pass"
                return out
            return rel
        nd.release = wrap(nd.release)
    for q in QS:
        for seed in SEEDS:
            rng = random.Random(1000 * seed + int(100 * q))
            execs = {"n": 0, "aborted": 0}

            def lie(chunk):
                execs["n"] += 1
                if rng.random() < q:
                    execs["aborted"] += 1
                    return [dict(it, y=[it["y"][0], it["y"][1], (it["y"][2] + 1)]) for it in chunk]
                return chunk
            krs.lie_hook = lie
            vt[0] = 0.0
            krs.pending.clear()
            krs.events.clear()
            batch = [pool.pop() for _ in range(R)]
            for r in batch:
                assert gw.ingest(r)["accepted"]
            ids = [r.data_id for r in batch]
            krs.on_anchor(ids)
            reads = sorted((rng.uniform(0, HORIZON), d) for d in ids)
            served = pending = 0
            p0, s0 = shares_out["premature"], shares_out["total"]
            first_ok = {}
            t = 0.0
            for tr, d in reads:
                while t + 1.0 <= tr:
                    t += 1.0
                    vt[0] = t
                    krs.tick()
                vt[0] = tr
                before = krs.status(d)
                s_ = doctor.retrieve(d)[0]
                if s_ == "OK":
                    served += 1
                    first_ok[d] = tr
                elif s_ == "KEY_PENDING":
                    pending += 1
            while t < HORIZON:
                t += 1.0
                vt[0] = t
                krs.tick()
            passed_at = {}
            for (te, kind, d, _) in krs.events:
                if kind == "pass" and d not in passed_at:
                    passed_at[d] = te
            delays = sorted(passed_at.values())
            timeouts = sum(1 for e in krs.events if e[1] == "timeout")
            aborts_onchain = sum(int.from_bytes(dep.c.view("abortReports", d)[0], "big") for d in ids)
            row = {"q": q, "seed": seed, "records": R,
                   "passed_by_deadline": sum(1 for v in passed_at.values() if v <= krs.policy["deadline_s"]) / R,
                   "passed_by_horizon": len(passed_at) / R,
                   "reads_served": served / R, "reads_pending": pending / R, "premature_share_releases": shares_out["premature"] - p0,
                   "shares_released": shares_out["total"] - s0,
                   "recovery_delay_s_median": st.median(delays) if delays else None,
                   "recovery_delay_s_p95": delays[max(0, int(.95 * len(delays)) - 1)] if delays else None,
                   "recovery_delay_s_max": delays[-1] if delays else None,
                   "executions": execs["n"], "executions_aborted": execs["aborted"],
                   "timeouts_recorded": timeouts, "abort_reports_onchain": aborts_onchain,
                   "quarantined": sum(dep.record(d)["status"] != 0 for d in ids)}
            runs.append(row)
            print(json.dumps(row), flush=True)
            with open(OUT, "w") as f:
                json.dump({"policy": krs.policy, "horizon_s": HORIZON, "mode": krs.mode, "runs": runs}, f, indent=1)
    krs.lie_hook = None


if __name__ == "__main__":
    main()
