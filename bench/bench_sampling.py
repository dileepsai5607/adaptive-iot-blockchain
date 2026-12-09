"""E20: risk-based audit sampling in the prototype.
(1) Realized write-time sampling rate per on-chain floor class on honest records, against target.
(2) A gateway that misdeclares (encrypts under a key other than the committed one) on High-floor and
    Low-floor devices: the fraction caught at write time, and that no misdeclared record yields a
    key at its first read (the release gate runs the keyed check on unsampled records).
(3) Cost of the selection itself (beacon and floor lookups from the chain) per record.
Runs on Anvil."""
import json
import os
import statistics as st
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import crypto_modes as cm  # noqa: E402
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402
from framework import Client  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
N_HONEST = int(os.environ.get("N_HONEST", 2000))
TRIALS = int(os.environ.get("TRIALS", 200))
P = {edge.HIGH: 0.20, edge.MEDIUM: 0.10, edge.LOW: 0.05}


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8563)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    admin = Client(dep, dep.register_user(0, "Admin"), gw, krs)
    krs.sampling = dict(P)
    out = {"target": {edge.CLASS_NAMES[c]: p for c, p in P.items()}, "mpc_protocol": os.environ.get("MPC_PROTOCOL", "malicious-rep-bin")}

    # (1) honest records
    recs = edge.generate(N_HONEST, seed=777)
    ids = [r.data_id for r in recs if gw.ingest(r)["accepted"]]
    sel_ms, picked, per = [], set(), {}
    for d in ids:
        krs.write_check(d)
        t0 = time.perf_counter()
        s = krs.selected(d)
        sel_ms.append((time.perf_counter() - t0) * 1e3)
        c = krs.floor_class(d)
        enc = dep.record(d)["E"] != cm.NONE
        per.setdefault(c, [0, 0])
        if enc:
            per[c][0] += 1
            per[c][1] += s
            if s:
                picked.add(d)
    v = krs.keyed_check(sorted(picked))
    out["honest"] = {"records": len(ids), "encrypted_by_floor": {edge.CLASS_NAMES[c]: n for c, (n, _) in per.items()},
                     "sampled_by_floor": {edge.CLASS_NAMES[c]: k for c, (_, k) in per.items()},
                     "rate_by_floor": {edge.CLASS_NAMES[c]: k / n for c, (n, k) in per.items() if n},
                     "keyed_checked": len(v), "keyed_false_positives": sum(x != "pass" for x in v.values()),
                     "selection_ms": {"mean": st.mean(sel_ms), "median": st.median(sel_ms)}}
    print(json.dumps(out["honest"]))

    # (2) misdeclaring gateway on High-floor and Low-floor devices
    used = set(ids)
    out["attack"] = {}
    for label, dtypes, override in (("High_floor_AES", ("icu_monitor", "wearable_daily"), None),
                                    ("Low_floor_ASCON", ("env_sensor",), (edge.LOW, cm.ASCON))):
        pool = [r for r in edge.generate(TRIALS * 40, seed=8800 + len(label)) if r.dtype in dtypes and r.data_id not in used]
        pool = list({r.data_id: r for r in pool}.values())[:TRIALS]
        caught_write = blocked = served = 0
        for r in pool:
            x = gw.ingest(r, override=override, commit_other_key=True)
            assert x["accepted"], label
            sel, _ = krs.on_anchor([r.data_id])
            caught_write += dep.record(r.data_id)["status"] == 1
            res = admin.retrieve(r.data_id)[0]
            served += res == "OK"
            blocked += res != "OK" and dep.record(r.data_id)["status"] == 1
        out["attack"][label] = {"trials": len(pool), "target_p": P[edge.HIGH if label.startswith("High") else edge.LOW],
                                "caught_at_write": caught_write / len(pool), "blocked_at_first_read_or_earlier": blocked / len(pool),
                                "served_to_reader": served / len(pool)}
        print(label, out["attack"][label])
    os.makedirs(os.path.join(ROOT, "results", "journal"), exist_ok=True)
    json.dump(out, open(os.path.join(ROOT, "results", "journal", "e20_sampling.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
