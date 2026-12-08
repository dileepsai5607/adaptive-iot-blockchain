"""E9: write-time (keyless) conformance checking by the KRS nodes.
(1) False positives and cost on honest records of every type and mode.
(2) The four misdeclaration attacks: which are caught when the record is anchored, and that the
    rest are still caught on first authorized read (100 trials each).
Runs on Anvil; outcome counts are client-independent."""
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

OUT = os.path.join(os.path.dirname(__file__), "..", "results")
N_HONEST = int(os.environ.get("N_HONEST", 2000))
TRIALS = int(os.environ.get("TRIALS", 100))


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8547)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    doctor = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
    admin = Client(dep, dep.register_user(0, "Admin"), gw, krs)
    out = {}

    # (1) honest records
    recs = edge.generate(N_HONEST, seed=31)
    fp, times, by_mode = 0, [], {}
    for r in recs:
        w = gw.ingest(r)
        assert w["accepted"]
        t0 = time.perf_counter()
        reasons = [x for x in krs.write_check(r.data_id, vote=False) if x is not None]
        times.append((time.perf_counter() - t0) * 1e3 / len(krs.nodes))
        fp += bool(reasons)
        m = cm.MODE_NAMES[w["E"]]
        by_mode[m] = by_mode.get(m, 0) + 1
    times.sort()
    out["honest"] = {"n": N_HONEST, "false_positives": fp, "modes": by_mode,
                     "check_ms_per_node": {"mean": st.mean(times), "median": st.median(times),
                                           "p95": times[int(.95 * len(times)) - 1]}}
    print(out["honest"])

    # (2) misdeclaration attacks
    used = {r.data_id for r in recs}
    pool = [r for r in edge.generate(TRIALS * 60, seed=2001) if r.dtype in ("icu_monitor", "wearable_daily")
            and r.data_id not in used]
    pool = list({r.data_id: r for r in pool}.values())
    att = {}
    for name, kw in (("plaintext_under_AES_claim", dict(store_plaintext=True)),
                     ("header_mismatch", dict(header_override={"cls": 0, "mode": cm.ASCON})),
                     ("wrong_cipher_under_claim", dict(encrypt_as=cm.ASCON)),
                     ("wrong_cipher_disguised_framing", dict(encrypt_as=cm.ASCON, disguise=True)),
                     ("wrong_key_deposited", "WRONGKEY"),
                     ("other_key_committed", dict(commit_other_key=True))):
        at_write = flagged_write = at_read = flagged_total = denied = 0
        for r in [pool.pop() for _ in range(TRIALS)]:
            x = gw.ingest(r, deposit_key=os.urandom(32)) if kw == "WRONGKEY" else gw.ingest(r, **kw)
            assert x["accepted"]
            reasons = [y for y in krs.write_check(r.data_id) if y is not None]
            at_write += bool(reasons)
            fw = dep.record(r.data_id)["status"] == 1
            flagged_write += fw
            if not fw:
                at_read += doctor.retrieve(r.data_id)[0] == "NONCONFORMANT"
            flagged_total += dep.record(r.data_id)["status"] == 1
            denied += admin.retrieve(r.data_id)[0] == "DENIED"
        att[name] = {"detected_at_write": at_write / TRIALS, "flagged_at_write": flagged_write / TRIALS,
                     "detected_at_read_of_rest": at_read / max(1, TRIALS - flagged_write),
                     "flagged_total": flagged_total / TRIALS, "denied_after": denied / TRIALS}
        print(name, att[name])
    out["attacks"] = att

    # (3) a read requested before the nodes have processed the anchor: each node runs its check
    # before releasing a share, so no key is released and the record is quarantined.
    early = {}
    for name, kw in (("plaintext_under_AES_claim", dict(store_plaintext=True)),
                     ("header_mismatch", dict(header_override={"cls": 0, "mode": cm.ASCON})),
                     ("wrong_cipher_under_claim", dict(encrypt_as=cm.ASCON))):
        refused = flagged = 0
        for r in [pool.pop() for _ in range(TRIALS)]:
            assert gw.ingest(r, **kw)["accepted"]
            st_ = doctor.retrieve(r.data_id, report=False)[0]        # immediately, no prior check
            refused += st_ in ("KEY_REFUSED", "NONCONFORMANT")
            flagged += dep.record(r.data_id)["status"] == 1
        early[name] = {"no_key_released": refused / TRIALS, "quarantined": flagged / TRIALS}
        print("early read", name, early[name])
    out["read_before_check"] = early
    with open(os.path.join(OUT, "e9_writecheck.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
