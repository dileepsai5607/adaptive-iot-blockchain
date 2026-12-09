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


def keyed_summary(stats):
    """Per-record cost of the keyed (3-party) check, by cipher family."""
    out = {}
    for fam in ("gcm", "ascon"):
        rows = [x for x in stats if x["family"] == fam]
        n = sum(x["n"] for x in rows)
        if n:
            out[fam] = {"records": n, "batches": len(rows), "ms_per_record": 1e3 * sum(x["time_s"] for x in rows) / n,
                        "KB_per_record": 1e3 * sum(x["MB"] for x in rows) / n,
                        "rounds_per_batch": st.mean(x["rounds"] for x in rows)}
    return out


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8547)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    doctor = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
    admin = Client(dep, dep.register_user(0, "Admin"), gw, krs)
    out = {"mpc_protocol": os.environ.get("MPC_PROTOCOL", "malicious-rep-bin")}

    # (1) honest records: keyless check per record, then keyed check in batches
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
    krs.keyed_stats.clear()
    verdicts = krs.keyed_check([r.data_id for r in recs])
    keyed_fp = sum(v != "pass" for v in verdicts.values())
    times.sort()
    out["honest"] = {"n": N_HONEST, "false_positives_keyless": fp, "false_positives_keyed": keyed_fp,
                     "keyed_checked": len(verdicts), "modes": by_mode,
                     "keyless_ms_per_node": {"mean": st.mean(times), "median": st.median(times),
                                             "p95": times[int(.95 * len(times)) - 1]},
                     "keyed": keyed_summary(krs.keyed_stats)}
    print(json.dumps(out["honest"]))

    # (2) misdeclaration attacks: keyless check per record, keyed check per batch, then a read
    used = {r.data_id for r in recs}
    pool = [r for r in edge.generate(TRIALS * 110, seed=2001) if r.dtype in ("icu_monitor", "wearable_daily")
            and r.data_id not in used]
    pool = list({r.data_id: r for r in pool}.values())
    att = {}
    for name, kw in (("plaintext_under_AES_claim", dict(store_plaintext=True)),
                     ("header_mismatch", dict(header_override={"cls": 0, "mode": cm.ASCON})),
                     ("wrong_cipher_under_claim", dict(encrypt_as=cm.ASCON)),
                     ("wrong_cipher_disguised_framing", dict(encrypt_as=cm.ASCON, disguise=True)),
                     ("wrong_key_deposited", "WRONGKEY"),
                     ("other_key_committed", dict(commit_other_key=True)),
                     ("bundle_withheld_from_one_node_other_key", dict(withhold=(2,), commit_other_key=True)),
                     ("garbled_share_entry", dict(garble_share=(3,)))):
        batch = [pool.pop() for _ in range(TRIALS)]
        keyless = 0
        for r in batch:
            x = gw.ingest(r, deposit_key=os.urandom(32)) if kw == "WRONGKEY" else gw.ingest(r, **kw)
            assert x["accepted"]
            keyless += any(y is not None for y in krs.write_check(r.data_id))
        kv = krs.keyed_check([r.data_id for r in batch])
        keyed = sum(v == "fail" for v in kv.values())
        flagged_write = sum(dep.record(r.data_id)["status"] == 1 for r in batch)
        at_read = 0
        for r in batch:
            if dep.record(r.data_id)["status"] == 0:
                at_read += doctor.retrieve(r.data_id)[0] == "NONCONFORMANT"
        flagged_total = sum(dep.record(r.data_id)["status"] == 1 for r in batch)
        denied = sum(admin.retrieve(r.data_id)[0] == "DENIED" for r in batch)
        att[name] = {"keyless_at_write": keyless / TRIALS, "keyed_at_write": keyed / TRIALS,
                     "flagged_at_write": flagged_write / TRIALS, "caught_on_read": at_read / TRIALS,
                     "flagged_total": flagged_total / TRIALS, "denied_after": denied / TRIALS}
        print(name, att[name])
    out["attacks"] = att

    # (3) a read requested before the nodes have processed the anchor: each node runs its keyless
    # and keyed checks before releasing a share, so no key is released and the record is quarantined.
    early = {}
    for name, kw in (("plaintext_under_AES_claim", dict(store_plaintext=True)),
                     ("wrong_cipher_disguised_framing", dict(encrypt_as=cm.ASCON, disguise=True)),
                     ("other_key_committed", dict(commit_other_key=True))):
        refused = flagged = 0
        for r in [pool.pop() for _ in range(TRIALS // 4)]:
            assert gw.ingest(r, **kw)["accepted"]
            st_ = doctor.retrieve(r.data_id, report=False)[0]        # immediately, no prior check
            refused += st_ in ("KEY_REFUSED", "NONCONFORMANT")
            flagged += dep.record(r.data_id)["status"] == 1
        early[name] = {"trials": TRIALS // 4, "no_key_released": refused / (TRIALS // 4),
                       "quarantined": flagged / (TRIALS // 4)}
        print("early read", name, early[name])
    out["read_before_check"] = early
    out["keyed_all_batches"] = krs.keyed_stats
    with open(os.path.join(OUT, "journal", "e15_writecheck_keyed.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
