"""E27: incremental evaluation of the write-time mechanisms (journal revision), and the attack
cases of E30/E31 (binary plaintext, substituted sensor data).

Configurations, each adding one mechanism to the previous:
  A0  keyless checks only (the conference framework's write-time check)
  A1  + Pedersen VSS: each node checks its own share against the anchored commitments
  A2  + verifiable delivery: anchored bundle digest, proof-carrying complaints, peer relay,
        delivery window with resend requests
  A3  + keyed 3PC check (full AEAD tag inside the computation)
For every configuration and attack, TRIALS records are written, the nodes process the anchors, the
delivery window elapses (virtual clock) and an authorized reader then requests each record.
Outcome per record: quarantined at write time, caught at the read, pending, or served (a served
misdeclared record is a miss). Honest records measure false positives.
Runs on Anvil with real 3PC executions (A3)."""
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

OUT = os.path.join(os.path.dirname(__file__), "..", "results", "journal", "e27_ablation.json")
TRIALS = int(os.environ.get("TRIALS", 50))
CONFIGS = {"A0_keyless": dict(vss=False, delivery=False, keyed=False),
           "A1_vss": dict(vss=True, delivery=False, keyed=False),
           "A2_vss_delivery": dict(vss=True, delivery=True, keyed=False),
           "A3_full": dict(vss=True, delivery=True, keyed=True)}
ATTACKS = [("honest", {}),
           ("M1_plaintext_under_AES_claim", dict(store_plaintext=True)),
           ("M2_header_mismatch", dict(header_override={"cls": 0, "mode": cm.ASCON})),
           ("M3_wrong_cipher", dict(encrypt_as=cm.ASCON)),
           ("M4_wrong_cipher_disguised", dict(encrypt_as=cm.ASCON, disguise=True)),
           ("M5_wrong_key_deposited", dict(inconsistent=True)),
           ("M6_other_key_committed", dict(commit_other_key=True)),
           ("M7_withheld_one_node_other_key", dict(withhold=(2,), commit_other_key=True)),
           ("M8_garbled_share_entry", dict(garble_share=(3,))),
           ("D1_other_bundle_to_two_nodes_other_key", dict(bundle_to=(1, 2), commit_other_key=True)),
           ("B1_binary_plaintext", dict(binary_plaintext=True)),
           ("S1_substituted_data_valid_tag", dict(substitute=True))]


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8571)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    doctor = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
    vt = [0.0]
    krs.clock = lambda: vt[0]

    def advance(dt, step=1.0):
        t_end = vt[0] + dt
        while vt[0] < t_end:
            vt[0] += step
            krs.tick()

    pool = [r for r in edge.generate(TRIALS * len(ATTACKS) * len(CONFIGS) * 12, seed=2727)
            if r.dtype in ("icu_monitor", "wearable_daily")]
    pool = list({r.data_id: r for r in pool}.values())
    out = {"trials": TRIALS, "mode": krs.mode, "configs": {}}
    for cname, cf in CONFIGS.items():
        krs.features = {"vss": cf["vss"], "delivery": cf["delivery"]}
        krs.keyed_enabled = cf["keyed"]
        res = {}
        for aname, kw in ATTACKS:
            batch = [pool.pop() for _ in range(TRIALS)]
            t_gw = []
            for r in batch:
                t0 = time.perf_counter()
                x = gw.ingest(r, **kw)
                t_gw.append((time.perf_counter() - t0) * 1e3)
                assert x["accepted"], aname
            vt[0] += 1.0                                   # one block until the anchors are final
            krs.keyed_stats.clear()
            t0 = time.perf_counter()
            krs.on_anchor([r.data_id for r in batch])
            t_nodes = (time.perf_counter() - t0) * 1e3 / TRIALS
            advance(krs.delivery["grace_s"] + 2)
            flagged_write = sum(dep.record(r.data_id)["status"] != 0 for r in batch)
            reads = {}
            for r in batch:
                s_ = doctor.retrieve(r.data_id)[0]
                reads[s_] = reads.get(s_, 0) + 1
            flagged_total = sum(dep.record(r.data_id)["status"] != 0 for r in batch)
            kst = krs.keyed_stats
            res[aname] = {"flagged_at_write": flagged_write / TRIALS,
                          "caught_at_read": (flagged_total - flagged_write) / TRIALS,
                          "read_outcomes": reads, "served": reads.get("OK", 0) / TRIALS,
                          "pending": reads.get("KEY_PENDING", 0) / TRIALS,
                          "gateway_ms_median": st.median(t_gw), "node_processing_ms_per_record": t_nodes,
                          "keyed_ms_per_record": 1e3 * sum(x["time_s"] for x in kst) / max(1, sum(x["n"] for x in kst)),
                          "keyed_KB_per_record": 1e3 * sum(x["MB"] for x in kst) / max(1, sum(x["n"] for x in kst))}
            print(cname, aname, json.dumps(res[aname]), flush=True)
        out["configs"][cname] = res
        with open(OUT, "w") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
