"""E12: a compromised gateway colluding with one KRS node (100 trials each).
C1: the gateway stores plaintext under an AES claim; the colluding node never votes.
C2: the gateway deposits a wrong key; the colluding node ignores the reader's evidence.
C3: the colluding node votes to quarantine conformant records of an honest gateway.
C4: the colluding node files false complaints about its share delivery.
C5: the gateway delivers shares only to the colluding node and encrypts under another key.
Journal revision (delivery window, release policy):
C6: the gateway garbles an honest node's entry and encrypts under another key; the colluding node
    stays silent.
C7: the gateway gives the honest nodes a bundle other than the anchored one (and resends it on
    request) and the correct one to the colluding node, which does not relay it.
C8: honest gateway; one honest node's bundle is delayed, and the colluding node relays a forged
    bundle to it first. No accusation may result, and the record must pass.
C9: the gateway gives the colluding node a well-formed entry with a share off the committed line
    (only that node could prove it) and encrypts under another key; the colluding node stays silent
    and aborts the keyed check every time. The record must never be released.
In C1, C2, C5-C7 the two honest nodes must still quarantine the record; in C3 no record may be
quarantined and reads must still succeed."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402
from framework import Client  # noqa: E402

OUT = os.path.join(os.path.dirname(__file__), "..", "results")
TRIALS = int(os.environ.get("TRIALS", 100))


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8553)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    doctor = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
    pool = [r for r in edge.generate(TRIALS * 50, seed=5050) if r.dtype in ("icu_monitor", "wearable_daily")]
    pool = list({r.data_id: r for r in pool}.values())
    colluder = krs.nodes[0]
    colluder.colluding = True
    res = {}
    vt = [0.0]
    krs.clock = lambda: vt[0]

    def advance(dt, step=1.0):
        t_end = vt[0] + dt
        while vt[0] < t_end:
            vt[0] += step
            krs.tick()

    def run(name, misbehave):
        flagged = denied = served = 0
        for r in [pool.pop() for _ in range(TRIALS)]:
            x = gw.ingest(r, deposit_key=os.urandom(32)) if misbehave == "WRONGKEY" else gw.ingest(r, **misbehave)
            assert x["accepted"]
            vt[0] += 1.0
            krs.on_anchor([r.data_id])
            if r.data_id in krs.awaiting:
                advance(krs.delivery["grace_s"] + 2)
            if dep.record(r.data_id)["status"] == 0:
                served += doctor.retrieve(r.data_id)[0] == "OK"
            flagged += dep.record(r.data_id)["status"] == 1
            denied += doctor.retrieve(r.data_id)[0] == "DENIED"
        res[name] = {"quarantined": flagged / TRIALS, "denied_after": denied / TRIALS, "served": served / TRIALS}
        print(name, res[name])

    run("C1_plaintext_colluding_node_silent", dict(store_plaintext=True))
    run("C2_wrong_key_colluding_node_silent", "WRONGKEY")

    false_flag = ok = 0
    for r in [pool.pop() for _ in range(TRIALS)]:
        assert gw.ingest(r)["accepted"]
        krs.write_check(r.data_id)
        dep.c.tx(colluder.acct, "voteNonConformance", r.data_id, 4)      # false accusation
        false_flag += dep.record(r.data_id)["status"] != 0
        ok += doctor.retrieve(r.data_id)[0] == "OK"
    res["C3_false_vote_by_colluding_node"] = {"quarantined": false_flag / TRIALS, "read_ok": ok / TRIALS}
    print(res["C3_false_vote_by_colluding_node"])
    # C4: the colluding node accuses an honest gateway: once with the true decryption secret of
    # its (valid) entry, once with a forged secret. Peers must reject both.
    import share_delivery as sd
    framed = 0
    for k, r in enumerate([pool.pop() for _ in range(TRIALS)]):
        assert gw.ingest(r)["accepted"]
        entry = sd.entries(colluder.bundles[r.data_id])[colluder.idx - 1]
        ev = sd.complaint(colluder.enc, entry, r.data_id, colluder.dealt[r.data_id][0], colluder.idx)
        if k % 2:
            ev = dict(ev, S=krs.nodes[2].enc.P.format(compressed=True))      # forged secret
        framed += any(nd.verify_complaint(r.data_id, colluder.idx, ev, colluder.enc.P) for nd in krs.nodes[1:])
        krs.write_check(r.data_id)
        framed += dep.record(r.data_id)["status"] != 0
    res["C4_false_complaint_by_colluding_node"] = {"accepted": framed / TRIALS}
    print(res["C4_false_complaint_by_colluding_node"])
    # C5: the gateway hands the bundle only to the colluding node and encrypts under a key other than
    # the committed one; the honest nodes have no share and cannot get one from the colluder.
    run("C5_bundle_only_to_colluding_node", dict(withhold=(2, 3), commit_other_key=True))
    run("C6_garbled_honest_entry_colluder_silent", dict(garble_share=(2,), commit_other_key=True))
    run("C7_other_bundle_to_honest_nodes_no_relay", dict(bundle_to=(2, 3), commit_other_key=True))
    # C8: honest gateway; node 2's copy is delayed 8 s; the colluder relays a forged bundle first.
    import share_delivery as sd2
    fa = ok = 0
    for r in [pool.pop() for _ in range(TRIALS)]:
        krs.net = lambda nd: 8.0 if nd.idx == 2 else 0.0
        assert gw.ingest(r)["accepted"]
        krs.net = None
        forged = sd2.make_bundle([nd.enc.P for nd in krs.nodes], r.data_id, colluder.dealt[r.data_id][0],
                                 [(i, 1, 1) for i in (1, 2, 3)], (1, 2, 3))
        krs.nodes[1]._forget(r.data_id)
        krs.nodes[1].receive(r.data_id, colluder.dealt[r.data_id][0], forged)    # relayed by the colluder
        vt[0] += 1.0
        krs.on_anchor([r.data_id])
        advance(10)
        fa += dep.record(r.data_id)["status"] != 0
        ok += doctor.retrieve(r.data_id)[0] == "OK"
    res["C8_forged_relay_to_delayed_honest_node"] = {"false_accusations": fa / TRIALS, "read_ok": ok / TRIALS}
    print(res["C8_forged_relay_to_delayed_honest_node"])
    # C9: the colluder's own entry is garbled (it stays silent) and it aborts every keyed check.
    krs.lie_hook = None          # the colluder inputs its off-line share: the 3PC aborts every time
    flagged = released = aborted = 0
    for r in [pool.pop() for _ in range(TRIALS)]:
        assert gw.ingest(r, bad_share=(1,), commit_other_key=True)["accepted"]
        # the colluding node keeps its (off-line) share anyway and will input it to the 3PC
        vc_ = colluder.dealt[r.data_id][0]
        yz, _ = sd2.open_entry(colluder.enc, sd2.entries(colluder.bundles[r.data_id])[0], r.data_id, vc_, 1)
        n_ = os.urandom(12)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _G
        colluder.vault[r.data_id] = (1, n_ + _G(colluder.master).encrypt(
            n_, yz[0].to_bytes(32, "big") + yz[1].to_bytes(32, "big"), r.data_id))
        colluder.complaints.pop(r.data_id, None)
        vt[0] += 1.0
        krs.on_anchor([r.data_id])
        released += doctor.retrieve(r.data_id)[0] in ("OK", "NONCONFORMANT")
        advance(krs.policy["deadline_s"] + 5, step=5.0)
        aborted += krs.keyed.get(r.data_id) == "abort"
        released += doctor.retrieve(r.data_id)[0] in ("OK", "NONCONFORMANT")
        flagged += dep.record(r.data_id)["status"] != 0
    krs.lie_hook = None
    res["C9_colluder_entry_garbled_and_aborting"] = {"quarantined": flagged / TRIALS, "key_released": released / (2 * TRIALS),
                                                    "keyed_verdict_abort": aborted / TRIALS,
                                                    "timeouts_recorded": sum(1 for e in krs.events if e[1] == "timeout")}
    print(res["C9_colluder_entry_garbled_and_aborting"])
    json.dump(res, open(os.path.join(OUT, "e12_collusion.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
