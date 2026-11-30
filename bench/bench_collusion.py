"""E12: a compromised gateway colluding with one KRS node (100 trials each).
C1: the gateway stores plaintext under an AES claim; the colluding node never votes.
C2: the gateway deposits a wrong key; the colluding node ignores the reader's evidence.
C3: the colluding node votes to quarantine conformant records of an honest gateway.
In C1 and C2 the two honest nodes must still quarantine the record; in C3 no record may be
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

    def run(name, misbehave):
        flagged = denied = 0
        for r in [pool.pop() for _ in range(TRIALS)]:
            x = gw.ingest(r, deposit_key=os.urandom(32)) if misbehave == "WRONGKEY" else gw.ingest(r, **misbehave)
            assert x["accepted"]
            krs.write_check(r.data_id)
            if dep.record(r.data_id)["status"] == 0:
                doctor.retrieve(r.data_id)
            flagged += dep.record(r.data_id)["status"] == 1
            denied += doctor.retrieve(r.data_id)[0] == "DENIED"
        res[name] = {"quarantined": flagged / TRIALS, "denied_after": denied / TRIALS}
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
    json.dump(res, open(os.path.join(OUT, "e12_collusion.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
