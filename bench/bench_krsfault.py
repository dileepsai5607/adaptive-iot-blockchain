"""E11: a malicious KRS node returns wrong shares. The reader must still recover the key from the
other two nodes, identify the faulty node, and must not quarantine the (conformant) record."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import crypto_modes as cm  # noqa: E402
import edge  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402
from framework import Client  # noqa: E402

OUT = os.path.join(os.path.dirname(__file__), "..", "results")
TRIALS = int(os.environ.get("TRIALS", 100))


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=8551)
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    doctor = Client(dep, dep.register_user(4, "Doctor"), gw, krs)
    recs = [r for r in edge.generate(TRIALS * 12, seed=4040) if r.dtype in ("icu_monitor", "wearable_daily")][:TRIALS]
    assert len(recs) == TRIALS
    for r in recs:
        assert gw.ingest(r)["accepted"]
    res = {}
    for bad in (1, 2):
        for nd in krs.nodes:
            nd.corrupt = nd.idx == bad
        ok = ident = false_q = 0
        for r in recs:
            st_ = doctor.retrieve(r.data_id)[0]
            ok += st_ == "OK"
            ident += doctor.last_faulty == [bad] if bad in (1, 2) else 0
            false_q += dep.record(r.data_id)["status"] != 0
        res[f"node{bad}_malicious"] = {"read_ok": ok / TRIALS, "faulty_identified": ident / TRIALS,
                                       "false_quarantine": false_q / TRIALS}
        print(bad, res[f"node{bad}_malicious"])
    json.dump(res, open(os.path.join(OUT, "e11_krsfault.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
