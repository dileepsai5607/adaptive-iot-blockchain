"""E21: the three KRS nodes as separate operating-system processes.
Each node process owns its vault, delivery key and MP-SPDZ party; the coordinator sends only public
data. Runs honest records and misdeclarations end to end (deposit, anchor, keyless check at each
node, keyed check with each node inputting its own shares, read with wrapped shares) and records
outcomes and timings. Runs on Anvil."""
import base64
import json
import os
import statistics as st
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import crypto_modes as cm  # noqa: E402
import edge  # noqa: E402
import pedersen_vss as vss  # noqa: E402
from env_setup import bring_up  # noqa: E402
from framework import Gateway, sha256, canon, _open_body  # noqa: E402
from krs_node_proc import RemoteKRS  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
N_HONEST = int(os.environ.get("N_HONEST", 300))
TRIALS = int(os.environ.get("TRIALS", 50))


def raw(pk):
    from cryptography.hazmat.primitives import serialization as s
    return pk.public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)


def main():
    dep, _krs_inproc, pub, sql, ipfs = bring_up(port=8565)
    remote = RemoteKRS(dep.chain.url, dep.c.address, sql.path)
    gw = Gateway(dep, dep.edge_accounts[0], remote, pub, sql, ipfs, ipfs_threshold=10 ** 9)
    user = dep.register_user(0, "Admin")
    keys = cm.UserKeys()
    upub = (raw(keys.pub[0]), raw(keys.pub[1]))

    def public_item(d):
        env = json.loads(gw.storage_view(d)[1])
        E = dep.record(d)["E"]
        it = {"aad": sha256(canon(env["h"])), "ct": base64.b64decode(env["ct"])}
        n = bytes.fromhex(env["n"])
        if E == cm.ASCON:
            return "ascon", dict(it, nonce=n) if len(n) == 16 else None
        return "gcm", dict(it, iv=n) if len(n) == 12 else None

    def write_time(ids):
        t0 = time.perf_counter()
        reasons = {d: remote.write_check(d, gw.index[d]) for d in ids}
        t1 = time.perf_counter()
        fams = {}
        for d in ids:
            if dep.record(d)["E"] != cm.NONE and all(x is None for x in reasons[d]):
                fam, it = public_item(d)
                if it is not None:
                    fams.setdefault(fam, []).append((d, it))
        verdicts, stats = remote.keyed_check(fams)
        t2 = time.perf_counter()
        return reasons, verdicts, stats, (t1 - t0) * 1e3 / max(1, len(ids)), t2 - t1

    def read(d):
        rc = dep.c.tx(user, "requestAccess", d)
        if not any(lg["topics"][0] == dep.topics["AccessGranted"] for lg in rc["logs"]):
            return "DENIED"
        t0 = time.perf_counter()
        parts = remote.release(d, user, upub, rc["transactionHash"])
        if parts is None or isinstance(parts, dict):
            return "KEY_REFUSED"
        env = json.loads(gw.storage_view(d)[1])
        shares = []
        for p in parts:
            x, blob = p["share"]
            rawk = cm.unwrap_key(keys, blob, d + bytes([x]))
            shares.append((x, int.from_bytes(rawk[:32], "big"), int.from_bytes(rawk[32:], "big")))
        k, r0 = vss.reconstruct(shares)
        assert vss.opens(bytes.fromhex(env["h"]["vc"]), k, r0)
        try:
            _open_body(env, dep.record(d)["E"], vss.key_bytes(k))
        except Exception:
            return "NONCONFORMANT"
        read.ms.append((time.perf_counter() - t0) * 1e3)
        return "OK"
    read.ms = []

    out = {"node_pids": [p.pid for p in remote.procs], "coordinator_pid": os.getpid()}
    recs = [r for r in edge.generate(N_HONEST * 2, seed=3131)][:N_HONEST]
    ids = [r.data_id for r in recs if gw.ingest(r)["accepted"]]
    reasons, verdicts, stats, kl_ms, keyed_s = write_time(ids)
    agree = all(len(set(v)) == 1 for v in verdicts.values())
    reads = [read(d) for d in ids if dep.record(d)["E"] != cm.NONE][:100]
    out["honest"] = {"records": len(ids), "keyless_flags": sum(any(x is not None for x in v) for v in reasons.values()),
                     "keyed_checked": len(verdicts), "keyed_not_pass": sum(v[0] != "pass" for v in verdicts.values()),
                     "nodes_agree": agree, "keyless_ms_per_record_all_nodes": kl_ms, "keyed_batches": stats,
                     "reads_ok": sum(x == "OK" for x in reads), "reads": len(reads),
                     "read_release_ms_median": st.median(read.ms) if read.ms else None}
    print(json.dumps(out["honest"]))
    pool = [r for r in edge.generate(TRIALS * 60, seed=6262) if r.dtype in ("icu_monitor", "wearable_daily")]
    pool = list({r.data_id: r for r in pool if r.data_id not in set(ids)}.values())
    out["attacks"] = {}
    for name, kw in (("other_key_committed", dict(commit_other_key=True)),
                     ("wrong_cipher_disguised_framing", dict(encrypt_as=cm.ASCON, disguise=True)),
                     ("wrong_key_deposited", dict(deposit_key=b"x")),
                     ("bundle_withheld_from_one_node_other_key", dict(withhold=(2,), commit_other_key=True))):
        batch = [pool.pop() for _ in range(TRIALS)]
        bid = [r.data_id for r in batch if gw.ingest(r, **kw)["accepted"]]
        write_time(bid)
        flagged = sum(dep.record(d)["status"] == 1 for d in bid)
        served = sum(read(d) == "OK" for d in bid)
        out["attacks"][name] = {"trials": len(bid), "flagged_at_write": flagged / len(bid), "served": served / len(bid)}
        print(name, out["attacks"][name])
    remote.stop()
    json.dump(out, open(os.path.join(ROOT, "results", "journal", "e21_separate_nodes.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
