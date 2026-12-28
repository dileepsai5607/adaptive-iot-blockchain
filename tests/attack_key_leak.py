"""Key-leak attack on share-delivery complaints (supervisor's finding, Dec 2026).

A node that complains about a bad bundle entry publishes S = s_i * E (with a DLEQ proof) so that its
peers can check the complaint. If the node computes S for any E the gateway sends, a malicious
gateway copies E from another record's entry: the honest node's complaint then reveals that
record's decryption secret, and anyone can decrypt the honest entry and read the node's share.
Two such complaints (or one plus a colluding node's share) give the record key.

Per trial an honest gateway writes record R (all three entries honest). A malicious gateway then
  (a) writes a new record R' whose entries for nodes 1 and 2 carry R's E (and R's proof, where the
      code has proofs) with a garbage ciphertext;
  (b) delivers, for R's own ID and commitment, a bundle whose entries for nodes 1 and 2 keep R's E
      and proof but carry a changed ciphertext (before R is anchored);
  (c) writes a new record R'' whose entries for nodes 1 and 2 are R's entries replayed whole.
Leak: every complaint secret that left a node (to its peers) is tried on R's entries; success if
it decrypts one to a share on R's committed line. Key recovered: two such shares.

Usage: CODE_ROOT=<repo> TRIALS=100 python3 tests/attack_key_leak.py [out.json]
"""
import json
import os
import sys

ROOT = os.environ.get("CODE_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))
import edge  # noqa: E402
import framework as fw  # noqa: E402
import pedersen_vss as vss  # noqa: E402
import share_delivery as sd  # noqa: E402
from env_setup import bring_up, make_gateway  # noqa: E402

TRIALS = int(os.environ.get("TRIALS", 100))
PROOF = hasattr(sd, "entry_ok")                 # new code: entries carry a proof of knowledge of e
EB = 33                                          # bytes of E


def main():
    dep, krs, pub, sql, ipfs = bring_up(port=int(os.environ.get("PORT", 8581)))
    gw = make_gateway(dep, krs, pub, sql, ipfs)
    leaked_S = []                                # every complaint secret that leaves a node

    orig_verify = fw.KRSNode.verify_complaint

    def spy(self, data_id, from_idx, ev, from_pub):
        if ev is not None and "S" in ev:
            leaked_S.append(ev["S"])
        return orig_verify(self, data_id, from_idx, ev, from_pub)
    fw.KRSNode.verify_complaint = spy

    pool = [r for r in edge.generate(TRIALS * 8 * 4, seed=4242) if r.dtype in ("icu_monitor", "wearable_daily")]
    pool = list({r.data_id: r for r in pool}.values())
    out = {"code_has_entry_proof": PROOF, "trials": TRIALS}

    def honest_record():
        r = pool.pop()
        assert gw.ingest(r)["accepted"]
        h = dep  # noqa: F841
        nd = krs.nodes[0]
        vc = nd.dealt[r.data_id][0]
        return r, vc, sd.entries(nd.bundles[r.data_id])

    def recovered(r, vc, es):
        shares = {}
        for S in list(leaked_S):
            for k in range(3):
                yz = sd._decrypt_with(S, es[k], r.data_id, vc, k + 1)
                if yz is not None and vss.verify_share(vc, k + 1, *yz):
                    shares[k + 1] = yz[0]
        return shares

    def reads_plaintext(r, shares):
        """With two leaked shares, reconstruct K and decrypt R's stored ciphertext."""
        (a, ya), (b, yb) = list(shares.items())[:2]
        K = (ya * b - yb * a) * pow(b - a, -1, vss.N) % vss.N
        ref, blob = krs.nodes[0].storage(r.data_id)
        env = json.loads(blob)
        aad = fw.sha256(fw.canon(env["h"]))
        ct, nonce, key = fw.base64.b64decode(env["ct"]), bytes.fromhex(env["n"]), K.to_bytes(32, "big")
        try:
            if len(nonce) == 16:
                fw.cm.ascon_decrypt(key[:16], nonce, aad, ct)
            else:
                fw.cm.aes_decrypt(key, nonce, aad, ct)
            return True
        except Exception:
            return False

    def crafted_bundle(es, new_ct=None, whole=False):
        """Entries 1 and 2 built from R's entries; entry 3 from the gateway's honest bundle."""
        def make(e):
            if whole:
                return e
            E, rest = e[:EB], e[EB:]
            ct_len = 81
            ct = os.urandom(ct_len) if new_ct is None else new_ct(rest[:ct_len])
            return E + ct + rest[ct_len:]          # keeps R's proof where there is one
        return [make(es[0]), make(es[1])]

    def run_case(name, attack):
        leaks = keys = reads = published = quarantined = 0
        for _ in range(TRIALS):
            leaked_S.clear()
            r, vc, es = honest_record()
            res = attack(r, vc, es)
            published += len(leaked_S)
            if isinstance(res, tuple):
                quarantined += dep.record(res[0].data_id)["status"] != 0
            got = recovered(r, vc, es)
            leaks += bool(got)
            keys += len(got) >= 2
            reads += len(got) >= 2 and reads_plaintext(r, got)
        out[name] = {"trials": TRIALS, "share_leaked": leaks / TRIALS, "key_recovered": keys / TRIALS,
                     "honest_record_decrypted": reads / TRIALS,
                     "complaint_secrets_published": published, "attack_record_quarantined": quarantined}
        print(name, out[name], flush=True)

    real_make = sd.make_bundle

    def ingest_with(entries12):
        r2 = pool.pop()

        def mk(pubs, data_id, vc, shares, garble=()):
            b = real_make(pubs, data_id, vc, shares, garble)
            own = sd.entries(b)
            return entries12[0] + entries12[1] + own[2]
        fw.sd.make_bundle = mk
        try:
            x = gw.ingest(r2)
        finally:
            fw.sd.make_bundle = real_make
        krs.on_anchor([r2.data_id])
        return r2, x

    # (a) copy E from R, garbage ciphertext, new record
    run_case("a_copy_E_garbage_ct", lambda r, vc, es: ingest_with(crafted_bundle(es)))

    # (b) same ID and commitment as R, R's E (and proof), changed ciphertext, delivered before R is anchored
    def attack_b(r, vc, es):
        ents = crafted_bundle(es, new_ct=lambda ct: ct[:-1] + bytes([ct[-1] ^ 1]))
        bundle = ents[0] + ents[1] + es[2]
        krs.deposit(r.data_id, vc, bundle)
    # for (b) the honest record must not be accepted yet: ingest R without anchoring isn't exposed, so
    # deliver the crafted bundle for R's ID to the nodes as a fresh delivery (nodes forget R first)
    def attack_b_fresh(r, vc, es):
        for nd in krs.nodes:
            nd._forget(r.data_id)
            nd.checked.pop(r.data_id, None)
        attack_b(r, vc, es)
    run_case("b_same_id_E_proof_changed_ct", attack_b_fresh)

    # (c) replay R's entries whole under another record ID
    run_case("c_replay_entry_other_id", lambda r, vc, es: ingest_with(crafted_bundle(es, whole=True)))

    if len(sys.argv) > 1:
        json.dump(out, open(sys.argv[1], "w"), indent=1)


if __name__ == "__main__":
    main()
