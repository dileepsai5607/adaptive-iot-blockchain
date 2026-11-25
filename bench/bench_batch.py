"""E10: gas of Merkle-batched anchoring (BatchTrust) with the same per-record policy check as
AdaptiveTrust, for several batch sizes, and the read cost with a Merkle proof.
Runs on Anvil (gas is client-independent)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import edge  # noqa: E402
from chain import Chain, Contract, start_anvil  # noqa: E402
from signer import keccak  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
OUT = os.path.join(ROOT, "results")
SIZES = [int(x) for x in os.environ.get("SIZES", "16,64,256").split(",")]


def b32(s):
    return keccak(s.encode())


def leaf(i, d, c, m, h, r):
    return keccak(i + d + c.to_bytes(32, "big") + m.to_bytes(32, "big") + h + r)


def pair(a, b):
    return keccak(a + b) if a < b else keccak(b + a)


def tree(leaves):
    """Levels of the Merkle tree, same rule as the contract (odd node promoted)."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        lv = levels[-1]
        nxt = [pair(lv[2 * i], lv[2 * i + 1]) for i in range(len(lv) // 2)]
        if len(lv) % 2:
            nxt.append(lv[-1])
        levels.append(nxt)
    return levels


def proof(levels, idx):
    out = []
    for lv in levels[:-1]:
        sib = idx ^ 1
        if sib < len(lv):
            out.append(lv[sib])
        idx //= 2
    return out


def main():
    node, url = start_anvil(port=8549)
    ch = Chain(url)
    art = json.load(open(os.path.join(ROOT, "build", "batch", "combined.json")))["contracts"]["contracts/BatchTrust.sol:BatchTrust"]
    addr, rc = ch.deploy(ch.accounts[0], art["bin"])
    c = Contract(ch, addr, art["hashes"])
    owner, gw, doc = ch.accounts[0], ch.accounts[1], ch.accounts[2]
    c.tx(owner, "setEdgeNode", gw, True)
    c.tx(owner, "registerUser", doc, 1)
    for dt, prof in edge.PROFILES.items():
        c.tx(owner, "setMinClass", b32(dt), edge.MIN_CLASS[dt])
        c.tx(owner, "setRoleCanRead", 1, b32(dt), True)
    for cls, mask in edge.ALLOWED.items():
        c.tx(owner, "setAllowedModes", cls, mask)
    recs = edge.generate(sum(SIZES) + 10, seed=77)
    devs = {}
    for r in recs:
        if r.dev_id not in devs:
            devs[r.dev_id] = b32(r.dev_id)
            c.tx(owner, "registerDevice", devs[r.dev_id], b32(r.dtype))
    res = {"deploy_gas": int(rc["gasUsed"], 16), "batches": {}}
    pos = 0
    for n in SIZES:
        batch = recs[pos:pos + n]
        pos += n
        rows = []
        for r in batch:
            C = edge.MIN_CLASS[r.dtype]
            E = edge.decide(r.dtype, edge.sensitivity(r.dtype, r.payload), 0.9, r.budget_ms, r.rt)[1]
            C = max(C, edge.decide(r.dtype, edge.sensitivity(r.dtype, r.payload), 0.9, r.budget_ms, r.rt)[0])
            rows.append((r.data_id, devs[r.dev_id], C, E, os.urandom(32), os.urandom(32)))
        cols = list(zip(*rows))
        rc = c.tx(gw, "logBatch", list(cols[0]), list(cols[1]), list(cols[2]), list(cols[3]), list(cols[4]),
                  list(cols[5]), gas=30_000_000)
        assert int(rc["status"], 16) == 1 and len(rc["logs"]) == 1, rc["logs"]
        g = int(rc["gasUsed"], 16)
        levels = tree([leaf(*x) for x in rows])
        rd = []
        for k in (0, n // 2, n - 1):
            p = proof(levels, k)
            r2 = c.tx(doc, "requestAccess", levels[-1][0], *rows[k], p)
            assert any(lg["topics"][0].endswith(keccak(b"AccessGranted(bytes32,address,uint256)").hex())
                       for lg in r2["logs"]), r2["logs"]
            rd.append(int(r2["gasUsed"], 16))
        res["batches"][n] = {"batch_gas": g, "per_record_gas": g / n, "read_gas": sum(rd) / len(rd),
                             "proof_len": len(proof(levels, 0))}
        print(n, res["batches"][n])
    json.dump(res, open(os.path.join(OUT, "e10_batch.json"), "w"), indent=1)
    node.kill()


if __name__ == "__main__":
    main()
