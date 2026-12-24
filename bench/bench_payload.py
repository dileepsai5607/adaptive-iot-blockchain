"""E24/E25: cost of the keyed check against payload size, for three ways of verifying a record:
  full  - the whole AEAD tag inside the 3PC, one bit revealed (gcm_full.mpc, ascon_loop.mpc);
  opt   - AES-GCM only: the 3PC reveals the GHASH key and tag mask, nodes finish GHASH in the clear
          (gcm_tag.mpc; the earlier design, kept for comparison);
  central - one trusted verifier receives two shares, reconstructs K and decrypts (no 3PC; it then
          holds every record key, which the framework is designed to avoid).
Payload sizes 16 B to 4 KB, associated data 32 B (the header digest), as in the framework.
Per configuration: batch latency (one 3PC execution, as reported by MP-SPDZ, plus the clear part),
throughput (records per second of batch time) and communication (all parties, per record).
10% of records are encrypted under a wrong key, to confirm the verdicts.

Usage: python3 bench/bench_payload.py [--n 8,256] [--reps 3] [--out results/journal/e24_payload.jsonl]
"""
import argparse
import json
import os
import secrets
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import conformance_mpc as cmpc  # noqa: E402
import crypto_modes as cm  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

SIZES = [16, 64, 256, 1024, 4096]


def records(fam, n, size):
    items, exp = [], []
    for i in range(n):
        k = secrets.randbelow(cmpc.NMOD)
        a = secrets.randbelow(cmpc.NMOD)
        key = k.to_bytes(32, "big")
        y = [(k + a * j) % cmpc.NMOD for j in (1, 2, 3)]
        bad = i % 10 == 9
        ek = secrets.token_bytes(32) if bad else key
        aad, pt = secrets.token_bytes(32), secrets.token_bytes(size)
        if fam == "gcm":
            iv = secrets.token_bytes(12)
            items.append({"y": y, "iv": iv, "aad": aad, "ct": AESGCM(ek).encrypt(iv, pt, aad)})
        else:
            nonce = secrets.token_bytes(16)
            items.append({"y": y, "nonce": nonce, "aad": aad, "ct": cm.ascon_encrypt(ek[:16], nonce, aad, pt)})
        exp.append("fail" if bad else "pass")
    return items, exp


def central(fam, items):
    """Trusted verifier: K = 2*y1 - y2 mod q from two shares, then AEAD decryption."""
    out = []
    t0 = time.perf_counter()
    for it in items:
        k = (2 * it["y"][0] - it["y"][1]) % cmpc.NMOD
        key = k.to_bytes(32, "big")
        try:
            if fam == "gcm":
                AESGCM(key).decrypt(it["iv"], it["ct"], it["aad"])
            else:
                cm.ascon_decrypt(key[:16], it["nonce"], it["aad"], it["ct"])
            out.append("pass")
        except Exception:
            out.append("fail")
    dt = time.perf_counter() - t0
    return out, {"time_s": dt, "MB": len(items) * 2 * 32 / 1e6, "rounds": 1}


def opt(items):
    """gcm_tag.mpc plus the nodes' clear GHASH; time = 3PC + one node's clear check."""
    v, st = cmpc.check_gcm(items)
    return v, st


def run(method, fam, items):
    t0 = time.perf_counter()
    if method == "central":
        v, st = central(fam, items)
    elif method == "opt":
        v, st = opt(items)                 # st["clear_s"]: one node's clear GHASH and comparison
    elif fam == "gcm":
        v, st = cmpc.check_gcm_full(items)
    else:
        v, st = cmpc.check_ascon_loop(items)
    return v, st


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", default="8,256")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--sizes", default=",".join(map(str, SIZES)))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "journal", "e24_payload.jsonl"))
    args = ap.parse_args()
    plan = [("gcm", "full"), ("gcm", "opt"), ("gcm", "central"), ("ascon", "full"), ("ascon", "central")]
    for n in map(int, args.n.split(",")):
        for size in map(int, args.sizes.split(",")):
            for fam, method in plan:
                for rep in range(args.reps):
                    items, exp = records(fam, n, size)
                    v, st = run(method, fam, items)
                    t = st["time_s"] + st.get("clear_s", 0.0)
                    row = {"n": n, "payload": size, "family": fam, "method": method, "rep": rep,
                           "batch_s": t, "mpc_s": st["time_s"], "clear_s": st.get("clear_s", 0.0),
                           "MB": st["MB"], "rounds": st["rounds"],
                           "ms_per_record": 1e3 * t / n, "rec_per_s": n / t, "KB_per_record": 1e3 * st["MB"] / n,
                           "correct": sum(a == b for a, b in zip(v, exp)), "protocol": cmpc.PROTOCOL}
                    print(json.dumps(row), flush=True)
                    with open(args.out, "a") as f:
                        f.write(json.dumps(row) + "\n")


if __name__ == "__main__":
    main()
