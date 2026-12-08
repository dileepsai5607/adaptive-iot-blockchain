"""Driver for the 3-party ASCON-AEAD128 tag check (mpc/ascon_tag.mpc). Same structure as
gcm_driver.py: makes N records (half corrupted if --bad is given), shares each key, writes the
nodes' inputs, runs the three parties and reports correctness, time and data.

Usage: python3 ascon_driver.py N [--ad 96] [--payload 256] [--protocol malicious-rep-bin]
                               [--bad wrongkey,cipher] [--lie P] [--json out.jsonl]
"""
import argparse
import json
import os
import secrets
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import crypto_modes as cm  # noqa: E402
from gcm_driver import MPSPDZ, NMOD, MASK64, s64, run_parties  # noqa: E402

M128 = (1 << 128) - 1


def le(b):
    return int.from_bytes(b, "little")


def make_record(ad_len, pt_len, bad=None):
    k = secrets.randbelow(NMOD)
    key = k.to_bytes(32, "big")
    nonce, ad, pt = secrets.token_bytes(16), secrets.token_bytes(ad_len), secrets.token_bytes(pt_len)
    enc_key = secrets.token_bytes(32) if bad == "wrongkey" else key
    ct = cm.ascon_encrypt(enc_key[:16], nonce, ad, pt)
    if bad == "cipher":                     # an AES-GCM body presented as ASCON
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        ct = AESGCM(key).encrypt(nonce[:12], pt, ad)
    a = secrets.randbelow(NMOD)
    return {"nonce": nonce, "ad": ad, "ct": ct, "shares": [(k + a * i) % NMOD for i in (1, 2, 3)], "bad": bad}


def public_words(r):
    body, tag = r["ct"][:-16], r["ct"][-16:]
    words = [le(r["nonce"][:8]), le(r["nonce"][8:])]
    if r["ad"]:
        d = r["ad"] + b"\x01" + b"\x00" * ((-len(r["ad"]) - 1) % 16)
        words += [le(d[i:i + 8]) for i in range(0, len(d), 8)]
    full = len(body) // 16
    words += [le(body[i:i + 8]) for i in range(0, 16 * full, 8)]
    rest = body[16 * full:] + b"\x00" * (16 - len(body) % 16 if len(body) % 16 else 16)
    words += [le(rest[:8]), le(rest[8:16])]
    words += [le(tag[:8]), le(tag[8:])]
    return words


def write_inputs(recs, lie_player=None):
    pubs = [public_words(r) for r in recs]
    for p in range(3):
        words = []
        for j in range(4):
            for r in recs:
                y = (r["shares"][p] + (1 if lie_player == p else 0)) % NMOD
                words.append((y >> (64 * j)) & MASK64)
        if p in (0, 2):
            for w in range(len(pubs[0])):
                for pw in pubs:
                    words.append(pw[w])
        with open(os.path.join(MPSPDZ, "Player-Data", f"Input-P{p}-0"), "w") as f:
            f.write(" ".join(str(s64(w)) for w in words) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("n", type=int)
    ap.add_argument("--ad", type=int, default=96)
    ap.add_argument("--payload", type=int, default=256)
    ap.add_argument("--protocol", default="malicious-rep-bin")
    ap.add_argument("--bad", default="")
    ap.add_argument("--lie", type=int, default=None)
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    bads = [b for b in args.bad.split(",") if b]
    recs = [make_record(args.ad, args.payload, bads[i % len(bads)] if bads and i % 2 else None) for i in range(args.n)]
    ct_body = len(recs[0]["ct"]) - 16
    assert all(len(r["ct"]) - 16 == ct_body for r in recs)
    prog = f"ascon_tag-{args.n}-{args.ad}-{ct_body}"
    subprocess.run(["./compile.py", "-B", "64", "ascon_tag", str(args.n), str(args.ad), str(ct_body)], cwd=MPSPDZ,
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    write_inputs(recs, args.lie)
    outs, wall = run_parties(prog, args.protocol)
    rows = [ln.split()[1:] for ln in outs[0].splitlines() if ln.startswith("A ")]
    assert len(rows) == args.n, outs[0][-1500:]
    import re
    t = float(re.search(r"Time = ([\d.e+-]+) seconds", outs[0]).group(1))
    mb = float(re.search(r"Global data sent = ([\d.e+-]+) MB", outs[0]).group(1))
    rounds = int(re.search(r"~(\d+) rounds", outs[0]).group(1))
    verdict = ["abort" if not int(a, 0) & 1 else ("pass" if int(b, 0) & 1 else "FAIL") for a, b in rows]
    honest = [v for r, v in zip(recs, verdict) if r["bad"] is None]
    bad = [v for r, v in zip(recs, verdict) if r["bad"] is not None]
    summary = {"check": "ascon", "n": args.n, "protocol": args.protocol, "ad": args.ad, "payload": args.payload,
               "lie": args.lie, "mpc_time_s": t, "wall_s": wall, "global_MB": mb, "rounds": rounds,
               "honest_pass": honest.count("pass"), "honest_total": len(honest),
               "bad_detected": sum(v != "pass" for v in bad), "bad_total": len(bad), "verdicts": sorted(set(verdict))}
    print(json.dumps(summary))
    if args.json:
        with open(args.json, "a") as f:
            f.write(json.dumps(summary) + "\n")


if __name__ == "__main__":
    main()
