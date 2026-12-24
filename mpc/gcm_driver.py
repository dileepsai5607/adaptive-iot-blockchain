"""Driver for the 3-party AES-GCM tag check (mpc/gcm_tag.mpc).

Creates N AES-256-GCM records (the gateway's job), Shamir-shares each key over Z_n (secp256k1
order) to three KRS nodes, writes each node's private inputs, runs the three MP-SPDZ parties,
and finishes the check in the clear: each node computes GHASH with the revealed hash key and
compares the tag. Records can be corrupted to test detection.

Usage: python3 gcm_driver.py N [--protocol malicious-rep-bin|replicated-bin|ps-rep-bin]
                             [--bad wrongkey,cipher,lie] [--payload BYTES] [--aad BYTES]
"""
import argparse
import json
import os
import re
import secrets
import subprocess
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MPSPDZ = os.environ.get("MPSPDZ", "/home/claude/tools/dl_mpspdz/mp-spdz-0.4.4")
NMOD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
MASK64 = (1 << 64) - 1


# ----------------------------- GHASH (NIST SP 800-38D) -----------------------------
def gf_mul(x: int, y: int) -> int:
    r, z, v = 0xE1 << 120, 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ r if v & 1 else v >> 1
    return z


def ghash(h: int, aad: bytes, ct: bytes) -> int:
    def blocks(b):
        b = b + b"\x00" * (-len(b) % 16)
        return [int.from_bytes(b[i:i + 16], "big") for i in range(0, len(b), 16)]
    x = 0
    for blk in blocks(aad) + blocks(ct) + [((len(aad) * 8) << 64) | (len(ct) * 8)]:
        x = gf_mul(x ^ blk, h)
    return x


try:                                    # C implementation (lib/libghash.so), same result
    import ctypes as _ct
    _lib = _ct.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib", "libghash.so"))
    _lib.ghash.argtypes = [_ct.c_char_p, _ct.c_char_p, _ct.c_size_t, _ct.c_char_p, _ct.c_size_t, _ct.c_char_p]

    def ghash_fast(h: int, aad: bytes, ct: bytes) -> int:
        out = _ct.create_string_buffer(16)
        _lib.ghash(h.to_bytes(16, "big"), aad, len(aad), ct, len(ct), out)
        return int.from_bytes(out.raw, "big")
except OSError:
    ghash_fast = ghash


def check_tag(hk: int, m: int, aad: bytes, ct_and_tag: bytes) -> bool:
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    return (ghash_fast(hk, aad, ct) ^ m).to_bytes(16, "big") == tag


# ----------------------------- gateway side ----------------------------------------
def make_record(payload_len, aad_len, bad=None):
    k = secrets.randbelow(NMOD)
    key = k.to_bytes(32, "big")
    iv = secrets.token_bytes(12)
    aad = secrets.token_bytes(aad_len)
    pt = secrets.token_bytes(payload_len)
    enc_key = key
    if bad == "wrongkey":                       # encrypt under a key other than the one shared
        enc_key = secrets.token_bytes(32)
    ct = AESGCM(enc_key).encrypt(iv, pt, aad)
    if bad == "cipher":                         # body is not an AES-GCM ciphertext under K
        ct = secrets.token_bytes(len(ct))
    a = secrets.randbelow(NMOD)
    shares = [(k + a * i) % NMOD for i in (1, 2, 3)]
    return {"key": k, "iv": iv, "aad": aad, "ct": ct, "shares": shares, "bad": bad}


def s64(w):
    return w - (1 << 64) if w >> 63 else w


def write_inputs(recs, lie_player=None):
    """Player p's file: 4 share words (LSB first) for all records, then (players 0,2) 2 IV words."""
    for p in range(3):
        words = []
        for j in range(4):
            for r in recs:
                y = r["shares"][p]
                if lie_player == p:
                    y = (y + 1) % NMOD
                words.append((y >> (64 * j)) & MASK64)
        if p in (0, 2):
            for j in range(2):
                for r in recs:
                    words.append((int.from_bytes(r["iv"], "big") >> (64 * j)) & MASK64)
        with open(os.path.join(MPSPDZ, "Player-Data", f"Input-P{p}-0"), "w") as f:
            f.write(" ".join(str(s64(w)) for w in words) + "\n")


def run_parties(prog, protocol, extra=()):
    binary = os.path.join(MPSPDZ, f"{protocol}-party.x")
    procs, t0 = [], time.perf_counter()
    for p in range(3):
        procs.append(subprocess.Popen([binary, "-p", str(p), "-h", "localhost", "-pn", "14000",
                                       *extra, prog], cwd=MPSPDZ, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True))
    outs = [pr.communicate()[0] for pr in procs]
    wall = time.perf_counter() - t0
    return outs, wall


def parse(out0, n):
    rows = [ln.split()[1:] for ln in out0.splitlines() if ln.startswith("R ")]
    assert len(rows) == n, out0[-2000:]
    M128 = (1 << 128) - 1
    res = [(int(a, 0) & 1, int(b, 0) & M128, int(c, 0) & M128) for a, b, c in rows]
    t = re.search(r"Time = ([\d.e+-]+) seconds", out0)
    d = re.search(r"Global data sent = ([\d.e+-]+) MB", out0)
    rounds = re.search(r"~(\d+) rounds", out0)
    return res, float(t.group(1)), float(d.group(1)), int(rounds.group(1)) if rounds else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("n", type=int)
    ap.add_argument("--protocol", default="malicious-rep-bin")
    ap.add_argument("--bad", default="")
    ap.add_argument("--lie", type=int, default=None, help="player that inputs a wrong share")
    ap.add_argument("--payload", type=int, default=256)
    ap.add_argument("--aad", type=int, default=96)
    ap.add_argument("--no-compile", action="store_true")
    ap.add_argument("--adder", default="ks")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    n = args.n
    bads = [b for b in args.bad.split(",") if b]
    recs = [make_record(args.payload, args.aad, bads[i % len(bads)] if bads and i % 2 else None) for i in range(n)]
    if not args.no_compile:
        subprocess.run(["./compile.py", "-B", "64", "gcm_tag", str(n), args.adder], cwd=MPSPDZ, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    write_inputs(recs, args.lie)
    outs, wall = run_parties(f"gcm_tag-{n}-{args.adder}", args.protocol)
    open("/tmp/mpc_out0.txt", "w").write(outs[0])
    res, t, mb, rounds = parse(outs[0], n)
    t_check = time.perf_counter()
    verdict = []
    for r, (ok, hk, m) in zip(recs, res):
        verdict.append("abort" if not ok else ("pass" if check_tag(hk, m, r["aad"], r["ct"]) else "FAIL"))
    t_check = time.perf_counter() - t_check
    honest = [v for r, v in zip(recs, verdict) if r["bad"] is None]
    bad = [v for r, v in zip(recs, verdict) if r["bad"] is not None]
    # sanity: the revealed values match AES under the true key for honest records
    summary = {"n": n, "protocol": args.protocol, "adder": args.adder, "payload": args.payload, "lie": args.lie,
               "mpc_time_s": t, "wall_s": wall, "global_MB": mb, "rounds": rounds,
               "clear_check_ms_per_record": t_check * 1e3 / n,
               "honest_pass": honest.count("pass"), "honest_total": len(honest),
               "bad_detected": sum(v != "pass" for v in bad), "bad_total": len(bad),
               "verdicts": sorted(set(verdict))}
    print(json.dumps(summary))
    if args.json:
        with open(args.json, "a") as f:
            f.write(json.dumps(summary) + "\n")


if __name__ == "__main__":
    main()
