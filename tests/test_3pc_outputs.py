"""What the keyed 3PC check reveals, per record: the raw output bits (ok, v) for four cases.

  correct       honest record, consistent shares
  wrong_key     ciphertext under a key other than the shared one
  modified_ct   one ciphertext byte flipped
  wrong_share   node 3 inputs y3 + 1 (the key from y1, y2 is still the right one)

Before the fix the circuits reveal v even when ok = 0, so a wrong share still shows whether the tag
is valid (v = 1 for wrong_share). After the fix they reveal ok and (v AND ok): ABORT with v = 0.
Also prints time and data sent per run (batch of 8 records per case, malicious-rep-bin, loopback).

Usage: CODE_ROOT=<repo> python3 tests/test_3pc_outputs.py [out.json]
"""
import json
import os
import secrets
import sys

ROOT = os.environ.get("CODE_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))
import conformance_mpc as cmpc  # noqa: E402
import crypto_modes as cm  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

N_PER_CASE = 8
captured = []
_orig_run = cmpc._run


def _spy(prog, inputs, *a, **k):
    out, st = _orig_run(prog, inputs, *a, **k)
    captured.append((prog, out, st))
    return out, st


cmpc._run = _spy


def make(fam, case):
    items = []
    for _ in range(N_PER_CASE):
        k = secrets.randbelow(cmpc.NMOD)
        a = secrets.randbelow(cmpc.NMOD)
        key = k.to_bytes(32, "big")
        y = [(k + a * j) % cmpc.NMOD for j in (1, 2, 3)]
        ek = secrets.token_bytes(32) if case == "wrong_key" else key
        aad, pt = secrets.token_bytes(32), secrets.token_bytes(200)
        if fam == "gcm":
            iv = secrets.token_bytes(12)
            ct = AESGCM(ek).encrypt(iv, pt, aad)
            it = {"y": y, "iv": iv, "aad": aad}
        else:
            nonce = secrets.token_bytes(16)
            ct = cm.ascon_encrypt(ek[:16], nonce, aad, pt)
            it = {"y": y, "nonce": nonce, "aad": aad}
        if case == "modified_ct":
            ct = ct[:10] + bytes([ct[10] ^ 1]) + ct[11:]
        if case == "wrong_share":
            y = [y[0], y[1], (y[2] + 1) % cmpc.NMOD]
            it["y"] = y
        it["ct"] = ct
        items.append(it)
    return items


def raw_bits(out, kind):
    if kind == "R":                      # gcm_tag: R ok H M
        return [(int(r[1], 0) & 1, r[2], r[3]) for r in (ln.split() for ln in out.splitlines() if ln.startswith("R "))]
    return [(int(r[1], 0) & 1, int(r[2], 0) & 1) for r in (ln.split() for ln in out.splitlines() if ln.startswith("A "))]


def main():
    checks = [("gcm_full", "gcm", cmpc.check_gcm_full, "A"), ("ascon_loop", "ascon", cmpc.check_ascon_loop, "A"),
              ("gcm_opt", "gcm", cmpc.check_gcm, "R"), ("ascon_var", "ascon", cmpc.check_ascon, "A")]
    res = {}
    for name, fam, fn, kind in checks:
        res[name] = {}
        for case in ("correct", "wrong_key", "modified_ct", "wrong_share"):
            captured.clear()
            verdicts, st = fn(make(fam, case))
            bits = raw_bits(captured[-1][1], kind)[:N_PER_CASE]
            if kind == "A":
                row = {"verdicts": sorted(set(verdicts)), "ok": sorted({b[0] for b in bits}),
                       "v_revealed": sorted({b[1] for b in bits})}
            else:                         # opt: is anything other than zeros revealed on abort?
                row = {"verdicts": sorted(set(verdicts)), "ok": sorted({b[0] for b in bits}),
                       "H_M_revealed_nonzero": sorted({int(b[1], 0) != 0 or int(b[2], 0) != 0 for b in bits})}
            row.update(time_s=st["time_s"], MB=st["MB"], rounds=st["rounds"])
            res[name][case] = row
            print(name, case, json.dumps(row), flush=True)
    if len(sys.argv) > 1:
        json.dump(res, open(sys.argv[1], "w"), indent=1)


if __name__ == "__main__":
    main()
