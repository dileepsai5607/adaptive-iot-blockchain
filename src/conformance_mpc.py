"""Keyed write-time conformance check run jointly by the three KRS nodes (Phase B).

For a batch of newly anchored records, the nodes run one MP-SPDZ computation per cipher family:
  - AES-GCM family (AES-GCM, AES+Mask, AES+PHE): mpc/gcm_tag.mpc reveals the GCM hash key and tag
    mask; each node then checks the tag in the clear;
  - ASCON-AEAD128: mpc/ascon_var.mpc computes the tag inside the computation and reveals one bit.
Each node contributes only its own key share (y_i from its vault). Players 0 and 2 also input the
public data, which must agree. Outcome per record: 'pass', 'fail' (the stored ciphertext is not a
valid encryption under the committed key in the declared cipher) or 'abort' (inputs inconsistent:
some node lied; nobody is accused and the record falls back to the read-time check).

Batches are padded with dummy records to a power of two (at least 8) so compiled programs can be
reused; ASCON programs are compiled per (batch size, maximum number of 16-byte blocks).
"""
import os
import re
import secrets
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mpc"))
from gcm_driver import check_tag  # noqa: E402

MPSPDZ = os.environ.get("MPSPDZ", "/home/claude/tools/dl_mpspdz/mp-spdz-0.4.4")
PROTOCOL = os.environ.get("MPC_PROTOCOL", "malicious-rep-bin")
EXTRA = os.environ.get("MPC_EXTRA", "").split()      # e.g. "-b 100000": larger preprocessing batches
NMOD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
M64 = (1 << 64) - 1
M128 = (1 << 128) - 1
_compiled = set()


def _s64(w):
    return w - (1 << 64) if w >> 63 else w


def _le(b):
    return int.from_bytes(b, "little")


def _bucket(n, lo=8):
    b = lo
    while b < n:
        b *= 2
    return b


def _compile(name, *args):
    key = (name,) + tuple(args)
    prog = "-".join([name] + [str(a) for a in args])
    src = os.path.join(ROOT, "mpc", name + ".mpc")
    dst = os.path.join(MPSPDZ, "Programs", "Source", name + ".mpc")
    changed = not os.path.exists(dst) or open(src).read() != open(dst).read()
    if changed:                      # the circuit source changed: compiled programs are stale
        with open(dst, "w") as f:
            f.write(open(src).read())
        for fn in os.listdir(os.path.join(MPSPDZ, "Programs", "Bytecode")):
            if fn.startswith(name + "-"):
                os.remove(os.path.join(MPSPDZ, "Programs", "Bytecode", fn))
        _compiled.difference_update({k for k in _compiled if k[0] == name})
    if key not in _compiled and not os.path.exists(os.path.join(MPSPDZ, "Programs", "Bytecode", prog + "-0.bc")):
        subprocess.run(["./compile.py", "-B", "64", name, *[str(a) for a in args]], cwd=MPSPDZ, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _compiled.add(key)
    return prog


NET_IPFILES = None     # per-party host files (set by the network-emulation benchmark)


def _run(prog, inputs, port=14100, _attempt=1):
    for p in range(3):
        with open(os.path.join(MPSPDZ, "Player-Data", f"Input-P{p}-0"), "w") as f:
            f.write(" ".join(str(_s64(w)) for w in inputs[p]) + "\n")
    binary = os.path.join(MPSPDZ, f"{PROTOCOL}-party.x")
    net = (lambda p: ["-ip", NET_IPFILES[p]]) if NET_IPFILES else (lambda p: ["-h", "localhost", "-pn", str(port)])
    procs = [subprocess.Popen([binary, "-p", str(p), *net(p), *EXTRA, prog], cwd=MPSPDZ,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for p in range(3)]
    outs = []
    for pr in procs:                     # a party that dies leaves the others waiting: time out and retry
        try:
            outs.append(pr.communicate(timeout=float(os.environ.get("MPC_TIMEOUT", 900)))[0])
        except subprocess.TimeoutExpired:
            for q in procs:
                q.kill()
            outs.append(pr.communicate()[0] + "\n[timeout]")
    o = outs[0]
    if "Time = " not in o:
        with open(os.path.join(MPSPDZ, "logs", "conformance_fail.txt"), "a") as f:
            f.write("\n=====\n" + "\n-----\n".join(outs))
        if _attempt < 3:
            time.sleep(2)
            return _run(prog, inputs, port + 10, _attempt + 1)
        raise RuntimeError("MPC run failed three times; see logs/conformance_fail.txt")
    stats = {"time_s": float(re.search(r"Time = ([\d.e+-]+) seconds", o).group(1)),
             "MB": float(re.search(r"Global data sent = ([\d.e+-]+) MB", o).group(1)),
             "rounds": int(re.search(r"~(\d+) rounds", o).group(1))}
    return o, stats


def _dummy_shares():
    k, a = secrets.randbelow(NMOD), secrets.randbelow(NMOD)
    return [(k + a * i) % NMOD for i in (1, 2, 3)]


def _share_words(items, p):
    words = []
    for j in range(4):
        for it in items:
            words.append((it["y"][p] >> (64 * j)) & M64)
    return words


# ----------------------------------------------------------------------------------------------
def check_gcm(items):
    """items: dicts with y (3 shares), iv (12 B), aad, ct (body+tag). Returns verdicts, stats."""
    n = _bucket(len(items))
    pad = [{"y": _dummy_shares(), "iv": bytes(12), "aad": b"", "ct": bytes(16)} for _ in range(n - len(items))]
    batch = items + pad
    prog = _compile("gcm_tag", n, "ripple")
    inputs = []
    for p in range(3):
        w = _share_words(batch, p)
        if p in (0, 2):
            for j in range(2):
                for it in batch:
                    w.append((int.from_bytes(it["iv"], "big") >> (64 * j)) & M64)
        inputs.append(w)
    out, stats = _run(prog, inputs)
    rows = [ln.split()[1:] for ln in out.splitlines() if ln.startswith("R ")]
    verdicts = []
    t_clear = time.perf_counter()
    for it, (ok, hk, m) in zip(items, rows):
        if not int(ok, 0) & 1:
            verdicts.append("abort")
        else:
            verdicts.append("pass" if check_tag(int(hk, 0) & M128, int(m, 0) & M128, it["aad"], it["ct"]) else "fail")
    stats = dict(stats, clear_s=time.perf_counter() - t_clear)
    return verdicts, stats


def ghash_blocks(aad, ct_body):
    """The GHASH input blocks (SP 800-38D): AAD, ciphertext, each zero-padded, then the lengths."""
    def blocks(b):
        b = b + b"\x00" * (-len(b) % 16)
        return [b[i:i + 16] for i in range(0, len(b), 16)]
    return blocks(aad) + blocks(ct_body) + [((len(aad) * 8) << 64 | (len(ct_body) * 8)).to_bytes(16, "big")]


def _gcm_full_public(it, nb):
    """Words input by players 0 and 2 for gcm_full.mpc, per record: IV (2), NB right-aligned blocks
    (2 each, big-endian halves), tag (2)."""
    body, tag = it["ct"][:-16], it["ct"][-16:]
    bl = ghash_blocks(it["aad"], body)
    assert len(bl) <= nb, (len(bl), nb)
    bl = [bytes(16)] * (nb - len(bl)) + bl
    iv = int.from_bytes(it["iv"], "big")
    w = [iv & M64, iv >> 64]
    for b in bl + [tag]:
        w += [int.from_bytes(b[:8], "big"), int.from_bytes(b[8:], "big")]
    return w


def gcm_nblocks(aad_len, body_len):
    return -(-aad_len // 16) + -(-body_len // 16) + 1


def check_gcm_full(items, nb=None):
    """Full GCM tag check inside the computation (gcm_full.mpc): reveals only (consistent, valid)."""
    n = _bucket(len(items))
    need = max(gcm_nblocks(len(it["aad"]), len(it["ct"]) - 16) for it in items)
    nb = nb or max(4, -(-need // 8) * 8)
    pad = [{"y": _dummy_shares(), "iv": bytes(12), "aad": b"", "ct": bytes(16)} for _ in range(n - len(items))]
    batch = items + pad
    prog = _compile("gcm_full", n, nb)
    pubs = [_gcm_full_public(it, nb) for it in batch]
    inputs = []
    for p in range(3):
        w = _share_words(batch, p)
        if p in (0, 2):
            for k in range(len(pubs[0])):
                for pw in pubs:
                    w.append(pw[k])
        inputs.append(w)
    out, stats = _run(prog, inputs)
    rows = [ln.split()[1:] for ln in out.splitlines() if ln.startswith("A ")]
    verdicts = ["abort" if not int(a, 0) & 1 else ("pass" if int(b, 0) & 1 else "fail") for a, b in rows[:len(items)]]
    return verdicts, stats


def _ascon_public(it, maxnf):
    body, tag = it["ct"][:-16], it["ct"][-16:]
    nf, rest = len(body) // 16, len(body) % 16
    ad = it["aad"] + b"\x01" + b"\x00" * ((-len(it["aad"]) - 1) % 16)
    assert len(ad) == 48
    w = [_le(it["nonce"][:8]), _le(it["nonce"][8:])]
    w += [_le(ad[i:i + 8]) for i in range(0, 48, 8)]
    for j in range(maxnf + 1):
        blk = body[16 * j:16 * j + 16]
        blk = blk + b"\x00" * (16 - len(blk))
        w += [_le(blk[:8]), _le(blk[8:])]
    w += [_le(tag[:8]), _le(tag[8:])]
    nmw = (maxnf + 1 + 63) // 64
    act = sum(1 << j for j in range(nf))
    fin = 1 << nf
    w += [(act >> (64 * k)) & M64 for k in range(nmw)]
    w += [(fin >> (64 * k)) & M64 for k in range(nmw)]
    rep = (1 << (8 * rest)) - 1
    padb = 1 << (8 * rest)
    w += [rep & M64, rep >> 64, padb & M64, padb >> 64]
    return w


def _ascon_loop_inputs(it, maxnf):
    """Words for ascon_loop.mpc in its read order: pre-loop (nonce, AD, replace, pad bit), then per
    slot (ciphertext 2, active 1, final 1), then the tag."""
    w = _ascon_public(it, maxnf)
    nmw = (maxnf + 1 + 63) // 64
    nonce_ad = w[:8]
    slots = w[8:8 + 2 * (maxnf + 1)]
    tag = w[8 + 2 * (maxnf + 1):10 + 2 * (maxnf + 1)]
    masks = w[10 + 2 * (maxnf + 1):]
    act = sum(m << (64 * k) for k, m in enumerate(masks[:nmw]))
    fin = sum(m << (64 * k) for k, m in enumerate(masks[nmw:2 * nmw]))
    rep_pad = masks[2 * nmw:]
    out = nonce_ad + rep_pad
    for j in range(maxnf + 1):
        out += slots[2 * j:2 * j + 2] + [(act >> j) & 1, (fin >> j) & 1]
    return out + tag


def check_ascon_loop(items, maxnf=None):
    """ASCON tag check with the block loop at run time (ascon_loop.mpc); any payload size."""
    n = _bucket(len(items))
    need = max((len(it["ct"]) - 16) // 16 for it in items)
    maxnf = maxnf or max(4, -(-need // 8) * 8)
    pad = [{"y": _dummy_shares(), "nonce": bytes(16), "aad": bytes(32), "ct": bytes(16)}
           for _ in range(n - len(items))]
    batch = items + pad
    prog = _compile("ascon_loop", n, maxnf)
    pubs = [_ascon_loop_inputs(it, maxnf) for it in batch]
    inputs = []
    for p in range(3):
        w = _share_words(batch, p)
        if p in (0, 2):
            for k in range(len(pubs[0])):
                for pw in pubs:
                    w.append(pw[k])
        inputs.append(w)
    out, stats = _run(prog, inputs)
    rows = [ln.split()[1:] for ln in out.splitlines() if ln.startswith("A ")]
    return ["abort" if not int(a, 0) & 1 else ("pass" if int(b, 0) & 1 else "fail") for a, b in rows[:len(items)]], stats


def check_ascon(items):
    """items: dicts with y, nonce (16 B), aad (32 B), ct (body+tag)."""
    n = _bucket(len(items))
    maxnf = _bucket(max((len(it["ct"]) - 16) // 16 for it in items), lo=4)
    pad = [{"y": _dummy_shares(), "nonce": bytes(16), "aad": bytes(32), "ct": bytes(16)}
           for _ in range(n - len(items))]
    batch = items + pad
    prog = _compile("ascon_var", n, maxnf)
    pubs = [_ascon_public(it, maxnf) for it in batch]
    inputs = []
    for p in range(3):
        w = _share_words(batch, p)
        if p in (0, 2):
            for k in range(len(pubs[0])):
                for pw in pubs:
                    w.append(pw[k])
        inputs.append(w)
    out, stats = _run(prog, inputs)
    rows = [ln.split()[1:] for ln in out.splitlines() if ln.startswith("A ")]
    verdicts = ["abort" if not int(a, 0) & 1 else ("pass" if int(b, 0) & 1 else "fail") for a, b in rows[:len(items)]]
    return verdicts, stats



# ---- Separated nodes: each node builds its own input and runs its own party -----------------
# The coordinator only plans a batch from public data (and public dummy rows for padding); each
# node process adds its own shares, writes its own input file and runs its own MP-SPDZ party, and
# computes the verdicts from the revealed values itself.
def plan(family, items, mode=None):
    """items: public fields only (iv or nonce, aad, ct). Returns a JSON-serialisable plan.
    mode 'full' (default, env KEYED_MODE): tag inside the 3PC; 'opt': GCM hash key and mask revealed."""
    mode = mode or os.environ.get("KEYED_MODE", "full")
    n = _bucket(len(items))
    if family == "gcm":
        pad = [{"iv": bytes(12), "aad": b"", "ct": bytes(16)} for _ in range(n - len(items))]
        if mode == "full":
            need = max(gcm_nblocks(len(it["aad"]), len(it["ct"]) - 16) for it in items)
            nb = max(4, -(-need // 8) * 8)
            kind, prog, arg = "gcm_full", _compile("gcm_full", n, nb), nb
        else:
            kind, prog, arg = "gcm_opt", _compile("gcm_tag", n, "ripple"), None
    else:
        pad = [{"nonce": bytes(16), "aad": bytes(32), "ct": bytes(16)} for _ in range(n - len(items))]
        need = max((len(it["ct"]) - 16) // 16 for it in items)
        if mode == "full":
            arg = max(4, -(-need // 8) * 8)
            kind, prog = "ascon_loop", _compile("ascon_loop", n, arg)
        else:
            arg = _bucket(need, lo=4)
            kind, prog = "ascon_var", _compile("ascon_var", n, arg)
    return {"family": family, "kind": kind, "prog": prog, "arg": arg, "maxnf": arg, "n_real": len(items),
            "batch": [{k: v.hex() for k, v in it.items() if k != "id"} for it in items + pad],
            "pad_y": [_dummy_shares() for _ in range(n - len(items))]}


def _unhex(batch):
    return [{k: bytes.fromhex(v) for k, v in it.items()} for it in batch]


def party_words(pl, p, my_y):
    """Input words of party p: its own shares of the real records, the public dummy shares, and
    (players 0 and 2) the public data."""
    batch = _unhex(pl["batch"])
    ys = list(my_y) + [d[p] for d in pl["pad_y"]]
    w = []
    for j in range(4):
        for y in ys:
            w.append((y >> (64 * j)) & M64)
    if p in (0, 2):
        kind = pl.get("kind", "gcm_opt" if pl["family"] == "gcm" else "ascon_var")
        if kind == "gcm_opt":
            for j in range(2):
                for it in batch:
                    w.append((int.from_bytes(it["iv"], "big") >> (64 * j)) & M64)
            return w
        fn = {"gcm_full": _gcm_full_public, "ascon_loop": _ascon_loop_inputs, "ascon_var": _ascon_public}[kind]
        pubs = [fn(it, pl["arg"]) for it in batch]
        for k in range(len(pubs[0])):
            for pw in pubs:
                w.append(pw[k])
    return w


def run_party(prog, p, words, port=14300, ipfile=None):
    with open(os.path.join(MPSPDZ, "Player-Data", f"Input-P{p}-0"), "w") as f:
        f.write(" ".join(str(_s64(x)) for x in words) + "\n")
    binary = os.path.join(MPSPDZ, f"{PROTOCOL}-party.x")
    net = ["-ip", ipfile] if ipfile else ["-h", "localhost", "-pn", str(port)]
    pr = subprocess.run([binary, "-p", str(p), *net, "-OF", ".", *EXTRA, prog], cwd=MPSPDZ,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return pr.stdout


def verdicts_from(pl, out):
    batch = _unhex(pl["batch"])[:pl["n_real"]]
    if pl.get("kind", "gcm_opt" if pl["family"] == "gcm" else "ascon_var") == "gcm_opt":
        rows = [ln.split()[1:] for ln in out.splitlines() if ln.startswith("R ")]
        if len(rows) < len(batch):
            return ["abort"] * len(batch)
        v = []
        for it, (ok, hk, m) in zip(batch, rows):
            v.append("abort" if not int(ok, 0) & 1 else
                     ("pass" if check_tag(int(hk, 0) & M128, int(m, 0) & M128, it["aad"], it["ct"]) else "fail"))
        return v
    rows = [ln.split()[1:] for ln in out.splitlines() if ln.startswith("A ")]
    if len(rows) < len(batch):
        return ["abort"] * len(batch)
    return ["abort" if not int(a, 0) & 1 else ("pass" if int(b, 0) & 1 else "fail") for a, b in rows[:len(batch)]]


def stats_from(out):
    try:
        return {"time_s": float(re.search(r"Time = ([\d.e+-]+) seconds", out).group(1)),
                "MB": float(re.search(r"Global data sent = ([\d.e+-]+) MB", out).group(1)),
                "rounds": int(re.search(r"~(\d+) rounds", out).group(1))}
    except Exception:
        return {}

if __name__ == "__main__":
    # self-test against real encryptions: honest, wrong key, wrong cipher; varied lengths
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import crypto_modes as cm
    rng = secrets.SystemRandom()
    gi, ai, gexp, aexp = [], [], [], []
    for i in range(20):
        k = secrets.randbelow(NMOD)
        key = k.to_bytes(32, "big")
        y = [(k + 7 * j) % NMOD for j in (1, 2, 3)]
        aad = secrets.token_bytes(32)
        pt = secrets.token_bytes(rng.randrange(0, 200))
        bad = i % 3
        iv = secrets.token_bytes(12)
        ct = AESGCM(key if bad != 1 else secrets.token_bytes(32)).encrypt(iv, pt, aad)
        if bad == 2:
            ct = cm.ascon_encrypt(key[:16], iv + bytes(4), aad, pt)
        gi.append({"y": y, "iv": iv, "aad": aad, "ct": ct}); gexp.append("pass" if bad == 0 else "fail")
        nonce = secrets.token_bytes(16)
        ct2 = cm.ascon_encrypt((key if bad != 1 else secrets.token_bytes(32))[:16], nonce, aad, pt)
        if bad == 2:
            ct2 = AESGCM(key).encrypt(nonce[:12], pt, aad)
        ai.append({"y": y, "nonce": nonce, "aad": aad, "ct": ct2}); aexp.append("pass" if bad == 0 else "fail")
    t0 = time.time()
    v, st = check_gcm(gi)
    assert v == gexp, (v, gexp)
    v2, st2 = check_ascon(ai)
    assert v2 == aexp, (v2, aexp)
    print("self-test ok", st, st2, f"{time.time() - t0:.1f}s incl. compile")
