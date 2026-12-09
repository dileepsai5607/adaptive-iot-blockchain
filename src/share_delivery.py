"""Verifiable delivery of Pedersen key shares to the KRS nodes.

The gateway encrypts node i's share (i, y_i, z_i) to the node's secp256k1 delivery key P_i with a
one-time ECIES (E = e*G, S = e*P_i, AES-256-GCM under a key derived from E and S), concatenates the
three entries into one bundle and puts SHA-256(bundle) into the record header. The header is hashed
into the on-chain anchor, so every node knows which bundle the gateway committed to. The gateway
gives the bundle to all three nodes; a node that did not receive it gets it from a peer.

If node i's entry does not decrypt, or decrypts to a share that is off the committed line, node i
publishes S = s_i*E with a Chaum-Pedersen proof that log_G(P_i) = log_E(S). Any peer can then check
that S is the true decryption secret, decrypt the entry itself, and confirm the complaint. A node
that publishes a wrong S, or complains about a correct share, is not believed. Revealing S only
reveals node i's own share, which the complaining node holds anyway.
"""
import hashlib
import os
import secrets

from coincurve import PrivateKey, PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import pedersen_vss as vss

N = vss.N
ENTRY = 33 + 65 + 16          # E || AES-GCM(i || y || z)
TAG = b"AdaptiveTrust/share-delivery/v1"


class NodeKey:
    def __init__(self):
        self.s = vss.new_key()
        self.P = PrivateKey(self.s.to_bytes(32, "big")).public_key


def _kdf(E: bytes, S: bytes, data_id: bytes, vc: bytes, i: int) -> bytes:
    return hashlib.sha256(TAG + E + S + data_id + vc + bytes([i])).digest()


def _plain(i, y, z):
    return bytes([i]) + y.to_bytes(32, "big") + z.to_bytes(32, "big")


def encrypt_entry(P: PublicKey, data_id: bytes, vc: bytes, i: int, y: int, z: int) -> bytes:
    e = vss.new_key()
    E = PrivateKey(e.to_bytes(32, "big")).public_key.format(compressed=True)
    S = P.multiply(e.to_bytes(32, "big")).format(compressed=True)
    ct = AESGCM(_kdf(E, S, data_id, vc, i)).encrypt(b"\x00" * 12, _plain(i, y, z), data_id + vc)
    return E + ct


def make_bundle(node_pubs, data_id: bytes, vc: bytes, shares, garble=()):
    """shares: [(i, y, z)] in node order. `garble` lists node indices whose entry is replaced by
    random bytes (test hook for a misbehaving gateway)."""
    out = b""
    for P, (i, y, z) in zip(node_pubs, shares):
        out += os.urandom(ENTRY) if i in garble else encrypt_entry(P, data_id, vc, i, y, z)
    return out


def entries(bundle: bytes, n: int = 3):
    if len(bundle) != n * ENTRY:
        return None
    return [bundle[k * ENTRY:(k + 1) * ENTRY] for k in range(n)]


def _decrypt_with(S: bytes, entry: bytes, data_id: bytes, vc: bytes, i: int):
    E, ct = entry[:33], entry[33:]
    try:
        pt = AESGCM(_kdf(E, S, data_id, vc, i)).decrypt(b"\x00" * 12, ct, data_id + vc)
    except Exception:
        return None
    if pt[0] != i:
        return None
    return int.from_bytes(pt[1:33], "big"), int.from_bytes(pt[33:65], "big")


def shared_secret(key: NodeKey, entry: bytes):
    try:
        return PublicKey(entry[:33]).multiply(key.s.to_bytes(32, "big")).format(compressed=True)
    except Exception:
        return None          # E is not a curve point: the entry is malformed for everyone


def open_entry(key: NodeKey, entry: bytes, data_id: bytes, vc: bytes, i: int):
    S = shared_secret(key, entry)
    return (None, None) if S is None else (_decrypt_with(S, entry, data_id, vc, i), S)


# ---- Chaum-Pedersen proof that log_G(P) = log_E(S) --------------------------------------------
def _challenge(P, E, S, A, B) -> int:
    G = PrivateKey((1).to_bytes(32, "big")).public_key
    h = hashlib.sha256(TAG + b"dleq" + b"".join(x.format(compressed=True) for x in (G, P, E, S, A, B)))
    return int.from_bytes(h.digest(), "big") % N


def dleq_prove(key: NodeKey, E: bytes, S: bytes):
    r = vss.new_key()
    Ep, Sp = PublicKey(E), PublicKey(S)
    A = PrivateKey(r.to_bytes(32, "big")).public_key
    B = Ep.multiply(r.to_bytes(32, "big"))
    c = _challenge(key.P, Ep, Sp, A, B)
    return c, (r + c * key.s) % N


def dleq_verify(P: PublicKey, E: bytes, S: bytes, c: int, z: int) -> bool:
    try:
        Ep, Sp = PublicKey(E), PublicKey(S)
        A = vss._add(vss._mul_g(z), vss._mul(P, N - c))
        B = vss._add(vss._mul(Ep, z), vss._mul(Sp, N - c))
        if A is None or B is None:
            return False
        return _challenge(P, Ep, Sp, A, B) == c
    except Exception:
        return False


def complaint(key: NodeKey, entry: bytes):
    """Evidence that this node's entry is bad: the decryption secret and its proof. None if the
    entry's E is not a curve point (then every node sees the entry is malformed)."""
    S = shared_secret(key, entry)
    if S is None:
        return None
    c, z = dleq_prove(key, entry[:33], S)
    return {"S": S, "c": c, "z": z}


def complaint_holds(P: PublicKey, entry: bytes, ev, data_id: bytes, vc: bytes, i: int) -> bool:
    """A peer's check of node i's complaint: the secret must be proven correct, and the entry must
    then fail to decrypt to a share on the committed line."""
    if ev is None:
        try:
            PublicKey(entry[:33])
            return False
        except Exception:
            return True
    if not dleq_verify(P, entry[:33], ev["S"], ev["c"], ev["z"]):
        return False
    yz = _decrypt_with(ev["S"], entry, data_id, vc, i)
    return yz is None or not vss.verify_share(vc, i, *yz)


if __name__ == "__main__":
    import time
    keys = [NodeKey() for _ in range(3)]
    did = os.urandom(32)
    k = vss.new_key()
    vc, sh = vss.deal(k)
    b = make_bundle([kk.P for kk in keys], did, vc, sh)
    es = entries(b)
    for n, kk in enumerate(keys):
        yz, S = open_entry(kk, es[n], did, vc, n + 1)
        assert yz == sh[n][1:] and vss.verify_share(vc, n + 1, *yz)
        assert not complaint_holds(kk.P, es[n], complaint(kk, es[n]), did, vc, n + 1)   # false complaint
    # garbled entry for node 2: its complaint holds; a forged secret does not
    b2 = make_bundle([kk.P for kk in keys], did, vc, sh, garble=(2,))
    e2 = entries(b2)[1]
    ev = complaint(keys[1], e2)
    assert ev is None or complaint_holds(keys[1].P, e2, ev, did, vc, 2)
    # shares of another key, properly encrypted: complaint holds
    _, sh_other = vss.deal(vss.new_key())
    b3 = make_bundle([kk.P for kk in keys], did, vc, sh_other)
    e3 = entries(b3)[0]
    assert complaint_holds(keys[0].P, e3, complaint(keys[0], e3), did, vc, 1)
    # a wrong secret with a proof for another point fails
    bad = dict(complaint(keys[0], e3)); bad["S"] = keys[2].P.format(compressed=True)
    assert not complaint_holds(keys[0].P, e3, bad, did, vc, 1)
    reps = 300
    t0 = time.perf_counter()
    for _ in range(reps):
        make_bundle([kk.P for kk in keys], did, vc, sh)
    tb = (time.perf_counter() - t0) / reps * 1e3
    t0 = time.perf_counter()
    for _ in range(reps):
        open_entry(keys[0], es[0], did, vc, 1)
    to = (time.perf_counter() - t0) / reps * 1e3
    print(f"ok; bundle {len(b)} B, make {tb:.3f} ms, open one entry {to:.3f} ms")
