"""Pedersen verifiable secret sharing (2-of-3) over secp256k1, for record keys.

The gateway picks the record key K in Z_n (n = secp256k1 group order; the AES-256 key is K as 32
big-endian bytes) and two random degree-1 polynomials
    f(x) = K + a*x,      g(x) = r0 + r1*x        (mod n).
It publishes the commitments C0 = K*G + r0*H and C1 = a*G + r1*H in the record header, and gives
node i the share (f(i), g(i)). Each node checks its share against the header on deposit:
    f(i)*G + g(i)*H == C0 + i*C1.
So every honest node's share lies on the committed line, and the key the honest nodes can
reconstruct is the committed one. Pedersen commitments hide K perfectly (even from an unbounded
or quantum adversary) and bind it under the discrete-logarithm assumption.

H is derived by hashing to the curve, so nobody knows log_G(H).
"""
import hashlib
import secrets

from coincurve import PrivateKey, PublicKey

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def _hash_to_point(tag: bytes) -> PublicKey:
    ctr = 0
    while True:
        x = int.from_bytes(hashlib.sha256(tag + ctr.to_bytes(4, "big")).digest(), "big")
        if x < P and pow((x ** 3 + 7) % P, (P - 1) // 2, P) == 1:       # x on the curve
            return PublicKey(b"\x02" + x.to_bytes(32, "big"))
        ctr += 1


H = _hash_to_point(b"AdaptiveTrust/pedersen-H/v1")


def _mul_g(s: int):
    s %= N
    return None if s == 0 else PrivateKey(s.to_bytes(32, "big")).public_key


def _mul(p: PublicKey, s: int):
    s %= N
    return None if s == 0 or p is None else p.multiply(s.to_bytes(32, "big"))


def _add(*pts):
    pts = [p for p in pts if p is not None]
    if not pts:
        return None
    return pts[0] if len(pts) == 1 else PublicKey.combine_keys(pts)


def commit(v: int, r: int) -> PublicKey:
    return _add(_mul_g(v), _mul(H, r))


def enc(p) -> bytes:
    return b"\x00" * 33 if p is None else p.format(compressed=True)


def dec(b: bytes):
    return None if b == b"\x00" * 33 else PublicKey(b)


def new_key() -> int:
    return 1 + secrets.randbelow(N - 1)


def key_bytes(k: int) -> bytes:
    return k.to_bytes(32, "big")


def deal(k: int, n_nodes: int = 3):
    """Returns (commitments C0||C1 as 66 bytes, [(i, y_i, z_i)])."""
    a, r0, r1 = secrets.randbelow(N), secrets.randbelow(N), secrets.randbelow(N)
    c = enc(commit(k, r0)) + enc(commit(a, r1))
    shares = [(i, (k + a * i) % N, (r0 + r1 * i) % N) for i in range(1, n_nodes + 1)]
    return c, shares


def verify_share(c: bytes, i: int, y: int, z: int) -> bool:
    """Node i's deposit check."""
    try:
        c0, c1 = dec(c[:33]), dec(c[33:66])
        lhs = commit(y, z)
        rhs = _add(c0, _mul(c1, i))
        return enc(lhs) == enc(rhs)
    except Exception:
        return False


def _lagrange0(xs):
    out = []
    for j, xj in enumerate(xs):
        num = den = 1
        for m, xm in enumerate(xs):
            if m != j:
                num = num * (-xm) % N
                den = den * (xj - xm) % N
        out.append(num * pow(den, -1, N) % N)
    return out


def reconstruct(shares):
    """shares: [(i, y_i, z_i)] from two nodes -> (K, r0)."""
    lam = _lagrange0([s[0] for s in shares])
    k = sum(l_ * s[1] for l_, s in zip(lam, shares)) % N
    r0 = sum(l_ * s[2] for l_, s in zip(lam, shares)) % N
    return k, r0


def opens(c: bytes, k: int, r0: int) -> bool:
    """Reader's check that the reconstructed key is the committed one."""
    return enc(commit(k, r0)) == c[:33]


if __name__ == "__main__":
    import time
    k = new_key()
    c, sh = deal(k)
    assert all(verify_share(c, *s) for s in sh)
    assert not verify_share(c, 2, (sh[1][1] + 1) % N, sh[1][2])
    for pair in ((0, 1), (0, 2), (1, 2)):
        kk, rr = reconstruct([sh[pair[0]], sh[pair[1]]])
        assert kk == k and opens(c, kk, rr)
    # a gateway that deals shares of another key under the same commitment is caught by every node
    c_bad, _ = deal(k)
    _, sh_other = deal(new_key())
    assert not any(verify_share(c_bad, *s) for s in sh_other)
    reps = 200
    t0 = time.perf_counter()
    for _ in range(reps):
        deal(new_key())
    t_deal = (time.perf_counter() - t0) / reps * 1e3
    t0 = time.perf_counter()
    for _ in range(reps):
        verify_share(c, *sh[0])
    t_ver = (time.perf_counter() - t0) / reps * 1e3
    print(f"ok; deal {t_deal:.3f} ms, verify one share {t_ver:.3f} ms, header +66 B")
