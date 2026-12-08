"""Pure-Python ASCON-AEAD128 (NIST SP 800-232), written word-for-word like the 3-party circuit in
ascon_tag.mpc so that the circuit can be checked against it. Validated against the official C
implementation (lib/libascon.so) by running this file."""
M64 = (1 << 64) - 1
IV = 0x00001000808C0001
RC = [0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]


def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & M64


def perm(s, rounds):
    x0, x1, x2, x3, x4 = s
    for c in RC[12 - rounds:]:
        x2 ^= c
        x0 ^= x4; x4 ^= x3; x2 ^= x1
        t0 = (~x0 & M64) & x1; t1 = (~x1 & M64) & x2; t2 = (~x2 & M64) & x3
        t3 = (~x3 & M64) & x4; t4 = (~x4 & M64) & x0
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 ^= M64
        x0 ^= rotr(x0, 19) ^ rotr(x0, 28)
        x1 ^= rotr(x1, 61) ^ rotr(x1, 39)
        x2 ^= rotr(x2, 1) ^ rotr(x2, 6)
        x3 ^= rotr(x3, 10) ^ rotr(x3, 17)
        x4 ^= rotr(x4, 7) ^ rotr(x4, 41)
    return [x0, x1, x2, x3, x4]


def le(b):
    return int.from_bytes(b, "little")


def pad_blocks(data):
    """16-byte blocks of data || 0x01 || 0*, as (lo, hi) little-endian word pairs."""
    d = data + b"\x01" + b"\x00" * ((-len(data) - 1) % 16)
    return [(le(d[i:i + 8]), le(d[i + 8:i + 16])) for i in range(0, len(d), 16)]


def tag_of(key16, nonce16, ad, ct_body):
    """Tag that a valid ASCON-AEAD128 ciphertext body `ct_body` under (key, nonce, ad) must carry."""
    k0, k1 = le(key16[:8]), le(key16[8:])
    s = perm([IV, k0, k1, le(nonce16[:8]), le(nonce16[8:])], 12)
    s[3] ^= k0; s[4] ^= k1
    if ad:
        for lo, hi in pad_blocks(ad):
            s[0] ^= lo; s[1] ^= hi
            s = perm(s, 8)
    s[4] ^= 1 << 63
    # decryption: the rate words take the ciphertext words; the last (partial) block is padded
    full = len(ct_body) // 16
    for i in range(full):
        s[0], s[1] = le(ct_body[16 * i:16 * i + 8]), le(ct_body[16 * i + 8:16 * i + 16])
        s = perm(s, 8)
    rest = ct_body[16 * full:]
    # partial block: rate bytes covered by ciphertext are replaced, then the pad byte is XORed
    rate = s[0].to_bytes(8, "little") + s[1].to_bytes(8, "little")
    rate = bytearray(rest + rate[len(rest):])
    rate[len(rest)] ^= 0x01
    s[0], s[1] = le(rate[:8]), le(rate[8:])
    s[2] ^= k0; s[3] ^= k1
    s = perm(s, 12)
    return (s[3] ^ k0).to_bytes(8, "little") + (s[4] ^ k1).to_bytes(8, "little")


if __name__ == "__main__":
    import os
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
    import crypto_modes as cm
    for trial in range(300):
        k, n = os.urandom(16), os.urandom(16)
        ad = os.urandom(trial % 50)
        pt = os.urandom((trial * 7) % 90)
        ct = cm.ascon_encrypt(k, n, ad, pt)
        assert tag_of(k, n, ad, ct[:-16]) == ct[-16:], (trial, len(ad), len(pt))
    print("ASCON reference matches libascon on 300 random cases")
