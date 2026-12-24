/* GHASH (NIST SP 800-38D, Algorithm 2) over AAD and ciphertext, bitwise; for the clear part of the
   optimized GCM check (the nodes finish the tag from the revealed hash key). */
#include <stdint.h>
#include <string.h>
typedef struct { uint64_t hi, lo; } u128;
static u128 load(const uint8_t *b) {
    u128 r = {0, 0};
    for (int i = 0; i < 8; i++) { r.hi = (r.hi << 8) | b[i]; r.lo = (r.lo << 8) | b[8 + i]; }
    return r;
}
static u128 mul(u128 x, u128 y) {
    u128 z = {0, 0}, v = y;
    for (int i = 0; i < 128; i++) {
        uint64_t bit = i < 64 ? (x.hi >> (63 - i)) & 1 : (x.lo >> (127 - i)) & 1;
        if (bit) { z.hi ^= v.hi; z.lo ^= v.lo; }
        uint64_t lsb = v.lo & 1;
        v.lo = (v.lo >> 1) | (v.hi << 63);
        v.hi >>= 1;
        if (lsb) v.hi ^= 0xE100000000000000ULL;
    }
    return z;
}
static void absorb(u128 *x, u128 h, const uint8_t *d, size_t n) {
    uint8_t blk[16];
    for (size_t i = 0; i < n; i += 16) {
        size_t k = n - i < 16 ? n - i : 16;
        memset(blk, 0, 16); memcpy(blk, d + i, k);
        u128 b = load(blk);
        x->hi ^= b.hi; x->lo ^= b.lo;
        *x = mul(*x, h);
    }
}
void ghash(const uint8_t *hkey, const uint8_t *aad, size_t na, const uint8_t *ct, size_t nc, uint8_t *out) {
    u128 h = load(hkey), x = {0, 0};
    absorb(&x, h, aad, na);
    absorb(&x, h, ct, nc);
    x.hi ^= (uint64_t)na * 8; x.lo ^= (uint64_t)nc * 8;
    x = mul(x, h);
    for (int i = 0; i < 8; i++) { out[i] = x.hi >> (56 - 8 * i); out[8 + i] = x.lo >> (56 - 8 * i); }
}
