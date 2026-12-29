/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * ADAPT-X Standalone Constant-Time X25519 (RFC 7748 / Curve25519 ECDH)
 * Pure C99, zero heap, zero external dependencies.
 * Based on the classic public-domain TweetNaCl gf[16] Montgomery ladder.
 * Included by adapt_x_node.c — do not compile as a separate object unit.
 */

#include <stdint.h>
#include <string.h>

typedef int64_t ax_gf[16];

static const ax_gf AX_121665 = { 0xDB41, 1 };

static void ax_set25519(ax_gf r, const ax_gf a) {
    for (int i = 0; i < 16; i++) r[i] = a[i];
}

static void ax_car25519(ax_gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= (c << 16);
    }
}

static void ax_sel25519(ax_gf p, ax_gf q, int b) {
    int64_t c = ~((int64_t)b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void ax_pack25519(uint8_t o[32], const ax_gf n) {
    ax_gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    ax_car25519(t);
    ax_car25519(t);
    ax_car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xFFED;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xFFFF;
        ax_sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)(t[i] & 0xFF);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xFF);
    }
}

static void ax_unpack25519(ax_gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7FFF; /* RFC 7748 §5: mask top bit of u-coordinate */
}

static void ax_A(ax_gf o, const ax_gf a, const ax_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void ax_Z(ax_gf o, const ax_gf a, const ax_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void ax_M(ax_gf o, const ax_gf a, const ax_gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    ax_car25519(o);
    ax_car25519(o);
}

static void ax_S(ax_gf o, const ax_gf a) {
    ax_M(o, a, a);
}

static void ax_inv25519(ax_gf o, const ax_gf i) {
    ax_gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        ax_S(c, c);
        if (a != 2 && a != 4) ax_M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

/* Constant-time X25519 scalar multiplication: out = clamp(scalar) * u_point.
 * Returns 0 on success, -1 if resulting shared secret is all-zero (low-order point). */
int32_t adaptx_x25519_scalarmult(uint8_t out[32],
                                 const uint8_t scalar[32],
                                 const uint8_t point[32]) {
    if (!out || !scalar || !point) return -1;
    uint8_t z[32];
    memcpy(z, scalar, 32);
    /* RFC 7748 §5 scalar clamping */
    z[0]  &= 248;
    z[31]  = (uint8_t)((z[31] & 127) | 64);

    ax_gf x, a, b, c, d, e, f;
    ax_unpack25519(x, point);
    for (int i = 0; i < 16; i++) {
        a[i] = 0; b[i] = x[i]; c[i] = 0; d[i] = 0;
    }
    a[0] = 1;
    d[0] = 1;

    for (int i = 254; i >= 0; i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        ax_sel25519(a, b, r);
        ax_sel25519(c, d, r);
        ax_A(e, a, c);
        ax_Z(a, a, c);
        ax_A(c, b, d);
        ax_Z(b, b, d);
        ax_S(d, e);
        ax_S(f, a);
        ax_M(a, c, a);
        ax_M(c, b, e);
        ax_A(e, a, c);
        ax_Z(a, a, c);
        ax_S(b, a);
        ax_Z(c, d, f);
        ax_M(a, c, AX_121665);
        ax_A(a, a, d);
        ax_M(c, c, a);
        ax_M(a, d, f);
        ax_M(d, b, x);
        ax_S(b, e);
        ax_sel25519(a, b, r);
        ax_sel25519(c, d, r);
    }

    ax_inv25519(c, c);
    ax_M(a, a, c);
    ax_pack25519(out, a);

    /* Constant-time low-order point check (reject all-zero shared secret) */
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= out[i];
    return (acc == 0) ? -1 : 0;
}

int32_t adaptx_x25519_public(uint8_t out_pub[32], const uint8_t priv[32]) {
    static const uint8_t basepoint[32] = { 9 };
    return adaptx_x25519_scalarmult(out_pub, priv, basepoint);
}

int32_t adaptx_x25519_shared(uint8_t out_shared[32],
                             const uint8_t priv[32],
                             const uint8_t peer_pub[32]) {
    return adaptx_x25519_scalarmult(out_shared, priv, peer_pub);
}

/* Zero-heap KDF using existing ChaCha20 RFC 7539 block function as PRF.
 * Derives a uniform 32-byte session key from an X25519 shared secret. */
void adaptx_x25519_kdf(uint8_t out_key[32], const uint8_t shared[32],
                       const uint8_t label[12]) {
    uint8_t block[64];
    uint8_t nonce[12] = { 'A', 'X', '2', '5', '5', '1', '9', 'K', 'D', 'F', 'v', '1' };
    if (label) memcpy(nonce, label, 12);
    chacha20_block(shared, nonce, 1, block);
    memcpy(out_key, block, 32);
    /* Wipe temporary block */
    volatile uint8_t* vp = (volatile uint8_t*)block;
    for (int i = 0; i < 64; i++) vp[i] = 0;
}
