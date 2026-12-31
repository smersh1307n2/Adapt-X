/*
 * RFC 8439 ChaCha20-Poly1305 AEAD used by the Noise IK transport.
 * Kept separate from the removed network-wide PSK envelope.
 */
#include <stdint.h>
#include <string.h>

static uint32_t aead_load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void aead_store32_le(uint8_t *p, uint32_t v) {
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8);
    p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24);
}
static void aead_store64_le(uint8_t *p, uint64_t v) {
    for (unsigned i=0;i<8;i++) p[i]=(uint8_t)(v>>(8u*i));
}
static uint32_t aead_rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u-n));
}
#define AEAD_QR(a,b,c,d) do { \
    a += b; d ^= a; d = aead_rotl32(d,16); \
    c += d; b ^= c; b = aead_rotl32(b,12); \
    a += b; d ^= a; d = aead_rotl32(d,8);  \
    c += d; b ^= c; b = aead_rotl32(b,7);  \
} while (0)

static void aead_chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                                uint32_t counter, uint8_t out[64]) {
    uint32_t x[16] = {
        0x61707865u,0x3320646eu,0x79622d32u,0x6b206574u,
        aead_load32_le(key),aead_load32_le(key+4),
        aead_load32_le(key+8),aead_load32_le(key+12),
        aead_load32_le(key+16),aead_load32_le(key+20),
        aead_load32_le(key+24),aead_load32_le(key+28),
        counter,aead_load32_le(nonce),aead_load32_le(nonce+4),
        aead_load32_le(nonce+8)
    };
    uint32_t initial[16];
    memcpy(initial,x,sizeof(x));
    for (unsigned i=0;i<10;i++) {
        AEAD_QR(x[0],x[4],x[8],x[12]);
        AEAD_QR(x[1],x[5],x[9],x[13]);
        AEAD_QR(x[2],x[6],x[10],x[14]);
        AEAD_QR(x[3],x[7],x[11],x[15]);
        AEAD_QR(x[0],x[5],x[10],x[15]);
        AEAD_QR(x[1],x[6],x[11],x[12]);
        AEAD_QR(x[2],x[7],x[8],x[13]);
        AEAD_QR(x[3],x[4],x[9],x[14]);
    }
    for (unsigned i=0;i<16;i++) aead_store32_le(out+4u*i,x[i]+initial[i]);
    memset(x,0,sizeof(x)); memset(initial,0,sizeof(initial));
}
#undef AEAD_QR

static void aead_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                              uint32_t counter, uint8_t *buf, uint16_t len) {
    uint8_t block[64];
    uint16_t off=0;
    while (off<len) {
        aead_chacha20_block(key,nonce,counter++,block);
        uint16_t n=(uint16_t)(len-off);
        if (n>64) n=64;
        for (uint16_t i=0;i<n;i++) buf[off+i]^=block[i];
        off=(uint16_t)(off+n);
    }
    memset(block,0,sizeof(block));
}

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint32_t leftover;
    uint8_t  buffer[16];
} aead_poly1305_t;

static void aead_poly1305_init(aead_poly1305_t* st, const uint8_t* key) {
    st->r[0] = ( aead_load32_le(key + 0)       ) & 0x3ffffff;
    st->r[1] = ( aead_load32_le(key + 3)  >> 2 ) & 0x3ffff03;
    st->r[2] = ( aead_load32_le(key + 6)  >> 4 ) & 0x3ffc0ff;
    st->r[3] = ( aead_load32_le(key + 9)  >> 6 ) & 0x3f03fff;
    st->r[4] = ( aead_load32_le(key + 12) >> 8 ) & 0x00fffff;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = aead_load32_le(key + 16);
    st->pad[1] = aead_load32_le(key + 20);
    st->pad[2] = aead_load32_le(key + 24);
    st->pad[3] = aead_load32_le(key + 28);
    st->leftover = 0;
}

static void aead_poly1305_blocks(aead_poly1305_t* st, const uint8_t* m,
                            uint32_t bytes, uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;

    while (bytes >= 16) {
        h0 += ( aead_load32_le(m + 0)       ) & 0x3ffffff;
        h1 += ( aead_load32_le(m + 3)  >> 2 ) & 0x3ffffff;
        h2 += ( aead_load32_le(m + 6)  >> 4 ) & 0x3ffffff;
        h3 += ( aead_load32_le(m + 9)  >> 6 ) & 0x3ffffff;
        h4 += ( aead_load32_le(m + 12) >> 8 ) | hibit;

        d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = (h0 >> 26); h0 &= 0x3ffffff;
        h1 += c;

        m += 16;
        bytes -= 16;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void aead_poly1305_update(aead_poly1305_t* st, const uint8_t* m, uint32_t bytes) {
    if (st->leftover) {
        uint32_t want = 16 - st->leftover;
        if (want > bytes) want = bytes;
        for (uint32_t i = 0; i < want; i++) st->buffer[st->leftover + i] = m[i];
        bytes -= want;
        m += want;
        st->leftover += want;
        if (st->leftover < 16) return;
        aead_poly1305_blocks(st, st->buffer, 16, (1u << 24));
        st->leftover = 0;
    }
    if (bytes >= 16) {
        uint32_t full = bytes & ~15u;
        aead_poly1305_blocks(st, m, full, (1u << 24));
        m += full;
        bytes -= full;
    }
    if (bytes) {
        for (uint32_t i = 0; i < bytes; i++) st->buffer[i] = m[i];
        st->leftover = bytes;
    }
}

static void aead_poly1305_finish(aead_poly1305_t* st, uint8_t* mac) {
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c, g0, g1, g2, g3, g4, mask;
    uint64_t f;

    if (st->leftover) {
        uint32_t i = st->leftover;
        st->buffer[i++] = 1;
        for (; i < 16; i++) st->buffer[i] = 0;
        aead_poly1305_blocks(st, st->buffer, 16, 0);
        st->leftover = 0;
    }

    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;

    /* compute h - p */
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);

    /* select h if h < p, else h - p */
    mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* h = h % 2^128 */
    h0 = (h0 | (h1 << 26));
    h1 = ((h1 >> 6)  | (h2 << 20));
    h2 = ((h2 >> 12) | (h3 << 14));
    h3 = ((h3 >> 18) | (h4 << 8));

    /* mac = (h + pad) % 2^128 */
    f = (uint64_t)h0 + st->pad[0];             h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

    aead_store32_le(mac + 0,  h0);
    aead_store32_le(mac + 4,  h1);
    aead_store32_le(mac + 8,  h2);
    aead_store32_le(mac + 12, h3);
}

/* One-time authenticator: poly_key = first 32 bytes of ChaCha20 block 0
 * (RFC 8439 §2.6), then Poly1305 over the plaintext. */

static void aead_poly1305_pad16(aead_poly1305_t *st, uint16_t len) {
    static const uint8_t zero[16] = {0};
    uint16_t rem=(uint16_t)(len & 15u);
    if (rem) aead_poly1305_update(st,zero,(uint32_t)(16u-rem));
}

static void aead_compute_tag(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, uint16_t aad_len,
                             const uint8_t *cipher, uint16_t cipher_len,
                             uint8_t tag[16]) {
    uint8_t block[64], lengths[16];
    aead_chacha20_block(key,nonce,0,block);
    aead_poly1305_t st;
    aead_poly1305_init(&st,block);
    if (aad_len) aead_poly1305_update(&st,aad,aad_len);
    aead_poly1305_pad16(&st,aad_len);
    if (cipher_len) aead_poly1305_update(&st,cipher,cipher_len);
    aead_poly1305_pad16(&st,cipher_len);
    aead_store64_le(lengths,(uint64_t)aad_len);
    aead_store64_le(lengths+8,(uint64_t)cipher_len);
    aead_poly1305_update(&st,lengths,sizeof(lengths));
    aead_poly1305_finish(&st,tag);
    memset(&st,0,sizeof(st)); memset(block,0,sizeof(block));
    memset(lengths,0,sizeof(lengths));
}

int32_t adaptx_aead_encrypt_raw(const uint8_t key[32], uint64_t nonce_counter,
                                const uint8_t *aad, uint16_t aad_len,
                                uint8_t *buf, uint16_t plain_len, uint16_t buf_max) {
    if (!key || (!aad && aad_len) || (!buf && plain_len) ||
        (uint32_t)plain_len + 16u > buf_max) return -1;
    uint8_t nonce[12] = {0};
    aead_store64_le(nonce + 4, nonce_counter);
    aead_chacha20_xor(key,nonce,1,buf,plain_len);
    uint8_t tag[16];
    aead_compute_tag(key,nonce,aad,aad_len,buf,plain_len,tag);
    memcpy(buf+plain_len,tag,16);
    memset(tag,0,sizeof(tag));
    return (int32_t)plain_len+16;
}

int32_t adaptx_aead_decrypt_raw(const uint8_t key[32], uint64_t nonce_counter,
                                const uint8_t *aad, uint16_t aad_len,
                                uint8_t *buf, uint16_t cipher_and_tag_len) {
    if (!key || (!aad && aad_len) || !buf || cipher_and_tag_len < 16) return -1;
    uint16_t cipher_len=(uint16_t)(cipher_and_tag_len-16u);
    uint8_t expected[16], diff=0;
    uint8_t nonce[12] = {0};
    aead_store64_le(nonce + 4, nonce_counter);
    aead_compute_tag(key,nonce,aad,aad_len,buf,cipher_len,expected);
    for (unsigned i=0;i<16;i++) diff |= (uint8_t)(expected[i]^buf[cipher_len+i]);
    memset(expected,0,sizeof(expected));
    if (diff) return -1;
    aead_chacha20_xor(key,nonce,1,buf,cipher_len);
    memset(nonce,0,sizeof(nonce));
    return (int32_t)cipher_len;
}
