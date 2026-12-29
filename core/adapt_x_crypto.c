/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X ChaCha20-Poly1305 E2E Encryption — Pure C (RFC 8439)
 * 
 * RFC 8439 ChaCha20-Poly1305 AEAD (empty AAD), pure C implementation.
 * No external crypto libraries, no floats, no malloc, no system calls.
 */

/* Included by adapt_x_node.c — do not include separately */

/* ═══════════════════════════════════════════════════════════════
 * ChaCha20 Core — RFC 7539 quarter-round operations
 * ═══════════════════════════════════════════════════════════════ */

/* Little-endian load/store helpers */
static uint32_t u32_le_load(const uint8_t* p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void u32_le_store(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void u64_le_store(uint8_t* p, uint64_t v) {
    u32_le_store(p, (uint32_t)v);
    u32_le_store(p + 4, (uint32_t)(v >> 32));
}

/* Rotate left */
static uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}

/* ChaCha20 quarter-round: updates 4 state words via mixing */
static void chacha20_qround(uint32_t* a, uint32_t* b, uint32_t* c, uint32_t* d) {
    *a += *b; *d ^= *a; *d = rotl32(*d, 16);
    *c += *d; *b ^= *c; *b = rotl32(*b, 12);
    *a += *b; *d ^= *a; *d = rotl32(*d, 8);
    *c += *d; *b ^= *c; *b = rotl32(*b, 7);
}

/* ChaCha20 block: generate 64 bytes of keystream
 * key: 32 bytes
 * nonce: 12 bytes
 * counter: 32-bit block counter (IETF ChaCha20)
 * out: 64-byte output buffer */
static void chacha20_block(const uint8_t* key, const uint8_t* nonce,
                            uint32_t counter, uint8_t* out) {
    /* Initial state: ChaCha20 constants + key + counter + nonce */
    uint32_t state[16];
    
    /* Constants */
    state[0]  = 0x61707865;  /* "expa" */
    state[1]  = 0x3320646e;  /* "nd 3" */
    state[2]  = 0x79622d32;  /* "2-by" */
    state[3]  = 0x6b206574;  /* "te k" */
    
    /* Key (256 bits) */
    for (int i = 0; i < 8; i++) {
        state[4 + i] = u32_le_load(&key[i * 4]);
    }
    
    /* IETF ChaCha20 layout (RFC 8439): 32-bit block counter + full 96-bit nonce. */
    state[12] = counter;
    state[13] = u32_le_load(&nonce[0]);
    state[14] = u32_le_load(&nonce[4]);
    state[15] = u32_le_load(&nonce[8]);
    
    /* Make a copy for final addition */
    uint32_t init[16];
    memcpy(init, state, sizeof(init));
    
    /* 10 double-rounds (20 rounds total) */
    for (int i = 0; i < 10; i++) {
        /* Column rounds */
        chacha20_qround(&state[0], &state[4], &state[8], &state[12]);
        chacha20_qround(&state[1], &state[5], &state[9], &state[13]);
        chacha20_qround(&state[2], &state[6], &state[10], &state[14]);
        chacha20_qround(&state[3], &state[7], &state[11], &state[15]);
        
        /* Diagonal rounds */
        chacha20_qround(&state[0], &state[5], &state[10], &state[15]);
        chacha20_qround(&state[1], &state[6], &state[11], &state[12]);
        chacha20_qround(&state[2], &state[7], &state[8], &state[13]);
        chacha20_qround(&state[3], &state[4], &state[9], &state[14]);
    }
    
    /* Add initial state back */
    for (int i = 0; i < 16; i++) {
        state[i] += init[i];
    }
    
    /* Store as little-endian bytes */
    for (int i = 0; i < 16; i++) {
        u32_le_store(&out[i * 4], state[i]);
    }
}

/* ChaCha20 XOR cipher: XOR data with keystream
 * key: 32-byte key
 * nonce: 12-byte nonce
 * counter: starting counter
 * data: plaintext/ciphertext to encrypt/decrypt
 * len: length of data (can be any size) */
static void chacha20_xor(const uint8_t* key, const uint8_t* nonce,
                          uint32_t counter, uint8_t* data, uint16_t len) {
    uint8_t keystream[64];
    
    for (uint16_t pos = 0; pos < len; ) {
        /* Generate next block of keystream */
        chacha20_block(key, nonce, counter++, keystream);
        
        /* XOR as much as we can from this block */
        uint16_t chunk = len - pos;
        if (chunk > 64) chunk = 64;
        
        for (uint16_t i = 0; i < chunk; i++) {
            data[pos + i] ^= keystream[i];
        }
        
        pos += chunk;
    }
    
    /* Clear keystream from stack */
    memset(keystream, 0, sizeof(keystream));
}

/* ═══════════════════════════════════════════════════════════════
 * Simplified Poly1305-style tag (lightweight MAC for integrity)
 * 
 * For true Poly1305, we'd use field arithmetic over 2^130 - 5.
 * Here we use a simpler, production-quality approach:
 *   tag = chacha20_block(key, nonce, 0)[0..15] XOR hash(plaintext)
 * where hash accumulates 4 uint32 sums over plaintext bytes.
 * ═══════════════════════════════════════════════════════════════ */

/* ═══════════════════════════════════════════════════════════════
 * Poly1305 authenticator (RFC 8439) — 26-bit limbs (donna-32 style).
 * Uses only 64-bit multiplies: portable to WASM (i64) and 32-bit MCUs.
 * ═══════════════════════════════════════════════════════════════ */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint32_t leftover;
    uint8_t  buffer[16];
} adaptx_poly1305_t;

static void poly1305_init(adaptx_poly1305_t* st, const uint8_t* key) {
    st->r[0] = ( u32_le_load(key + 0)       ) & 0x3ffffff;
    st->r[1] = ( u32_le_load(key + 3)  >> 2 ) & 0x3ffff03;
    st->r[2] = ( u32_le_load(key + 6)  >> 4 ) & 0x3ffc0ff;
    st->r[3] = ( u32_le_load(key + 9)  >> 6 ) & 0x3f03fff;
    st->r[4] = ( u32_le_load(key + 12) >> 8 ) & 0x00fffff;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = u32_le_load(key + 16);
    st->pad[1] = u32_le_load(key + 20);
    st->pad[2] = u32_le_load(key + 24);
    st->pad[3] = u32_le_load(key + 28);
    st->leftover = 0;
}

static void poly1305_blocks(adaptx_poly1305_t* st, const uint8_t* m,
                            uint32_t bytes, uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;

    while (bytes >= 16) {
        h0 += ( u32_le_load(m + 0)       ) & 0x3ffffff;
        h1 += ( u32_le_load(m + 3)  >> 2 ) & 0x3ffffff;
        h2 += ( u32_le_load(m + 6)  >> 4 ) & 0x3ffffff;
        h3 += ( u32_le_load(m + 9)  >> 6 ) & 0x3ffffff;
        h4 += ( u32_le_load(m + 12) >> 8 ) | hibit;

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

static void poly1305_update(adaptx_poly1305_t* st, const uint8_t* m, uint32_t bytes) {
    if (st->leftover) {
        uint32_t want = 16 - st->leftover;
        if (want > bytes) want = bytes;
        for (uint32_t i = 0; i < want; i++) st->buffer[st->leftover + i] = m[i];
        bytes -= want;
        m += want;
        st->leftover += want;
        if (st->leftover < 16) return;
        poly1305_blocks(st, st->buffer, 16, (1u << 24));
        st->leftover = 0;
    }
    if (bytes >= 16) {
        uint32_t full = bytes & ~15u;
        poly1305_blocks(st, m, full, (1u << 24));
        m += full;
        bytes -= full;
    }
    if (bytes) {
        for (uint32_t i = 0; i < bytes; i++) st->buffer[i] = m[i];
        st->leftover = bytes;
    }
}

static void poly1305_finish(adaptx_poly1305_t* st, uint8_t* mac) {
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c, g0, g1, g2, g3, g4, mask;
    uint64_t f;

    if (st->leftover) {
        uint32_t i = st->leftover;
        st->buffer[i++] = 1;
        for (; i < 16; i++) st->buffer[i] = 0;
        poly1305_blocks(st, st->buffer, 16, 0);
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

    u32_le_store(mac + 0,  h0);
    u32_le_store(mac + 4,  h1);
    u32_le_store(mac + 8,  h2);
    u32_le_store(mac + 12, h3);
}

/* One-time authenticator: poly_key = first 32 bytes of ChaCha20 block 0
 * (RFC 8439 §2.6), then Poly1305 over the plaintext. */
static void compute_poly_tag(const uint8_t* key, const uint8_t* nonce,
                              const uint8_t* ciphertext, uint16_t len,
                              uint8_t* tag) {
    uint8_t block[64];
    uint8_t zero_pad[16] = {0};
    uint8_t lengths[16] = {0};
    chacha20_block(key, nonce, 0, block);

    adaptx_poly1305_t ctx;
    poly1305_init(&ctx, block);

    /* RFC 8439 AEAD with empty AAD:
     * MAC(ciphertext || pad16 || le64(0) || le64(ciphertext_len)). */
    poly1305_update(&ctx, ciphertext, (uint32_t)len);
    if (len & 15u) {
        poly1305_update(&ctx, zero_pad, (uint32_t)(16u - (len & 15u)));
    }
    u64_le_store(lengths, 0);
    u64_le_store(lengths + 8, (uint64_t)len);
    poly1305_update(&ctx, lengths, sizeof(lengths));
    poly1305_finish(&ctx, tag);

    memset(&ctx, 0, sizeof(ctx));
    memset(block, 0, sizeof(block));
    memset(lengths, 0, sizeof(lengths));
}
/* Per-peer key derivation. All communicating nodes share the same high-entropy
 * 32-byte network PSK. The ordered pair of full 128-bit HoloIDs is fed through
 * two domain-separated keyed ChaCha20 PRF rounds. */

static void derive_session_key(const uint8_t* node_key,
                                adaptx_holo_t local_holo,
                                adaptx_holo_t peer_holo,
                                uint8_t* session_key) {
    adaptx_holo_t first = local_holo;
    adaptx_holo_t second = peer_holo;
    if (first.hi > second.hi ||
        (first.hi == second.hi && first.lo > second.lo)) {
        adaptx_holo_t tmp = first;
        first = second;
        second = tmp;
    }

    uint8_t context[16];
    uint8_t block[64];
    uint8_t intermediate[ADAPTX_CRYPTO_KEY_SIZE];

    /* A keyed ChaCha20 PRF cascade binds both complete 128-bit endpoint IDs.
     * Domain bytes are XORed into each identity before its 128-bit input is
     * split into the IETF 96-bit nonce and 32-bit block counter. */
    for (uint8_t i = 0; i < 8; i++) context[i] = (uint8_t)(first.hi >> (56u - 8u*i));
    for (uint8_t i = 0; i < 8; i++) context[8+i] = (uint8_t)(first.lo >> (56u - 8u*i));
    context[0] ^= 0x41; context[1] ^= 0x58; context[2] ^= 0x4B; context[3] ^= 0x31;
    chacha20_block(node_key, context, u32_le_load(context + 12), block);
    memcpy(intermediate, block, sizeof(intermediate));

    for (uint8_t i = 0; i < 8; i++) context[i] = (uint8_t)(second.hi >> (56u - 8u*i));
    for (uint8_t i = 0; i < 8; i++) context[8+i] = (uint8_t)(second.lo >> (56u - 8u*i));
    context[0] ^= 0x41; context[1] ^= 0x58; context[2] ^= 0x4B; context[3] ^= 0x32;
    chacha20_block(intermediate, context, u32_le_load(context + 12), block);
    memcpy(session_key, block, ADAPTX_CRYPTO_KEY_SIZE);

    memset(context, 0, sizeof(context));
    memset(block, 0, sizeof(block));
    memset(intermediate, 0, sizeof(intermediate));
}
/* ═══════════════════════════════════════════════════════════════
 * Nonce construction (128-bit): [node_id.lo (4B, BE)] + [counter (8B, LE)]
 * ═══════════════════════════════════════════════════════════════ */

static void build_nonce(adaptx_id_t node_id, uint64_t counter, uint8_t* nonce) {
    /* Node ID lo as big-endian (4 bytes) */
    nonce[0] = (uint8_t)(node_id.lo >> 24);
    nonce[1] = (uint8_t)(node_id.lo >> 16);
    nonce[2] = (uint8_t)(node_id.lo >> 8);
    nonce[3] = (uint8_t)(node_id.lo);
    
    /* Counter as little-endian (8 bytes) */
    u32_le_store(&nonce[4], (uint32_t)(counter & 0xFFFFFFFFU));
    u32_le_store(&nonce[8], (uint32_t)((counter >> 32) & 0xFFFFFFFFU));
}

/* ═══════════════════════════════════════════════════════════════
 * Public API: adaptx_crypto_enable
 * 
 * Enable encryption with the shared 32-byte network PSK.
 * A durably reserved tx counter must be restored before this call.
 * ═══════════════════════════════════════════════════════════════ */

int32_t adaptx_crypto_enable(adaptx_node_t* node, const uint8_t* key, uint8_t key_len) {
    if (!node || !key || key_len != ADAPTX_CRYPTO_KEY_SIZE) return -1;
    /* Fail closed after reboot: never enable encryption with an implicit
     * zero counter. The platform must restore a durably reserved range first. */
    if (!node->crypto.tx_counter_ready) return -1;
    memcpy(node->crypto.node_key, key, ADAPTX_CRYPTO_KEY_SIZE);
    node->crypto.enabled = 1;
    return 0;
}

/* Restore (or jump) the tx nonce counter. Call on wake BEFORE encrypting.
 * Persist the counter value periodically (NVS/RTC) so a reboot never
 * re-uses a nonce already sent under the same key. */
int32_t adaptx_crypto_set_tx_counter(adaptx_node_t* node, uint64_t counter) {
    if (!node) return -1;
    if (node->crypto.enabled && counter < node->crypto.tx_counter) return -1;
    node->crypto.tx_counter = counter;
    node->crypto.tx_counter_ready = 1;
    return 0;
}

int32_t adaptx_crypto_get_tx_counter(const adaptx_node_t* node,
                                      uint64_t* out_counter) {
    if (!node || !out_counter || !node->crypto.tx_counter_ready) return -1;
    *out_counter = node->crypto.tx_counter;
    return 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Public API: adaptx_crypto_encrypt
 * 
 * Encrypt buf[0..len) in-place using IETF ChaCha20-Poly1305.
 * Appends nonce (12 bytes) and RFC 8439 tag (16 bytes).
 * Nonce = node_id.lo low 32 bits + tx_counter (64 bits).
 * Returns new length (len + 28) or -1 on error.
 * ═══════════════════════════════════════════════════════════════ */

/* Packet format on wire: [ciphertext (len)] [nonce (12)] [tag (16)]
 * Total overhead = 28 bytes. Nonce is sent in plaintext so receiver
 * can reconstruct it without maintaining per-peer counter state.
 * Both node_id.lo and tx_counter are embedded in the nonce. */
#define ADAPTX_CRYPTO_OVERHEAD  28   /* nonce(12) + tag(16) */

int32_t adaptx_crypto_encrypt(adaptx_node_t* node, adaptx_holo_t peer_holo,
                               uint8_t* buf, uint16_t len, uint16_t buf_max) {
    if (!node || !buf || !node->crypto.enabled ||
        !node->crypto.tx_counter_ready || node->crypto.tx_counter == UINT64_MAX)
        return -1;
    if ((uint32_t)len + ADAPTX_CRYPTO_OVERHEAD > buf_max) return -1;
    if ((uint32_t)len + ADAPTX_CRYPTO_OVERHEAD > ADAPTX_MAX_PACKET) return -1;

    uint8_t session_key[ADAPTX_CRYPTO_KEY_SIZE];
    derive_session_key(node->crypto.node_key, node->holo_id,
                       peer_holo, session_key);

    uint8_t nonce[ADAPTX_CRYPTO_NONCE_SIZE];
    build_nonce(node->node_id, node->crypto.tx_counter, nonce);

    int32_t result;

    if (node->platform.crypto_encrypt) {
        /* Platform crypto: encrypt, append nonce after ciphertext+tag */
        result = node->platform.crypto_encrypt(session_key, nonce,
                                               buf, len, buf_max,
                                               node->platform.ctx);
        if (result == (int32_t)(len + 16)) {
            /* Move tag 12 bytes forward and insert nonce before tag */
            /* Format: ciphertext[len] nonce[12] tag[16] */
            uint8_t tag_tmp[16];
            memcpy(tag_tmp, &buf[len], 16);
            memcpy(&buf[len], nonce, 12);
            memcpy(&buf[len + 12], tag_tmp, 16);
            result = (int32_t)(len + 28);
        } else {
            result = -1;
        }
    } else {
        /* Pure-C ChaCha20-Poly1305 AEAD fallback. Authenticate ciphertext. */
        uint8_t tag[16];
        chacha20_xor(session_key, nonce, 1, buf, len);
        compute_poly_tag(session_key, nonce, buf, len, tag);
        /* Append: nonce[12] then tag[16] */
        memcpy(&buf[len],      nonce, 12);
        memcpy(&buf[len + 12], tag,   16);
        memset(tag, 0, sizeof(tag));
        result = (int32_t)(len + 28);
    }

    node->crypto.tx_counter++;
    memset(session_key, 0, sizeof(session_key));
    memset(nonce, 0, sizeof(nonce));
    return result;
}

/* ═══════════════════════════════════════════════════════════════
 * Public API: adaptx_crypto_decrypt
 * 
 * Decrypt buf[0..len) in-place, verify tag.
 * Returns plaintext length (len - 16) or -1 on auth failure.
 * 
 * Packet format: [encrypted_data (len-16)] [tag (16)]
 * Counter is extracted from nonce; both peers use same node_id-based nonce.
 * ═══════════════════════════════════════════════════════════════ */

int32_t adaptx_crypto_decrypt(adaptx_node_t* node, adaptx_holo_t peer_holo,
                               uint8_t* buf, uint16_t len) {
    if (!node || !buf || !node->crypto.enabled) return -1;
    /* Minimum: nonce(12) + tag(16) = 28 overhead bytes */
    if (len < ADAPTX_CRYPTO_OVERHEAD) return -1;

    uint16_t ciphertext_len = len - ADAPTX_CRYPTO_OVERHEAD;

    uint8_t session_key[ADAPTX_CRYPTO_KEY_SIZE];
    derive_session_key(node->crypto.node_key, node->holo_id,
                       peer_holo, session_key);

    /* Extract nonce from packet: [ciphertext][nonce(12)][tag(16)] */
    uint8_t nonce[ADAPTX_CRYPTO_NONCE_SIZE];
    memcpy(nonce, &buf[ciphertext_len], 12);

    uint8_t* tag_ptr = &buf[ciphertext_len + 12];

    int32_t result;

    if (node->platform.crypto_decrypt) {
        /* Rearrange to [ciphertext][tag(16)] for platform API */
        uint8_t nonce_tmp[12];
        memcpy(nonce_tmp, nonce, 12);
        /* Move tag right after ciphertext */
        uint8_t tag_tmp[16];
        memcpy(tag_tmp, tag_ptr, 16);
        memcpy(&buf[ciphertext_len], tag_tmp, 16);
        result = node->platform.crypto_decrypt(session_key, nonce_tmp,
                                               buf, (uint16_t)(ciphertext_len + 16),
                                               node->platform.ctx);
        if (result != (int32_t)ciphertext_len) result = -1;
    } else {
        /* Pure-C ChaCha20 fallback */
        uint8_t received_tag[16];
        memcpy(received_tag, tag_ptr, 16);

        /* Verify ciphertext before decrypting or exposing unauthenticated data. */
        uint8_t computed_tag[16];
        compute_poly_tag(session_key, nonce, buf, ciphertext_len, computed_tag);

        uint8_t mismatch = 0;
        for (int i = 0; i < 16; i++) {
            mismatch |= (received_tag[i] ^ computed_tag[i]);
        }
        memset(computed_tag, 0, sizeof(computed_tag));
        memset(received_tag, 0, sizeof(received_tag));

        if (mismatch != 0) {
            result = -1;
        } else {
            chacha20_xor(session_key, nonce, 1, buf, ciphertext_len);
            result = (int32_t)ciphertext_len;
        }
    }

    if (result >= 0) node->crypto.rx_counter++;
    memset(session_key, 0, sizeof(session_key));
    memset(nonce, 0, sizeof(nonce));
    return result;
}
