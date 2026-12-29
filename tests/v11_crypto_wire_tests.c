#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "adapt_x.h"

static void hex_to_bytes(const char* hex, uint8_t* out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        assert(sscanf(hex + i * 2, "%02x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* Deterministic-free CSPRNG using /dev/urandom for test node platform callback */
static int32_t test_csprng(uint8_t* out, uint16_t len, void* ctx) {
    (void)ctx;
    FILE* f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, len, f);
    fclose(f);
    return (got == len) ? (int32_t)len : -1;
}

static void make_ep(uint8_t out[6], uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) {
    out[0] = a; out[1] = b; out[2] = c; out[3] = d;
    out[4] = (uint8_t)((port >> 8) & 0xFF);
    out[5] = (uint8_t)(port & 0xFF);
}

static uint32_t drain_outbox(adaptx_node_t* node, adaptx_outgoing_t* out_arr, uint32_t max_n) {
    adaptx_outgoing_t tmp;
    uint32_t n = 0;
    while (adaptx_poll_outgoing(node, &tmp)) {
        if (out_arr && n < max_n) out_arr[n] = tmp;
        n++;
    }
    return n;
}

static uint32_t trunc_id_lo(uint64_t id_lo) {
    return (uint32_t)(id_lo & 0xFFFFFFFFu) ^ (uint32_t)(id_lo >> 32);
}

int main(void) {
    /* ── Test 19: Official RFC 7748 X25519 vectors + low-order reject + timing ── */
    {
        uint8_t s1[32], p1[32], e1[32], out[32];
        hex_to_bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", s1, 32);
        hex_to_bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", p1, 32);
        hex_to_bytes("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", e1, 32);
        assert(adaptx_x25519_scalarmult(out, s1, p1) == 0);
        assert(memcmp(out, e1, 32) == 0);

        uint8_t s2[32], p2[32], e2[32];
        hex_to_bytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", s2, 32);
        hex_to_bytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", p2, 32);
        hex_to_bytes("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", e2, 32);
        assert(adaptx_x25519_scalarmult(out, s2, p2) == 0);
        assert(memcmp(out, e2, 32) == 0);

        /* RFC 7748 §6.1 Alice / Bob DH exchange */
        uint8_t a_priv[32], a_pub_exp[32], b_priv[32], b_pub_exp[32], shared_exp[32];
        uint8_t a_pub[32], b_pub[32], sa[32], sb[32];
        hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32);
        hex_to_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", a_pub_exp, 32);
        hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_priv, 32);
        hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", b_pub_exp, 32);
        hex_to_bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", shared_exp, 32);
        assert(adaptx_x25519_public(a_pub, a_priv) == 0 && memcmp(a_pub, a_pub_exp, 32) == 0);
        assert(adaptx_x25519_public(b_pub, b_priv) == 0 && memcmp(b_pub, b_pub_exp, 32) == 0);
        assert(adaptx_x25519_shared(sa, a_priv, b_pub) == 0 && memcmp(sa, shared_exp, 32) == 0);
        assert(adaptx_x25519_shared(sb, b_priv, a_pub) == 0 && memcmp(sb, shared_exp, 32) == 0);

        /* Low-order point must be rejected in constant time */
        uint8_t zero_pt[32] = {0};
        assert(adaptx_x25519_shared(out, a_priv, zero_pt) == -1);

        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 50; i++) (void)adaptx_x25519_shared(out, a_priv, b_pub);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double us = ((t1.tv_sec - t0.tv_sec) * 1e6 + (t1.tv_nsec - t0.tv_nsec) / 1e3) / 50.0;
        printf("PASS Test 19: RFC 7748 X25519 vectors + Alice/Bob DH + low-order reject (%.0f us/op host)\n", us);
    }

    /* ── Test 20: Node X25519 session derivation + CSPRNG cookie_secret ── */
    {
        adaptx_platform_t plat;
        memset(&plat, 0, sizeof(plat));
        plat.random_bytes = test_csprng;

        adaptx_node_t* alice = adaptx_create_parts(0xAAAA111122223333ULL, 0, ADAPTX_DEV_MCU_STD);
        adaptx_node_set_platform(alice, &plat);
        uint8_t a_pub[32], b_priv[32], b_pub[32], ka[32], sb[32], kb[32];
        assert(adaptx_node_x25519_get_pubkey(alice, a_pub) == 0);
        assert(test_csprng(b_priv, 32, NULL) == 32);
        assert(adaptx_x25519_public(b_pub, b_priv) == 0);

        assert(adaptx_node_x25519_derive_session(alice, b_pub, ka) == 0);
        assert(adaptx_x25519_shared(sb, b_priv, a_pub) == 0);
        static const uint8_t label[12] = { 'A','X','2','5','5','1','9','S','E','S','S','1' };
        adaptx_x25519_kdf(kb, sb, label);
        assert(memcmp(ka, kb, 32) == 0);

        /* Ensure cookie_secret works and is unique to IP:port */
        uint8_t ip[4] = { 203, 0, 113, 42 };
        uint8_t cookie[8];
        adaptx_node_make_cookie(alice, ip, 9000, 120000, cookie);
        assert(adaptx_node_verify_cookie(alice, ip, 9000, 120000, cookie) == 1);
        assert(adaptx_node_verify_cookie(alice, ip, 9001, 120000, cookie) == 0);
        printf("PASS Test 20: Node X25519 + ChaCha20 KDF session key match + CSPRNG cookie\n");
    }

    /* ── Test 21: adaptx_send() uses Shortcut Cache (1-hop fast path) ── */
    {
        adaptx_node_t* n = adaptx_create_parts(0xBBBB222233334444ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(n, NULL, 0);
        uint8_t p_addr[6];
        make_ep(p_addr, 198, 51, 100, 250, 9090);
        adaptx_holo_t p_holo = { 0xDEADBEEF00112233ULL, 0x445566778899AABBULL };
        uint8_t pong[64];
        int32_t plen = adaptx_wire_write_pong(pong, sizeof(pong), trunc_id_lo(0x123456789ABCDEF0ULL),
                                              1000, 0x123456789ABCDEF0ULL, p_holo, 5);
        adaptx_on_receive(n, pong, (uint16_t)plen, p_addr, 6, 1000);
        drain_outbox(n, NULL, 0);

        const uint8_t msg[] = "shortcut-1hop";
        assert(adaptx_send(n, p_holo, msg, (uint16_t)sizeof(msg), 1500));
        adaptx_outgoing_t out[4];
        uint32_t sent = drain_outbox(n, out, 4);
        assert(sent == 1 && memcmp(out[0].addr, p_addr, 6) == 0);
        uint32_t syb = 0, rl = 0, sc_hits = 0;
        adaptx_node_get_security_stats(n, &syb, &rl, &sc_hits);
        assert(sc_hits == 1);
        printf("PASS Test 21: adaptx_send() hit Direct Shortcut Cache (1-hop, shortcut_hits=%u)\n", sc_hits);
    }

    /* ── Test 22: Rate-limit bypass ONLY with valid 8B cookie ── */
    {
        adaptx_node_t* n = adaptx_create_parts(0xCCCC333344445555ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(n, NULL, 0);
        uint8_t peer[6];
        make_ep(peer, 198, 51, 100, 55, 9055);
        adaptx_holo_t tgt = { 0x1111ULL, 0x2222ULL };
        uint8_t req[64];
        int32_t ql = adaptx_wire_write_find_node_req(req, sizeof(req), 0x5555u, tgt);
        req[1] |= ADAPTX_PKT_FLAG_COMPACT;

        /* 4 allowed */
        for (int i = 0; i < 4; i++) adaptx_on_receive(n, req, (uint16_t)ql, peer, 6, (uint32_t)(1000 + i * 50));
        assert(drain_outbox(n, NULL, 0) == 4);

        /* 5th without cookie -> dropped */
        adaptx_on_receive(n, req, (uint16_t)ql, peer, 6, 1300);
        assert(drain_outbox(n, NULL, 0) == 0);

        /* 6th WITH valid 8B cookie appended -> accepted! */
        uint8_t cookie[8];
        adaptx_node_make_cookie(n, peer, 9055, 1350, cookie);
        memcpy(req + ql, cookie, 8);
        adaptx_on_receive(n, req, (uint16_t)(ql + 8), peer, 6, 1350);
        assert(drain_outbox(n, NULL, 0) == 1);

        uint32_t syb = 0, rl = 0, sc = 0;
        adaptx_node_get_security_stats(n, &syb, &rl, &sc);
        assert(rl == 1);
        printf("PASS Test 22: Rate-limit dropped 5th req (rl_drops=%u), valid 8B cookie passed 6th\n", rl);
    }

    /* ── Test 23: Active iterative lookup + outgoing COMPACT FIND_NODE_REQ ── */
    {
        adaptx_node_t* n = adaptx_create_parts(0xDDDD444455556666ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(n, NULL, 0);

        /* Seed 2 direct peers */
        uint8_t p1[6], p2[6];
        make_ep(p1, 198, 51, 10, 1, 9001);
        make_ep(p2, 198, 51, 20, 2, 9002);
        adaptx_holo_t h1 = { 0x1000000000000000ULL, 1 };
        adaptx_holo_t h2 = { 0x2000000000000000ULL, 2 };
        uint8_t pong[64];
        int32_t pl1 = adaptx_wire_write_pong(pong, sizeof(pong), trunc_id_lo(0x101ULL), 1000, 0x101ULL, h1, 5);
        adaptx_on_receive(n, pong, (uint16_t)pl1, p1, 6, 1000);
        int32_t pl2 = adaptx_wire_write_pong(pong, sizeof(pong), trunc_id_lo(0x202ULL), 1000, 0x202ULL, h2, 5);
        adaptx_on_receive(n, pong, (uint16_t)pl2, p2, 6, 1000);
        drain_outbox(n, NULL, 0);

        /* Start active lookup toward target close to h3 */
        adaptx_holo_t target = { 0x10000000000000FFULL, 99 };
        int32_t sent = adaptx_node_start_lookup(n, target, 4, 1500);
        assert(sent == 2);
        adaptx_outgoing_t out[4];
        uint32_t cnt = drain_outbox(n, out, 4);
        assert(cnt == 2);
        assert(out[0].data[0] == ADAPTX_MSG_FIND_NODE_REQ);
        assert((out[0].data[1] & ADAPTX_PKT_FLAG_COMPACT) != 0);

        /* Respond with COMPACT RSP containing closer peer h3 -> auto-triggers next wave! */
        adaptx_compact_peer_t cpeer;
        cpeer.holo_id = (adaptx_holo_t){ 0x10000000000000F0ULL, 3 };
        make_ep(cpeer.addr, 198, 51, 30, 3, 9003);
        cpeer.flags = ADAPTX_FLAG_EDGE_ROUTER;
        cpeer.rtt_q = 5;
        uint8_t rsp[ADAPTX_MAX_PACKET];
        int32_t rlen = adaptx_wire_write_find_node_rsp_compact(rsp, sizeof(rsp), trunc_id_lo(0x101ULL), &cpeer, 1);
        adaptx_on_receive(n, rsp, (uint16_t)rlen, p1, 6, 1600);

        uint32_t wave2 = drain_outbox(n, out, 4);
        assert(wave2 == 1);
        assert(memcmp(out[0].addr, cpeer.addr, 6) == 0);
        assert((out[0].data[1] & ADAPTX_PKT_FLAG_COMPACT) != 0);

        adaptx_holo_t best = {0, 0};
        uint8_t done = 0;
        uint8_t frontier_n = adaptx_node_lookup_status(n, &best, &done);
        assert(frontier_n == 3 && ADAPTX_HOLO_EQ(best, cpeer.holo_id));
        printf("PASS Test 23: Active lookup sent COMPACT wave1(2)->wave2(1 to closer peer, frontier=%u)\n", frontier_n);
    }

    printf("\nALL v11 CRYPTO & WIRE INTEGRATION TESTS PASSED (5/5)\n");
    return 0;
}
