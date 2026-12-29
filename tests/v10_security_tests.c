#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "adapt_x.h"

static void make_ep(uint8_t out[6], uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) {
    out[0] = a; out[1] = b; out[2] = c; out[3] = d;
    out[4] = (uint8_t)((port >> 8) & 0xFF);
    out[5] = (uint8_t)(port & 0xFF);
}

static uint32_t drain_outbox(adaptx_node_t* node, adaptx_outgoing_t* last_out) {
    adaptx_outgoing_t tmp;
    uint32_t n = 0;
    while (adaptx_poll_outgoing(node, &tmp)) {
        if (last_out) *last_out = tmp;
        n++;
    }
    return n;
}

int main(void) {
    /* ── Test 12: Public /24 anti-Sybil cap (RFC1918 LAN exempt) ── */
    {
        adaptx_node_t* node = adaptx_create_parts(0x1000200030004000ULL, 0, ADAPTX_DEV_MCU_STD);
        assert(node != NULL);

        /* Inject 5 fake peers from the SAME public /24 (203.0.113.x) via COMPACT FIND_NODE_RSP */
        adaptx_compact_peer_t peers[10];
        for (int i = 0; i < 5; i++) {
            peers[i].holo_id.hi = 0xAA00000000000000ULL + (uint64_t)(i + 1) * 0x1111ULL;
            peers[i].holo_id.lo = 0x100ULL + (uint64_t)i;
            make_ep(peers[i].addr, 203, 0, 113, (uint8_t)(10 + i), (uint16_t)(9000 + i));
            peers[i].flags = ADAPTX_FLAG_EDGE_ROUTER | ADAPTX_FLAG_NO_TRANSIT_RELAY;
            peers[i].rtt_q = (uint8_t)(10 + i);
        }
        /* Plus 5 legitimate ESP32 peers sharing home RFC1918 LAN 192.168.1.x */
        for (int i = 0; i < 5; i++) {
            peers[5 + i].holo_id.hi = 0xBB00000000000000ULL + (uint64_t)(i + 1) * 0x2222ULL;
            peers[5 + i].holo_id.lo = 0x200ULL + (uint64_t)i;
            make_ep(peers[5 + i].addr, 192, 168, 1, (uint8_t)(20 + i), (uint16_t)(9100 + i));
            peers[5 + i].flags = ADAPTX_FLAG_EDGE_ROUTER | ADAPTX_FLAG_NO_TRANSIT_RELAY;
            peers[5 + i].rtt_q = (uint8_t)(2 + i);
        }

        uint8_t rsp[ADAPTX_MAX_PACKET];
        int32_t rlen = adaptx_wire_write_find_node_rsp_compact(rsp, sizeof(rsp), 0xDEAD01ULL, peers, 10);
        assert(rlen == 21 + 10 * 24);

        uint8_t from[6];
        make_ep(from, 198, 51, 100, 1, 9000);
        adaptx_on_receive(node, rsp, (uint16_t)rlen, from, 6, 1000);

        adaptx_stats_t st;
        adaptx_get_stats(node, &st);
        uint32_t sybil_drops = 0, rl_drops = 0, sc_hits = 0;
        adaptx_node_get_security_stats(node, &sybil_drops, &rl_drops, &sc_hits);

        assert(sybil_drops == 3);        /* 5 public /24 -> 2 accepted, 3 dropped */
        assert(st.neighbor_count == 7);  /* 2 public + 5 RFC1918 LAN = 7 */
        assert(adaptx_ip4_is_lan((const uint8_t[]){192, 168, 1, 5}) == 1);
        assert(adaptx_ip4_is_lan((const uint8_t[]){10, 0, 0, 1}) == 1);
        assert(adaptx_ip4_is_lan((const uint8_t[]){172, 16, 5, 1}) == 1);
        assert(adaptx_ip4_is_lan((const uint8_t[]){203, 0, 113, 5}) == 0);
        printf("PASS Test 12: Anti-Sybil /24 guard (public 5->2, drops=%u; RFC1918 LAN 5->5 exempt)\n",
               sybil_drops);
    }

    /* ── Test 13: Zero-heap per-IPv4 rate-limiter (64B, max 4/2s) ── */
    {
        adaptx_node_t* node = adaptx_create_parts(0x2000300040005000ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(node, NULL);

        uint8_t attacker[6];
        make_ep(attacker, 198, 51, 100, 77, 12345);
        uint8_t req[64];
        adaptx_holo_t tgt = { 0x11112222ULL, 0x33334444ULL };
        int32_t qlen = adaptx_wire_write_find_node_req(req, sizeof(req), 0x7777ULL, tgt);
        assert(qlen > 0);
        req[1] |= ADAPTX_PKT_FLAG_COMPACT;

        /* 6 rapid requests within 500ms -> 4 responses, 2 dropped */
        for (int i = 0; i < 6; i++) {
            adaptx_on_receive(node, req, (uint16_t)qlen, attacker, 6, (uint32_t)(1000 + i * 80));
        }
        uint32_t sent1 = drain_outbox(node, NULL);
        uint32_t sybil_drops = 0, rl_drops = 0, sc_hits = 0;
        adaptx_node_get_security_stats(node, &sybil_drops, &rl_drops, &sc_hits);
        assert(sent1 == ADAPTX_FIND_RL_MAX_REQ);
        assert(rl_drops == 2);

        /* After 2s window expires, traffic is accepted again */
        adaptx_on_receive(node, req, (uint16_t)qlen, attacker, 6, 4000);
        uint32_t sent2 = drain_outbox(node, NULL);
        assert(sent2 == 1);

        /* Verify bounded 8-slot table handles >8 distinct IPs without heap or overflow */
        adaptx_find_rl_t rl;
        memset(&rl, 0, sizeof(rl));
        assert(sizeof(rl) == 128); /* v12 dual-stack: 8x16B */
        for (int ip = 1; ip <= 12; ip++) {
            uint8_t ip4[4] = { 198, 51, 100, (uint8_t)ip };
            assert(adaptx_rate_limit_check(&rl, ip4, 1000) == 1);
        }
        printf("PASS Test 13: Rate-limiter %zuB (6 req/480ms -> %u rsp, %u drops; window reset OK)\n",
               sizeof(rl), sent1, rl_drops);
    }

    /* ── Test 14: Stateless 8B cookie (anti-spoofing / replay window) ── */
    {
        uint32_t secret = 0xC0FFEE42u;
        uint8_t ip[4] = { 203, 0, 113, 9 };
        uint8_t bad_ip[4] = { 203, 0, 113, 10 };
        uint8_t cookie[8];
        adaptx_cookie_make(secret, ip, 9000, 100, cookie);

        assert(adaptx_cookie_verify(secret, ip, 9000, 100, cookie) == 1); /* current bucket */
        assert(adaptx_cookie_verify(secret, ip, 9000, 101, cookie) == 1); /* previous bucket */
        assert(adaptx_cookie_verify(secret, ip, 9000, 102, cookie) == 0); /* expired */
        assert(adaptx_cookie_verify(secret, bad_ip, 9000, 100, cookie) == 0); /* wrong IP */
        assert(adaptx_cookie_verify(secret, ip, 9001, 100, cookie) == 0); /* wrong port */
        cookie[3] ^= 0x01;
        assert(adaptx_cookie_verify(secret, ip, 9000, 100, cookie) == 0); /* tampered */
        printf("PASS Test 14: Stateless 8B cookie (current/prev OK, expired/spoofed/tampered rejected)\n");
    }

    /* ── Test 15: End-to-end COMPACT 309B FIND_NODE_RSP + PONG Shortcut Cache hit ── */
    {
        adaptx_node_t* node = adaptx_create_parts(0x3000400050006000ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(node, NULL);

        /* Seed 15 distinct public /24 peers via COMPACT RSP */
        adaptx_compact_peer_t seed[15];
        for (int i = 0; i < 15; i++) {
            seed[i].holo_id.hi = 0x5500000000000000ULL + (uint64_t)(i + 1) * 0x01010101ULL;
            seed[i].holo_id.lo = 0x500ULL + (uint64_t)i;
            make_ep(seed[i].addr, 198, 51, (uint8_t)(i + 1), 10, (uint16_t)(9000 + i));
            seed[i].flags = ADAPTX_FLAG_EDGE_ROUTER | ADAPTX_FLAG_NO_TRANSIT_RELAY;
            seed[i].rtt_q = (uint8_t)(4 + i);
        }
        uint8_t seed_rsp[ADAPTX_MAX_PACKET];
        int32_t slen = adaptx_wire_write_find_node_rsp_compact(seed_rsp, sizeof(seed_rsp), 0x12345u, seed, 15);
        assert(slen == 21 + 15 * 24);
        uint8_t src[6];
        make_ep(src, 198, 51, 200, 1, 9000);
        adaptx_on_receive(node, seed_rsp, (uint16_t)slen, src, 6, 1000);

        /* Send COMPACT FIND_NODE_REQ -> expect 12-peer 309B COMPACT FIND_NODE_RSP */
        uint8_t req[64];
        adaptx_holo_t tgt = { 0x5500000000000000ULL, 0x500ULL };
        int32_t qlen = adaptx_wire_write_find_node_req(req, sizeof(req), 0x8888u, tgt);
        assert(qlen > 0);
        req[1] |= ADAPTX_PKT_FLAG_COMPACT;
        adaptx_on_receive(node, req, (uint16_t)qlen, src, 6, 1500);

        adaptx_outgoing_t out;
        uint32_t out_n = drain_outbox(node, &out);
        assert(out_n == 1);
        assert(out.data_len == 21 + 12 * 24); /* 309B: -37% vs 493B legacy WITH_ADDRS */
        adaptx_packet_header_t hdr;
        assert(adaptx_wire_read_header(out.data, out.data_len, &hdr) >= 0);
        assert(hdr.type == ADAPTX_MSG_FIND_NODE_RSP);
        assert((hdr.flags & ADAPTX_PKT_FLAG_COMPACT) != 0);

        adaptx_compact_peer_t rx[12];
        uint64_t sid = 0;
        int32_t rcnt = adaptx_wire_read_find_node_rsp_compact(out.data, out.data_len, &sid, rx, 12);
        assert(rcnt == 12);

        /* Send PONG from a direct peer -> verify adaptx_node_shortcut_get() hits */
        uint8_t pong[64];
        adaptx_holo_t p_holo = { 0xCAFE000011112222ULL, 0x3333444455556666ULL };
        uint8_t p_addr[6];
        make_ep(p_addr, 198, 51, 250, 9, 9090);
        int32_t plen = adaptx_wire_write_pong(pong, sizeof(pong), 0x999u, 1000, 0x9999ULL, p_holo, 12);
        assert(plen > 0);
        adaptx_on_receive(node, pong, (uint16_t)plen, p_addr, 6, 2000);

        uint8_t hit_addr[6] = {0};
        int32_t sc_rc = adaptx_node_shortcut_get(node, p_holo, 2500, hit_addr);
        assert(sc_rc >= 0);
        assert(memcmp(hit_addr, p_addr, 6) == 0);
        uint32_t sybil_drops = 0, rl_drops = 0, sc_hits = 0;
        adaptx_node_get_security_stats(node, &sybil_drops, &rl_drops, &sc_hits);
        assert(sc_hits == 1);

        printf("PASS Test 15: Node COMPACT RSP %uB (%d peers, -37%% vs 493B) + PONG Shortcut hit=%u\n",
               out.data_len, rcnt, sc_hits);
    }

    printf("\nALL v10 SECURITY & INTEGRATION TESTS PASSED (4/4)\n");
    return 0;
}
