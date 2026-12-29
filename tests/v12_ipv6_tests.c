#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>
#include "adapt_x.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("  FAIL: %s (line %d)\n", msg, __LINE__); \
        g_fail++; \
        return; \
    } \
} while (0)

static int32_t test_rng(uint8_t* out, uint16_t len, void* ctx) {
    uint32_t* st = (uint32_t*)ctx;
    uint32_t s = st ? *st : 0x12345678u;
    for (uint16_t i = 0; i < len; i++) {
        s = s * 1664525u + 1013904223u;
        out[i] = (uint8_t)(s >> 24);
    }
    if (st) *st = s;
    return (int32_t)len;
}

static void mk_ip6(uint8_t out[18], const uint8_t ip16[16], uint16_t port) {
    memcpy(out, ip16, 16);
    out[16] = (uint8_t)(port >> 8);
    out[17] = (uint8_t)(port & 0xFF);
}

static void test24_addr_normalize_and_lan(void) {
    uint8_t mapped[18] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF, 203,0,113,5, 0x23,0x28};
    uint8_t v4[6]      = {203,0,113,5, 0x23,0x28};
    CHECK(adaptx_addr_is_v4_mapped(mapped, 18) == 1, "detect ::ffff:a.b.c.d");
    CHECK(adaptx_addr_eq(mapped, 18, v4, 6) == 1, "v4-mapped equals IPv4");
    CHECK(adaptx_addr_same_subnet(mapped, 18, v4, 6) == 1, "v4-mapped shares /24");
    CHECK(adaptx_addr_is_lan(mapped, 18) == 0, "mapped public IP is not LAN");

    uint8_t nlen = 18;
    adaptx_addr_normalize(mapped, &nlen);
    CHECK(nlen == 6 && memcmp(mapped, v4, 6) == 0, "normalize v4-mapped -> 6B");

    uint8_t lo6[16]   = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    uint8_t ll6[16]   = {0xFE,0x80,0,0,0,0,0,0, 1,2,3,4,5,6,7,8};
    uint8_t ula6[16]  = {0xFD,0x12,0x34,0x56,0,0,0,0, 0,0,0,0,0,0,0,9};
    uint8_t pub6[16]  = {0x20,0x01,0x0D,0xB8,0,0,0,1, 0,0,0,0,0,0,0,1};
    CHECK(adaptx_ip6_is_lan(lo6) == 1, "::1 is LAN");
    CHECK(adaptx_ip6_is_lan(ll6) == 1, "fe80::/10 is LAN");
    CHECK(adaptx_ip6_is_lan(ula6) == 1, "fd00::/8 is LAN");
    CHECK(adaptx_ip6_is_lan(pub6) == 0, "2001:db8:: is public");

    printf("  PASS [24] dual-stack normalize / eq / LAN classification\n");
    g_pass++;
}

static void test25_compact_v6_wire(void) {
    adaptx_compact_peer_ds_t in[14];
    memset(in, 0, sizeof(in));
    for (int i = 0; i < 14; i++) {
        in[i].holo_id.hi = 0xAA00000000000000ULL + (uint64_t)i;
        in[i].holo_id.lo = 0xBB00000000000000ULL + (uint64_t)i;
        in[i].flags = 0x21;
        in[i].rtt_q = (uint8_t)(10 + i);
        if (i == 0) {
            uint8_t v4[6] = {198,51,100,10, 0x1F,0x90};
            memcpy(in[i].addr, v4, 6);
            in[i].addr_len = 6;
        } else {
            uint8_t ip6[16] = {0x20,0x01,0x0D,0xB8,0,0,0,(uint8_t)i, 0,0,0,0,0,0,0,(uint8_t)(i+1)};
            mk_ip6(in[i].addr, ip6, (uint16_t)(9000 + i));
            in[i].addr_len = 18;
        }
    }
    uint8_t buf[ADAPTX_MAX_PACKET];
    int32_t wlen = adaptx_wire_write_find_node_rsp_compact_ds(buf, sizeof(buf), 0x12345678ULL, in, 14);
    CHECK(wlen > 0 && wlen <= ADAPTX_MAX_PACKET, "COMPACT_V6 fits MTU 512B");

    adaptx_compact_peer_ds_t out[16];
    uint64_t sid = 0;
    int32_t rn = adaptx_wire_read_find_node_rsp_compact_ds(buf, (uint16_t)wlen, &sid, out, 16);
    CHECK(rn == 13, "13 mixed (1 v4 + 12 v6) fit in 512B MTU");
    CHECK(out[0].addr_len == 6 && out[0].addr[0] == 198, "first IPv4 roundtrip");
    CHECK(out[12].addr_len == 18 && out[12].addr[7] == 12 && out[12].addr[15] == 13, "12th IPv6 roundtrip");

    /* Pure 13 IPv6 peers = 21 + 13*37 = 502B <= 512B */
    in[0].addr_len = 18;
    uint8_t ip6_0[16] = {0x20,0x01,0x0D,0xB8,0,0,0,0x77,0,0,0,0,0,0,0,1};
    mk_ip6(in[0].addr, ip6_0, 9000);
    wlen = adaptx_wire_write_find_node_rsp_compact_ds(buf, sizeof(buf), 0x12345678ULL, in, 14);
    CHECK(wlen == 21 + 13 * 37, "pure 13 IPv6 peers == 502B");

    printf("  PASS [25] COMPACT_V6 wire codec (13 IPv6 peers = %dB <= 512B)\n", (int)wlen);
    g_pass++;
}

static void test26_sybil64_rl_and_cookie_v6(void) {
    uint32_t rng_st = 0xCAFEBABEu;
    adaptx_platform_t plat = {0};
    plat.random_bytes = test_rng;
    plat.ctx = &rng_st;

    adaptx_id_t id = {0x1111, 0x2222};
    adaptx_node_t* n = adaptx_create(id, 1);
    CHECK(n != NULL, "node created");
    adaptx_node_set_platform(n, &plat);

    /* Public /64 anti-Sybil check via FIND_NODE_RSP COMPACT_V6 merge */
    uint8_t ip6_a[16] = {0x20,0x01,0x0D,0xB8,0,0,0,0x01, 0,0,0,0,0,0,0,1};
    uint8_t ip6_b[16] = {0x20,0x01,0x0D,0xB8,0,0,0,0x01, 0,0,0,0,0,0,0,2};
    uint8_t ip6_c[16] = {0x20,0x01,0x0D,0xB8,0,0,0,0x01, 0,0,0,0,0,0,0,3};
    uint8_t ip6_ll[16]= {0xFE,0x80,0,0,0,0,0,0, 0,0,0,0,0,0,0,1};

    adaptx_compact_peer_ds_t p[5];
    memset(p, 0, sizeof(p));
    for (int i = 0; i < 5; i++) {
        p[i].holo_id.hi = 0x9000ULL + (uint64_t)i;
        p[i].holo_id.lo = 0x1000ULL + (uint64_t)i;
        p[i].addr_len = 18;
        p[i].rtt_q = 5;
    }
    mk_ip6(p[0].addr, ip6_a, 9001);
    mk_ip6(p[1].addr, ip6_b, 9002);
    mk_ip6(p[2].addr, ip6_c, 9003); /* 3rd from same /64 -> DROP */
    mk_ip6(p[3].addr, ip6_ll, 9004);
    ip6_ll[15] = 2; mk_ip6(p[4].addr, ip6_ll, 9005);

    uint8_t rsp[ADAPTX_MAX_PACKET];
    int32_t rl = adaptx_wire_write_find_node_rsp_compact_ds(rsp, sizeof(rsp), 77, p, 5);
    CHECK(rl > 0, "encoded rsp");
    adaptx_on_receive(n, rsp, (uint16_t)rl, p[0].addr, 18, 1000);

    uint32_t sybil = 0, rld = 0, sch = 0;
    adaptx_node_get_security_stats(n, &sybil, &rld, &sch);
    CHECK(sybil == 1, "3rd public IPv6 peer in same /64 dropped");

    /* Dual-stack rate limiter blocks 5th req from same IPv6 even across ports */
    uint8_t req[48];
    adaptx_holo_t tgt = {0xDEAD, 0xBEEF};
    int32_t qlen = adaptx_wire_write_find_node_req(req, sizeof(req), 99, tgt);
    CHECK(qlen == ADAPTX_HEADER_SIZE + 16, "req len");
    req[1] |= ADAPTX_PKT_FLAG_COMPACT;

    uint8_t src6[18];
    mk_ip6(src6, ip6_a, 5000);
    for (int i = 0; i < 4; i++) {
        src6[17] = (uint8_t)(i + 1); /* rotating source port */
        adaptx_on_receive(n, req, (uint16_t)qlen, src6, 18, 2000);
    }
    src6[17] = 9;
    adaptx_on_receive(n, req, (uint16_t)qlen, src6, 18, 2000);
    adaptx_node_get_security_stats(n, &sybil, &rld, &sch);
    CHECK(rld == 1, "5th IPv6 FIND_NODE_REQ rate-limited despite port rotation");

    /* Valid 8B IPv6 cookie bypasses rate limit */
    uint8_t cookie[8];
    adaptx_node_make_cookie_addr(n, src6, 18, 2000, cookie);
    memcpy(req + ADAPTX_HEADER_SIZE + 16, cookie, 8);
    adaptx_on_receive(n, req, (uint16_t)(qlen + 8), src6, 18, 2000);
    adaptx_node_get_security_stats(n, &sybil, &rld, &sch);
    CHECK(rld == 1, "6th IPv6 req with valid cookie bypassed RL");

    /* Outgoing RSP automatically upgraded to COMPACT_V6 because table has IPv6 peers */
    adaptx_outgoing_t out;
    uint8_t saw_v6_rsp = 0;
    while (adaptx_poll_outgoing(n, &out)) {
        if (out.data[0] == ADAPTX_MSG_FIND_NODE_RSP && (out.data[1] & ADAPTX_PKT_FLAG_COMPACT_V6)) {
            saw_v6_rsp = 1;
        }
    }
    CHECK(saw_v6_rsp == 1, "node auto-upgraded COMPACT -> COMPACT_V6 for IPv6 peers");

    adaptx_destroy(n);
    printf("  PASS [26] /64 anti-Sybil + IPv6 RL (port-rotation) + cookie + COMPACT_V6 auto-upgrade\n");
    g_pass++;
}

static void test27_shortcut_and_axfr_v2_ipv6(void) {
    adaptx_id_t id = {0x3333, 0x4444};
    adaptx_node_t* n = adaptx_create(id, 1);
    CHECK(n != NULL, "node created");

    uint8_t ip6[16] = {0x20,0x01,0x0D,0xB8,0,0,0,0x55, 0,0,0,0,0,0,0,0x77};
    uint8_t ep6[18];
    mk_ip6(ep6, ip6, 9123);

    /* Simulate PONG from IPv6 peer -> populates Shortcut Cache */
    adaptx_holo_t peer_holo = {0xABCDEF01ULL, 0x23456789ULL};
    uint8_t pong[ADAPTX_HEADER_SIZE + 32];
    int32_t pl = adaptx_wire_write_pong(pong, sizeof(pong), 0x8888, 1000, 0x8888ULL, peer_holo, 0);
    CHECK(pl > 0, "pong written");
    adaptx_on_receive(n, pong, (uint16_t)pl, ep6, 18, 1050);

    uint8_t sc[ADAPTX_ADDR_SIZE];
    uint8_t sc_len = 0;
    CHECK(adaptx_node_shortcut_get_ex(n, peer_holo, 1100, sc, &sc_len) >= 0, "IPv6 shortcut hit");
    CHECK(sc_len == 18 && memcmp(sc, ep6, 18) == 0, "IPv6 shortcut addr matches");

    /* adaptx_send() uses 18B shortcut fast path directly */
    uint8_t msg[4] = {1,2,3,4};
    CHECK(adaptx_send(n, peer_holo, msg, 4, 1100) == 1, "adaptx_send IPv6 shortcut ok");
    adaptx_outgoing_t out;
    uint8_t found_v6 = 0;
    while (adaptx_poll_outgoing(n, &out)) {
        if (out.addr_len == 18 && memcmp(out.addr, ep6, 18) == 0 && out.data[0] == ADAPTX_MSG_ROUTE) {
            found_v6 = 1;
        }
    }
    CHECK(found_v6 == 1, "outgoing ROUTE packet targeted 18B IPv6 shortcut");

    /* AXFR v1 (IPv4 only) & v2 (mixed IPv4/IPv6) roundtrip */
    adaptx_zc_fast_rejoin_t fr, fr2;
    adaptx_zc_fast_rejoin_init(&fr);
    fr.count = 2;
    fr.neighbors[0].holo_id = peer_holo;
    uint8_t v4[6] = {1,2,3,4, 0x1F,0x90};
    memcpy(fr.neighbors[0].addr, v4, 6);
    fr.neighbors[0].addr_len = 6;
    fr.neighbors[0].rtt_ema = 22;

    fr.neighbors[1].holo_id = peer_holo;
    memcpy(fr.neighbors[1].addr, ep6, 18);
    fr.neighbors[1].addr_len = 18;
    fr.neighbors[1].rtt_ema = 44;

    uint8_t blob[320];
    int32_t blen = adaptx_zc_fast_rejoin_save(&fr, blob, sizeof(blob));
    CHECK(blen > 0 && blob[4] == 2, "AXFR v2 emitted for IPv6 peer");
    CHECK(adaptx_zc_fast_rejoin_load(&fr2, blob, (uint16_t)blen) == 2, "AXFR v2 loaded 2 peers");
    CHECK(fr2.neighbors[0].addr_len == 6 && memcmp(fr2.neighbors[0].addr, v4, 6) == 0, "AXFR v2 kept IPv4");
    CHECK(fr2.neighbors[1].addr_len == 18 && memcmp(fr2.neighbors[1].addr, ep6, 18) == 0, "AXFR v2 kept IPv6");

    /* IPv4-only still emits compact AXFR v1 */
    fr.count = 1;
    blen = adaptx_zc_fast_rejoin_save(&fr, blob, sizeof(blob));
    CHECK(blen == 6 + 25 && blob[4] == 1, "IPv4-only emits AXFR v1");
    CHECK(adaptx_zc_fast_rejoin_load(&fr2, blob, (uint16_t)blen) == 1, "AXFR v1 loaded");

    adaptx_destroy(n);
    printf("  PASS [27] IPv6 Shortcut Cache in send() + AXFR v1/v2 NVS roundtrip\n");
    g_pass++;
}

static void test28_stun_ipv6_xor_mapped(void) {
    /* Construct RFC 5389 Binding Success with IPv6 XOR-MAPPED-ADDRESS */
    uint8_t pkt[44];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x01; pkt[1] = 0x01; /* Binding Success */
    pkt[2] = 0x00; pkt[3] = 24;   /* msg_len = 4B attr hdr + 20B value */
    /* Magic cookie 0x2112A442 */
    pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42;
    /* Txn ID (12B) */
    for (int i = 0; i < 12; i++) pkt[8 + i] = (uint8_t)(0x10 + i);
    /* Attr header: XOR-MAPPED-ADDRESS (0x0020), len=20 */
    pkt[20] = 0x00; pkt[21] = 0x20;
    pkt[22] = 0x00; pkt[23] = 20;
    pkt[24] = 0x00; pkt[25] = 0x02; /* family IPv6 */
    uint16_t port = 51820;
    uint16_t xport = (uint16_t)(port ^ 0x2112u);
    pkt[26] = (uint8_t)(xport >> 8);
    pkt[27] = (uint8_t)(xport & 0xFF);
    uint8_t real_ip6[16] = {0x20,0x01,0x0D,0xB8,0x00,0x01,0x00,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A};
    for (int i = 0; i < 16; i++) pkt[28 + i] = (uint8_t)(real_ip6[i] ^ pkt[4 + i]);

    uint8_t out_addr[ADAPTX_ADDR_SIZE];
    uint8_t out_len = 0;
    int32_t rc = adaptx_stun_parse_binding_response(pkt, sizeof(pkt), out_addr, &out_len);
    CHECK(rc == 0 && out_len == 18, "STUN IPv6 parsed 18B");
    CHECK(memcmp(out_addr, real_ip6, 16) == 0, "STUN IPv6 decoded address matches");
    CHECK((((uint16_t)out_addr[16] << 8) | out_addr[17]) == port, "STUN IPv6 decoded port matches");

    printf("  PASS [28] STUN RFC 5389 IPv6 XOR-MAPPED-ADDRESS (family 0x02)\n");
    g_pass++;
}

int main(void) {
    printf("=== Adapt-X v12 Dual-Stack IPv4/IPv6 Tests ===\n");
    test24_addr_normalize_and_lan();
    test25_compact_v6_wire();
    test26_sybil64_rl_and_cookie_v6();
    test27_shortcut_and_axfr_v2_ipv6();
    test28_stun_ipv6_xor_mapped();
    printf("v12 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
