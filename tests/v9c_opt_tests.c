#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "adapt_x.h"

int main(void) {
    /* Test 10: Compact 24B FIND_NODE_RSP roundtrip (20 peers in 501 bytes @ 512B MTU) */
    uint8_t buf[ADAPTX_MAX_PACKET];
    adaptx_compact_peer_t tx[20], rx[20];
    for (int i = 0; i < 20; i++) {
        tx[i].holo_id.hi = 0x1000000000000000ULL + (uint64_t)i * 12345ULL;
        tx[i].holo_id.lo = 0xABCDEFULL + (uint64_t)i;
        tx[i].addr[0] = 10; tx[i].addr[1] = 0; tx[i].addr[2] = (uint8_t)i; tx[i].addr[3] = 42;
        tx[i].addr[4] = 0x23; tx[i].addr[5] = (uint8_t)(0x28 + i);
        tx[i].flags = ADAPTX_FLAG_EDGE_ROUTER | ADAPTX_FLAG_NO_TRANSIT_RELAY;
        tx[i].rtt_q = (uint8_t)(5 + i);
    }
    int32_t wlen = adaptx_wire_write_find_node_rsp_compact(buf, sizeof(buf), 0x99887766u, tx, 20);
    assert(wlen == 501);
    uint64_t sid = 0;
    int32_t rcnt = adaptx_wire_read_find_node_rsp_compact(buf, (uint16_t)wlen, &sid, rx, 20);
    assert(rcnt == 20 && sid == 0x99887766u);
    for (int i = 0; i < 20; i++) {
        assert(ADAPTX_HOLO_EQ(tx[i].holo_id, rx[i].holo_id));
        assert(memcmp(tx[i].addr, rx[i].addr, 6) == 0);
        assert(tx[i].flags == rx[i].flags && tx[i].rtt_q == rx[i].rtt_q);
    }
    printf("PASS Test 10: Compact FIND_NODE_RSP 20/20 peers in %dB (MTU=%dB, +67%% density)\n",
           wlen, ADAPTX_MAX_PACKET);

    /* Test 11: Direct Shortcut Cache (put / hit / TTL expiry / invalidate) */
    adaptx_shortcut_cache_t sc;
    adaptx_shortcut_init(&sc);
    adaptx_holo_t dst = { 0xCAFEBABEULL, 0x42ULL };
    uint8_t addr[6] = { 192, 168, 1, 55, 0x23, 0x28 };
    uint8_t out[6] = {0};
    assert(adaptx_shortcut_get(&sc, dst, 100, out) < 0);
    adaptx_shortcut_put(&sc, dst, addr, 28, 100);
    assert(adaptx_shortcut_get(&sc, dst, 150, out) == 28);
    assert(memcmp(out, addr, 6) == 0 && sc.total_hits == 1);
    /* TTL expiry (>120s) */
    assert(adaptx_shortcut_get(&sc, dst, 250, out) < 0);
    adaptx_shortcut_put(&sc, dst, addr, 22, 260);
    adaptx_shortcut_invalidate(&sc, dst);
    assert(adaptx_shortcut_get(&sc, dst, 265, out) < 0);
    printf("PASS Test 11: Direct Shortcut Cache (%zuB, 8 slots, TTL + invalidate OK)\n", sizeof(sc));
    return 0;
}
