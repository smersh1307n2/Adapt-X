#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "adapt_x.h"

int main(void) {
    int pass = 0, fail = 0;

    /* Test A: Fallback eviction in adaptx_nb_find_worst protects closest ADAPTX_CLOSE_SLOTS even when all buckets unique */
    adaptx_neighbor_table_t tbl;
    adaptx_nb_init(&tbl, 0);
    tbl.self_holo = (adaptx_holo_t){ 0, 0 };
    tbl.ring_successor_idx = 0;
    for (int b = 0; b < 20; b++) {
        adaptx_holo_t h = { 0, 0 };
        if (b < 64) h.hi = 1ULL << (63 - b);
        else h.lo = 1ULL << (127 - b);
        uint16_t rtt = (b == 19) ? 900 : (uint16_t)(100 + b * 2);
        adaptx_nb_add(&tbl, h, rtt, 0, 0, 0, 0, (uint64_t)(b + 10));
        tbl.entries[tbl.count - 1].last_seen = 10; /* live */
    }
    int32_t worst = adaptx_nb_find_worst(&tbl);
    if (worst >= 1 && worst <= 3) {
        printf("PASS [A] fallback eviction protected CLOSE=%d (evicted idx=%d, kept CLZ19 RTT=900)\n",
               ADAPTX_CLOSE_SLOTS, worst);
        pass++;
    } else {
        printf("FAIL [A] evicted idx=%d (expected 1..3)\n", worst);
        fail++;
    }

    /* Test B: active_lookup_tick() times out stalled INFLIGHT queries after 1500ms and sends wave 2! */
    adaptx_id_t my_id = { 0x0000000000000001ULL, 0x1111111111111111ULL };
    adaptx_node_t* node = adaptx_create(my_id, 1 /* ESP32 */);
    for (int i = 0; i < 6; i++) {
        uint8_t ip[6] = { 10, 0, 0, (uint8_t)(10 + i), 0x1F, 0x90 };
        adaptx_holo_t h = { 0, (uint64_t)(0x100 + i) };
        uint8_t pong[64];
        int32_t pl = adaptx_wire_write_pong(pong, sizeof(pong), (uint32_t)(0x2000 + i), 900, (uint64_t)(0x100 + i), h, 0);
        if (pl > 0) adaptx_on_receive(node, pong, (uint16_t)pl, ip, 6, 1000);
    }
    adaptx_outgoing_t out;
    while (adaptx_poll_outgoing(node, &out)) {} /* clear boot msgs */

    adaptx_holo_t target = { 0, 0x100 };
    int32_t w1 = adaptx_node_start_lookup(node, target, 4, 1000);
    uint8_t d1 = 0;
    while (adaptx_poll_outgoing(node, &out)) { if (out.data_len >= 20 && out.data[0] == ADAPTX_MSG_FIND_NODE_REQ) d1++; }

    adaptx_tick(node, 2000); /* 1000ms < 1500ms -> no timeout wave */
    uint8_t d_before = 0;
    while (adaptx_poll_outgoing(node, &out)) { if (out.data_len >= 20 && out.data[0] == ADAPTX_MSG_FIND_NODE_REQ) d_before++; }

    adaptx_tick(node, 2600); /* 1600ms >= 1500ms -> timeout wave 2! */
    uint8_t d_after = 0;
    while (adaptx_poll_outgoing(node, &out)) { if (out.data_len >= 20 && out.data[0] == ADAPTX_MSG_FIND_NODE_REQ) d_after++; }

    adaptx_holo_t best = {0, 0}; uint8_t done = 0;
    uint8_t cnt = adaptx_node_lookup_status(node, &best, &done);
    if (w1 == 3 && d1 == 3 && d_before == 0 && d_after == 3 && cnt == 6 && !done) {
        printf("PASS [B] active_lookup_tick timeout failover (w1=%u, before=%u, wave2=%u, cnt=%u, K=%d)\n",
               d1, d_before, d_after, cnt, ADAPTX_LOOKUP_K);
        pass++;
    } else {
        printf("FAIL [B] w1=%d d1=%u before=%u after=%u cnt=%u done=%u\n",
               w1, d1, d_before, d_after, cnt, done);
        fail++;
    }
    adaptx_destroy(node);
    printf("v13 tests: %d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}
