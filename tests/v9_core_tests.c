#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "adapt_x.h"

static void dump_addr(uint8_t out[6], uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) {
    out[0] = a; out[1] = b; out[2] = c; out[3] = d;
    out[4] = (uint8_t)(port >> 8);
    out[5] = (uint8_t)(port & 0xFF);
}

int main(void) {
    int passed = 0;

    printf("=== Adapt-X v9 Core Verification (profile MAX_PACKET=%d, MAX_NEIGHBORS=%d) ===\n",
           ADAPTX_MAX_PACKET, ADAPTX_MAX_NEIGHBORS);
    printf("sizeof(adaptx_node_t) = %d bytes\n", adaptx_get_node_sizeof());

    /* 1. Verify ESP32 is EDGE_ROUTER and NOT transit relay */
    uint8_t mcu_flags = adaptx_dc_cap_flags(ADAPTX_DEV_MCU_STD);
    assert(!(mcu_flags & ADAPTX_FLAG_CAN_RELAY));
    assert(mcu_flags & ADAPTX_FLAG_EDGE_ROUTER);
    assert(mcu_flags & ADAPTX_FLAG_NO_TRANSIT_RELAY);
    uint8_t srv_flags = adaptx_dc_cap_flags(ADAPTX_DEV_SERVER);
    assert(srv_flags & ADAPTX_FLAG_CAN_RELAY);
    assert(srv_flags & ADAPTX_FLAG_IS_GATEWAY);
    assert(!(srv_flags & ADAPTX_FLAG_NO_TRANSIT_RELAY));
    printf("[PASS] 1. Device class capability flags (ESP32=EDGE_ROUTER, Server=CAN_RELAY|GATEWAY)\n");
    passed++;

    /* 2. Verify FIND_NODE_RSP with real IPv4:port endpoints (no poisoning!) */
    adaptx_neighbor_t entries[12];
    uint8_t addrs[12][ADAPTX_ADDR_SIZE];
    uint8_t alens[12];
    memset(entries, 0, sizeof(entries));
    for (int i = 0; i < 12; i++) {
        entries[i].holo_id.hi = 0x1000000000000000ULL * (uint64_t)(i + 1);
        entries[i].holo_id.lo = (uint64_t)(0xABCD00 + i);
        entries[i].node_id_lo = (uint64_t)(0x99000 + i);
        entries[i].rtt_ema = (uint16_t)(100 + i * 25);
        entries[i].flags = adaptx_dc_cap_flags((uint8_t)(i % 5));
        dump_addr(addrs[i], 10, 20, 30, (uint8_t)(1 + i), (uint16_t)(40000 + i));
        alens[i] = 6;
    }
    uint8_t wire[ADAPTX_MAX_PACKET];
    adaptx_holo_t target = { 0x0000000000000000ULL, 0x3000000000000000ULL };
    int32_t wlen = adaptx_wire_write_find_node_rsp_addrs(
        wire, sizeof(wire), 0x1234, target, entries, addrs, alens, 12);
    assert(wlen > 0 && wlen <= ADAPTX_MAX_PACKET);

    adaptx_holo_t rtarget = {0, 0};
    adaptx_neighbor_t rentries[16];
    uint8_t raddrs[16][ADAPTX_ADDR_SIZE];
    uint8_t ralens[16];
    uint8_t rcount = 0;
    int32_t rlen = adaptx_wire_read_find_node_rsp_addrs(
        wire, (uint16_t)wlen, &rtarget, rentries, raddrs, ralens, 16, &rcount);
    assert(rlen == wlen);
    assert(rcount == 12); /* (512 - 37) / 38 = 12 full records with real IP:port! */
    for (int i = 0; i < rcount; i++) {
        assert(ADAPTX_HOLO_EQ(rentries[i].holo_id, entries[i].holo_id));
        assert(ralens[i] == 6);
        assert(memcmp(raddrs[i], addrs[i], 6) == 0);
    }
    printf("[PASS] 2. FIND_NODE_RSP_ADDRS roundtrip: %d/12 peers with real IPv4:port in %d bytes (MAX_PACKET=%d)\n",
           rcount, wlen, ADAPTX_MAX_PACKET);
    passed++;

    /* 3. Verify adaptx_nb_select_closest sorts by 128-bit XOR proximity */
    adaptx_neighbor_table_t tbl;
    adaptx_nb_init(&tbl, 0);
    adaptx_holo_t self_h = { 0x1111111111111111ULL, 0x0000000000000000ULL };
    adaptx_nb_set_self_holo(&tbl, self_h);
    for (int i = 0; i < 12; i++) {
        adaptx_nb_add(&tbl, entries[i].holo_id, entries[i].node_id_lo,
                      entries[i].rtt_ema, 10, 0, entries[i].flags, 0);
        adaptx_nb_touch(&tbl, (uint8_t)i, 10);
    }
    uint8_t closest[4];
    uint8_t cn = adaptx_nb_select_closest(&tbl, entries[2].holo_id, closest, 4);
    assert(cn == 4 && closest[0] == 2); /* exact match must come first! */
    printf("[PASS] 3. Kademlia XOR-sorted neighbor selection (closest[0]=%d matches exact target)\n", closest[0]);
    passed++;

    /* 4. Verify CLZ bucket eviction uses self_holo (not entries[0]) */
    adaptx_neighbor_table_t evtbl;
    adaptx_nb_init(&evtbl, 0);
    adaptx_holo_t owner = { 0x1ULL, 0x0ULL };
    adaptx_nb_set_self_holo(&evtbl, owner);
    for (int i = 0; i < ADAPTX_MAX_NEIGHBORS; i++) {
        adaptx_holo_t h;
        /* First 2 slots share high bit 0x8000... (crowded CLZ=0 bucket relative to owner),
         * remaining slots get distinct CLZ buckets so 0/1 are guaranteed duplicates */
        if (i < 2) {
            h.hi = 0x8000000000000000ULL | (uint64_t)(i + 1);
            h.lo = 0;
        } else if (i < 60) {
            h.hi = (1ULL << (63 - (i - 1)));
            h.lo = 0;
        } else {
            h.hi = 0;
            h.lo = (1ULL << (i - 55));
        }
        int32_t idx = adaptx_nb_add(&evtbl, h, (uint64_t)(i + 1), (uint16_t)(i == 0 ? 900 : 100), 10, 0, 0, 0);
        assert(idx >= 0);
        adaptx_nb_touch(&evtbl, (uint8_t)idx, 10);
    }
    int32_t worst = adaptx_nb_find_worst(&evtbl);
    assert(worst == 0); /* highest RTT in crowded CLZ=0 bucket relative to self_holo */
    printf("[PASS] 4. CLZ distance-bucket eviction anchored to self_holo (evicted slot %d)\n", worst);
    passed++;

    /* 5. Verify PUNCH_INTRODUCE & PUNCH_TRIGGER wire codec + node handling */
    uint8_t pbuf[64], req_ep[6], out_ep[6], out_alen = 0;
    dump_addr(req_ep, 203, 0, 113, 7, 51234);
    adaptx_holo_t ha = { 0x1111, 0xAAAA }, hb = { 0x2222, 0xBBBB };
    int32_t pilen = adaptx_wire_write_punch_introduce(pbuf, sizeof(pbuf), 0x42, hb, ha, req_ep, 6);
    assert(pilen == 59);
    adaptx_holo_t rt, rr;
    assert(adaptx_wire_read_punch_introduce(pbuf, (uint16_t)pilen, &rt, &rr, out_ep, &out_alen) == pilen);
    assert(ADAPTX_HOLO_EQ(rt, hb) && ADAPTX_HOLO_EQ(rr, ha) && out_alen == 6 && memcmp(out_ep, req_ep, 6) == 0);

    int32_t ptlen = adaptx_wire_write_punch_trigger(pbuf, sizeof(pbuf), 0x42, ha, req_ep, 6);
    assert(ptlen == 43);
    assert(adaptx_wire_read_punch_trigger(pbuf, (uint16_t)ptlen, &rr, out_ep, &out_alen) == ptlen);
    assert(ADAPTX_HOLO_EQ(rr, ha) && out_alen == 6 && memcmp(out_ep, req_ep, 6) == 0);
    printf("[PASS] 5. PUNCH_INTRODUCE (59B) & PUNCH_TRIGGER (43B) wire roundtrip verified\n");
    passed++;

    /* 6. Verify NVS Fast Rejoin snapshot -> restore -> PING burst */
    adaptx_node_t* node = adaptx_create_parts(0xAABBCCDD11223344ULL, 0, ADAPTX_DEV_MCU_STD);
    uint8_t srv_addr[6];
    dump_addr(srv_addr, 198, 51, 100, 10, 9000);
    uint8_t join_pkt[64];
    int32_t jlen = adaptx_wire_write_join(join_pkt, sizeof(join_pkt), 0x101,
                                          (adaptx_id_t){ 0x101, 0 }, hb, ADAPTX_DEV_SERVER);
    adaptx_on_receive(node, join_pkt, (uint16_t)jlen, srv_addr, 6, 1000);

    uint8_t nvs_blob[256];
    int32_t blen = adaptx_node_snapshot_rejoin(node, nvs_blob, sizeof(nvs_blob));
    assert(blen > 6 && blen <= 206);

    adaptx_node_t* rebooted = adaptx_create_parts(0xAABBCCDD11223344ULL, 0, ADAPTX_DEV_MCU_STD);
    int32_t restored = adaptx_node_restore_rejoin(rebooted, nvs_blob, (uint16_t)blen, 2000);
    assert(restored == 1);
    adaptx_outgoing_t outp;
    int got_ping = 0;
    while (adaptx_poll_outgoing(rebooted, &outp)) {
        if (outp.data_len > 0 && outp.data[0] == ADAPTX_MSG_PING) got_ping++;
    }
    assert(got_ping == 1);
    printf("[PASS] 6. NVS Fast Rejoin blob (%dB) -> reboot -> emitted %d immediate PING\n", blen, got_ping);
    passed++;

    /* 7. End-to-end 512B MTU & non-poisoning FIND_NODE_RSP inside node */
    adaptx_node_t* rx = adaptx_create_parts(0x5566778899AABBCCULL, 0, ADAPTX_DEV_MCU_STD);
    uint8_t sender_addr[6];
    dump_addr(sender_addr, 192, 0, 2, 1, 9000);
    adaptx_on_receive(rx, wire, (uint16_t)wlen, sender_addr, 6, 5000);
    uint8_t check_addr[6];
    int32_t al = adaptx_node_get_nb_addr(rx, entries[5].holo_id, check_addr, 6);
    assert(al == 6 && memcmp(check_addr, addrs[5], 6) == 0);
    assert(memcmp(check_addr, sender_addr, 6) != 0);
    printf("[PASS] 7. FIND_NODE_RSP ingestion keeps real peer IP:port (zero poisoning)\n");
    passed++;

    printf("\nALL %d/7 v9 CORE VERIFICATION TESTS PASSED!\n", passed);
    return 0;
}
