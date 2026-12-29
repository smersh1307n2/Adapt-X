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

    /* 2. NEIGHBORS multi-entry decoding and endpoint propagation. */
    {
        adaptx_neighbor_t n_in[4], n_out[4];
        uint8_t n_addrs[4][ADAPTX_ADDR_SIZE], n_out_addrs[4][ADAPTX_ADDR_SIZE];
        uint8_t n_lens[4], n_out_lens[4], n_count = 0;
        uint8_t n_wire[ADAPTX_MAX_PACKET];
        memset(n_in, 0, sizeof(n_in));
        memset(n_addrs, 0, sizeof(n_addrs));
        for (uint8_t i = 0; i < 4; i++) {
            n_in[i].holo_id.hi = 0x1111000000000000ULL + i;
            n_in[i].holo_id.lo = 0x2222000000000000ULL + i;
            n_in[i].rtt_ema = (uint16_t)(100 + i * 17);
            n_in[i].last_seen = (uint16_t)(200 + i * 19);
            n_in[i].load = (uint8_t)(10 + i);
            n_in[i].curvature = (int8_t)(-3 + i);
            n_in[i].flags = (uint8_t)(0x20 + i);
            n_in[i].subnet_id = (uint8_t)(30 + i);
            n_in[i].node_id_lo = 0xABCDEF0000000000ULL + i;
            dump_addr(n_addrs[i], 10, 40, 50, (uint8_t)(1 + i), (uint16_t)(41000 + i));
            n_lens[i] = ADAPTX_ADDR_SIZE_V4;
        }
        n_lens[0] = 0; /* Entry zero is learned from the actual UDP source address. */
        int32_t legacy_len = adaptx_wire_write_neighbors(n_wire, sizeof(n_wire), 0x77, n_in, 4);
        assert(legacy_len > 0);
        int32_t legacy_read = adaptx_wire_read_neighbors(n_wire, (uint16_t)legacy_len,
                                                          n_out, 4, &n_count);
        assert(legacy_read == legacy_len && n_count == 4);
        for (uint8_t i = 0; i < 4; i++) {
            assert(ADAPTX_HOLO_EQ(n_out[i].holo_id, n_in[i].holo_id));
            assert(n_out[i].rtt_ema == n_in[i].rtt_ema);
            assert(n_out[i].last_seen == n_in[i].last_seen);
            assert(n_out[i].node_id_lo == n_in[i].node_id_lo);
        }

        int32_t addr_len = adaptx_wire_write_neighbors_addrs(n_wire, sizeof(n_wire), 0x77,
                                                              n_in, n_addrs, n_lens, 4);
        assert(addr_len > 0);
        n_count = 0;
        int32_t addr_read = adaptx_wire_read_neighbors_addrs(n_wire, (uint16_t)addr_len,
                                                              n_out, n_out_addrs, n_out_lens,
                                                              4, &n_count);
        assert(addr_read == addr_len && n_count == 4);
        for (uint8_t i = 0; i < 4; i++) {
            assert(ADAPTX_HOLO_EQ(n_out[i].holo_id, n_in[i].holo_id));
            assert(n_out_lens[i] == (i == 0 ? 0 : ADAPTX_ADDR_SIZE_V4));
            if (i > 0) assert(memcmp(n_out_addrs[i], n_addrs[i], ADAPTX_ADDR_SIZE_V4) == 0);
        }

        /* Exercise the real node receive path: referrals become sendable neighbors
         * and each newly learned endpoint gets an immediate PING. */
        adaptx_node_t* referral_rx = adaptx_create_parts(0x8899AABBCCDDEEFFULL, 0, ADAPTX_DEV_MCU_STD);
        uint8_t bootstrap_addr[6], learned_addr[ADAPTX_ADDR_SIZE];
        dump_addr(bootstrap_addr, 192, 0, 2, 99, 42000);
        adaptx_on_receive(referral_rx, n_wire, (uint16_t)addr_len, bootstrap_addr, 6, 5000);
        for (uint8_t i = 1; i < 4; i++) {
            int32_t learned_len = adaptx_node_get_nb_addr(referral_rx, n_in[i].holo_id,
                                                           learned_addr, sizeof(learned_addr));
            assert(learned_len == ADAPTX_ADDR_SIZE_V4);
            assert(memcmp(learned_addr, n_addrs[i], ADAPTX_ADDR_SIZE_V4) == 0);
        }
        uint8_t referral_pings[4] = {0};
        adaptx_outgoing_t referral_out;
        while (adaptx_poll_outgoing(referral_rx, &referral_out)) {
            if (referral_out.data_len == 0 || referral_out.data[0] != ADAPTX_MSG_PING) continue;
            for (uint8_t i = 1; i < 4; i++) {
                if (memcmp(referral_out.addr, n_addrs[i], ADAPTX_ADDR_SIZE_V4) == 0)
                    referral_pings[i]++;
            }
        }
        for (uint8_t i = 1; i < 4; i++) assert(referral_pings[i] == 1);
        /* Verify actual packet capacity for variable-length IPv4 and IPv6 endpoints. */
        {
            adaptx_neighbor_t cap_in[16], cap_out[16];
            uint8_t cap_addrs[16][ADAPTX_ADDR_SIZE], cap_out_addrs[16][ADAPTX_ADDR_SIZE];
            uint8_t cap_lens[16], cap_out_lens[16], cap_count = 0;
            memset(cap_in, 0, sizeof(cap_in));
            memset(cap_addrs, 0, sizeof(cap_addrs));
            for (uint8_t i = 0; i < 16; i++) {
                cap_in[i] = n_in[i % 4];
                cap_in[i].holo_id.lo += i + 1;
                cap_lens[i] = ADAPTX_ADDR_SIZE_V4;
                dump_addr(cap_addrs[i], 10, 41, 51, (uint8_t)(i + 1), (uint16_t)(42000 + i));
            }
            int32_t cap_len = adaptx_wire_write_neighbors_addrs(n_wire, ADAPTX_MAX_PACKET, 0x77,
                                                                 cap_in, cap_addrs, cap_lens, 16);
            assert(cap_len > 0);
            int32_t cap_read = adaptx_wire_read_neighbors_addrs(n_wire, (uint16_t)cap_len,
                                                                 cap_out, cap_out_addrs, cap_out_lens,
                                                                 16, &cap_count);
            uint8_t expected_v4 = (uint8_t)((ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 1) /
                                             (ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + ADAPTX_ADDR_SIZE_V4));
            assert(cap_read == cap_len && cap_count == expected_v4);
            assert(cap_len == ADAPTX_HEADER_SIZE + 1 +
                              expected_v4 * (ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + ADAPTX_ADDR_SIZE_V4));

#if ADAPTX_ENABLE_IPV6
            for (uint8_t i = 0; i < 16; i++) {
                cap_lens[i] = ADAPTX_ADDR_SIZE_V6;
                for (uint8_t j = 0; j < ADAPTX_ADDR_SIZE_V6; j++)
                    cap_addrs[i][j] = (uint8_t)(1 + i + j);
            }
            cap_len = adaptx_wire_write_neighbors_addrs(n_wire, ADAPTX_MAX_PACKET, 0x77,
                                                         cap_in, cap_addrs, cap_lens, 16);
            assert(cap_len > 0);
            cap_count = 0;
            cap_read = adaptx_wire_read_neighbors_addrs(n_wire, (uint16_t)cap_len,
                                                         cap_out, cap_out_addrs, cap_out_lens,
                                                         16, &cap_count);
            uint8_t expected_v6 = (uint8_t)((ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 1) /
                                             (ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + ADAPTX_ADDR_SIZE_V6));
            assert(cap_read == cap_len && cap_count == expected_v6);
            assert(cap_len == ADAPTX_HEADER_SIZE + 1 +
                              expected_v6 * (ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + ADAPTX_ADDR_SIZE_V6));
#endif
            uint16_t small_packet = ADAPTX_MAX_PACKET < 256 ? ADAPTX_MAX_PACKET : 256;
            for (uint8_t i = 0; i < 16; i++) cap_lens[i] = ADAPTX_ADDR_SIZE_V4;
            cap_len = adaptx_wire_write_neighbors_addrs(n_wire, small_packet, 0x77,
                                                         cap_in, cap_addrs, cap_lens, 16);
            assert(cap_len > 0);
            cap_count = 0;
            cap_read = adaptx_wire_read_neighbors_addrs(n_wire, (uint16_t)cap_len,
                                                         cap_out, cap_out_addrs, cap_out_lens,
                                                         16, &cap_count);
            uint8_t expected_small_v4 = (uint8_t)((small_packet - ADAPTX_HEADER_SIZE - 1) /
                                                   (ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + ADAPTX_ADDR_SIZE_V4));
            assert(cap_read == cap_len && cap_count == expected_small_v4);
#if ADAPTX_ENABLE_IPV6
            for (uint8_t i = 0; i < 16; i++) cap_lens[i] = ADAPTX_ADDR_SIZE_V6;
            cap_len = adaptx_wire_write_neighbors_addrs(n_wire, small_packet, 0x77,
                                                         cap_in, cap_addrs, cap_lens, 16);
            assert(cap_len > 0);
            cap_count = 0;
            cap_read = adaptx_wire_read_neighbors_addrs(n_wire, (uint16_t)cap_len,
                                                         cap_out, cap_out_addrs, cap_out_lens,
                                                         16, &cap_count);
            uint8_t expected_small_v6 = (uint8_t)((small_packet - ADAPTX_HEADER_SIZE - 1) /
                                                   (ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + ADAPTX_ADDR_SIZE_V6));
            assert(cap_read == cap_len && cap_count == expected_small_v6);
#endif
            printf("[PASS] 2b. NEIGHBORS capacity: MAX_PACKET=%u IPv4=%u IPv6=%u; 256B buffer IPv4=%u IPv6=%u\n",
                   ADAPTX_MAX_PACKET, expected_v4,
                   (uint8_t)((ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 1) /
                   (ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + ADAPTX_ADDR_SIZE_V6)),
                   expected_small_v4,
#if ADAPTX_ENABLE_IPV6
                   expected_small_v6
#else
                   0
#endif
            );
        }
        /* Exercise bootstrap response construction: only address-bearing
         * referrals are advertised, the joiner is excluded, and the self entry
         * remains first with its endpoint learned from the UDP source. */
        {
            adaptx_neighbor_table_t bootstrap_table;
            adaptx_nb_init(&bootstrap_table, 0);
            adaptx_holo_t my_holo = { .lo = 0xA100000000000001ULL, .hi = 0xA200000000000001ULL };
            adaptx_id_t my_node = { .lo = 0xB100000000000001ULL, .hi = 0xB200000000000001ULL };
            adaptx_holo_t peer_holos[4];
            uint8_t peer_addrs[ADAPTX_MAX_NEIGHBORS][ADAPTX_ADDR_SIZE];
            uint8_t peer_lens[ADAPTX_MAX_NEIGHBORS];
            memset(peer_addrs, 0, sizeof(peer_addrs));
            memset(peer_lens, 0, sizeof(peer_lens));
            for (uint8_t i = 0; i < 4; i++) {
                peer_holos[i].lo = 0xC100000000000010ULL + i;
                peer_holos[i].hi = 0xC200000000000010ULL + i;
                assert(adaptx_nb_add(&bootstrap_table, peer_holos[i], 0xD000 + i,
                                     100, 0, 0, 0, 0) >= 0);
                if (i < 3) {
                    dump_addr(peer_addrs[i], 10, 42, 52, (uint8_t)(i + 1), (uint16_t)(43000 + i));
                    peer_lens[i] = ADAPTX_ADDR_SIZE_V4;
                }
            }
            adaptx_id_t join_node = { .lo = 0xE100000000000001ULL, .hi = 0xE200000000000001ULL };
            adaptx_holo_t join_holo = { .lo = 0xF100000000000001ULL, .hi = 0xF200000000000001ULL };
            uint8_t join_buf[64], join_from[6], bootstrap_rsp[ADAPTX_MAX_PACKET];
            uint16_t bootstrap_rsp_len = 0;
            dump_addr(join_from, 192, 0, 2, 77, 44000);
            int32_t join_len = adaptx_wire_write_join(join_buf, sizeof(join_buf), 0x99,
                                                       join_node, join_holo, ADAPTX_DEV_MCU_STD);
            assert(join_len > 0);
            int32_t bootstrap_rc = adaptx_bootstrap_handle_join(
                &bootstrap_table, my_holo, my_node, ADAPTX_DEV_MCU_STD,
                join_buf, (uint16_t)join_len, join_from, ADAPTX_ADDR_SIZE_V4,
                (const uint8_t (*)[ADAPTX_ADDR_SIZE])peer_addrs, peer_lens,
                bootstrap_rsp, sizeof(bootstrap_rsp), &bootstrap_rsp_len);
            assert(bootstrap_rc == 0 && bootstrap_rsp_len > 0);
            assert(bootstrap_table.count == 5);

            adaptx_neighbor_t rsp_entries[ADAPTX_MAX_NEIGHBORS + 1];
            uint8_t rsp_addrs[ADAPTX_MAX_NEIGHBORS + 1][ADAPTX_ADDR_SIZE];
            uint8_t rsp_lens[ADAPTX_MAX_NEIGHBORS + 1], rsp_count = 0;
            int32_t rsp_read = adaptx_wire_read_neighbors_addrs(
                bootstrap_rsp, bootstrap_rsp_len, rsp_entries, rsp_addrs, rsp_lens,
                ADAPTX_MAX_NEIGHBORS + 1, &rsp_count);
            assert(rsp_read == bootstrap_rsp_len && rsp_count == 4);
            assert(ADAPTX_HOLO_EQ(rsp_entries[0].holo_id, my_holo));
            assert(rsp_lens[0] == 0);
            for (uint8_t i = 1; i < 4; i++) {
                assert(ADAPTX_HOLO_EQ(rsp_entries[i].holo_id, peer_holos[i - 1]));
                assert(rsp_lens[i] == ADAPTX_ADDR_SIZE_V4);
                assert(memcmp(rsp_addrs[i], peer_addrs[i - 1], ADAPTX_ADDR_SIZE_V4) == 0);
            }
        }
        printf("[PASS] 2c. Bootstrap JOIN response: self + 3 routable peers; address-less peer omitted\n");
        printf("[PASS] 2. NEIGHBORS multi-entry decode, endpoints, and immediate PING (3 referrals)\n");
        passed++;
    }

    /* 3. Verify FIND_NODE_RSP with real IPv4:port endpoints (no poisoning!) */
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
    printf("[PASS] 3. FIND_NODE_RSP_ADDRS roundtrip: %d/12 peers with real IPv4:port in %d bytes (MAX_PACKET=%d)\n",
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
    printf("[PASS] 4. Kademlia XOR-sorted neighbor selection (closest[0]=%d matches exact target)\n", closest[0]);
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
    printf("[PASS] 5. CLZ distance-bucket eviction anchored to self_holo (evicted slot %d)\n", worst);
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
    printf("[PASS] 6. PUNCH_INTRODUCE (59B) & PUNCH_TRIGGER (43B) wire roundtrip verified\n");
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
    printf("[PASS] 7. NVS Fast Rejoin blob (%dB) -> reboot -> emitted %d immediate PING\n", blen, got_ping);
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
    printf("[PASS] 8. FIND_NODE_RSP ingestion keeps real peer IP:port (zero poisoning)\n");
    passed++;

    printf("\nALL %d/8 v9 CORE VERIFICATION TESTS PASSED!\n", passed);
    return 0;
}
