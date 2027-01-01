#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "adapt_x.h"

extern bool adaptx_has_pending(const adaptx_node_t* node, adaptx_holo_t dst_holo);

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

static uint32_t drain_delivered(adaptx_node_t* node) {
    adaptx_delivered_t msg;
    uint32_t n = 0;
    while (adaptx_poll_delivered(node, &msg)) n++;
    return n;
}

static uint32_t trunc_id_lo(uint64_t id_lo) {
    return (uint32_t)(id_lo & 0xFFFFFFFFu) ^ (uint32_t)(id_lo >> 32);
}

static adaptx_node_t* clone_node(uint64_t id_lo, uint8_t dc) {
    adaptx_node_t* g = adaptx_create_parts(id_lo, 0, dc);
    size_t sz = (size_t)adaptx_get_node_sizeof();
    adaptx_node_t* copy = (adaptx_node_t*)malloc(sz);
    assert(copy != NULL);
    memcpy(copy, g, sz);
    return copy;
}

static uint32_t read_u32_le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void add_peer_via_pong(adaptx_node_t* node, uint64_t nid_lo, adaptx_holo_t holo,
                              const uint8_t addr[6], uint32_t now_ms) {
    uint8_t pong[64];
    int32_t plen = adaptx_wire_write_pong(pong, sizeof(pong), trunc_id_lo(nid_lo), now_ms, nid_lo, holo, 10);
    assert(plen > 0);
    adaptx_on_receive(node, pong, (uint16_t)plen, addr, 6, now_ms);
}

int main(void) {
    assert(ADAPTX_RETX_MAX == 1);
    assert(ADAPTX_RETX_MAX_RETRIES == 1);

    /* ── Test 16: Bounded 1-retry on timeout + cancel on ROUTE_ACK ── */
    {
        adaptx_node_t* a = adaptx_create_parts(0x1111222233334444ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(a, NULL);

        uint8_t b_addr[6];
        make_ep(b_addr, 198, 51, 100, 20, 9000);
        adaptx_holo_t b_holo = { 0xABCD000011112222ULL, 0x9999888877776666ULL };
        add_peer_via_pong(a, 0x5555666677778888ULL, b_holo, b_addr, 1000);
        drain_outbox(a, NULL);

        const uint8_t msg[] = "hello-retx";
        assert(adaptx_send(a, b_holo, msg, (uint16_t)sizeof(msg), 1000));
        assert(adaptx_has_pending(a, b_holo));
        assert(drain_outbox(a, NULL) == 1);

        /* Before timeout: no retry */
        adaptx_tick(a, 1500);
        adaptx_stats_t st;
        adaptx_get_stats(a, &st);
        assert(st.retransmit_sent == 0);

        /* Past 1000ms timeout: exactly 1 retry emitted */
        adaptx_tick(a, 2200);
        adaptx_get_stats(a, &st);
        assert(st.retransmit_sent == 1);
        assert(st.retransmit_failed == 0);
        assert(drain_outbox(a, NULL) == 1);

        /* ROUTE_ACK arrives -> clears pending slot, no further retries */
        uint8_t ack[64];
        int32_t alen = adaptx_wire_write_route_ack(ack, sizeof(ack),
                                                   trunc_id_lo(0x5555666677778888ULL),
                                                   trunc_id_lo(0x1111222233334444ULL),
                                                   b_holo);
        assert(alen > 0);
        adaptx_on_receive(a, ack, (uint16_t)alen, b_addr, 6, 2400);
        assert(!adaptx_has_pending(a, b_holo));

        adaptx_tick(a, 6000);
        adaptx_get_stats(a, &st);
        assert(st.retransmit_sent == 1 && st.retransmit_failed == 0);
        printf("PASS Test 16: ADAPTX_RETX_MAX=1 retry after 1000ms + cancel on ROUTE_ACK\n");
    }

    /* ── Test 17: Bounded give-up after exactly 1 retry (no storm) ── */
    {
        adaptx_node_t* a = adaptx_create_parts(0x2222333344445555ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(a, NULL);

        uint8_t b_addr[6];
        make_ep(b_addr, 198, 51, 100, 30, 9000);
        adaptx_holo_t b_holo = { 0xBEEF000011112222ULL, 0x3333444455556666ULL };
        add_peer_via_pong(a, 0x777788889999AAAAULL, b_holo, b_addr, 1000);
        drain_outbox(a, NULL);

        const uint8_t msg[] = "lost-forever";
        assert(adaptx_send(a, b_holo, msg, (uint16_t)sizeof(msg), 1000));
        drain_outbox(a, NULL);

        adaptx_tick(a, 2100); /* retry #1 */
        adaptx_stats_t st;
        adaptx_get_stats(a, &st);
        assert(st.retransmit_sent == 1 && st.retransmit_failed == 0);

        adaptx_tick(a, 4000); /* elapsed 1900ms >= 1500ms -> give up */
        adaptx_get_stats(a, &st);
        assert(st.retransmit_sent == 1 && st.retransmit_failed == 1);
        assert(!adaptx_has_pending(a, b_holo));
        printf("PASS Test 17: Bounded give-up after 1 retry (retransmit_sent=1, failed=1, no storm)\n");
    }

    /* ── Test 18: 64B FNV-1a dedup ring + multi-hop ROUTE_ACK forwarding ── */
    {
        /* Receiver B gets identical ROUTE twice -> 2 ACKs sent, 1 app delivery, dedup_drops=1 */
        adaptx_node_t* b = adaptx_create_parts(0x3333444455556666ULL, 0, ADAPTX_DEV_MCU_STD);
        drain_outbox(b, NULL);
        drain_delivered(b);
        adaptx_holo_t b_holo = adaptx_get_holo_id(b);
        uint8_t prev_hop[6];
        make_ep(prev_hop, 198, 51, 100, 40, 9000);

        uint8_t app_buf[64], route_pkt[128];
        const uint8_t raw_msg[] = "dedup-check-payload";
        int32_t app_len = adaptx_wire_write_app(app_buf, sizeof(app_buf), 0xABCDEF01u, raw_msg, (uint16_t)sizeof(raw_msg));
        assert(app_len > 0);
        int32_t rlen = adaptx_wire_write_route(route_pkt, sizeof(route_pkt),
                                               0xABCDEF01u, trunc_id_lo(0x3333444455556666ULL),
                                               16, 2, b_holo, app_buf, (uint16_t)app_len);
        assert(rlen > 0);
        adaptx_on_receive(b, route_pkt, (uint16_t)rlen, prev_hop, 6, 1000);
        uint32_t acks1 = drain_outbox(b, NULL);
        uint32_t deliv1 = drain_delivered(b);

        adaptx_on_receive(b, route_pkt, (uint16_t)rlen, prev_hop, 6, 2100);
        uint32_t acks2 = drain_outbox(b, NULL);
        uint32_t deliv2 = drain_delivered(b);

        assert(acks1 == 1 && acks2 == 1);
        assert(deliv1 == 1 && deliv2 == 0);
        assert(adaptx_node_get_dedup_drops(b) == 1);

        /* Relay R forwards ROUTE_ACK addressed to A with ttl-1, hop_count+1 */
        adaptx_node_t* r = adaptx_create_parts(0x4444555566667777ULL, 0, ADAPTX_DEV_DESKTOP);
        drain_outbox(r, NULL);
        uint64_t a_id_lo = 0x9988776655443322ULL;
        uint8_t a_addr[6];
        make_ep(a_addr, 198, 51, 100, 99, 9099);
        adaptx_holo_t a_holo = { 0x1010202030304040ULL, 0x5050606070708080ULL };
        add_peer_via_pong(r, a_id_lo, a_holo, a_addr, 1000);
        drain_outbox(r, NULL);

        uint8_t ack_fwd[64];
        int32_t alen = adaptx_wire_write_route_ack(ack_fwd, sizeof(ack_fwd),
                                                   trunc_id_lo(0x3333444455556666ULL),
                                                   trunc_id_lo(a_id_lo), b_holo);
        assert(alen > 0);
        ack_fwd[2] = 10; /* ttl */
        ack_fwd[3] = 0;  /* hop_count */
        adaptx_on_receive(r, ack_fwd, (uint16_t)alen, prev_hop, 6, 1500);

        adaptx_outgoing_t fwd_out;
        uint32_t fwd_n = drain_outbox(r, &fwd_out);
        assert(fwd_n == 1);
        assert(memcmp(fwd_out.addr, a_addr, 6) == 0);
        assert(fwd_out.data[0] == ADAPTX_MSG_ROUTE_ACK);
        assert(fwd_out.data[2] == 9); /* ttl decremented */
        assert(fwd_out.data[3] == 1); /* hop_count incremented */

        printf("PASS Test 18: 64B dedup ring (2 ACKs, 1 delivery, drops=1) + multi-hop ROUTE_ACK fwd (ttl 10->9)\n");
    }

    /* ── Test 19: Consecutive identical APP msgs delivered via msg_id + stale ACK ignored ── */
    {
        const uint64_t a_id = 0x1111111100000001ULL;
        const uint64_t b_id = 0x2222222200000002ULL;
        adaptx_node_t* a = clone_node(a_id, ADAPTX_DEV_MCU_STD);
        adaptx_node_t* b = clone_node(b_id, ADAPTX_DEV_MCU_STD);
        uint8_t a_addr[6], b_addr[6];
        make_ep(a_addr, 198, 51, 100, 10, 9001);
        make_ep(b_addr, 198, 51, 100, 20, 9002);
        add_peer_via_pong(a, b_id, adaptx_get_holo_id(b), b_addr, 1000);
        add_peer_via_pong(b, a_id, adaptx_get_holo_id(a), a_addr, 1000);
        drain_outbox(a, NULL);
        drain_outbox(b, NULL);

        const uint8_t ok[] = "OK";
        uint8_t app[64];
        int32_t app_len = adaptx_wire_write_app(app, sizeof(app), trunc_id_lo(a_id), ok, 2);
        assert(app_len > 0);

        assert(adaptx_send_by_node_id(a, b_id, 0, app, (uint16_t)app_len, 1000) == 1);
        adaptx_outgoing_t pkt1;
        assert(drain_outbox(a, &pkt1) == 1);
        assert((pkt1.data[1] & (ADAPTX_PKT_FLAG_NODE_ID | ADAPTX_PKT_FLAG_MSG_ID)) ==
               (ADAPTX_PKT_FLAG_NODE_ID | ADAPTX_PKT_FLAG_MSG_ID));
        uint32_t id1 = read_u32_le(pkt1.data + ADAPTX_HEADER_SIZE + 16 + 8);
        assert(id1 != 0);

        adaptx_on_receive(b, pkt1.data, pkt1.data_len, a_addr, 6, 1010);
        assert(drain_delivered(b) == 1);
        adaptx_outgoing_t ack1;
        assert(drain_outbox(b, &ack1) == 1);
        uint32_t ack_id1 = 0;
        assert(adaptx_wire_read_route_ack_msg_id(ack1.data, ack1.data_len, &ack_id1) == 4);
        assert(ack_id1 == id1);

        assert(adaptx_has_pending(a, adaptx_get_holo_id(b)));
        adaptx_on_receive(a, ack1.data, ack1.data_len, b_addr, 6, 1020);
        assert(!adaptx_has_pending(a, adaptx_get_holo_id(b)));

        /* Retransmit of pkt1 -> ACK echoed, duplicate dropped */
        adaptx_on_receive(b, pkt1.data, pkt1.data_len, a_addr, 6, 1030);
        assert(drain_delivered(b) == 0);
        assert(adaptx_node_get_dedup_drops(b) == 1);
        adaptx_outgoing_t ack1_dup;
        assert(drain_outbox(b, &ack1_dup) == 1);

        /* Second identical "OK" gets a new msg_id -> delivered, stale ACK ignored */
        assert(adaptx_send_by_node_id(a, b_id, 0, app, (uint16_t)app_len, 1100) == 1);
        adaptx_outgoing_t pkt2;
        assert(drain_outbox(a, &pkt2) == 1);
        uint32_t id2 = read_u32_le(pkt2.data + ADAPTX_HEADER_SIZE + 16 + 8);
        assert(id2 != 0 && id2 != id1);

        adaptx_on_receive(a, ack1_dup.data, ack1_dup.data_len, b_addr, 6, 1110);
        assert(adaptx_has_pending(a, adaptx_get_holo_id(b)));

        adaptx_on_receive(b, pkt2.data, pkt2.data_len, a_addr, 6, 1120);
        assert(drain_delivered(b) == 1);
        assert(adaptx_node_get_dedup_drops(b) == 1);
        adaptx_outgoing_t ack2;
        assert(drain_outbox(b, &ack2) == 1);
        adaptx_on_receive(a, ack2.data, ack2.data_len, b_addr, 6, 1130);
        assert(!adaptx_has_pending(a, adaptx_get_holo_id(b)));
        free(a);
        free(b);
        printf("PASS Test 19: Identical APP msgs delivered via msg_id, retry deduped, stale ACK ignored\n");
    }

    /* ── Test 20: adaptx_send_by_node_id retry + drifted-HoloID ACK match + max 392B APP ── */
    {
        const uint64_t a_id = 0x3333333300000003ULL;
        const uint64_t b_id = 0x4444444400000004ULL;
        adaptx_node_t* a = clone_node(a_id, ADAPTX_DEV_MCU_STD);
        uint8_t b_addr[6];
        make_ep(b_addr, 198, 51, 100, 30, 9003);
        adaptx_holo_t b_old_holo = { 0x1111222233334444ULL, 0x5555666677778888ULL };
        adaptx_holo_t b_new_holo = { 0xAAAABBBBCCCCDDDDULL, 0xEEEEFFFF00001111ULL };
        add_peer_via_pong(a, b_id, b_old_holo, b_addr, 1000);
        drain_outbox(a, NULL);

        uint8_t big[ADAPTX_MAX_PACKET - 120];
        memset(big, 0x5A, sizeof(big));
        uint8_t app[ADAPTX_MAX_PACKET];
        int32_t app_len = adaptx_wire_write_app(app, sizeof(app), trunc_id_lo(a_id), big, (uint16_t)sizeof(big));
        assert(adaptx_send_by_node_id(a, b_id, 0, app, (uint16_t)app_len, 1000) == 1);
        adaptx_outgoing_t out1;
        assert(drain_outbox(a, &out1) == 1);
        assert(out1.data_len <= ADAPTX_MAX_PACKET);
        uint32_t msg_id = read_u32_le(out1.data + ADAPTX_HEADER_SIZE + 16 + 8);

        adaptx_tick(a, 2100);
        adaptx_stats_t st;
        adaptx_get_stats(a, &st);
        assert(st.retransmit_sent == 1);
        adaptx_outgoing_t retry_out;
        assert(drain_outbox(a, &retry_out) == 1);
        assert(memcmp(retry_out.addr, b_addr, 6) == 0);

        uint8_t ack[64];
        int32_t alen = adaptx_wire_write_route_ack_ex(ack, sizeof(ack),
                                                      trunc_id_lo(b_id), trunc_id_lo(a_id),
                                                      b_new_holo, msg_id);
        assert(alen == ADAPTX_HEADER_SIZE + 20);
        adaptx_on_receive(a, ack, (uint16_t)alen, b_addr, 6, 2200);
        assert(!adaptx_has_pending(a, b_old_holo));
        free(a);
        printf("PASS Test 20: send_by_node_id retry, drifted-HoloID ACK, max 392B APP payload\n");
    }

    /* ── Test 21: Truncated MSG_ID ROUTE/ROUTE_ACK rejected + fwd preserves msg_id ── */
    {
        adaptx_node_t* r = clone_node(0x5555000000000005ULL, ADAPTX_DEV_DESKTOP);
        drain_outbox(r, NULL);
        uint64_t a_id = 0x6666000000000006ULL;
        uint8_t a_addr[6], b_addr[6];
        make_ep(a_addr, 198, 51, 100, 41, 9041);
        make_ep(b_addr, 198, 51, 100, 42, 9042);
        adaptx_holo_t a_holo = { 0x1010ULL, 0x2020ULL };
        adaptx_holo_t b_holo = { 0x3030ULL, 0x4040ULL };
        add_peer_via_pong(r, a_id, a_holo, a_addr, 1000);
        drain_outbox(r, NULL);

        uint8_t ack[64];
        int32_t alen = adaptx_wire_write_route_ack_ex(ack, sizeof(ack), 0x9999u, trunc_id_lo(a_id),
                                                      b_holo, 0xCAFEBABEu);
        ack[2] = 8; ack[3] = 1;
        adaptx_on_receive(r, ack, (uint16_t)alen, b_addr, 6, 1200);
        adaptx_outgoing_t fwd;
        assert(drain_outbox(r, &fwd) == 1);
        uint32_t fwd_msg_id = 0;
        assert(adaptx_wire_read_route_ack_msg_id(fwd.data, fwd.data_len, &fwd_msg_id) == 4);
        assert(fwd_msg_id == 0xCAFEBABEu);

        uint8_t bad_route[ADAPTX_HEADER_SIZE + 16 + 2];
        int32_t blen = adaptx_wire_write_route(bad_route, sizeof(bad_route), 1, 2, 10, 0,
                                               adaptx_get_holo_id(r), (const uint8_t*)"AB", 2);
        bad_route[1] |= ADAPTX_PKT_FLAG_MSG_ID;
        adaptx_on_receive(r, bad_route, (uint16_t)blen, b_addr, 6, 1300);
        assert(drain_delivered(r) == 0);
        assert(drain_outbox(r, NULL) == 0);

        uint8_t bad_ack[ADAPTX_HEADER_SIZE + 16];
        int32_t balen = adaptx_wire_write_route_ack(bad_ack, sizeof(bad_ack), 1, 2, b_holo);
        bad_ack[1] |= ADAPTX_PKT_FLAG_MSG_ID;
        uint32_t dummy = 1;
        assert(adaptx_wire_read_route_ack_msg_id(bad_ack, (uint16_t)balen, &dummy) == -1);
        free(r);
        printf("PASS Test 21: ROUTE_ACK fwd preserves msg_id + truncated MSG_ID frames rejected\n");
    }

    printf("\nALL v10b RETX & ACK FORWARDING TESTS PASSED (6/6)\n");
    return 0;
}
