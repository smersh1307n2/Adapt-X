#include <assert.h>
#include <stdio.h>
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

    printf("\nALL v10b RETX & ACK FORWARDING TESTS PASSED (3/3)\n");
    return 0;
}
