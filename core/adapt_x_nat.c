/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adapt_x.h"
#include <string.h>

void adaptx_nat_classify_init(adaptx_nat_classify_t* nc) {
    if (!nc) return;
    memset(nc, 0, sizeof(adaptx_nat_classify_t));
    nc->nat_type = ADAPTX_NAT_UNKNOWN;
}

int32_t adaptx_nat_classify_probe(adaptx_node_t* node,
                                   adaptx_nat_classify_t* nc,
                                   uint32_t now_ms) {
    if (!node || !nc) return -1;
    if (nc->probe_pending) return 0;
    if ((now_ms - nc->last_probe_ms) < ADAPTX_ZC_NAT_PROBE_INTERVAL_MS) return 0;

    nc->last_probe_ms = now_ms;
    nc->probe_pending = 1;

    /* Queue the probe through the same seed/outbox path as the ordinary
     * NAT keepalive. A packet built only in a local buffer is not sent. */
    int32_t sent = adaptx_node_send_nat_probe(node, now_ms);
    if (sent <= 0) {
        nc->probe_pending = 0;
        return sent < 0 ? -1 : 0;
    }
    return sent;
}

int32_t adaptx_nat_classify_on_ack(adaptx_nat_classify_t* nc,
                                    const uint8_t* reflexive_addr,
                                    uint8_t addr_len,
                                    const uint8_t* local_addr) {
    if (!nc || !reflexive_addr || addr_len == 0) return -1;

    nc->probe_pending = 0;
    nc->classify_count++;

    memcpy(nc->reflexive_addr, reflexive_addr,
           addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE);
    nc->addr_len = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;

    if (local_addr) {
        memcpy(nc->local_addr, local_addr,
               addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE);
    }

    uint8_t ip_match = 1;
    uint8_t port_match = 1;
    uint8_t cmp_len = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;

    if (cmp_len >= 4) {
        for (uint8_t i = 0; i < 4; i++) {
            if (nc->local_addr[i] != nc->reflexive_addr[i]) {
                ip_match = 0;
                break;
            }
        }
    }
    if (cmp_len >= 6) {
        if (nc->local_addr[4] != nc->reflexive_addr[4] ||
            nc->local_addr[5] != nc->reflexive_addr[5]) {
            port_match = 0;
        }
    }

    /* NOTE: full RFC 3489/5389 classification needs probes to TWO different
     * destinations plus an inbound (unsolicited) test. With a single NAT_ACK
     * we can only tell "reflexive == local" from "reflexive != local"; a
     * port-preserving cone NAT also yields reflexive == local, so do not
     * claim NAT_NONE from one sample — require two consistent observations. */
    if (ip_match && port_match) {
        nc->nat_type = (nc->classify_count >= 2) ? ADAPTX_NAT_NONE
                                                  : ADAPTX_NAT_UNKNOWN;
    } else if (ip_match && !port_match) {
        nc->nat_type = ADAPTX_NAT_FULL_CONE;
    } else if (!ip_match) {
        if (nc->classify_count >= 2 && nc->nat_type == ADAPTX_NAT_RESTRICTED) {
            nc->nat_type = ADAPTX_NAT_SYMMETRIC;
        } else {
            nc->nat_type = ADAPTX_NAT_RESTRICTED;
        }
    }

    return (int32_t)nc->nat_type;
}

uint8_t adaptx_nat_get_type(const adaptx_nat_classify_t* nc) {
    if (!nc) return ADAPTX_NAT_UNKNOWN;
    return nc->nat_type;
}

void adaptx_zc_fast_rejoin_init(adaptx_zc_fast_rejoin_t* fr) {
    if (!fr) return;
    memset(fr, 0, sizeof(adaptx_zc_fast_rejoin_t));
}

int32_t adaptx_zc_fast_rejoin_start(adaptx_node_t* node,
                                     adaptx_zc_fast_rejoin_t* fr,
                                     uint32_t now_ms) {
    if (!node || !fr) return -1;
    if (fr->count == 0) return 0;

    fr->active = 1;
    fr->pings_sent = 0;
    fr->pongs_received = 0;
    fr->rejoin_start_ms = now_ms;

    return (int32_t)fr->count;
}

void adaptx_zc_fast_rejoin_on_pong(adaptx_zc_fast_rejoin_t* fr,
                                    adaptx_holo_t peer_holo) {
    if (!fr || !fr->active) return;
    for (uint8_t i = 0; i < fr->count; i++) {
        if (ADAPTX_HOLO_EQ(fr->neighbors[i].holo_id, peer_holo)) {
            fr->pongs_received++;
            return;
        }
    }
}

int32_t adaptx_zc_fast_rejoin_check(const adaptx_zc_fast_rejoin_t* fr,
                                     uint32_t now_ms) {
    if (!fr || !fr->active) return 0;

    if (fr->pongs_received >= ADAPTX_ZC_FAST_REJOIN_MIN_ALIVE)
        return 1;

    uint32_t elapsed = now_ms - fr->rejoin_start_ms;
    if (elapsed >= ADAPTX_ZC_FAST_REJOIN_PING_MS * 3)
        return -1;

    return 0;
}

/* === v9: Compact binary serialization for ESP32 NVS Fast Rejoin ===
 * Format: "AXFR"(4) | ver(1) | count(1) | count * [holo_hi(8) holo_lo(8) addr(6) alen(1) rtt(2)]
 * Max size for 8 peers: 6 + 8 * 25 = 206 bytes. */
#define ADAPTX_FR_ENTRY_SIZE 25

static void fr_w64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - i * 8));
}
static uint64_t fr_r64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

int32_t adaptx_zc_fast_rejoin_save(const adaptx_zc_fast_rejoin_t* fr,
                                   uint8_t* out_buf, uint16_t max_len) {
    if (!fr || !out_buf || max_len < 6) return -1;
    uint8_t count = fr->count;
    if (count > ADAPTX_ZC_SAVED_NEIGHBORS_MAX) count = ADAPTX_ZC_SAVED_NEIGHBORS_MAX;
    uint16_t needed = (uint16_t)(6 + count * ADAPTX_FR_ENTRY_SIZE);
    if (max_len < needed) return -1;
    out_buf[0] = 'A'; out_buf[1] = 'X'; out_buf[2] = 'F'; out_buf[3] = 'R';
    out_buf[4] = 1;
    out_buf[5] = count;
    uint16_t off = 6;
    for (uint8_t i = 0; i < count; i++) {
        fr_w64(out_buf + off, fr->neighbors[i].holo_id.hi);
        fr_w64(out_buf + off + 8, fr->neighbors[i].holo_id.lo);
        memcpy(out_buf + off + 16, fr->neighbors[i].addr, ADAPTX_ADDR_SIZE);
        out_buf[off + 22] = fr->neighbors[i].addr_len;
        out_buf[off + 23] = (uint8_t)(fr->neighbors[i].rtt_ema >> 8);
        out_buf[off + 24] = (uint8_t)(fr->neighbors[i].rtt_ema & 0xFF);
        off += ADAPTX_FR_ENTRY_SIZE;
    }
    return (int32_t)off;
}

int32_t adaptx_zc_fast_rejoin_load(adaptx_zc_fast_rejoin_t* fr,
                                   const uint8_t* in_buf, uint16_t len) {
    if (!fr || !in_buf || len < 6) return -1;
    if (in_buf[0] != 'A' || in_buf[1] != 'X' || in_buf[2] != 'F' || in_buf[3] != 'R') return -1;
    if (in_buf[4] != 1) return -1;
    uint8_t count = in_buf[5];
    if (count > ADAPTX_ZC_SAVED_NEIGHBORS_MAX) count = ADAPTX_ZC_SAVED_NEIGHBORS_MAX;
    if (len < (uint16_t)(6 + count * ADAPTX_FR_ENTRY_SIZE)) return -1;
    adaptx_zc_fast_rejoin_init(fr);
    uint16_t off = 6;
    for (uint8_t i = 0; i < count; i++) {
        fr->neighbors[i].holo_id.hi = fr_r64(in_buf + off);
        fr->neighbors[i].holo_id.lo = fr_r64(in_buf + off + 8);
        memcpy(fr->neighbors[i].addr, in_buf + off + 16, ADAPTX_ADDR_SIZE);
        uint8_t al = in_buf[off + 22];
        fr->neighbors[i].addr_len = (al <= ADAPTX_ADDR_SIZE) ? al : 0;
        fr->neighbors[i].rtt_ema = ((uint16_t)in_buf[off + 23] << 8) | in_buf[off + 24];
        off += ADAPTX_FR_ENTRY_SIZE;
    }
    fr->count = count;
    return (int32_t)count;
}
