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
