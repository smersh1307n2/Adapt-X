/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adapt_x.h"
#include <string.h>

void adaptx_zc_cascade_init(adaptx_zc_cascade_t* c) {
    if (!c) return;
    memset(c, 0, sizeof(adaptx_zc_cascade_t));
    c->state = ADAPTX_ZC_CASCADE_IDLE;
    c->retry_backoff_ms = ADAPTX_ZC_BACKOFF_MIN_MS;
}

static void cascade_enter_state(adaptx_zc_cascade_t* c, uint8_t new_state, uint32_t now_ms) {
    c->state = new_state;
    c->state_enter_ms = now_ms;
    c->found_peers = 0;
}

static uint32_t cascade_timeout_for_state(uint8_t state) {
    switch (state) {
        case ADAPTX_ZC_CASCADE_LAN_BEACON:  return ADAPTX_ZC_LAN_BEACON_TIMEOUT_MS;
        case ADAPTX_ZC_CASCADE_MULTICAST:   return ADAPTX_ZC_MULTICAST_TIMEOUT_MS;
        case ADAPTX_ZC_CASCADE_DNS_SRV:     return ADAPTX_ZC_DNS_SRV_TIMEOUT_MS;
        case ADAPTX_ZC_CASCADE_HTTPS_RELAY: return ADAPTX_ZC_HTTPS_RELAY_TIMEOUT_MS;
        case ADAPTX_ZC_CASCADE_HARDCODED:   return ADAPTX_ZC_BACKOFF_MAX_MS;
        default: return ADAPTX_ZC_BACKOFF_MIN_MS;
    }
}

void adaptx_zc_cascade_on_peer_found(adaptx_zc_cascade_t* c) {
    if (!c) return;
    c->found_peers++;
}

int32_t adaptx_zc_cascade_step(adaptx_node_t* node,
                                adaptx_zc_cascade_t* c,
                                uint32_t now_ms) {
    if (!node || !c) return -1;

    adaptx_stats_t stats;
    adaptx_get_stats(node, &stats);

    if (stats.neighbor_count > 0 && stats.state == ADAPTX_STATE_ONLINE) {
        c->state = ADAPTX_ZC_CASCADE_IDLE;
        return 0;
    }

    if (c->state == ADAPTX_ZC_CASCADE_IDLE) {
        cascade_enter_state(c, ADAPTX_ZC_CASCADE_LAN_BEACON, now_ms);
        return 1;
    }

    if (c->found_peers > 0) {
        c->state = ADAPTX_ZC_CASCADE_IDLE;
        c->retry_backoff_ms = ADAPTX_ZC_BACKOFF_MIN_MS;
        c->retries = 0;
        return 0;
    }

    uint32_t elapsed = now_ms - c->state_enter_ms;
    uint32_t timeout = cascade_timeout_for_state(c->state);

    if (elapsed < timeout) return 0;

    switch (c->state) {
        case ADAPTX_ZC_CASCADE_LAN_BEACON:
            cascade_enter_state(c, ADAPTX_ZC_CASCADE_MULTICAST, now_ms);
            break;
        case ADAPTX_ZC_CASCADE_MULTICAST:
            cascade_enter_state(c, ADAPTX_ZC_CASCADE_DNS_SRV, now_ms);
            break;
        case ADAPTX_ZC_CASCADE_DNS_SRV:
            cascade_enter_state(c, ADAPTX_ZC_CASCADE_HTTPS_RELAY, now_ms);
            break;
        case ADAPTX_ZC_CASCADE_HTTPS_RELAY:
            cascade_enter_state(c, ADAPTX_ZC_CASCADE_HARDCODED, now_ms);
            break;
        case ADAPTX_ZC_CASCADE_HARDCODED:
            c->retry_backoff_ms *= 2;
            if (c->retry_backoff_ms > ADAPTX_ZC_BACKOFF_MAX_MS)
                c->retry_backoff_ms = ADAPTX_ZC_BACKOFF_MAX_MS;
            c->retries++;
            cascade_enter_state(c, ADAPTX_ZC_CASCADE_RETRY, now_ms);
            break;
        case ADAPTX_ZC_CASCADE_RETRY:
            if (elapsed >= c->retry_backoff_ms) {
                cascade_enter_state(c, ADAPTX_ZC_CASCADE_LAN_BEACON, now_ms);
            }
            break;
        default:
            cascade_enter_state(c, ADAPTX_ZC_CASCADE_LAN_BEACON, now_ms);
            break;
    }

    return (int32_t)c->state;
}
