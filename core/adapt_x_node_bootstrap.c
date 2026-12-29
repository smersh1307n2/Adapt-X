/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adapt_x.h"
#include <string.h>

/* Included by adapt_x_node.c — has access to full struct adaptx_node,
 * static helpers outbox_push, outbox_push_prio, and all wire functions. */

#define ADAPTX_BOOTSTRAP_RETRY_MIN_MS   2000
#define ADAPTX_BOOTSTRAP_RETRY_MAX_MS  30000
#define ADAPTX_SEED_KEEPALIVE_INTERVAL_MS  25000

int32_t adaptx_bootstrap_step(adaptx_node_t* node, uint32_t now_ms) {
    if (!node) return -1;
    /* If ONLINE but no neighbors yet, allow bootstrap */
    if (node->state == ADAPTX_STATE_ONLINE && node->neighbors.count > 0) return 0;
    if (node->seed_count == 0) return 0;

    if (node->state != ADAPTX_STATE_JOINING)
        node->state = ADAPTX_STATE_JOINING;

    uint32_t retry_interval = ADAPTX_BOOTSTRAP_RETRY_MIN_MS;
    if (node->bootstrap_retries > 0) {
        retry_interval = ADAPTX_BOOTSTRAP_RETRY_MIN_MS << node->bootstrap_retries;
        if (retry_interval > ADAPTX_BOOTSTRAP_RETRY_MAX_MS)
            retry_interval = ADAPTX_BOOTSTRAP_RETRY_MAX_MS;
    }

    if ((now_ms - node->bootstrap_last_ms) < retry_interval) return 0;

    uint8_t join_buf[ADAPTX_MAX_PACKET];
    uint32_t src_id = truncate_id(node->node_id);
    int32_t join_len = adaptx_wire_write_join(join_buf, sizeof(join_buf),
                                               src_id, node->node_id,
                                               node->holo_id, node->device_class);
    if (join_len <= 0) return -1;

    uint8_t sent = 0;
    for (uint8_t i = 0; i < node->seed_count; i++) {
        if (outbox_push_prio(node, node->seed_addrs[i], node->seed_addr_lens[i],
                             join_buf, (uint16_t)join_len)) {
            sent++;
        }
    }

    node->bootstrap_last_ms = now_ms;
    if (sent > 0 && node->bootstrap_retries < 15)
        node->bootstrap_retries++;

    return (int32_t)sent;
}

int32_t adaptx_bootstrap_seed_keepalive(adaptx_node_t* node, uint32_t now_ms) {
    if (!node) return -1;
    if (node->seed_count == 0) return 0;
    if ((now_ms - node->seed_keepalive_ms) < ADAPTX_SEED_KEEPALIVE_INTERVAL_MS) return 0;

    uint8_t ping_buf[ADAPTX_MAX_PACKET];
    uint32_t src_id = truncate_id(node->node_id);
    int32_t ping_len = adaptx_wire_write_ping(ping_buf, sizeof(ping_buf), src_id, now_ms, node->node_id.lo);
    if (ping_len <= 0) return -1;

    uint8_t sent = 0;
    for (uint8_t i = 0; i < node->seed_count; i++) {
        if (outbox_push(node, node->seed_addrs[i], node->seed_addr_lens[i],
                        ping_buf, (uint16_t)ping_len)) {
            sent++;
        }
    }

    node->seed_keepalive_ms = now_ms;
    return (int32_t)sent;
}
