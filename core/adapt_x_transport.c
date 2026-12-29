/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adapt_x.h"
#include <string.h>

typedef struct {
    adaptx_transport_vtable_t vt;
    uint8_t active;
} transport_slot_t;

static transport_slot_t g_transports[ADAPTX_MAX_TRANSPORTS];
static uint8_t g_transport_count = 0;

int32_t adaptx_transport_register(adaptx_node_t* node,
                                   const adaptx_transport_vtable_t* vt) {
    (void)node;
    if (!vt || g_transport_count >= ADAPTX_MAX_TRANSPORTS) return -1;
    for (uint8_t i = 0; i < g_transport_count; i++) {
        if (g_transports[i].active && g_transports[i].vt.transport_type == vt->transport_type)
            return -1;
    }
    transport_slot_t* slot = &g_transports[g_transport_count];
    memcpy(&slot->vt, vt, sizeof(adaptx_transport_vtable_t));
    slot->active = 1;
    if (vt->init && !vt->init(vt->ctx)) {
        slot->active = 0;
        return -1;
    }
    g_transport_count++;
    return (int32_t)(g_transport_count - 1);
}

bool adaptx_transport_send(adaptx_node_t* node,
                            const adaptx_peer_addr_t* to,
                            const uint8_t* data, uint16_t len) {
    (void)node;
    if (!to || !data || len == 0) return false;
    for (uint8_t i = 0; i < g_transport_count; i++) {
        if (!g_transports[i].active) continue;
        if (g_transports[i].vt.transport_type != to->transport_type) continue;
        if (!g_transports[i].vt.send) continue;
        return g_transports[i].vt.send(g_transports[i].vt.ctx, to, data, len);
    }
    return false;
}

bool adaptx_transport_recv(adaptx_node_t* node,
                            uint8_t transport_type,
                            adaptx_peer_addr_t* from,
                            uint8_t* buf, uint16_t max, uint16_t* out_len) {
    (void)node;
    if (!from || !buf || !out_len) return false;
    for (uint8_t i = 0; i < g_transport_count; i++) {
        if (!g_transports[i].active) continue;
        if (g_transports[i].vt.transport_type != transport_type) continue;
        if (!g_transports[i].vt.recv) continue;
        return g_transports[i].vt.recv(g_transports[i].vt.ctx, from, buf, max, out_len);
    }
    return false;
}

void adaptx_transport_tick(adaptx_node_t* node, uint32_t now_ms) {
    (void)node;
    for (uint8_t i = 0; i < g_transport_count; i++) {
        if (!g_transports[i].active) continue;
        if (g_transports[i].vt.tick)
            g_transports[i].vt.tick(g_transports[i].vt.ctx, now_ms);
    }
}
