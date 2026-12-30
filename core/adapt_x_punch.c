/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X UDP Hole Punching and NAT Keep-alive
 * Implements coordinated NAT traversal for P2P connectivity.
 */

/* Included by adapt_x_node.c — do not include separately */

/* NAT Keep-alive: send STUN Binding Request every 25s to keep NAT binding alive.
 * Reuses adaptx_ice_step which checks ice.last_step_ms timing.
 * We add a secondary check on ice.last_keepalive_ms with ADAPTX_KEEPALIVE_INTERVAL_MS.
 */
int32_t adaptx_ice_keepalive(adaptx_node_t* node, uint32_t now_ms) {
    if (!node || !node->ice.enabled || node->ice.stun_len == 0) return 0;

    /* Use the same transaction/timer state machine on every platform. In
     * native mode the HAL sends on the bound UDP socket; in polling/WASM mode
     * queue the request so the host sends it through that same socket. */
    uint8_t stun_req[32];
    int32_t req_len = adaptx_ice_prepare_request(
        node, now_ms, stun_req, sizeof(stun_req));
    if (req_len <= 0) return req_len;

    if (node->platform.on_stun_tx) {
        node->platform.on_stun_tx(node->ice.stun_server, node->ice.stun_len,
                                  stun_req, (uint16_t)req_len, node->platform.ctx);
        return 1;
    }

    if (outbox_push_prio(node, node->ice.stun_server, node->ice.stun_len,
                         stun_req, (uint16_t)req_len))
        return 1;

    /* Do not leave a transaction pending if it could not be queued. */
    node->ice.stun_pending = 0;
    node->ice.stun_pending_since_ms = 0;
    return -1;
}

/* Start UDP hole punch to peer at given srflx address.
 * Fills an empty slot in node->punch.peers.
 * Returns 0 on success, -1 if table full.
 */
int32_t adaptx_punch_start(adaptx_node_t* node,
                            const uint8_t* peer_srflx, uint8_t addr_len,
                            adaptx_holo_t peer_holo, uint32_t now_ms) {
    if (!node || !peer_srflx || addr_len == 0 || addr_len > ADAPTX_ADDR_SIZE) 
        return -1;
    
    /* Find empty slot */
    uint8_t slot = node->punch.count;
    if (slot >= ADAPTX_PUNCH_MAX_PEERS) {
        /* Table full — try to reuse FAILED or IDLE slot */
        for (uint8_t i = 0; i < ADAPTX_PUNCH_MAX_PEERS; i++) {
            if (node->punch.peers[i].state == ADAPTX_PUNCH_FAILED ||
                node->punch.peers[i].state == ADAPTX_PUNCH_IDLE) {
                slot = i;
                break;
            }
        }
        if (slot >= ADAPTX_PUNCH_MAX_PEERS) return -1;
    }
    
    /* Initialize peer entry */
    adaptx_punch_peer_t* peer = &node->punch.peers[slot];
    memcpy(peer->peer_addr, peer_srflx, addr_len);
    peer->peer_addr_len = addr_len;
    peer->peer_holo = peer_holo;
    peer->state = ADAPTX_PUNCH_PROBING;
    peer->retries_left = ADAPTX_PUNCH_RETRIES;
    peer->last_probe_ms = now_ms;
    peer->started_ms = now_ms;
    
    /* Increment count if this is a new slot */
    if (slot == node->punch.count) {
        node->punch.count++;
    }
    
    return 0;
}

/* Drive all active punch attempts.
 * For each PROBING peer: if interval elapsed, send probe packet.
 * After retries exhausted: set state=FAILED.
 * Returns count of still-probing peers.
 */
int32_t adaptx_punch_step(adaptx_node_t* node, uint32_t now_ms) {
    if (!node) return 0;
    
    uint8_t probing_count = 0;
    
    for (uint8_t i = 0; i < node->punch.count; i++) {
        adaptx_punch_peer_t* peer = &node->punch.peers[i];
        
        if (peer->state != ADAPTX_PUNCH_PROBING) continue;
        
        probing_count++;
        
        /* Check if interval elapsed for next probe */
        uint32_t elapsed = now_ms - peer->last_probe_ms;
        if (elapsed < ADAPTX_PUNCH_INTERVAL_MS) continue;
        
        /* Send probe packet via RELAY_PUNCH.
         * Note: outbox_push_prio is static in adapt_x_node.c and this file
         * must be #included at the end of adapt_x_node.c to access it. */
        uint8_t probe_buf[ADAPTX_MAX_PACKET];
        int32_t plen = adaptx_wire_write_relay_punch(probe_buf, sizeof(probe_buf),
                                                      truncate_id(node->node_id),
                                                      peer->peer_addr, peer->peer_addr_len);
        if (plen > 0) {
            /* Access static outbox_push_prio via inclusion at end of adapt_x_node.c */
            outbox_push_prio(node, peer->peer_addr, peer->peer_addr_len, 
                           probe_buf, (uint16_t)plen);
        }
        
        peer->last_probe_ms = now_ms;
        peer->retries_left--;
        
        /* Mark as failed if retries exhausted */
        if (peer->retries_left == 0) {
            peer->state = ADAPTX_PUNCH_FAILED;
            probing_count--;
        }
    }
    
    return probing_count;
}

/* Get punch state for peer by HoloID.
 * Returns adaptx_punch_state_t or ADAPTX_PUNCH_IDLE if not found.
 */
int32_t adaptx_punch_get_state(const adaptx_node_t* node, adaptx_holo_t peer_holo) {
    if (!node) return ADAPTX_PUNCH_IDLE;
    
    for (uint8_t i = 0; i < node->punch.count; i++) {
        if (ADAPTX_HOLO_EQ(node->punch.peers[i].peer_holo, peer_holo)) {
            return (int32_t)node->punch.peers[i].state;
        }
    }
    
    return ADAPTX_PUNCH_IDLE;
}

/* Process received punch probe from peer.
 * Finds matching peer by peer_holo, sets state=SUCCESS.
 * Returns 1 if matched, 0 if not found.
 */
int32_t adaptx_punch_on_probe(adaptx_node_t* node,
                               const uint8_t* from_addr, uint8_t addr_len,
                               adaptx_holo_t peer_holo, uint32_t now_ms) {
    if (!node || !from_addr) return 0;
    
    for (uint8_t i = 0; i < node->punch.count; i++) {
        adaptx_punch_peer_t* peer = &node->punch.peers[i];
        
        if (ADAPTX_HOLO_EQ(peer->peer_holo, peer_holo) && peer->state == ADAPTX_PUNCH_PROBING) {
            /* Update peer address to confirmed srflx */
            if (addr_len > 0 && addr_len <= ADAPTX_ADDR_SIZE) {
                memcpy(peer->peer_addr, from_addr, addr_len);
                peer->peer_addr_len = addr_len;
            }
            peer->state = ADAPTX_PUNCH_SUCCESS;
            return 1;
        }
    }
    
    return 0;
}
