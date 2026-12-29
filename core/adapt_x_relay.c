/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — TURN Relay Fallback
 * Relay sessions for peers when direct connectivity fails.
 * Pure C logic: no malloc, no sockets, no timers.
 *
 * This file is #included at the bottom of adapt_x_node.c after static helpers.
 * It has access to: outbox_push(), outbox_push_prio(), truncate_id(),
 * and full node structure including nb_table, nb_addrs, relay, etc.
 */

/* Included by adapt_x_node.c — do not include separately */

/* Find a relay neighbor: first neighbor with ADAPTX_FLAG_CAN_RELAY capability */
static int32_t find_relay_neighbor(const adaptx_node_t* node) {
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (node->neighbors.entries[i].flags & ADAPTX_FLAG_CAN_RELAY) {
            return (int32_t)i;
        }
    }
    return -1;
}

/* Find or return existing relay session for peer_holo */
static int32_t find_relay_session(const adaptx_relay_table_t* relay, adaptx_holo_t peer_holo) {
    for (uint8_t i = 0; i < relay->count; i++) {
        if (relay->sessions[i].active && ADAPTX_HOLO_EQ(relay->sessions[i].peer_holo, peer_holo)) {
            return (int32_t)i;
        }
    }
    return -1;
}

/* Establish a relay session for peer_holo via a relay-capable neighbor */
int32_t adaptx_relay_establish(adaptx_node_t* node, adaptx_holo_t peer_holo, uint32_t now_ms) {
    /* Check if session already exists */
    int32_t existing = find_relay_session(&node->relay, peer_holo);
    if (existing >= 0) {
        return 1; /* Already established */
    }

    /* Find a relay-capable neighbor */
    int32_t relay_idx = find_relay_neighbor(node);
    if (relay_idx < 0) {
        return -1; /* No relay neighbor available */
    }

    /* Check if we have room for a new session */
    if (node->relay.count >= ADAPTX_RELAY_MAX_PEERS) {
        return -1; /* Relay table full */
    }

    /* Create new session */
    adaptx_relay_session_t* session = &node->relay.sessions[node->relay.count];
    session->peer_holo = peer_holo;
    session->relay_nb_idx = (uint8_t)relay_idx;
    session->established_ms = now_ms;
    session->last_used_ms = now_ms;
    session->active = 1;

    /* Copy peer's address from relay neighbor (proxy address) */
    uint8_t alen = node->nb_addr_lens[relay_idx];
    if (alen > ADAPTX_ADDR_SIZE) alen = ADAPTX_ADDR_SIZE;
    memcpy(session->peer_addr, node->nb_addrs[relay_idx], alen);

    node->relay.count++;
    return 1;
}

/* Send data to peer via relay session */
int32_t adaptx_relay_send(adaptx_node_t* node, adaptx_holo_t peer_holo,
                          const uint8_t* data, uint16_t len, uint32_t now_ms) {
    /* Expire old sessions first */
    uint32_t ttl_ms = (uint32_t)ADAPTX_RELAY_TTL_SEC * 1000;
    for (int8_t i = (int8_t)(node->relay.count - 1); i >= 0; i--) {
        if (node->relay.sessions[i].active) {
            uint32_t age = now_ms - node->relay.sessions[i].established_ms;
            if (age > ttl_ms) {
                /* Expire this session: swap with last and decrement count */
                if (i < (int8_t)(node->relay.count - 1)) {
                    node->relay.sessions[i] = node->relay.sessions[node->relay.count - 1];
                }
                node->relay.count--;
            }
        }
    }

    /* Find session for this peer */
    int32_t session_idx = find_relay_session(&node->relay, peer_holo);
    if (session_idx < 0) {
        return -1; /* No session */
    }

    adaptx_relay_session_t* session = &node->relay.sessions[session_idx];
    session->last_used_ms = now_ms;

    /* Get relay neighbor's address */
    uint8_t relay_idx = session->relay_nb_idx;
    if (relay_idx >= node->neighbors.count) {
        return -1; /* Invalid neighbor index */
    }

    if (node->nb_addr_lens[relay_idx] == 0) {
        return -1; /* Relay neighbor has no known address */
    }

    /* Build RELAY_REQ packet wrapping the data */
    uint8_t pkt[ADAPTX_MAX_PACKET];
    int32_t pkt_len = adaptx_wire_write_relay_req(pkt, sizeof(pkt),
                          truncate_id(node->node_id),
                          peer_holo,  /* adaptx_holo_t */
                          data, len);

    if (pkt_len <= 0) {
        return -1; /* Failed to build packet */
    }

    /* Send to relay neighbor */
    if (!outbox_push(node, node->nb_addrs[relay_idx],
                     node->nb_addr_lens[relay_idx],
                     pkt, (uint16_t)pkt_len)) {
        return -1; /* Failed to push to outbox */
    }

    return pkt_len;
}

/* Check if active relay session exists for peer_holo */
int32_t adaptx_relay_get_session(const adaptx_node_t* node, adaptx_holo_t peer_holo) {
    int32_t idx = find_relay_session(&node->relay, peer_holo);
    if (idx >= 0) {
        return 1; /* Session exists */
    }
    return 0; /* No session */
}

/* ═══════════════════════════════════════════
 * Mesh Relay Protocol
 *
 * Any node with public IP or CAN_RELAY flag can act as relay.
 * Relay selection uses load-aware scoring:
 *   score = (1 - load/255) × 100 - rtt_ema
 * Top-2 relays selected (primary + backup).
 *
 * RELAY_BIND: symmetric NAT node requests relay service
 * RELAY_FORWARD: encapsulated ADAPT-X packet inside ROUTE wrapper
 *   Outer: relay_src → relay_dst
 *   Inner: original src → original dst (E2E encrypted)
 *
 * Load balancing: relay advertises load via PONG.
 * Scoring automatically avoids overloaded relays.
 * At >80% load relay refuses new BIND requests.
 * ═══════════════════════════════════════════ */

#define ADAPTX_MESH_RELAY_MAX_CLIENTS  8
#define ADAPTX_MESH_RELAY_LOAD_LIMIT   204  /* 80% of 255 */

static int32_t find_best_mesh_relay(const adaptx_node_t* node) {
    int32_t best_idx = -1;
    int32_t best_score = -1;

    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        const adaptx_neighbor_t* nb = &node->neighbors.entries[i];
        if (!(nb->flags & ADAPTX_FLAG_CAN_RELAY)) continue;
        if (nb->flags & ADAPTX_FLAG_NO_TRANSIT_RELAY) continue;
        if (nb->load > ADAPTX_MESH_RELAY_LOAD_LIMIT) continue;
        if (node->nb_addr_lens[i] == 0) continue;

        int32_t score = ((255 - (int32_t)nb->load) * 100) / 255;
        score -= (int32_t)nb->rtt_ema / 10;  /* rtt_ema is 0.1ms → convert to ms */

        if (score > best_score) {
            best_score = score;
            best_idx = (int32_t)i;
        }
    }

    return best_idx;
}

int32_t adaptx_mesh_relay_bind(adaptx_node_t* node,
                                adaptx_holo_t peer_holo,
                                uint32_t now_ms) {
    int32_t existing = find_relay_session(&node->relay, peer_holo);
    if (existing >= 0) return 1;

    int32_t relay_idx = find_best_mesh_relay(node);
    if (relay_idx < 0) return -1;

    if (node->relay.count >= ADAPTX_RELAY_MAX_PEERS) return -1;

    adaptx_relay_session_t* session = &node->relay.sessions[node->relay.count];
    session->peer_holo = peer_holo;
    session->relay_nb_idx = (uint8_t)relay_idx;
    session->established_ms = now_ms;
    session->last_used_ms = now_ms;
    session->active = 1;

    uint8_t alen = node->nb_addr_lens[relay_idx];
    if (alen > ADAPTX_ADDR_SIZE) alen = ADAPTX_ADDR_SIZE;
    memcpy(session->peer_addr, node->nb_addrs[relay_idx], alen);

    node->relay.count++;

    uint8_t offer_buf[ADAPTX_CTRL_MAX_PACKET];
    int32_t offer_len = adaptx_wire_write_relay_offer(
        offer_buf, sizeof(offer_buf),
        truncate_id(node->node_id),
        node->nb_addrs[relay_idx], node->nb_addr_lens[relay_idx]);
    if (offer_len > 0) {
        int32_t peer_idx = adaptx_nb_find(&node->neighbors, peer_holo);
        if (peer_idx >= 0 && node->nb_addr_lens[peer_idx] > 0) {
            outbox_push_ctrl(node, node->nb_addrs[peer_idx],
                             node->nb_addr_lens[peer_idx],
                             offer_buf, (uint16_t)offer_len);
        }
    }

    return 1;
}

int32_t adaptx_mesh_relay_forward(adaptx_node_t* node,
                                   adaptx_holo_t peer_holo,
                                   const uint8_t* inner_data,
                                   uint16_t inner_len,
                                   uint32_t now_ms) {
    int32_t session_idx = find_relay_session(&node->relay, peer_holo);
    if (session_idx < 0) return -1;

    adaptx_relay_session_t* session = &node->relay.sessions[session_idx];
    session->last_used_ms = now_ms;

    uint8_t relay_idx = session->relay_nb_idx;
    if (relay_idx >= node->neighbors.count) return -1;
    if (node->nb_addr_lens[relay_idx] == 0) return -1;

    uint8_t pkt[ADAPTX_MAX_PACKET];
    int32_t pkt_len = adaptx_wire_write_relay_req(
        pkt, sizeof(pkt),
        truncate_id(node->node_id),
        peer_holo,
        inner_data, inner_len);
    if (pkt_len <= 0) return -1;

    if (!outbox_push(node, node->nb_addrs[relay_idx],
                     node->nb_addr_lens[relay_idx],
                     pkt, (uint16_t)pkt_len)) {
        return -1;
    }

    return pkt_len;
}
