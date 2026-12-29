/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adapt_x_socket.h"
#include <string.h>

/*
 * BSD-like Socket Layer — Allocator-based with static pool fallback.
 *
 * Wire format for socket messages (inside APP_DATA payload):
 *   [0]     msg_type     (SYN/SYNACK/DATA/ACK/FIN/RST)
 *   [1]     fd           (sender's fd, used for matching)
 *   [2..3]  seq          (uint16 BE)
 *   [4..5]  total_len    (uint16 BE, DATA first chunk only; port for SYN)
 *   [6]     flags        (bit 0 = more fragments)
 *   [7]     _pad
 *   [8..N]  payload      (<= SOCK_CHUNK_SIZE bytes)
 */

static inline uint16_t read_u16_be(const uint8_t* p) {
    return ((uint16_t)p[0] << 8) | p[1];
}

static inline void write_u16_be(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

/* ═══════════════════════════════════════════
 * Internal: entry allocation / deallocation
 * ═══════════════════════════════════════════ */

static int8_t g_next_fd = 0;

static adaptx_sock_entry_t* sock_alloc_entry(adaptx_node_t* node) {
    if (node->sock_dynamic && node->platform.mem_alloc) {
        adaptx_sock_entry_t* e = (adaptx_sock_entry_t*)node->platform.mem_alloc(
            sizeof(adaptx_sock_entry_t), node->platform.ctx);
        if (e) {
            memset(e, 0, sizeof(adaptx_sock_entry_t));
            e->fd = g_next_fd++;
        }
        return e;
    }
    adaptx_sock_entry_t* e = node->sock_free;
    if (!e) return NULL;
    node->sock_free = e->next;
    memset(e, 0, sizeof(adaptx_sock_entry_t));
    e->fd = g_next_fd++;
    return e;
}

static void sock_free_entry(adaptx_node_t* node, adaptx_sock_entry_t* e) {
    if (e->prev) e->prev->next = e->next;
    else node->sock_active = e->next;
    if (e->next) e->next->prev = e->prev;
    e->next = NULL;
    e->prev = NULL;

    if (node->sock_dynamic && node->platform.mem_free) {
        node->platform.mem_free(e, node->platform.ctx);
    } else {
        e->state = ADAPTX_SOCK_CLOSED;
        e->next = node->sock_free;
        node->sock_free = e;
    }
}

static void sock_activate(adaptx_node_t* node, adaptx_sock_entry_t* e) {
    e->prev = NULL;
    e->next = node->sock_active;
    if (node->sock_active) node->sock_active->prev = e;
    node->sock_active = e;
}

static adaptx_sock_entry_t* sock_find_by_fd(const adaptx_node_t* node, int32_t fd) {
    for (adaptx_sock_entry_t* e = node->sock_active; e; e = e->next) {
        if (e->fd == fd) return e;
    }
    return NULL;
}

static adaptx_sock_entry_t* sock_find_by_holo(const adaptx_node_t* node,
                                               const adaptx_holo_t* peer) {
    for (adaptx_sock_entry_t* e = node->sock_active; e; e = e->next) {
        if (ADAPTX_HOLO_EQ(e->peer_holo, *peer)) return e;
    }
    return NULL;
}

/* Find a LISTENING socket on the given port. */
static adaptx_sock_entry_t* sock_find_listener(const adaptx_node_t* node, uint16_t port) {
    for (adaptx_sock_entry_t* e = node->sock_active; e; e = e->next) {
        if (e->state == ADAPTX_SOCK_LISTENING && e->listen_port == port) return e;
    }
    return NULL;
}

static bool sock_send_msg(adaptx_node_t* node, const adaptx_holo_t* peer,
                           uint8_t msg_type, int8_t fd,
                           uint16_t seq, uint16_t field4,
                           uint8_t flags,
                           const uint8_t* payload, uint16_t payload_len,
                           uint32_t now_ms) {
    /* Build socket chunk */
    uint8_t sock_buf[ADAPTX_MAX_PACKET];
    uint16_t sock_len = ADAPTX_SOCK_HEADER_SIZE + payload_len;
    if (sock_len > ADAPTX_MAX_PACKET) return false;

    sock_buf[0] = msg_type;
    sock_buf[1] = (uint8_t)fd;
    write_u16_be(sock_buf + 2, seq);
    write_u16_be(sock_buf + 4, field4);
    sock_buf[6] = flags;
    sock_buf[7] = 0;

    if (payload_len > 0 && payload != NULL)
        memcpy(sock_buf + ADAPTX_SOCK_HEADER_SIZE, payload, payload_len);

    /* Put socket frames inside the standard APP wrapper. This gives socket
     * traffic the same optional E2E encryption path as ordinary application
     * messages; routing and VNET control frames remain unencrypted. */
    uint8_t app_buf[ADAPTX_MAX_PACKET];
    int32_t app_len = adaptx_wire_write_app(
        app_buf, (uint16_t)sizeof(app_buf), truncate_id(node->node_id),
        sock_buf, sock_len);
    if (app_len <= 0) return false;
    return adaptx_send(node, *peer, app_buf, (uint16_t)app_len, now_ms);
}

/* ═══════════════════════════════════════════
 * PUBLIC API
 * ═══════════════════════════════════════════ */

int32_t adaptx_sock_socket(adaptx_node_t* node) {
    if (!node) return ADAPTX_SOCK_INVALID_FD;
    adaptx_sock_entry_t* e = sock_alloc_entry(node);
    if (!e) return ADAPTX_SOCK_INVALID_FD;
    e->state = ADAPTX_SOCK_CLOSED;
    sock_activate(node, e);
    return (int32_t)e->fd;
}

int32_t adaptx_sock_connect(adaptx_node_t* node, int32_t fd,
                             uint64_t peer_holo_lo, uint64_t peer_holo_hi,
                             uint16_t dest_port, uint32_t now_ms) {
    if (!node) return -1;
    adaptx_sock_entry_t* e = sock_find_by_fd(node, fd);
    if (!e) return -1;

    e->peer_holo.lo = peer_holo_lo;
    e->peer_holo.hi = peer_holo_hi;
    e->state = ADAPTX_SOCK_CONNECTING;
    e->last_activity_ms = now_ms;

    /* Send SYN: field4 = dest_port so server can match listener */
    bool sent = sock_send_msg(node, &e->peer_holo, ADAPTX_SOCK_MSG_SYN,
                  e->fd, 0, dest_port, 0, NULL, 0, now_ms);
    return sent ? 0 : -1;
}

int32_t adaptx_sock_listen(adaptx_node_t* node, int32_t fd, uint16_t port) {
    if (!node) return -1;
    adaptx_sock_entry_t* e = sock_find_by_fd(node, fd);
    if (!e) return -1;

    e->state = ADAPTX_SOCK_LISTENING;
    e->listen_port = port;
    e->accept_count = 0;
    return 0;
}

int32_t adaptx_sock_accept(adaptx_node_t* node, int32_t listen_fd) {
    if (!node) return ADAPTX_SOCK_INVALID_FD;
    adaptx_sock_entry_t* listener = sock_find_by_fd(node, listen_fd);
    if (!listener || listener->state != ADAPTX_SOCK_LISTENING) return ADAPTX_SOCK_INVALID_FD;
    if (listener->accept_count == 0) return ADAPTX_SOCK_INVALID_FD;

    /* Pop first accepted fd from queue */
    int8_t accepted_fd = listener->accept_queue[0];
    for (uint8_t i = 0; i < listener->accept_count - 1; i++)
        listener->accept_queue[i] = listener->accept_queue[i + 1];
    listener->accept_count--;

    return (int32_t)accepted_fd;
}

int32_t adaptx_sock_write(adaptx_node_t* node, int32_t fd,
                           const uint8_t* data, uint16_t len,
                           uint32_t now_ms) {
    if (!node || !data || len == 0) return -1;
    adaptx_sock_entry_t* e = sock_find_by_fd(node, fd);
    if (!e || e->state != ADAPTX_SOCK_CONNECTED) return -1;
    if (e->send_window_used >= ADAPTX_SOCK_WINDOW) return -1;

    uint16_t offset = 0, remaining = len, queued = 0;
    while (remaining > 0) {
        uint16_t chunk = remaining > ADAPTX_SOCK_CHUNK_SIZE
                         ? ADAPTX_SOCK_CHUNK_SIZE : remaining;
        uint8_t flags = (remaining > chunk) ? 0x01 : 0x00;

        bool ok = sock_send_msg(node, &e->peer_holo, ADAPTX_SOCK_MSG_DATA,
                                 e->fd, e->send_seq, len, flags,
                                 data + offset, chunk, now_ms);
        if (!ok) break;
        e->send_seq++;
        e->send_window_used++;
        e->last_activity_ms = now_ms;
        offset += chunk;
        remaining -= chunk;
        queued += chunk;
    }
    return (queued > 0) ? (int32_t)queued : -1;
}

int32_t adaptx_sock_read(adaptx_node_t* node, int32_t fd,
                          uint8_t* buf, uint16_t max_len) {
    if (!node || !buf) return -1;
    adaptx_sock_entry_t* e = sock_find_by_fd(node, fd);
    if (!e || (e->state != ADAPTX_SOCK_CONNECTED && e->state != ADAPTX_SOCK_CLOSING))
        return -1;

    adaptx_sock_recv_buf_t* rb = &e->recv_buf;
    if (!rb->active || rb->received_len < rb->total_len) return 0;

    uint16_t copy = rb->total_len > max_len ? max_len : rb->total_len;
    memcpy(buf, rb->data, copy);
    rb->active = 0;
    rb->received_len = 0;
    rb->total_len = 0;
    return (int32_t)copy;
}

void adaptx_sock_close(adaptx_node_t* node, int32_t fd, uint32_t now_ms) {
    if (!node) return;
    adaptx_sock_entry_t* e = sock_find_by_fd(node, fd);
    if (!e || e->state == ADAPTX_SOCK_CLOSED) return;

    if (e->state == ADAPTX_SOCK_CONNECTED || e->state == ADAPTX_SOCK_CONNECTING) {
        sock_send_msg(node, &e->peer_holo, ADAPTX_SOCK_MSG_FIN,
                      e->fd, 0, 0, 0, NULL, 0, now_ms);
    }
    sock_free_entry(node, e);
}

int32_t adaptx_sock_get_state(const adaptx_node_t* node, int32_t fd) {
    if (!node) return -1;
    adaptx_sock_entry_t* e = sock_find_by_fd(node, fd);
    if (!e) return -1;
    return (int32_t)e->state;
}

int32_t adaptx_sock_count(const adaptx_node_t* node) {
    if (!node) return 0;
    int32_t c = 0;
    for (adaptx_sock_entry_t* e = node->sock_active; e; e = e->next) c++;
    return c;
}

void adaptx_sock_tick(adaptx_node_t* node, uint32_t now_ms) {
    if (!node) return;
    adaptx_sock_entry_t* e = node->sock_active;
    while (e) {
        adaptx_sock_entry_t* next = e->next;
        if (e->state != ADAPTX_SOCK_CLOSED && e->state != ADAPTX_SOCK_LISTENING &&
            now_ms - e->last_activity_ms > ADAPTX_SOCK_TIMEOUT_MS) {
            sock_free_entry(node, e);
        }
        e = next;
    }
}

/* ═══════════════════════════════════════════
 * Internal: process incoming socket message
 * ═══════════════════════════════════════════ */

void adaptx_sock_on_chunk(adaptx_node_t* node, const adaptx_holo_t* from,
                           const uint8_t* data, uint16_t len, uint32_t now_ms) {
    if (!node || !from || !data || len < ADAPTX_SOCK_HEADER_SIZE) return;

    uint8_t  msg_type = data[0];
    int8_t   remote_fd = (int8_t)data[1];
    uint16_t seq       = read_u16_be(data + 2);
    uint16_t field4    = read_u16_be(data + 4);
    /* uint8_t flags   = data[6]; */

    switch (msg_type) {

        case ADAPTX_SOCK_MSG_SYN: {
            /* Incoming connection request. Find listener on port=field4. */
            adaptx_sock_entry_t* listener = sock_find_listener(node, field4);
            if (!listener) {
                sock_send_msg(node, from, ADAPTX_SOCK_MSG_RST, remote_fd,
                              0, 0, 0, NULL, 0, now_ms);
                return;
            }
            if (listener->accept_count >= ADAPTX_SOCK_BACKLOG) {
                sock_send_msg(node, from, ADAPTX_SOCK_MSG_RST, remote_fd,
                              0, 0, 0, NULL, 0, now_ms);
                return;
            }
            /* Create new connected socket for this peer */
            adaptx_sock_entry_t* ne = sock_alloc_entry(node);
            if (!ne) {
                sock_send_msg(node, from, ADAPTX_SOCK_MSG_RST, remote_fd,
                              0, 0, 0, NULL, 0, now_ms);
                return;
            }
            ne->peer_holo = *from;
            ne->state = ADAPTX_SOCK_CONNECTED;
            ne->last_activity_ms = now_ms;
            sock_activate(node, ne);

            /* Enqueue in listener's accept queue */
            listener->accept_queue[listener->accept_count++] = ne->fd;

            /* Send SYNACK */
            sock_send_msg(node, from, ADAPTX_SOCK_MSG_SYNACK, ne->fd,
                          0, 0, 0, NULL, 0, now_ms);
            break;
        }

        case ADAPTX_SOCK_MSG_SYNACK: {
            /* Server accepted our connection */
            adaptx_sock_entry_t* e = sock_find_by_holo(node, from);
            if (!e || e->state != ADAPTX_SOCK_CONNECTING) return;
            e->state = ADAPTX_SOCK_CONNECTED;
            e->last_activity_ms = now_ms;
            e->last_ack_ms = now_ms;
            break;
        }

        case ADAPTX_SOCK_MSG_DATA: {
            adaptx_sock_entry_t* e = sock_find_by_holo(node, from);
            if (!e || e->state != ADAPTX_SOCK_CONNECTED) return;

            adaptx_sock_recv_buf_t* rb = &e->recv_buf;
            if (!rb->active) {
                rb->active = 1;
                rb->total_len = field4;
                rb->received_len = 0;
                rb->next_seq = 0;
            }
            if (seq == rb->next_seq) {
                uint16_t chunk_len = len - ADAPTX_SOCK_HEADER_SIZE;
                uint16_t space = sizeof(rb->data) - rb->received_len;
                if (chunk_len <= space) {
                    memcpy(rb->data + rb->received_len,
                           data + ADAPTX_SOCK_HEADER_SIZE, chunk_len);
                    rb->received_len += chunk_len;
                    rb->next_seq++;
                }
            }
            sock_send_msg(node, from, ADAPTX_SOCK_MSG_ACK, remote_fd,
                          seq, 0, 0, NULL, 0, now_ms);
            e->last_activity_ms = now_ms;
            break;
        }

        case ADAPTX_SOCK_MSG_ACK: {
            adaptx_sock_entry_t* e = sock_find_by_holo(node, from);
            if (!e) return;
            if (e->send_window_used > 0) e->send_window_used--;
            e->last_ack_ms = now_ms;
            e->last_activity_ms = now_ms;
            break;
        }

        case ADAPTX_SOCK_MSG_FIN: {
            adaptx_sock_entry_t* e = sock_find_by_holo(node, from);
            if (e) sock_free_entry(node, e);
            break;
        }

        case ADAPTX_SOCK_MSG_RST: {
            adaptx_sock_entry_t* e = sock_find_by_holo(node, from);
            if (e) sock_free_entry(node, e);
            break;
        }
    }
}
