/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#ifndef ADAPT_X_SOCKET_H
#define ADAPT_X_SOCKET_H

#include "adapt_x.h"

/*
 * ADAPT-X Socket Layer — BSD-like socket API over mesh datagram transport.
 *
 * Provides POSIX-compatible socket semantics:
 *   socket() → connect()/listen()/accept() → read()/write() → close()
 *
 * Features:
 *   - Automatic fragmentation/reassembly for messages > ADAPTX_MAX_PACKET
 *   - Connection lifecycle (OPEN/LISTENING/CONNECTED/CLOSING/CLOSED)
 *   - Server mode: listen + accept incoming connections
 *   - Client mode: connect to remote peer by HoloID
 *   - Flow control via sliding window
 *   - Platform-independent: ESP32, PC, WASM
 *
 * Memory model:
 *   - With platform.mem_alloc: dynamic allocation, unlimited sockets
 *   - Without: static pool of ADAPTX_SOCK_MAX entries
 */

/* Socket states */
#define ADAPTX_SOCK_CLOSED     0
#define ADAPTX_SOCK_LISTENING  1
#define ADAPTX_SOCK_CONNECTING 2
#define ADAPTX_SOCK_CONNECTED  3
#define ADAPTX_SOCK_CLOSING    4

/* Socket message sub-types (first byte of APP payload) */
#define ADAPTX_SOCK_MSG_SYN    0x01  /* Connection request (client→server) */
#define ADAPTX_SOCK_MSG_SYNACK 0x02  /* Connection accepted (server→client) */
#define ADAPTX_SOCK_MSG_DATA   0x03  /* Data chunk */
#define ADAPTX_SOCK_MSG_ACK    0x04  /* Chunk acknowledgement */
#define ADAPTX_SOCK_MSG_FIN    0x05  /* Connection close */
#define ADAPTX_SOCK_MSG_RST    0x06  /* Connection reset/reject */

/* Limits per profile */
#if defined(ADAPTX_PROFILE_ESP32)
  #define ADAPTX_SOCK_MAX        4
  #define ADAPTX_SOCK_CHUNK_SIZE 220  /* 256 - 36B header overhead */
  #define ADAPTX_SOCK_WINDOW     2
  #define ADAPTX_SOCK_BACKLOG    2
#elif defined(ADAPTX_PROFILE_MCU_STD)
  #define ADAPTX_SOCK_MAX        8
  #define ADAPTX_SOCK_CHUNK_SIZE 476  /* 512 - 36B header overhead */
  #define ADAPTX_SOCK_WINDOW     4
  #define ADAPTX_SOCK_BACKLOG    4
#else
  #define ADAPTX_SOCK_MAX        32
  #define ADAPTX_SOCK_CHUNK_SIZE 476
  #define ADAPTX_SOCK_WINDOW     8
  #define ADAPTX_SOCK_BACKLOG    8
#endif

#define ADAPTX_SOCK_TIMEOUT_MS   30000
#define ADAPTX_SOCK_HEADER_SIZE  8  /* type(1)+fd(1)+seq(2)+total_len(2)+flags(1)+pad(1) */
#define ADAPTX_SOCK_INVALID_FD  (-1)

/* Receive buffer for reassembly */
typedef struct {
    uint8_t  data[ADAPTX_SOCK_CHUNK_SIZE * 4];
    uint16_t total_len;
    uint16_t received_len;
    uint16_t next_seq;
    uint8_t  active;
} adaptx_sock_recv_buf_t;

/* Socket entry — unified structure for client and server sockets.
 * Dynamically allocated when platform provides mem_alloc/mem_free,
 * otherwise from static pool sock_pool[ADAPTX_SOCK_MAX]. */
typedef struct adaptx_sock_entry {
    /* Identity */
    int8_t          fd;                /* file descriptor (index in pool or dynamic id) */
    uint8_t         state;             /* ADAPTX_SOCK_* */
    adaptx_holo_t   peer_holo;         /* remote peer HoloID (CONNECTED/CONNECTING) */
    uint16_t        listen_port;       /* local port for LISTENING sockets */

    /* Send state */
    uint16_t        send_seq;
    uint8_t         send_window_used;
    uint32_t        last_ack_ms;

    /* Recv state */
    adaptx_sock_recv_buf_t recv_buf;

    /* Timing */
    uint32_t        last_activity_ms;

    /* Accept queue for LISTENING sockets */
    int8_t          accept_queue[ADAPTX_SOCK_BACKLOG]; /* fds of pending connections */
    uint8_t         accept_count;

    /* Linked list management */
    struct adaptx_sock_entry* next;
    struct adaptx_sock_entry* prev;
} adaptx_sock_entry_t;

/* ═══════════════════════════════════════════
 * BSD-LIKE SOCKET API
 * ═══════════════════════════════════════════ */

/* Create a new socket. Returns fd >= 0 on success, -1 if exhausted.
 * Socket starts in CLOSED state. */
ADAPTX_EXPORT("adaptx_sock_socket")
int32_t adaptx_sock_socket(adaptx_node_t* node);

/* Connect to a remote peer by HoloID and destination port.
 * Sends SYN message with dest_port in field4. Socket transitions to CONNECTING.
 * Returns 0 on success (SYN sent), -1 on error.
 * Use adaptx_sock_get_state() to check when CONNECTED. */
ADAPTX_EXPORT("adaptx_sock_connect")
int32_t adaptx_sock_connect(adaptx_node_t* node, int32_t fd,
                             uint64_t peer_holo_lo, uint64_t peer_holo_hi,
                             uint16_t dest_port, uint32_t now_ms);

/* Start listening for incoming connections on a virtual port.
 * Socket transitions to LISTENING.
 * Returns 0 on success, -1 on error. */
ADAPTX_EXPORT("adaptx_sock_listen")
int32_t adaptx_sock_listen(adaptx_node_t* node, int32_t fd, uint16_t port);

/* Accept an incoming connection from a LISTENING socket.
 * Returns new fd for the accepted connection (CONNECTED state),
 * or -1 if no pending connections. */
ADAPTX_EXPORT("adaptx_sock_accept")
int32_t adaptx_sock_accept(adaptx_node_t* node, int32_t listen_fd);

/* Write data to a connected socket.
 * Fragments automatically if len > CHUNK_SIZE.
 * Returns bytes queued, or -1 on error. */
ADAPTX_EXPORT("adaptx_sock_write")
int32_t adaptx_sock_write(adaptx_node_t* node, int32_t fd,
                           const uint8_t* data, uint16_t len,
                           uint32_t now_ms);

/* Read reassembled data from a connected socket.
 * Returns bytes read into buf, 0 if no complete message available, -1 on error. */
ADAPTX_EXPORT("adaptx_sock_read")
int32_t adaptx_sock_read(adaptx_node_t* node, int32_t fd,
                          uint8_t* buf, uint16_t max_len);

/* Close a socket. Sends FIN to peer if connected.
 * Frees the socket entry back to pool or platform allocator. */
ADAPTX_EXPORT("adaptx_sock_close")
void adaptx_sock_close(adaptx_node_t* node, int32_t fd, uint32_t now_ms);

/* Get socket state. Returns ADAPTX_SOCK_* or -1 if invalid fd. */
ADAPTX_EXPORT("adaptx_sock_get_state")
int32_t adaptx_sock_get_state(const adaptx_node_t* node, int32_t fd);

/* Get number of active (non-CLOSED) sockets. */
ADAPTX_EXPORT("adaptx_sock_count")
int32_t adaptx_sock_count(const adaptx_node_t* node);

/* Periodic tick — handles timeouts, retransmissions, keepalives.
 * Must be called from main tick loop. */
ADAPTX_EXPORT("adaptx_sock_tick")
void adaptx_sock_tick(adaptx_node_t* node, uint32_t now_ms);

/* Internal: route incoming SOCK_MSG_* chunks to appropriate socket.
 * Called from adaptx_on_receive when APP payload has socket sub-type. */
void adaptx_sock_on_chunk(adaptx_node_t* node, const adaptx_holo_t* from,
                           const uint8_t* data, uint16_t len, uint32_t now_ms);

#endif /* ADAPT_X_SOCKET_H */
