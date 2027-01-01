/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#ifndef ADAPT_X_H
#define ADAPT_X_H

/*
 * ═══════════════════════════════════════════════════════════
 * ADAPT-X v8.0 — 128-bit Node/HoloID, 128-bit Bloom, 512B packets
 * 
 * ADAPT-X Core — Public API
 * 
 * Platform interacts with core through this header ONLY.
 * Core is platform-independent: no sockets, timers, malloc.
 * ═══════════════════════════════════════════════════════════
 */

#include <stdint.h>
#include <stdbool.h>
#include "adapt_x_config.h"

/* On native builds (ESP32, Linux), strip WASM export attributes */
#ifdef ADAPTX_NATIVE
#define ADAPTX_EXPORT(name)
#else
#define ADAPTX_EXPORT(name) __attribute__((export_name(name)))
#endif

#include "adapt_x_noise_session.h"
#include "adapt_x_noise_peer_table.h"

/* === Neighbor flags (bitmask in adaptx_neighbor_t.flags) === */
#define ADAPTX_FLAG_VIA_RELAY    0x01  /* Connection is relayed, not direct */
#define ADAPTX_FLAG_CAN_RELAY    0x02  /* This neighbor can act as relay */
#define ADAPTX_FLAG_IS_GATEWAY   0x04  /* This neighbor is a gateway/server */
#define ADAPTX_FLAG_BIDIRECTIONAL 0x08 /* Link is confirmed bidirectional */
#define ADAPTX_FLAG_VNET_MEMBER   0x10 /* Entry is member of requested VNET */
#define ADAPTX_FLAG_EDGE_ROUTER   0x20 /* Full DHT/routing peer, no forced transit relay (ESP32) */
#define ADAPTX_FLAG_NO_TRANSIT_RELAY 0x40 /* Do not select as NAT relay for third-party peers */

/* Packet flags (header.flags) */
#define ADAPTX_PKT_FLAG_VNET      0x80 /* FIND_NODE req/rsp carries vnet_id */
#define ADAPTX_PKT_FLAG_NODE_ID   0x40 /* ROUTE: dst_node_id(8B LE) follows final_dst_holo(16B) */
#define ADAPTX_PKT_FLAG_GATHER_WANT 0x20 /* reserved phase 1b: BROADCAST sender requests member subset reply */
#define ADAPTX_PKT_FLAG_COMPACT_V6 0x08 /* v12: dual-stack compact FIND_NODE_RSP (25B v4 / 37B v6) */
#define ADAPTX_PKT_FLAG_WITH_ADDRS 0x10 /* Address-bearing peer entries; layout is message-specific (NEIGHBORS/FIND_NODE_RSP) */
#define ADAPTX_PKT_FLAG_COMPACT    0x20 /* v9c: 24B/peer compact FIND_NODE_RSP (20 peers in 501B) */
#define ADAPTX_PKT_FLAG_MSG_ID     0x04 /* ROUTE/ROUTE_ACK: 4B LE msg_id (after dst_node_id if present) */

/* === Device class capabilities === */
/* Only Mobile/Desktop/Server (dc >= 2) advertise transit NAT relay by default.
 * ESP32/MCU_STD (dc == 1) participates fully in routing/DHT/VNET as an EDGE_ROUTER
 * without draining battery/bandwidth on third-party transit relay traffic. */
#define ADAPTX_DC_CAN_RELAY(dc)    ((dc) >= 2)  /* Mobile/Desktop/Server can relay */
#define ADAPTX_DC_CAN_GATEWAY(dc)  ((dc) >= 4)  /* SERVER can gateway */

/* Device class → neighbor capability flags (phase 1: replicator discovery) */
static inline uint8_t adaptx_dc_cap_flags(uint8_t dc) {
    uint8_t f = 0;
    if (dc <= 1)                   f |= ADAPTX_FLAG_EDGE_ROUTER | ADAPTX_FLAG_NO_TRANSIT_RELAY;
    if (ADAPTX_DC_CAN_RELAY(dc))   f |= ADAPTX_FLAG_CAN_RELAY;
    if (ADAPTX_DC_CAN_GATEWAY(dc)) f |= ADAPTX_FLAG_IS_GATEWAY;
    return f;
}

/* === Compile-time configuration === */
/* All platform-specific capacities are defined once in adapt_x_config.h. */

#define ADAPTX_K_ANCHORS       3      /* Number of RTT anchor dimensions */
#ifndef ADAPTX_MAX_PACKET
#define ADAPTX_MAX_PACKET      512    /* Max UDP payload — overridden by adapt_x_config.h */
#endif
#ifndef ADAPTX_ADDR_SIZE
#define ADAPTX_ADDR_SIZE       18     /* IPv6(16) + Port(2); 6B for IPv4 */
#endif
/* ADAPTX_BLOOM_BITS is defined below after adaptx_bloom_t is selected */

/* === Hub avoidance === */
#define ADAPTX_HUB_AVOIDANCE_PENALTY 20  /* Scoring penalty for overloaded hubs */
#define ADAPTX_HUB_LOAD_THRESHOLD   80   /* Load % above which hub penalty applies */

/* === Virtual Networks (VNET) === */
#define ADAPTX_VNET_SYNC_MS            10000 /* Member sync interval */

/* Max members to include in VNET_MEMBERS_RSP (bounded gossip) */
#ifndef ADAPTX_VNET_SAMPLE_MAX
#define ADAPTX_VNET_SAMPLE_MAX         16
#endif

/* VNET shard count for scalable membership */
#ifndef ADAPTX_VNET_SHARDS
#define ADAPTX_VNET_SHARDS             8
#endif
#define ADAPTX_VNET_BCAST_BATCH        8     /* Max unicasts per tick for broadcast */
#define ADAPTX_VNET_MEMBER_TIMEOUT_SEC 120   /* Expire members not seen */
#define ADAPTX_VNET_ANCHORS            3     /* Number of rendezvous anchors */

/* === 128-bit types (must be declared before structs that use them) === */
typedef struct { uint64_t lo; uint64_t hi; } adaptx_id128_t;
typedef struct { uint64_t lo; uint64_t hi; } adaptx_holo128_t;
typedef struct { uint64_t lo; uint64_t hi; } adaptx_bloom128_t;
typedef adaptx_id128_t    adaptx_id_t;
typedef adaptx_holo128_t  adaptx_holo_t;

/*
 * Bloom filter type selection:
 *
 *   ESP32 / MCU_STD → 128-bit Bloom (16 bytes)
 *     FPR @12 elems, k=4: ~10%
 *     FPR @24 elems, k=4: ~28%
 *
 *   Desktop / Server  → 256-bit Bloom (32 bytes)
 *     FPR @64 elems, k=4: ~16%  (vs 72% for 128-bit @64 elems)
 *     FPR @24 elems, k=4:  ~2%  (much better tiebreaking in routing)
 *     Ricci curvature signal significantly stronger at large neighbor counts.
 *
 * adaptx_bloom_t is the "current platform" type used throughout the core.
 * adaptx_bloom256_t is always available for explicit use (e.g. Desktop API).
 */
typedef struct { uint64_t w0; uint64_t w1; uint64_t w2; uint64_t w3; } adaptx_bloom256_t;

#if defined(ADAPTX_PROFILE_ESP32) || defined(ADAPTX_PROFILE_MCU_STD)
    typedef adaptx_bloom128_t adaptx_bloom_t;
    #undef  ADAPTX_BLOOM_BITS
    #define ADAPTX_BLOOM_BITS 128
#else
    /* Desktop/Server: use 256-bit Bloom */
    typedef adaptx_bloom256_t adaptx_bloom_t;
    #undef  ADAPTX_BLOOM_BITS
    #define ADAPTX_BLOOM_BITS 256
#endif

/* ═══════════════════════════════════════════
 * Bloom filter inline helpers (shared by scoring.c and routing.c)
 *
 * Placed here — after adaptx_bloom_t is fully defined.
 * static inline → each TU gets its own copy, no ODR issues.
 * Supports both 128-bit (ESP32/MCU) and 256-bit (Desktop) via ADAPTX_BLOOM_BITS.
 * ═══════════════════════════════════════════ */

static inline void adaptx_bloom_set_bit(adaptx_bloom_t* b, uint8_t pos) {
#if ADAPTX_BLOOM_BITS == 256
    uint8_t word = pos >> 6;
    uint8_t bit  = pos & 0x3F;
    switch (word) {
        case 0: b->w0 |= (1ULL << bit); break;
        case 1: b->w1 |= (1ULL << bit); break;
        case 2: b->w2 |= (1ULL << bit); break;
        default:b->w3 |= (1ULL << bit); break;
    }
#else
    if (pos < 64) b->lo |= (1ULL << pos); else b->hi |= (1ULL << (pos - 64));
#endif
}

static inline int adaptx_bloom_test_bit(const adaptx_bloom_t* b, uint8_t pos) {
#if ADAPTX_BLOOM_BITS == 256
    uint8_t word = pos >> 6;
    uint8_t bit  = pos & 0x3F;
    switch (word) {
        case 0: return (int)((b->w0 >> bit) & 1);
        case 1: return (int)((b->w1 >> bit) & 1);
        case 2: return (int)((b->w2 >> bit) & 1);
        default:return (int)((b->w3 >> bit) & 1);
    }
#else
    if (pos < 64) return (int)((b->lo >> pos) & 1);
    return (int)((b->hi >> (pos - 64)) & 1);
#endif
}

/* Truncate 128-bit HoloID to 32-bit for wire header dst_id field.
 * XOR-folds all 4 bytes of both words for uniform distribution. */
static inline uint32_t adaptx_holo_truncate32(adaptx_holo_t h) {
    return (uint32_t)(h.lo & 0xFFFFFFFF)
         ^ (uint32_t)(h.lo >> 32)
         ^ (uint32_t)(h.hi & 0xFFFFFFFF)
         ^ (uint32_t)(h.hi >> 32);
}

/* Check if a bloom filter is empty (all zeros) — works for both 128 and 256 bit. */
#if ADAPTX_BLOOM_BITS == 256
#define ADAPTX_BLOOM_EMPTY(b) ((b).w0 == 0 && (b).w1 == 0 && (b).w2 == 0 && (b).w3 == 0)
#else
#define ADAPTX_BLOOM_EMPTY(b) ((b).lo == 0 && (b).hi == 0)
#endif

/* Compute 4 independent hash positions for a HoloID in range 0..(ADAPTX_BLOOM_BITS-1).
 * Each hash mixes both lo and hi words via distinct Knuth multiplicative constants. */
static inline void adaptx_bloom_hash_positions(adaptx_holo_t id,
                                                uint8_t* p0, uint8_t* p1,
                                                uint8_t* p2, uint8_t* p3) {
    uint64_t h0 = id.lo ^ id.hi;
    uint64_t h1 = id.lo ^ (id.hi >> 17) ^ (id.hi << 47);
    uint64_t h2 = (id.lo >> 13) ^ id.hi;
    uint64_t h3 = (id.lo << 7)  ^ (id.hi >> 31);

    h0 = (h0 ^ (h0 >> 30)) * 0xBF58476D1CE4E5B9ULL; h0 ^= h0 >> 27;
    h1 = (h1 ^ (h1 >> 30)) * 0x94D049BB133111EBULL; h1 ^= h1 >> 27;
    h2 = (h2 ^ (h2 >> 30)) * 0xBF58476D1CE4E5B9ULL; h2 ^= h2 >> 27;
    h3 = (h3 ^ (h3 >> 30)) * 0x94D049BB133111EBULL; h3 ^= h3 >> 27;

#if ADAPTX_BLOOM_BITS == 256
    *p0 = (uint8_t)(h0 & 0xFF);   /* 0..255 */
    *p1 = (uint8_t)(h1 & 0xFF);
    *p2 = (uint8_t)(h2 & 0xFF);
    *p3 = (uint8_t)(h3 & 0xFF);
#else
    *p0 = (uint8_t)(h0 & 0x7F);   /* 0..127 */
    *p1 = (uint8_t)(h1 & 0x7F);
    *p2 = (uint8_t)(h2 & 0x7F);
    *p3 = (uint8_t)(h3 & 0x7F);
#endif
}

/* Pending outbound multicast (phase 1, ZeroTier Multicaster pattern).
 * A broadcast lives here until ADAPTX_VNET_BCAST_TIMEOUT_MS so members
 * learned late still receive it via send-if-new flush. */
typedef struct {
    uint8_t     active;
    uint32_t    vnet_id;
    adaptx_holo_t src_holo;
    uint32_t    seq;
    uint32_t    created_ms;
    uint8_t     limit;                              /* max recipients for this packet */
    adaptx_holo_t sent[ADAPTX_VNET_TX_SENTLOG];     /* dedup log: already sent to */
    uint8_t     sent_count;
    uint8_t     payload[ADAPTX_MAX_PACKET];         /* full VNET_BROADCAST wire packet */
    uint16_t    payload_len;
} adaptx_vnet_tx_t;

typedef struct {
    uint32_t    vnet_id;
    adaptx_holo_t members[ADAPTX_MAX_VNET_MEMBERS];    /* 128-bit holo_id of members */
    uint16_t    member_last_seen[ADAPTX_MAX_VNET_MEMBERS]; /* seconds */
    uint8_t     member_count;
    uint8_t     active;      /* slot in use (tracking or member) */
    uint8_t     is_member;   /* 1 = this node is a member of the VNET */
    uint32_t    bcast_seq;   /* our broadcast seq counter */
    /* Dedup ring: track last seen seq per source */
    adaptx_holo_t seen_src[ADAPTX_VNET_SEEN_SIZE];
    uint32_t      seen_seq[ADAPTX_VNET_SEEN_SIZE];
    uint8_t     seen_count;
    uint16_t    leave_until_sec; /* grace period to avoid immediate rejoin */
    /* Pending multicast queue (phase 1) */
    adaptx_vnet_tx_t tx_queue[ADAPTX_VNET_TX_QUEUE];
    uint8_t     tx_count;
    uint32_t    last_gather_ms;   /* throttle for explicit GATHER_REQ */
    uint32_t    last_greet_ms;    /* throttle for opportunistic greet replies */
    uint32_t    last_tx_retry_ms; /* throttle for tick retry of pending queue */
    /* Replicator offload (phase 1): best server-class member, auto-selected */
    adaptx_holo_t replicator;
    uint8_t     replicator_valid;
} adaptx_vnet_t;

/* === Basic types === */
/* 128-bit types are declared above (before adaptx_vnet_t) */

/* 128-bit helper macros */
#define ADAPTX_HOLO_ZERO   ((adaptx_holo_t){0, 0})
#define ADAPTX_ID_ZERO     ((adaptx_id_t){0, 0})
#define ADAPTX_HOLO_EQ(a,b) ((a).lo == (b).lo && (a).hi == (b).hi)
#define ADAPTX_HOLO_XOR(a,b) ((adaptx_holo_t){(a).lo ^ (b).lo, (a).hi ^ (b).hi})

/* === Device classes === */

typedef enum {
    ADAPTX_DEV_MCU_MIN  = 0,   /* 16 neighbors, no relay */
    ADAPTX_DEV_MCU_STD  = 1,   /* 24 neighbors, can relay */
    ADAPTX_DEV_MOBILE   = 2,   /* 32 neighbors, can relay */
    ADAPTX_DEV_DESKTOP  = 3,   /* 128 neighbors, can relay */
    ADAPTX_DEV_SERVER   = 4,   /* 256 neighbors, gateway */
} adaptx_device_class_t;

/* === Node state === */

typedef enum {
    ADAPTX_STATE_INIT          = 0,
    ADAPTX_STATE_JOINING       = 1,
    ADAPTX_STATE_DISCOVERING   = 2,   /* Discovering anchors */
    ADAPTX_STATE_COMPUTING     = 3,   /* Computing HoloID */
    ADAPTX_STATE_BUILDING      = 4,   /* Building neighbor table */
    ADAPTX_STATE_ONLINE        = 5,
    ADAPTX_STATE_DEGRADED      = 6,   /* Lost >50% neighbors */
} adaptx_state_t;

/* === NeighborEntry — 24 bytes === */

typedef struct __attribute__((packed)) {
    adaptx_holo_t  holo_id;      /* 16B — 128-bit Hilbert coordinate */
    uint16_t       rtt_ema;      /* 2B — RTT EMA in 0.1ms units (0..6553ms) */
    uint16_t       last_seen;    /* 2B — seconds since node boot (wraps at 65535) */
    uint8_t        load;         /* 1B — self-reported load 0..255 */
    int8_t         curvature;    /* 1B — Ricci curvature estimate -128..+127 */
    uint8_t        flags;        /* 1B — see ADAPTX_FLAG_* */
    uint8_t        subnet_id;    /* 1B — subnet identifier */
    uint64_t       node_id_lo;   /* 8B — peer NodeID low 64 bits for Chord ring routing.
                                  *      Used as ring_position when RTT data unavailable
                                  *      (LAN/embedded scenario without geo-diversity). */
} adaptx_neighbor_t;  /* 32 bytes total */

/* Flags bitmask (deprecated NAT flags kept for future use) */
#define ADAPTX_FLAG_NAT_NONE     0x00
#define ADAPTX_FLAG_NAT_FULL     0x10

/* ICE states */
#define ADAPTX_ICE_OFF           0
#define ADAPTX_ICE_INIT          1
#define ADAPTX_ICE_GATHER        2
#define ADAPTX_ICE_CHECK         3
#define ADAPTX_ICE_CONNECTED     4
#define ADAPTX_FLAG_NAT_RESTR    0x20
#define ADAPTX_FLAG_NAT_SYMM     0x30
#define ADAPTX_FLAG_NAT_MASK     0x30

/* === Neighbor Table === */

typedef struct {
    adaptx_neighbor_t  entries[ADAPTX_MAX_NEIGHBORS];
    uint8_t            count;
    adaptx_holo_t      self_holo;      /* Owner HoloID for accurate CLZ distance-bucket eviction */
    adaptx_bloom_t     my_bloom;       /* Bloom filter (128-bit on ESP32/MCU, 256-bit on Desktop) */
    uint32_t           ring_position;  /* My position on Chord ring */
    uint8_t            ring_mode;      /* 0 = HoloID ring, 1 = NodeID ring (LAN fallback) */
    int8_t             ring_successor_idx;  /* Index in entries[], -1 = none */
} adaptx_neighbor_table_t;

/* NAT traversal state (platform-independent) */
typedef struct {
    uint8_t  public_addr[ADAPTX_ADDR_SIZE];
    uint8_t  public_addr_len;
    uint8_t  nat_status;          /* ADAPTX_FLAG_NAT_* */
    uint32_t last_probe_ms;
    uint32_t last_keepalive_ms;
} adaptx_nat_state_t;

/* === UDP Hole Punch state ===
 * Coordinated punch: both peers send to each other's srflx simultaneously.
 * Signaling (exchange of srflx) is done via relay/routing layer.
 */
#define ADAPTX_PUNCH_MAX_PEERS   4   /* Simultaneous punch attempts */
#define ADAPTX_PUNCH_RETRIES     8   /* Punch probes per attempt */
#define ADAPTX_PUNCH_INTERVAL_MS 200 /* ms between probes */

typedef enum {
    ADAPTX_PUNCH_IDLE      = 0,
    ADAPTX_PUNCH_PROBING   = 1,  /* Sending punch probes */
    ADAPTX_PUNCH_SUCCESS   = 2,  /* Direct path established */
    ADAPTX_PUNCH_FAILED    = 3,  /* Fell back to relay */
} adaptx_punch_state_t;

typedef struct {
    uint8_t  peer_addr[ADAPTX_ADDR_SIZE];  /* Peer srflx addr */
    uint8_t  peer_addr_len;
    adaptx_holo_t peer_holo;              /* Peer HoloID (128-bit) */
    uint8_t  state;                        /* adaptx_punch_state_t */
    uint8_t  retries_left;
    uint32_t last_probe_ms;
    uint32_t started_ms;
} adaptx_punch_peer_t;

typedef struct {
    adaptx_punch_peer_t peers[ADAPTX_PUNCH_MAX_PEERS];
    uint8_t             count;
} adaptx_punch_state_table_t;

/* === TURN relay state ===
 * When hole punch fails, traffic is forwarded via a relay node.
 * The relay node is discovered from neighbor table (ADAPTX_FLAG_CAN_RELAY).
 */
#define ADAPTX_RELAY_MAX_PEERS   4   /* Max simultaneous relay sessions */
#define ADAPTX_RELAY_TTL_SEC     120 /* Relay session lifetime */

/* === Retransmission & Congestion Control (v10b) ===
 * Bounded single-retry mode:
 * - ADAPTX_RETX_MAX=1 keeps static RAM minimal on ESP32 (~552 B).
 * - ADAPTX_RETX_MAX_RETRIES=1 avoids radio storms/battery drain on lossy Wi-Fi.
 * - Multi-hop ROUTE_ACK forwarding + 8-slot FNV-1a dedup ring (64 B) prevent
 *   duplicate application delivery when an ACK is delayed or lost.
 */
#ifndef ADAPTX_RETX_MAX
#define ADAPTX_RETX_MAX          1
#endif
#define ADAPTX_RETX_TIMEOUT_MS   1000
#ifndef ADAPTX_RETX_MAX_RETRIES
#define ADAPTX_RETX_MAX_RETRIES  1
#endif
#define ADAPTX_RETX_BACKOFF_MS   100

typedef struct {
    adaptx_holo_t dst_holo;       /* Destination HoloID */
    uint8_t      dst_addr[ADAPTX_ADDR_SIZE];
    uint8_t      dst_addr_len;
    uint8_t      data[ADAPTX_MAX_PACKET];
    uint16_t     data_len;
    uint32_t     first_send_ms;   /* Timestamp of first send */
    uint32_t     last_send_ms;    /* Timestamp of last send */
    uint32_t     msg_id;          /* Per-message correlation ID (0 = legacy); fits in trailing padding */
    uint8_t      retries;         /* Number of retransmission attempts */
    uint8_t      active;          /* 1 = pending, 0 = free slot */
} adaptx_pending_packet_t;

typedef struct {
    adaptx_holo_t peer_holo;              /* Remote peer HoloID (128-bit) */
    uint8_t  peer_addr[ADAPTX_ADDR_SIZE];  /* Peer's last known relay addr */
    uint8_t  relay_nb_idx;                 /* Index in neighbor table */
    uint32_t established_ms;
    uint32_t last_used_ms;
    uint8_t  active;
} adaptx_relay_session_t;

typedef struct {
    adaptx_relay_session_t sessions[ADAPTX_RELAY_MAX_PEERS];
    uint8_t                count;
} adaptx_relay_table_t;

/* === ChaCha20 E2E encryption state ===
 * Key exchange: per-neighbor Noise IK static X25519 identities; no shared network secret.
 * Each neighbor gets a symmetric session key (32 bytes).
 * Nonce is 12 bytes: 4B node_id + 8B packet counter.
 * Platform-independent: pure C, no external crypto libs.
 */

/* Optional ICE (STUN/ICE) state, enabled on capable platforms */
typedef struct {
    uint8_t  enabled;           /* 0=off (ESP32), 1=on */
    uint8_t  state;             /* ICE_STATE_* */
    uint8_t  retries;
    uint8_t  pad0;
    uint32_t last_step_ms;
    uint32_t last_keepalive_ms; /* last successful STUN response */
    uint32_t stun_pending_since_ms;
    uint8_t  stun_retry_count;
    uint8_t  srflx_addr[ADAPTX_ADDR_SIZE];
    uint8_t  srflx_len;
    uint8_t  relay_addr[ADAPTX_ADDR_SIZE];
    uint8_t  relay_len;
    uint8_t  stun_server[ADAPTX_ADDR_SIZE];
    uint8_t  stun_len;
    uint8_t  stun_txid[12];
    uint8_t  stun_pending;
} adaptx_ice_state_t;

/* NAT keep-alive interval — may be overridden by adapt_x_config.h per platform */
#ifndef ADAPTX_KEEPALIVE_INTERVAL_MS
#define ADAPTX_KEEPALIVE_INTERVAL_MS  15000  /* 15s — conservative UDP NAT mapping refresh */
#endif

/* === Routing result === */

typedef struct {
    int8_t   next_hop_idx;   /* Index in neighbor table, -1 = not found */
    uint8_t  strategy;       /* 1=greedy, 2=xor, 3=ring, 4=chord */
    bool     via_relay;      /* Whether next hop requires relay */
} adaptx_route_result_t;

/* === Control packet max size ===
 * PING, PONG, JOIN, STUN, SEED_PING/PONG, NAT_PROBE, ANCHOR_REQ/RSP:
 *   header(20) + holo(16) + bloom(16) + rtt(2) + misc(10) = ~64B max.
 * We use 80B to have margin for future fields.
 * Control packets NEVER carry application payload.
 *
 * Savings vs full outgoing_t:
 *   ESP32  (MAX_PACKET=256): 265B - 88B = 177B per slot saved; 4 data slots @ 265B = 1060B
 *   MCU_STD(MAX_PACKET=512): 521B - 88B = 433B per slot saved; 8 data slots @ 521B = 4168B
 *   Desktop(MAX_PACKET=512): same as MCU_STD
 *
 * Profile outbox RAM:
 *   ESP32:   8×88B + 4×265B = 704B + 1060B  = 1764B (was 4×521=2084B → saves 15%, 2× more data slots)
 *   MCU_STD: 16×88B + 8×521B = 1408B + 4168B = 5576B (was 16×521=8336B → saves 33%)
 *   Desktop: 32×88B + 16×521B = 2816B + 8336B = 11152B
 */
#define ADAPTX_CTRL_MAX_PACKET   80

/* Queue capacities are defined centrally in adapt_x_config.h. */

/* Control slot: compact structure for PING/PONG/JOIN/STUN/BEACON packets */
typedef struct {
    uint8_t  addr[ADAPTX_ADDR_SIZE];
    uint8_t  data[ADAPTX_CTRL_MAX_PACKET];
    uint8_t  data_len;   /* uint8_t sufficient: max 80B fits in uint8 */
    uint8_t  addr_len;
} adaptx_ctrl_slot_t;   /* 6 + 80 + 1 + 1 = 88 bytes */

/* === Outgoing packet (core → platform) === */
/* Used for DATA/ROUTE/VNET packets that carry full application payload */

typedef struct {
    uint8_t  addr[ADAPTX_ADDR_SIZE];
    uint8_t  data[ADAPTX_MAX_PACKET];
    uint16_t data_len;
    uint8_t  addr_len;
} adaptx_outgoing_t;

/* === Delivered message (core → application) === */

typedef struct {
    uint8_t  from_addr[ADAPTX_ADDR_SIZE];
    uint8_t  data[ADAPTX_MAX_PACKET];
    uint16_t data_len;
    uint8_t  from_addr_len;
} adaptx_delivered_t;

/* === Statistics === */

typedef struct {
    uint32_t packets_sent;
    uint32_t packets_received;
    uint32_t packets_forwarded;
    uint32_t routes_success;
    uint32_t routes_failed;
    uint8_t  neighbor_count;
    uint8_t  state;
    uint16_t uptime_sec;
    /* VNET diagnostics */
    uint32_t vnet_join_sent;      /* VNET_JOIN packets sent to anchors */
    uint32_t vnet_join_failed;    /* VNET_JOIN send failures */
    uint32_t vnet_join_recv;      /* VNET_JOIN packets received */
    uint32_t vnet_rsp_sent;       /* MEMBERS_RSP packets sent (direct reply) */
    uint32_t vnet_rsp_received;   /* MEMBERS_RSP received */
    uint32_t vnet_anchors_reached; /* Successfully reached anchor */
    uint32_t vnet_broadcast_sent;  /* Broadcast attempts */
    uint32_t vnet_broadcast_fallback; /* Fallback flood used */
    /* HoloID diagnostics */
    uint8_t  holoid_computed;      /* 1 = HoloID switched to RTT+jitter based */
    uint8_t  anchors_discovered;   /* Number of RTT anchors found */
    uint16_t anchor_rtt[ADAPTX_K_ANCHORS]; /* RTT to each anchor (ms) */
    /* Congestion & Retransmission diagnostics */
    uint32_t outbox_blocked;      /* Data outbox full - packet dropped */
    uint32_t retransmit_sent;     /* Retransmissions attempted */
    uint32_t retransmit_failed;   /* Retransmissions exhausted (gave up) */
    uint32_t congestion_signal;   /* Backpressure signaled to upper layer */
    /* VNET flood diagnostics */
    uint32_t vnet_flood_sent;     /* VNET_JOIN direct-to-neighbor pushes */
    uint32_t vnet_flood_failed;   /* VNET_JOIN neighbor push drops */
    uint32_t vnet_tick_count;     /* VNET sync tick entries */
    uint32_t vnet_tick_state;     /* Node state when VNET tick ran (debug) */
    /* Diagnostic: per-path new-member counters (when adaptx_vnet_add_member added a new entry) */
    uint32_t vnet_new_join;       /* from VNET_JOIN handler */
    uint32_t vnet_new_rsp;        /* from VNET_MEMBERS_RSP merge */
    uint32_t vnet_new_fnrsp;      /* from FIND_NODE_RSP VNET_MEMBER path */
    uint32_t vnet_new_store;      /* from VNET_STORE handler */
    uint32_t vnet_new_req;        /* from VNET_MEMBERS_REQ handler */
    uint32_t vnet_new_bc;         /* from VNET_BROADCAST handler */
    uint32_t vnet_new_findreq;    /* from FIND_NODE_REQ_VNET handler */
    /* Pending multicast + gather diagnostics (phase 1, appended — offsets above stable) */
    uint32_t vnet_tx_queued;      /* broadcasts placed into pending queue */
    uint32_t vnet_tx_flushed;     /* pending packets delivered to late-learned members */
    uint32_t vnet_tx_expired;     /* pending packets dropped on timeout */
    uint32_t vnet_tx_evicted;     /* pending packets dropped on queue overflow (evict-oldest) */
    uint32_t vnet_gather_sent;    /* GATHER_REQ transmitted */
    uint32_t vnet_gather_recv;    /* GATHER_REQ received */
    uint32_t vnet_gather_rsp_sent; /* GATHER_RSP transmitted */
    uint32_t vnet_gather_rsp_recv; /* GATHER_RSP received */
    uint32_t vnet_new_gather;     /* new members learned via gather */
    uint32_t vnet_replicated;     /* broadcasts offloaded to replicator (single send) */
} adaptx_stats_t;

/* === Platform HAL — Hardware Abstraction Layer ===
 *
 * The platform registers callbacks so the core can signal
 * "I have a packet to send" or "I need a STUN request sent"
 * without making any direct network or timer calls.
 *
 * On ESP32: register real lwIP/UDP send + esp_timer functions.
 * In WASM:  leave NULL — platform polls adaptx_node_next_tx()
 *           and adaptx_ice_prepare_request() directly.
 *
 * All callbacks are optional (NULL = polling mode).
 */
typedef struct {
    /* Called when core has a packet ready to send.
     * dst/dst_len = destination addr (6 bytes: 4 IP + 2 port).
     * buf/len     = raw packet bytes.
     * ctx         = user context pointer. */
    void (*on_tx)(const uint8_t* dst, uint8_t dst_len,
                  const uint8_t* buf, uint16_t len,
                  void* ctx);

    /* Called when core needs a STUN Binding Request sent.
     * srv/srv_len = STUN server addr (6 bytes).
     * buf/len     = raw STUN request bytes (already built by core). */
    void (*on_stun_tx)(const uint8_t* srv, uint8_t srv_len,
                       const uint8_t* buf, uint16_t len,
                       void* ctx);

    /* === Hardware crypto callbacks (optional) ===
     *
     * If registered, core uses platform crypto instead of pure-C ChaCha20.
     * On ESP32: implement using mbedTLS (mbedtls_chachapoly_*).
     * In WASM/desktop: leave NULL — pure-C fallback is used.
     *
     * crypto_encrypt:
     *   Encrypt+authenticate buf[0..len) in-place.
     *   key     = 32-byte session key (derived by core).
     *   nonce   = 12-byte nonce (built by core).
     *   buf     = plaintext in, ciphertext+tag out.
     *   len     = plaintext length.
     *   buf_max = available buffer size (must be >= len + 16).
     *   Returns new length (len + 16) or -1 on error.
     *
     * crypto_decrypt:
     *   Decrypt+verify buf[0..len) in-place.
     *   key     = 32-byte session key.
     *   nonce   = 12-byte nonce.
     *   buf     = ciphertext+tag in, plaintext out.
     *   len     = ciphertext+tag length (plaintext_len + 16).
     *   Returns plaintext length (len - 16) or -1 on auth failure.
     */
    int32_t (*crypto_encrypt)(const uint8_t* key,
                              const uint8_t* nonce,
                              const uint8_t* aad, uint16_t aad_len,
                              uint8_t* buf, uint16_t len, uint16_t buf_max,
                              void* ctx);

    int32_t (*crypto_decrypt)(const uint8_t* key,
                              const uint8_t* nonce,
                              const uint8_t* aad, uint16_t aad_len,
                              uint8_t* buf, uint16_t len,
                              void* ctx);

    /* === Memory allocator callbacks (optional) ===
     *
     * If registered, core uses platform allocator for dynamic structures
     * (sockets, recv buffers). Enables unlimited sockets on Desktop/WASM.
     * On ESP32: implement with static pool allocator or leave NULL.
     * In WASM/desktop: register malloc/free wrappers.
     *
     * If NULL, core falls back to internal static pool (ADAPTX_SOCK_MAX).
     */
    void* (*mem_alloc)(uint32_t size, void* ctx);
    void  (*mem_free)(void* ptr, void* ctx);

    /* v11: Platform CSPRNG for X25519 private keys & cookie_secret.
     * ESP32: esp_fill_random(); Desktop: getrandom()/OS CSPRNG. */
    int32_t (*random_bytes)(uint8_t* out, uint16_t len, void* ctx);
    /* Persistent device identity: load returns 32, 0 if absent, negative on error. Store returns 0 on durable success. */
    int32_t (*identity_load)(uint8_t private_key[32], void* ctx);
    int32_t (*identity_store)(const uint8_t private_key[32], void* ctx);

    /* User context passed to every callback. */
    void* ctx;
} adaptx_platform_t;

/* ═══════════════════════════════════════════
 * NodeID → HoloID resolve cache entry (v8.1)
 *
 * Each node maintains a local table mapping stable NodeID to current HoloID.
 * Populated passively (from JOIN packets) and actively (RESOLVE_REQ/RSP).
 *
 * Size: 28 bytes per entry.
 *   ESP32  (NODE_MAP_SIZE=16): 16 × 28 = 448 B
 *   PC/WASM(NODE_MAP_SIZE=64): 64 × 28 = 1792 B
 * ═══════════════════════════════════════════ */

#ifndef ADAPTX_NODE_MAP_SIZE
  #if defined(ADAPTX_PROFILE_ESP32)
    #define ADAPTX_NODE_MAP_SIZE   16
  #elif defined(ADAPTX_PROFILE_MCU_STD)
    #define ADAPTX_NODE_MAP_SIZE   32
  #else
    #define ADAPTX_NODE_MAP_SIZE   64
  #endif
#endif

#define ADAPTX_NODE_MAP_FLAG_VALID    0x01  /* Entry holds valid data */
#define ADAPTX_NODE_MAP_FLAG_PENDING  0x02  /* RESOLVE_REQ sent, waiting for RSP */
#define ADAPTX_NODE_MAP_FLAG_STALE    0x04  /* HoloID may be outdated */
#define ADAPTX_NODE_MAP_TTL_SEC       300   /* 5 minutes before entry goes STALE */

typedef struct __attribute__((packed)) {
    uint64_t      node_id;      /* 8B — stable NodeID (lo word; hi=0 for 64-bit devices) */
    adaptx_holo_t holo_id;      /* 16B — current HoloID */
    uint16_t      age_sec;      /* 2B — seconds since last update (wraps at 65535) */
    uint8_t       flags;        /* 1B — VALID / PENDING / STALE */
    uint8_t       _pad;         /* 1B — alignment */
} adaptx_node_map_entry_t;      /* 28 bytes total */

/* === Opaque node handle === */

typedef struct adaptx_node adaptx_node_t;

/* ═══════════════════════════════════════════════════════════
 * PUBLIC API — full platform contract
 * ═══════════════════════════════════════════════════════════ */

/* --- HoloID computation from NodeID (deterministic, no network needed) --- */

/* Compute default HoloID from NodeID using splitmix64 hash.
 * This is the HoloID assigned at startup before RTT-based Hilbert computation.
 * For local/LAN devices (DIN-rail, etc.) this IS the permanent HoloID.
 * For global network nodes it may later be replaced by Hilbert(RTT).
 * Crucially: any node can compute this for any known NodeID WITHOUT network. */
ADAPTX_EXPORT("adaptx_holo_from_node_id_parts")
void adaptx_holo_from_node_id_parts(uint64_t node_id_lo, uint64_t node_id_hi,
                                     uint64_t* out_lo, uint64_t* out_hi);

/* --- NodeID → HoloID resolve API (v8.1) --- */

/* Update or insert an entry in the node's resolve cache.
 * Called automatically on incoming JOIN packets.
 * Returns index of updated entry or -1 if table full. */
ADAPTX_EXPORT("adaptx_node_map_update")
int32_t adaptx_node_map_update(adaptx_node_t* node,
                                uint64_t node_id,
                                adaptx_holo_t holo_id,
                                uint16_t now_sec);

/* WASM-friendly version: holo_id passed as two uint64 parts (avoids sret). */
ADAPTX_EXPORT("adaptx_node_map_update_parts")
int32_t adaptx_node_map_update_parts(adaptx_node_t* node,
                                      uint64_t node_id,
                                      uint64_t holo_lo,
                                      uint64_t holo_hi,
                                      uint16_t now_sec);

/* Enumerate all valid node_map entries.
 * Writes into out_buf: [node_id(8B) + holo_lo(8B) + holo_hi(8B)] * count.
 * Returns number of entries written (up to max_entries).
 * Called from C# on tick to sync WASM cache → C# cache. */
ADAPTX_EXPORT("adaptx_node_map_get_all")
int32_t adaptx_node_map_get_all(const adaptx_node_t* node,
                                  uint8_t* out_buf,
                                  int32_t max_entries);

/* Look up HoloID by NodeID. Returns 1 if found (writes to *out_holo), 0 if not found. */
ADAPTX_EXPORT("adaptx_node_map_lookup")
int32_t adaptx_node_map_lookup(const adaptx_node_t* node,
                                uint64_t node_id,
                                adaptx_holo_t* out_holo);

/* Look up HoloID parts (WASM-friendly, no pointer return).
 * Returns 1 if found and writes to out_lo/out_hi, 0 if not found. */
ADAPTX_EXPORT("adaptx_node_map_lookup_parts")
int32_t adaptx_node_map_lookup_parts(const adaptx_node_t* node,
                                      uint64_t node_id,
                                      uint64_t* out_lo,
                                      uint64_t* out_hi);

/* Send RESOLVE_REQ broadcast: "who has NodeID=X?"
 * Returns 1 if sent, 0 if no route / already pending. */
ADAPTX_EXPORT("adaptx_node_resolve_req")
int32_t adaptx_node_resolve_req(adaptx_node_t* node,
                                 uint64_t target_node_id,
                                 uint32_t now_ms);

/* Build RESOLVE_REQ wire packet into buf. Returns bytes written or -1. */
ADAPTX_EXPORT("adaptx_wire_write_resolve_req")
int32_t adaptx_wire_write_resolve_req(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_node_id,
                                       uint64_t target_node_id);

/* Build RESOLVE_RSP wire packet into buf. Returns bytes written or -1. */
ADAPTX_EXPORT("adaptx_wire_write_resolve_rsp")
int32_t adaptx_wire_write_resolve_rsp(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_node_id,
                                       adaptx_holo_t src_holo_id);

/* Build HOLO_UPDATE wire packet into buf. Returns bytes written or -1. */
ADAPTX_EXPORT("adaptx_wire_write_holo_update")
int32_t adaptx_wire_write_holo_update(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_node_id,
                                       adaptx_holo_t new_holo_id);

/* Parse RESOLVE_REQ. Returns 1 ok, -1 error. */
ADAPTX_EXPORT("adaptx_wire_read_resolve_req")
int32_t adaptx_wire_read_resolve_req(const uint8_t* buf, uint16_t buf_len,
                                      uint64_t* target_node_id);

/* Parse RESOLVE_RSP / HOLO_UPDATE. Returns 1 ok, -1 error. */
ADAPTX_EXPORT("adaptx_wire_read_resolve_rsp")
int32_t adaptx_wire_read_resolve_rsp(const uint8_t* buf, uint16_t buf_len,
                                      uint64_t* out_node_id,
                                      adaptx_holo_t* out_holo_id);

/* Update HoloID in neighbor table for a given NodeID (used on HOLO_UPDATE). */
void adaptx_neighbor_update_holo(adaptx_neighbor_table_t* nb,
                                  uint64_t node_id_lo,
                                  adaptx_holo_t new_holo);

/* --- Lifecycle --- */

ADAPTX_EXPORT("adaptx_create")
adaptx_node_t* adaptx_create(adaptx_id_t node_id, uint8_t device_class);

/* WASM-friendly: create node from 128-bit parts */
ADAPTX_EXPORT("adaptx_create_parts")
adaptx_node_t* adaptx_create_parts(uint64_t node_id_lo, uint64_t node_id_hi, uint8_t device_class);

ADAPTX_EXPORT("adaptx_destroy")
void adaptx_destroy(adaptx_node_t* node);

/* --- Platform registration (optional, ESP32 native use) ---
 * Call once after adaptx_create to register callbacks.
 * In WASM: omit — platform uses polling (next_tx / ice_prepare_request).
 * In ESP32: pass real send/timer functions. */
void adaptx_node_set_platform(adaptx_node_t* node, const adaptx_platform_t* platform);

/* ESP32 platform factory (defined in adapt_x_platform_esp32.c).
 * Returns a platform_t pre-configured with mbedTLS ChaCha20-Poly1305.
 * Only available when building with ESP-IDF (ADAPTX_NATIVE=1). */
#ifdef ADAPTX_NATIVE
adaptx_platform_t adaptx_esp32_platform(void);
#endif

/* --- Input: Platform → Core --- */

ADAPTX_EXPORT("adaptx_on_receive")
void adaptx_on_receive(adaptx_node_t* node,
                        const uint8_t* data, uint16_t len,
                        const uint8_t* from_addr, uint8_t addr_len,
                        uint32_t now_ms);

ADAPTX_EXPORT("adaptx_tick")
void adaptx_tick(adaptx_node_t* node, uint32_t now_ms);

ADAPTX_EXPORT("adaptx_send")
bool adaptx_send(adaptx_node_t* node,
                  adaptx_holo_t dest_holo,
                  const uint8_t* payload, uint16_t payload_len,
                  uint32_t now_ms);

/* Send by stable NodeID — works across any topology.
 * Step 1: compute HoloID = holoid_from_node_id(nodeId) deterministically.
 * Step 2: check local node_map for updated HoloID (if Hilbert switch happened).
 * Step 3: build ROUTE packet with dst_node_id embedded.
 * Step 4: intermediate nodes can correct dst_holo using their node_map.
 * Returns 1 if queued, 0 if no neighbors. */
ADAPTX_EXPORT("adaptx_send_by_node_id")
int32_t adaptx_send_by_node_id(adaptx_node_t* node,
                                 uint64_t       dst_node_id_lo,
                                 uint64_t       dst_node_id_hi,
                                 const uint8_t* payload,
                                 uint16_t       payload_len,
                                 uint32_t       now_ms);

/* --- Output: Core → Platform --- */

ADAPTX_EXPORT("adaptx_poll_outgoing")
bool adaptx_poll_outgoing(adaptx_node_t* node, adaptx_outgoing_t* out);

ADAPTX_EXPORT("adaptx_poll_delivered")
bool adaptx_poll_delivered(adaptx_node_t* node, adaptx_delivered_t* msg);

/* --- Info --- */

ADAPTX_EXPORT("adaptx_get_stats")
void adaptx_get_stats(const adaptx_node_t* node, adaptx_stats_t* stats);

ADAPTX_EXPORT("adaptx_node_get_public_addr")
int32_t adaptx_node_get_public_addr(const adaptx_node_t* node, uint8_t* out, uint8_t max_len);
ADAPTX_EXPORT("adaptx_node_set_public_addr")
int32_t adaptx_node_set_public_addr(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len);
ADAPTX_EXPORT("adaptx_node_send_nat_probe")
int32_t adaptx_node_send_nat_probe(adaptx_node_t* node, uint32_t now_ms);

/* Optional ICE (STUN/ICE) API */
ADAPTX_EXPORT("adaptx_ice_enable")
int32_t adaptx_ice_enable(adaptx_node_t* node, uint8_t enabled);

ADAPTX_EXPORT("adaptx_ice_step")
int32_t adaptx_ice_step(adaptx_node_t* node, uint32_t now_ms);
ADAPTX_EXPORT("adaptx_ice_prepare_request")
int32_t adaptx_ice_prepare_request(adaptx_node_t* node, uint32_t now_ms,
                                   uint8_t* out, uint16_t max_len);
ADAPTX_EXPORT("adaptx_ice_get_stun_server")
int32_t adaptx_ice_get_stun_server(const adaptx_node_t* node, uint8_t* out, uint8_t max_len);
ADAPTX_EXPORT("adaptx_ice_on_packet")
int32_t adaptx_ice_on_packet(adaptx_node_t* node, const uint8_t* data, uint16_t len, uint32_t now_ms);
ADAPTX_EXPORT("adaptx_ice_get_srflx")
int32_t adaptx_ice_get_srflx(const adaptx_node_t* node, uint8_t* out, uint8_t max_len);
ADAPTX_EXPORT("adaptx_ice_get_relay")
int32_t adaptx_ice_get_relay(const adaptx_node_t* node, uint8_t* out, uint8_t max_len);
ADAPTX_EXPORT("adaptx_ice_set_stun_server")
int32_t adaptx_ice_set_stun_server(adaptx_node_t* node, const uint8_t* addr, uint8_t len);
ADAPTX_EXPORT("adaptx_stun_build_binding_request")
int32_t adaptx_stun_build_binding_request(uint8_t* buf, uint16_t buf_len, const uint8_t* txid);
ADAPTX_EXPORT("adaptx_stun_parse_binding_response")
int32_t adaptx_stun_parse_binding_response(const uint8_t* buf, uint16_t len, uint8_t* out_addr, uint8_t* out_len);

/* --- LAN Beacon (zeroconf multicast) --- */
ADAPTX_EXPORT("adaptx_wire_write_lan_beacon")
int32_t adaptx_wire_write_lan_beacon(uint8_t* buf, uint16_t buf_len,
                                     uint64_t node_id, const uint8_t* ip4, uint16_t listen_port);
ADAPTX_EXPORT("adaptx_wire_read_lan_beacon")
int32_t adaptx_wire_read_lan_beacon(const uint8_t* buf, uint16_t len,
                                    uint8_t* out_ip4_buf, uint8_t* out_node_id_buf, uint8_t* out_port_buf);

/* --- App payload wrapper --- */
ADAPTX_EXPORT("adaptx_wire_write_app")
int32_t adaptx_wire_write_app(uint8_t* buf, uint16_t buf_len,
                              uint32_t src_id, const uint8_t* payload, uint16_t payload_len);
ADAPTX_EXPORT("adaptx_wire_read_app")
int32_t adaptx_wire_read_app(const uint8_t* buf, uint16_t buf_len,
                             const uint8_t** out_payload, uint16_t* out_len);

/* --- Bootstrap step (seed keepalive + retry state machine) --- */
ADAPTX_EXPORT("adaptx_bootstrap_step")
int32_t adaptx_bootstrap_step(adaptx_node_t* node, uint32_t now_ms);

/* --- Seed keep-alive (periodic ping to seeds) --- */
ADAPTX_EXPORT("adaptx_bootstrap_seed_keepalive")
int32_t adaptx_bootstrap_seed_keepalive(adaptx_node_t* node, uint32_t now_ms);

/* --- NAT Keep-alive --- */
ADAPTX_EXPORT("adaptx_ice_keepalive")
int32_t adaptx_ice_keepalive(adaptx_node_t* node, uint32_t now_ms);

/* --- UDP Hole Punching --- */
ADAPTX_EXPORT("adaptx_punch_start")
int32_t adaptx_punch_start(adaptx_node_t* node,
                            const uint8_t* peer_srflx, uint8_t addr_len,
                            adaptx_holo_t peer_holo, uint32_t now_ms);
ADAPTX_EXPORT("adaptx_punch_step")
int32_t adaptx_punch_step(adaptx_node_t* node, uint32_t now_ms);
ADAPTX_EXPORT("adaptx_punch_get_state")
int32_t adaptx_punch_get_state(const adaptx_node_t* node, adaptx_holo_t peer_holo);
ADAPTX_EXPORT("adaptx_punch_on_probe")
int32_t adaptx_punch_on_probe(adaptx_node_t* node,
                               const uint8_t* from_addr, uint8_t addr_len,
                               adaptx_holo_t peer_holo, uint32_t now_ms);

/* --- TURN Relay fallback --- */
ADAPTX_EXPORT("adaptx_relay_establish")
int32_t adaptx_relay_establish(adaptx_node_t* node, adaptx_holo_t peer_holo, uint32_t now_ms);
ADAPTX_EXPORT("adaptx_relay_send")
int32_t adaptx_relay_send(adaptx_node_t* node, adaptx_holo_t peer_holo,
                           const uint8_t* data, uint16_t len, uint32_t now_ms);
ADAPTX_EXPORT("adaptx_relay_get_session")
int32_t adaptx_relay_get_session(const adaptx_node_t* node, adaptx_holo_t peer_holo);

ADAPTX_EXPORT("adaptx_get_holo_id")
adaptx_holo_t adaptx_get_holo_id(const adaptx_node_t* node);

/* Safer ABI for WASM: write holo_id parts to pointers */
ADAPTX_EXPORT("adaptx_get_holo_id_parts")
void adaptx_get_holo_id_parts(const adaptx_node_t* node, uint64_t* out_lo, uint64_t* out_hi);

ADAPTX_EXPORT("adaptx_add_seed")
int32_t adaptx_add_seed(adaptx_node_t* node,
                      const uint8_t* addr, uint8_t addr_len);

/* Insert a verified bootstrap seed, evicting an unconfirmed/non-neighbor slot
 * if ADAPTX_MAX_SEEDS is already full. Returns 1 if inserted/replaced, 0 if
 * already present, -1 on invalid input. */
ADAPTX_EXPORT("adaptx_upsert_seed")
int32_t adaptx_upsert_seed(adaptx_node_t* node,
                         const uint8_t* addr, uint8_t addr_len);

/* Count neighbors with both a direct address and confirmed bidirectional PONG. */
ADAPTX_EXPORT("adaptx_count_verified_neighbors")
uint8_t adaptx_count_verified_neighbors(const adaptx_node_t* node);

/* ═══════════════════════════════════════════════════════════
 * LOW-LEVEL API — exported for unit testing via WASM
 * ═══════════════════════════════════════════════════════════ */

/* Scoring */
ADAPTX_EXPORT("adaptx_lcp")
int32_t adaptx_lcp(adaptx_holo_t a, adaptx_holo_t b);

ADAPTX_EXPORT("adaptx_score")
int32_t adaptx_score(adaptx_holo_t current_holo, adaptx_holo_t neighbor_holo,
                     adaptx_holo_t target_holo, int32_t load, int32_t curvature);

/* Extended score with relay/gateway awareness */
ADAPTX_EXPORT("adaptx_score_ext")
int32_t adaptx_score_ext(adaptx_holo_t current_holo, adaptx_holo_t neighbor_holo,
                         adaptx_holo_t target_holo, int32_t load, int32_t curvature,
                         uint8_t flags);

/* HENO v1.1 Q-Score aware scoring: extends adaptx_score() with RTT zone penalty.
 * Zone L (rtt<20ms): +32, Zone K (rtt<50ms): 0, Zone T (rtt<200ms): -32, poor: -128.
 * Prevents timeout under concurrent load by avoiding saturated hops. */
int32_t adaptx_score_with_rtt(adaptx_holo_t current_holo, adaptx_holo_t neighbor_holo,
                               adaptx_holo_t target_holo, int32_t load, int32_t curvature,
                               uint16_t rtt_ema);

/* Bloom filter */
ADAPTX_EXPORT("adaptx_bloom_overlap")
int32_t adaptx_bloom_overlap(adaptx_bloom_t bloom_a, adaptx_bloom_t bloom_b);

ADAPTX_EXPORT("adaptx_bloom_add")
adaptx_bloom_t adaptx_bloom_add(adaptx_bloom_t bloom, adaptx_holo_t id);

/* Chord ring */
ADAPTX_EXPORT("adaptx_ring_position")
uint32_t adaptx_ring_position(adaptx_holo_t id);

ADAPTX_EXPORT("adaptx_ring_position_from_node_id")
uint32_t adaptx_ring_position_from_node_id(uint64_t node_id_lo);

ADAPTX_EXPORT("adaptx_ring_distance")
uint32_t adaptx_ring_distance(uint32_t from, uint32_t to);

ADAPTX_EXPORT("adaptx_chord_closest")
int32_t adaptx_chord_closest(const adaptx_neighbor_table_t* table,
                              uint32_t my_ring_pos,
                              uint32_t target_ring_pos);

ADAPTX_EXPORT("adaptx_chord_update_successor")
void adaptx_chord_update_successor(adaptx_neighbor_table_t* table);

/* Neighbor table (operates on WASM linear memory) */
ADAPTX_EXPORT("adaptx_nb_get_table_ptr")
adaptx_neighbor_table_t* adaptx_nb_get_table_ptr(void);

ADAPTX_EXPORT("adaptx_nb_add")
int32_t adaptx_nb_add(adaptx_neighbor_table_t* table,
                       adaptx_holo_t holo_id, uint64_t node_id_lo, uint16_t rtt_ema,
                       uint8_t load, int8_t curvature, uint8_t flags, uint8_t subnet_id);

ADAPTX_EXPORT("adaptx_nb_remove")
void adaptx_nb_remove(adaptx_neighbor_table_t* table, uint8_t idx);

ADAPTX_EXPORT("adaptx_nb_find")
int32_t adaptx_nb_find(const adaptx_neighbor_table_t* table, adaptx_holo_t holo_id);

ADAPTX_EXPORT("adaptx_nb_count")
int32_t adaptx_nb_count(const adaptx_neighbor_table_t* table);

ADAPTX_EXPORT("adaptx_nb_find_worst")
int32_t adaptx_nb_find_worst(const adaptx_neighbor_table_t* table);

ADAPTX_EXPORT("adaptx_nb_expire")
int32_t adaptx_nb_expire(adaptx_neighbor_table_t* table,
                          uint16_t now_sec, uint16_t timeout_sec);

ADAPTX_EXPORT("adaptx_nb_init")
void adaptx_nb_init(adaptx_neighbor_table_t* table, uint32_t ring_pos);

ADAPTX_EXPORT("adaptx_nb_rebuild_bloom")
void adaptx_nb_rebuild_bloom(adaptx_neighbor_table_t* table);

ADAPTX_EXPORT("adaptx_nb_touch")
void adaptx_nb_touch(adaptx_neighbor_table_t* table, uint8_t idx, uint16_t now_sec);

ADAPTX_EXPORT("adaptx_nb_update_rtt")
void adaptx_nb_update_rtt(adaptx_neighbor_table_t* table, uint8_t idx, uint16_t new_rtt);

ADAPTX_EXPORT("adaptx_nb_set_self_holo")
void adaptx_nb_set_self_holo(adaptx_neighbor_table_t* table, adaptx_holo_t self_holo);

ADAPTX_EXPORT("adaptx_nb_select_closest")
uint8_t adaptx_nb_select_closest(const adaptx_neighbor_table_t* table,
                                 adaptx_holo_t target_holo,
                                 uint8_t* out_indices,
                                 uint8_t max_count);

/* ── v9b: CLZ prefix-bucket diagnostics & targeted finger probing ── */
typedef struct {
    uint8_t  unique_buckets;     /* count of distinct CLZ buckets covered */
    uint8_t  top20_covered;      /* distinct buckets in 0..19 (covers N <= 1M+) */
    uint8_t  first_empty_top20;  /* first missing bucket in 0..19, or 255 if full */
    uint32_t top24_mask;         /* bitmask of covered buckets 0..23 */
} adaptx_nb_bucket_stats_t;

ADAPTX_EXPORT("adaptx_nb_bucket_stats")
void adaptx_nb_bucket_stats(const adaptx_neighbor_table_t* table,
                            adaptx_nb_bucket_stats_t* out);

ADAPTX_EXPORT("adaptx_nb_make_bucket_probe")
adaptx_holo_t adaptx_nb_make_bucket_probe(adaptx_holo_t self_holo, uint8_t bucket);

/* ── v9b: Zero-allocation iterative Kademlia lookup frontier (alpha=3, K=8) ── */
#ifndef ADAPTX_LOOKUP_K
#define ADAPTX_LOOKUP_K      48 /* v9c: verified +13% delivery @ 10k vs K=16, 0B static BSS */
#endif
#define ADAPTX_LOOKUP_ALPHA  3

typedef enum {
    ADAPTX_LOOKUP_UNQUERIED = 0,
    ADAPTX_LOOKUP_INFLIGHT  = 1,
    ADAPTX_LOOKUP_QUERIED   = 2,
    ADAPTX_LOOKUP_FAILED    = 3
} adaptx_lookup_state_t;

typedef struct {
    adaptx_holo_t holo_id;
    uint64_t      node_id_lo;
    uint8_t       addr[ADAPTX_ADDR_SIZE];
    uint8_t       addr_len;
    uint8_t       state;
} adaptx_lookup_entry_t;

typedef struct {
    adaptx_holo_t         target_holo;
    uint8_t               count;
    uint8_t               round;
    uint8_t               max_rounds;
    adaptx_lookup_entry_t entries[ADAPTX_LOOKUP_K];
} adaptx_lookup_t;

void    adaptx_lookup_init(adaptx_lookup_t* lkp, adaptx_holo_t target, uint8_t max_rounds);
uint8_t adaptx_lookup_add_candidate(adaptx_lookup_t* lkp, adaptx_holo_t holo,
                                    uint64_t node_id_lo, const uint8_t* addr, uint8_t addr_len);
uint8_t adaptx_lookup_next_queries(adaptx_lookup_t* lkp, uint8_t alpha, uint8_t* out_indices);
void    adaptx_lookup_mark_queried(adaptx_lookup_t* lkp, uint8_t idx);
void    adaptx_lookup_mark_failed(adaptx_lookup_t* lkp, uint8_t idx);
void    adaptx_lookup_mark_queried_id(adaptx_lookup_t* lkp, uint64_t node_id_lo);
void    adaptx_lookup_mark_failed_id(adaptx_lookup_t* lkp, uint64_t node_id_lo);

/* ── v9c/v12: Compact FIND_NODE_RSP (24B IPv4 legacy + dual-stack IPv4/IPv6 tagged) ── */
typedef struct {
    adaptx_holo_t holo_id;
    uint8_t       addr[6];   /* IPv4[4] + port_BE[2] */
    uint8_t       flags;
    uint8_t       rtt_q;     /* RTT quantized in 4ms units (0..1020ms) */
} adaptx_compact_peer_t;

typedef struct {
    adaptx_holo_t holo_id;
    uint8_t       addr[ADAPTX_ADDR_SIZE]; /* 6B IPv4:port or 18B IPv6:port */
    uint8_t       addr_len;
    uint8_t       flags;
    uint8_t       rtt_q;
} adaptx_compact_peer_ds_t;

int32_t adaptx_wire_write_find_node_rsp_compact(uint8_t* buf, uint16_t buf_len,
                                                uint64_t sender_id_lo,
                                                const adaptx_compact_peer_t* peers,
                                                uint8_t count);
int32_t adaptx_wire_read_find_node_rsp_compact(const uint8_t* buf, uint16_t buf_len,
                                               uint64_t* out_sender_id_lo,
                                               adaptx_compact_peer_t* out_peers,
                                               uint8_t max_peers);
int32_t adaptx_wire_write_find_node_rsp_compact_ds(uint8_t* buf, uint16_t buf_len,
                                                   uint64_t sender_id_lo,
                                                   const adaptx_compact_peer_ds_t* peers,
                                                   uint8_t count);
int32_t adaptx_wire_read_find_node_rsp_compact_ds(const uint8_t* buf, uint16_t buf_len,
                                                  uint64_t* out_sender_id_lo,
                                                  adaptx_compact_peer_ds_t* out_peers,
                                                  uint8_t max_peers);

/* ── v9c/v12: Direct Shortcut Cache (dual-stack 1-hop fast path for repeat peers) ── */
#define ADAPTX_SHORTCUT_SLOTS 8
#define ADAPTX_SHORTCUT_TTL_S 120

typedef struct {
    adaptx_holo_t dst_holo;
    uint8_t       addr[ADAPTX_ADDR_SIZE];
    uint8_t       addr_len;
    uint16_t      rtt_ms;
    uint16_t      last_ok_sec;
    uint8_t       valid;
    uint8_t       hits;
} adaptx_shortcut_entry_t;

typedef struct {
    adaptx_shortcut_entry_t entries[ADAPTX_SHORTCUT_SLOTS];
    uint32_t                total_hits;
    uint32_t                total_misses;
} adaptx_shortcut_cache_t;

void    adaptx_shortcut_init(adaptx_shortcut_cache_t* c);
void    adaptx_shortcut_put(adaptx_shortcut_cache_t* c, adaptx_holo_t dst,
                            const uint8_t addr[6], uint16_t rtt_ms, uint16_t now_sec);
void    adaptx_shortcut_put_ex(adaptx_shortcut_cache_t* c, adaptx_holo_t dst,
                               const uint8_t* addr, uint8_t addr_len,
                               uint16_t rtt_ms, uint16_t now_sec);
int32_t adaptx_shortcut_get(adaptx_shortcut_cache_t* c, adaptx_holo_t dst,
                            uint16_t now_sec, uint8_t out_addr[6]);
int32_t adaptx_shortcut_get_ex(adaptx_shortcut_cache_t* c, adaptx_holo_t dst,
                               uint16_t now_sec, uint8_t* out_addr, uint8_t* out_len);
void    adaptx_shortcut_invalidate(adaptx_shortcut_cache_t* c, adaptx_holo_t dst);

/* ── v10/v12: Dual-stack address helpers, anti-Sybil (/24 & /64), RL (128B) & cookie ── */
typedef struct {
    uint64_t ip_hash;        /* FNV-1a 64-bit hash of IPv4(4) or IPv6(16), port excluded */
    uint16_t window_start_s;
    uint8_t  count;
    uint8_t  ip_len_used;    /* 0=unused, 4=IPv4, 16=IPv6 */
} adaptx_find_rl_entry_t;

typedef struct {
    adaptx_find_rl_entry_t entries[ADAPTX_FIND_RL_SLOTS];
} adaptx_find_rl_t;

uint8_t adaptx_ip4_is_lan(const uint8_t ip4[4]);
uint8_t adaptx_ip6_is_lan(const uint8_t ip6[16]);
uint8_t adaptx_addr_is_v4_mapped(const uint8_t* addr, uint8_t addr_len);
void    adaptx_addr_normalize(uint8_t* addr, uint8_t* addr_len);
uint8_t adaptx_addr_is_lan(const uint8_t* addr, uint8_t addr_len);
uint8_t adaptx_addr_eq(const uint8_t* a, uint8_t al, const uint8_t* b, uint8_t bl);
uint8_t adaptx_addr_same_subnet(const uint8_t* a, uint8_t al, const uint8_t* b, uint8_t bl);
uint8_t adaptx_addr_is_valid(uint8_t addr_len);
uint8_t adaptx_rate_limit_check(adaptx_find_rl_t* rl, const uint8_t ip4[4], uint32_t now_ms);
uint8_t adaptx_rate_limit_check_addr(adaptx_find_rl_t* rl, const uint8_t* addr, uint8_t addr_len, uint32_t now_ms);
void    adaptx_cookie_make(uint32_t secret, const uint8_t ip4[4], uint16_t port_be,
                           uint32_t time_bucket, uint8_t out_cookie[8]);
uint8_t adaptx_cookie_verify(uint32_t secret, const uint8_t ip4[4], uint16_t port_be,
                             uint32_t now_bucket, const uint8_t cookie[8]);
void    adaptx_cookie_make_addr(uint32_t secret, const uint8_t* addr, uint8_t addr_len,
                                uint32_t time_bucket, uint8_t out_cookie[8]);
uint8_t adaptx_cookie_verify_addr(uint32_t secret, const uint8_t* addr, uint8_t addr_len,
                                  uint32_t now_bucket, const uint8_t cookie[8]);
uint8_t adaptx_node_check_subnet(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len);
uint8_t adaptx_node_check_subnet24(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len);
int32_t adaptx_node_shortcut_get(adaptx_node_t* node, adaptx_holo_t dst,
                                 uint32_t now_ms, uint8_t out_addr[6]);
int32_t adaptx_node_shortcut_get_ex(adaptx_node_t* node, adaptx_holo_t dst,
                                    uint32_t now_ms, uint8_t* out_addr, uint8_t* out_len);
void    adaptx_node_make_cookie_addr(const adaptx_node_t* node, const uint8_t* addr,
                                     uint8_t addr_len, uint32_t now_ms, uint8_t out_cookie[8]);
uint8_t adaptx_node_verify_cookie_addr(const adaptx_node_t* node, const uint8_t* addr,
                                       uint8_t addr_len, uint32_t now_ms, const uint8_t cookie[8]);
uint32_t adaptx_node_get_dedup_drops(const adaptx_node_t* node);
void    adaptx_node_get_security_stats(const adaptx_node_t* node,
                                       uint32_t* out_sybil_drops,
                                       uint32_t* out_rl_drops,
                                       uint32_t* out_shortcut_hits);

/* ── v11: Standalone constant-time X25519 (RFC 7748) & wired node APIs ── */
int32_t adaptx_x25519_scalarmult(uint8_t out[32],
                                 const uint8_t scalar[32],
                                 const uint8_t point[32]);
ADAPTX_EXPORT("adaptx_x25519_public")
int32_t adaptx_x25519_public(uint8_t out_pub[32], const uint8_t priv[32]);
int32_t adaptx_x25519_shared(uint8_t out_shared[32],
                             const uint8_t priv[32],
                             const uint8_t peer_pub[32]);
/* Noise IK handshake state. The private fields are transient and must be
 * wiped after a handshake completes or is abandoned. Session keys are copied
 * out by the finish/respond APIs; they are not retained in this state. */
typedef struct {
    uint8_t  h[32];
    uint8_t  ck[32];
    uint8_t  key[32];
    uint64_t nonce;
    uint8_t  has_key;
    uint8_t  role;
    uint8_t  phase;
    uint8_t  reserved;
    uint8_t  local_static_priv[32];
    uint8_t  local_ephemeral_priv[32];
    uint8_t  remote_static_pub[32];
} adaptx_noise_ik_state_t;

ADAPTX_EXPORT("adaptx_noise_ik_initiator_start")
int32_t adaptx_noise_ik_initiator_start(
    adaptx_noise_ik_state_t* state,
    const uint8_t local_static_priv[32], const uint8_t local_static_pub[32],
    const uint8_t responder_static_pub[32], const uint8_t ephemeral_priv[32],
    const uint8_t* payload, uint16_t payload_len,
    uint8_t* message1, uint16_t message1_max);

ADAPTX_EXPORT("adaptx_noise_ik_responder_respond")
int32_t adaptx_noise_ik_responder_respond(
    adaptx_noise_ik_state_t* state,
    const uint8_t responder_static_priv[32], const uint8_t responder_static_pub[32],
    const uint8_t ephemeral_priv[32],
    const uint8_t* message1, uint16_t message1_len,
    const uint8_t* payload, uint16_t payload_len,
    uint8_t* message2, uint16_t message2_max,
    uint8_t peer_static_pub[32],
    uint8_t* peer_payload, uint16_t peer_payload_max, uint16_t* peer_payload_len,
    uint8_t tx_key[32], uint8_t rx_key[32], uint8_t handshake_hash[32]);

ADAPTX_EXPORT("adaptx_noise_ik_initiator_finish")
int32_t adaptx_noise_ik_initiator_finish(
    adaptx_noise_ik_state_t* state,
    const uint8_t* message2, uint16_t message2_len,
    uint8_t* peer_payload, uint16_t peer_payload_max, uint16_t* peer_payload_len,
    uint8_t tx_key[32], uint8_t rx_key[32], uint8_t handshake_hash[32]);
void    adaptx_x25519_kdf(uint8_t out_key[32], const uint8_t shared[32],
                          const uint8_t label[12]);

int32_t adaptx_node_x25519_init(adaptx_node_t* node);
int32_t adaptx_node_x25519_set_identity(adaptx_node_t* node, const uint8_t private_key[32]);
int32_t adaptx_node_x25519_get_pubkey(const adaptx_node_t* node, uint8_t out_pub[32]);
int32_t adaptx_node_x25519_derive_session(adaptx_node_t* node,
                                          const uint8_t peer_pub[32],
                                          uint8_t out_session_key[32]);
void    adaptx_node_make_cookie(const adaptx_node_t* node, const uint8_t ip4[4],
                                uint16_t port_be, uint32_t now_ms, uint8_t out_cookie[8]);
uint8_t adaptx_node_verify_cookie(const adaptx_node_t* node, const uint8_t ip4[4],
                                  uint16_t port_be, uint32_t now_ms, const uint8_t cookie[8]);
int32_t adaptx_node_start_lookup(adaptx_node_t* node, adaptx_holo_t target_holo,
                                 uint8_t max_rounds, uint32_t now_ms);
uint8_t adaptx_node_lookup_status(const adaptx_node_t* node,
                                  adaptx_holo_t* out_best_holo,
                                  uint8_t* out_done);

int32_t adaptx_lookup_best(const adaptx_lookup_t* lkp);
uint8_t adaptx_lookup_is_done(const adaptx_lookup_t* lkp);

/* Routing */
ADAPTX_EXPORT("adaptx_find_next_hop")
int32_t adaptx_find_next_hop(const adaptx_neighbor_table_t* table,
                              adaptx_holo_t my_holo, adaptx_holo_t target_holo,
                              uint32_t target_ring_pos,
                              adaptx_bloom_t visited_bloom,
                              uint8_t hops_so_far);

/* ═══════════════════════════════════════════════════════════
 * Wire Format — serialize/deserialize packets
 * ═══════════════════════════════════════════════════════════ */

/* Packet header (20 bytes) */
typedef struct {
    uint8_t  type;
    uint8_t  flags;
    uint8_t  ttl;
    uint8_t  hop_count;
    uint64_t src_id;   /* 8B — expanded from uint32_t */
    uint64_t dst_id;   /* 8B — expanded from uint32_t */
} adaptx_packet_header_t;

/* Message types */
#define ADAPTX_MSG_PING        0x01
#define ADAPTX_MSG_PONG        0x02
#define ADAPTX_MSG_JOIN        0x10
#define ADAPTX_MSG_NEIGHBORS   0x11
#define ADAPTX_MSG_ANCHOR_REQ  0x12
#define ADAPTX_MSG_ANCHOR_RSP  0x13
#define ADAPTX_MSG_ROUTE       0x20
#define ADAPTX_MSG_ROUTE_ACK   0x21
#define ADAPTX_MSG_FIND_NODE_REQ 0x22
#define ADAPTX_MSG_FIND_NODE_RSP 0x23
#define ADAPTX_MSG_RELAY_REQ   0x30
#define ADAPTX_MSG_VNET_JOIN       0x40
#define ADAPTX_MSG_VNET_LEAVE      0x41
#define ADAPTX_MSG_VNET_MEMBERS_REQ 0x42
#define ADAPTX_MSG_VNET_MEMBERS_RSP 0x43
#define ADAPTX_MSG_VNET_BROADCAST  0x44
#define ADAPTX_MSG_VNET_STORE      0x45
#define ADAPTX_MSG_VNET_GATHER_REQ 0x4A  /* explicit member discovery (phase 1) */
#define ADAPTX_MSG_VNET_GATHER_RSP 0x4B  /* random member subset reply (phase 1) */

/* NAT traversal */
#define ADAPTX_MSG_NAT_PROBE       0x46
#define ADAPTX_MSG_NAT_ACK         0x47
#define ADAPTX_MSG_RELAY_OFFER     0x48
#define ADAPTX_MSG_RELAY_PUNCH     0x49
#define ADAPTX_MSG_PUNCH_INTRODUCE 0x4C  /* A -> C: coordinate UDP hole punch to target B */
#define ADAPTX_MSG_PUNCH_TRIGGER   0x4D  /* C -> B: start simultaneous UDP punch toward A */
#define ADAPTX_MSG_LAN_BEACON      0x50  /* LAN zeroconf multicast beacon */
#define ADAPTX_MSG_SEED_PING       0x51  /* Bootstrap seed keep-alive ping */
#define ADAPTX_MSG_SEED_PONG       0x52  /* Bootstrap seed keep-alive pong */
#define ADAPTX_MSG_APP             0x60  /* App payload (user data) */

/* NodeID→HoloID resolve (v8.1) */
#define ADAPTX_MSG_RESOLVE_REQ     0x24  /* "Who has NodeID=X?" broadcast in VNET */
#define ADAPTX_MSG_RESOLVE_RSP     0x25  /* "I am NodeID=X, my HoloID=Y" */
#define ADAPTX_MSG_HOLO_UPDATE     0x26  /* "My HoloID changed to Y" — broadcast on change */

/* Packet header size */
#define ADAPTX_HEADER_SIZE 20

/* Header */
ADAPTX_EXPORT("adaptx_wire_write_header")
int32_t adaptx_wire_write_header(uint8_t* buf, uint16_t buf_len,
                                  uint8_t type, uint8_t flags,
                                  uint8_t ttl, uint8_t hop_count,
                                  uint64_t src_id, uint64_t dst_id);

ADAPTX_EXPORT("adaptx_wire_read_header")
int32_t adaptx_wire_read_header(const uint8_t* buf, uint16_t buf_len,
                                 adaptx_packet_header_t* hdr);

/* PING */
ADAPTX_EXPORT("adaptx_wire_write_ping")
int32_t adaptx_wire_write_ping(uint8_t* buf, uint16_t buf_len,
                                uint32_t src_id, uint32_t timestamp,
                                uint64_t node_id_lo);

ADAPTX_EXPORT("adaptx_wire_read_ping")
int32_t adaptx_wire_read_ping(const uint8_t* buf, uint16_t buf_len,
                               uint32_t* timestamp, uint64_t* node_id_lo);

/* PONG */
ADAPTX_EXPORT("adaptx_wire_write_pong")
int32_t adaptx_wire_write_pong(uint8_t* buf, uint16_t buf_len,
                                uint32_t src_id,
                                uint32_t timestamp, uint64_t node_id_lo,
                                adaptx_holo_t holo_id,
                                uint8_t load);

ADAPTX_EXPORT("adaptx_wire_read_pong")
int32_t adaptx_wire_read_pong(const uint8_t* buf, uint16_t buf_len,
                               uint32_t* timestamp, uint64_t* node_id_lo,
                               adaptx_holo_t* holo_id,
                               uint8_t* load);

/* JOIN */
ADAPTX_EXPORT("adaptx_wire_write_join")
int32_t adaptx_wire_write_join(uint8_t* buf, uint16_t buf_len,
                                uint32_t src_id,
                                adaptx_id_t node_id, adaptx_holo_t holo_id,
                                uint8_t device_class);

ADAPTX_EXPORT("adaptx_wire_read_join")
int32_t adaptx_wire_read_join(const uint8_t* buf, uint16_t buf_len,
                               adaptx_id_t* node_id, adaptx_holo_t* holo_id,
                               uint8_t* device_class);

/* NEIGHBORS */
ADAPTX_EXPORT("adaptx_wire_write_neighbors")
int32_t adaptx_wire_write_neighbors(uint8_t* buf, uint16_t buf_len,
                                     uint32_t src_id,
                                     const adaptx_neighbor_t* entries,
                                     uint8_t count);

ADAPTX_EXPORT("adaptx_wire_read_neighbors")
int32_t adaptx_wire_read_neighbors(const uint8_t* buf, uint16_t buf_len,
                                    adaptx_neighbor_t* entries,
                                    uint8_t max_count,
                                    uint8_t* out_count);

ADAPTX_EXPORT("adaptx_wire_write_neighbors_addrs")
int32_t adaptx_wire_write_neighbors_addrs(uint8_t* buf, uint16_t buf_len,
                                           uint32_t src_id,
                                           const adaptx_neighbor_t* entries,
                                           const uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                           const uint8_t* addr_lens,
                                           uint8_t count);

ADAPTX_EXPORT("adaptx_wire_read_neighbors_addrs")
int32_t adaptx_wire_read_neighbors_addrs(const uint8_t* buf, uint16_t buf_len,
                                          adaptx_neighbor_t* entries,
                                          uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                          uint8_t* addr_lens,
                                          uint8_t max_count,
                                          uint8_t* out_count);

/* ROUTE */
ADAPTX_EXPORT("adaptx_wire_write_route")
int32_t adaptx_wire_write_route(uint8_t* buf, uint16_t buf_len,
                                 uint64_t src_id, uint64_t dst_id,
                                 uint8_t ttl, uint8_t hop_count,
                                 adaptx_holo_t final_dst_holo,
                                 const uint8_t* payload, uint16_t payload_len);

ADAPTX_EXPORT("adaptx_wire_read_route")
int32_t adaptx_wire_read_route(const uint8_t* buf, uint16_t buf_len,
                               adaptx_holo_t* final_dst_holo,
                               const uint8_t** payload, uint16_t* payload_len);

ADAPTX_EXPORT("adaptx_wire_write_route_ack")
int32_t adaptx_wire_write_route_ack(uint8_t* buf, uint16_t buf_len,
                                    uint64_t src_id, uint64_t dst_id,
                                    adaptx_holo_t dst_holo);

int32_t adaptx_wire_write_route_ack_ex(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_id, uint64_t dst_id,
                                       adaptx_holo_t dst_holo,
                                       uint32_t msg_id);

ADAPTX_EXPORT("adaptx_wire_read_route_ack_dst")
int32_t adaptx_wire_read_route_ack_dst(const uint8_t* buf, uint16_t buf_len,
                                       adaptx_holo_t* dst_holo);

int32_t adaptx_wire_read_route_ack_msg_id(const uint8_t* buf, uint16_t buf_len,
                                          uint32_t* out_msg_id);

/* ANCHOR_RSP */
ADAPTX_EXPORT("adaptx_wire_write_anchor_rsp")
int32_t adaptx_wire_write_anchor_rsp(uint8_t* buf, uint16_t buf_len,
                                      uint64_t src_id,
                                      const uint64_t* anchor_ids,
                                      const uint16_t* anchor_rtts,
                                      uint8_t k);

ADAPTX_EXPORT("adaptx_wire_read_anchor_rsp")
int32_t adaptx_wire_read_anchor_rsp(const uint8_t* buf, uint16_t buf_len,
                                     uint64_t* anchor_ids,
                                     uint16_t* anchor_rtts,
                                     uint8_t max_k,
                                     uint8_t* out_k);

/* FIND_NODE_REQ: "who are your closest neighbors to this target HoloID?"
 * If vnet_id != 0: also looking for members of this VNET (rendezvous mode) */
ADAPTX_EXPORT("adaptx_wire_write_find_node_req")
int32_t adaptx_wire_write_find_node_req(uint8_t* buf, uint16_t buf_len,
                                         uint32_t src_id,
                                         adaptx_holo_t target_holo_id);

/* Extended version with VNET rendezvous */
ADAPTX_EXPORT("adaptx_wire_write_find_node_req_vnet")
int32_t adaptx_wire_write_find_node_req_vnet(uint8_t* buf, uint16_t buf_len,
                                              uint32_t src_id,
                                              adaptx_holo_t target_holo_id,
                                              uint32_t vnet_id,
                                              adaptx_holo_t sender_holo);

ADAPTX_EXPORT("adaptx_wire_read_find_node_req")
int32_t adaptx_wire_read_find_node_req(const uint8_t* buf, uint16_t buf_len,
                                        adaptx_holo_t* target_holo_id);

/* Extended read: also extracts vnet_id if present (flags & 0x80) */
ADAPTX_EXPORT("adaptx_wire_read_find_node_req_vnet")
int32_t adaptx_wire_read_find_node_req_vnet(const uint8_t* buf, uint16_t buf_len,
                                             adaptx_holo_t* target_holo_id,
                                             uint32_t* vnet_id,
                                             adaptx_holo_t* sender_holo);

/* FIND_NODE_RSP: return K closest neighbors (holo_id + rtt per entry) */
ADAPTX_EXPORT("adaptx_wire_write_find_node_rsp")
int32_t adaptx_wire_write_find_node_rsp(uint8_t* buf, uint16_t buf_len,
                                         uint32_t src_id,
                                         adaptx_holo_t target_holo_id,
                                         const adaptx_neighbor_t* entries,
                                         uint8_t count);

ADAPTX_EXPORT("adaptx_wire_write_find_node_rsp_vnet")
int32_t adaptx_wire_write_find_node_rsp_vnet(uint8_t* buf, uint16_t buf_len,
                                              uint32_t src_id,
                                              adaptx_holo_t target_holo_id,
                                              uint32_t vnet_id,
                                              const adaptx_neighbor_t* entries,
                                              uint8_t count);

ADAPTX_EXPORT("adaptx_wire_read_find_node_rsp")
int32_t adaptx_wire_read_find_node_rsp(const uint8_t* buf, uint16_t buf_len,
                                        adaptx_holo_t* target_holo_id,
                                        adaptx_neighbor_t* entries,
                                        uint8_t max_count,
                                        uint8_t* out_count);

ADAPTX_EXPORT("adaptx_wire_read_find_node_rsp_vnet")
int32_t adaptx_wire_read_find_node_rsp_vnet(const uint8_t* buf, uint16_t buf_len,
                                             adaptx_holo_t* target_holo_id,
                                             uint32_t* vnet_id,
                                             adaptx_neighbor_t* entries,
                                             uint8_t max_count,
                                             uint8_t* out_count);

/* v9 FIND_NODE_RSP with embedded 6B peer IPv4:port endpoints (38B/entry). */
ADAPTX_EXPORT("adaptx_wire_write_find_node_rsp_addrs")
int32_t adaptx_wire_write_find_node_rsp_addrs(uint8_t* buf, uint16_t buf_len,
                                              uint32_t src_id,
                                              adaptx_holo_t target_holo_id,
                                              const adaptx_neighbor_t* entries,
                                              const uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                              const uint8_t* addr_lens,
                                              uint8_t count);

ADAPTX_EXPORT("adaptx_wire_read_find_node_rsp_addrs")
int32_t adaptx_wire_read_find_node_rsp_addrs(const uint8_t* buf, uint16_t buf_len,
                                             adaptx_holo_t* target_holo_id,
                                             adaptx_neighbor_t* entries,
                                             uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                             uint8_t* addr_lens,
                                             uint8_t max_count,
                                             uint8_t* out_count);

/* v9 Coordinated Hole Punch signaling via any shared neighbor. */
ADAPTX_EXPORT("adaptx_wire_write_punch_introduce")
int32_t adaptx_wire_write_punch_introduce(uint8_t* buf, uint16_t buf_len,
                                          uint32_t src_id,
                                          adaptx_holo_t target_holo,
                                          adaptx_holo_t requester_holo,
                                          const uint8_t* requester_srflx,
                                          uint8_t addr_len);

ADAPTX_EXPORT("adaptx_wire_read_punch_introduce")
int32_t adaptx_wire_read_punch_introduce(const uint8_t* buf, uint16_t buf_len,
                                         adaptx_holo_t* target_holo,
                                         adaptx_holo_t* requester_holo,
                                         uint8_t* requester_srflx,
                                         uint8_t* addr_len);

ADAPTX_EXPORT("adaptx_wire_write_punch_trigger")
int32_t adaptx_wire_write_punch_trigger(uint8_t* buf, uint16_t buf_len,
                                        uint32_t src_id,
                                        adaptx_holo_t peer_holo,
                                        const uint8_t* peer_srflx,
                                        uint8_t addr_len);

ADAPTX_EXPORT("adaptx_wire_read_punch_trigger")
int32_t adaptx_wire_read_punch_trigger(const uint8_t* buf, uint16_t buf_len,
                                       adaptx_holo_t* peer_holo,
                                       uint8_t* peer_srflx,
                                       uint8_t* addr_len);

/* RELAY_REQ: "please relay this packet to target via your connections" */
ADAPTX_EXPORT("adaptx_wire_write_relay_req")
int32_t adaptx_wire_write_relay_req(uint8_t* buf, uint16_t buf_len,
                                     uint32_t src_id,
                                     adaptx_holo_t target_holo_id,
                                     const uint8_t* payload, uint16_t payload_len);

ADAPTX_EXPORT("adaptx_wire_read_relay_req")
int32_t adaptx_wire_read_relay_req(const uint8_t* buf, uint16_t buf_len,
                                    adaptx_holo_t* target_holo_id,
                                    const uint8_t** payload, uint16_t* payload_len);

ADAPTX_EXPORT("adaptx_wire_write_nat_probe")
int32_t adaptx_wire_write_nat_probe(uint8_t* buf, uint16_t buf_len, uint32_t src_id);
ADAPTX_EXPORT("adaptx_wire_write_nat_ack")
int32_t adaptx_wire_write_nat_ack(uint8_t* buf, uint16_t buf_len,
                                  uint32_t src_id, const uint8_t* addr, uint8_t addr_len);
ADAPTX_EXPORT("adaptx_wire_read_nat_ack")
int32_t adaptx_wire_read_nat_ack(const uint8_t* buf, uint16_t buf_len,
                                 const uint8_t** addr, uint8_t* addr_len);

ADAPTX_EXPORT("adaptx_wire_write_relay_offer")
int32_t adaptx_wire_write_relay_offer(uint8_t* buf, uint16_t buf_len,
                                      uint32_t src_id,
                                      const uint8_t* peer_addr, uint8_t peer_len);
ADAPTX_EXPORT("adaptx_wire_read_relay_offer")
int32_t adaptx_wire_read_relay_offer(const uint8_t* buf, uint16_t buf_len,
                                     const uint8_t** peer_addr, uint8_t* peer_len);
ADAPTX_EXPORT("adaptx_wire_write_relay_punch")
int32_t adaptx_wire_write_relay_punch(uint8_t* buf, uint16_t buf_len,
                                      uint32_t src_id,
                                      const uint8_t* peer_addr, uint8_t peer_len);
ADAPTX_EXPORT("adaptx_wire_read_relay_punch")
int32_t adaptx_wire_read_relay_punch(const uint8_t* buf, uint16_t buf_len,
                                     const uint8_t** peer_addr, uint8_t* peer_len);

/* WASM test helpers — expose buffer in linear memory */
ADAPTX_EXPORT("adaptx_wire_get_buf")
uint8_t* adaptx_wire_get_buf(void);

/* Scratch buffer for host-side struct-passing (sret): 8 slots × 32 bytes */
ADAPTX_EXPORT("adaptx_get_scratch_buf")
uint8_t* adaptx_get_scratch_buf(void);

ADAPTX_EXPORT("adaptx_wire_get_buf_size")
int32_t adaptx_wire_get_buf_size(void);

/* ═══════════════════════════════════════════════════════════
 * Hilbert Mapping — RTT → HoloID
 * ═══════════════════════════════════════════════════════════ */

ADAPTX_EXPORT("adaptx_quantize_rtt")
void adaptx_quantize_rtt(const uint16_t* rtt_raw, uint8_t k, uint8_t* coords_out);

ADAPTX_EXPORT("adaptx_coords_to_hilbert")
adaptx_holo_t adaptx_coords_to_hilbert(const uint8_t* coords, uint8_t k);

ADAPTX_EXPORT("adaptx_rtt_to_holoid")
adaptx_holo_t adaptx_rtt_to_holoid(const uint16_t* rtt_vec, uint8_t k);
adaptx_holo_t adaptx_rtt_to_holoid_jittered(const uint16_t* rtt_vec, uint8_t k, adaptx_id_t node_id);

/* ═══════════════════════════════════════════════════════════
 * Bootstrap — node entry into network
 * ═══════════════════════════════════════════════════════════ */

ADAPTX_EXPORT("adaptx_bootstrap_handle_join")
int32_t adaptx_bootstrap_handle_join(
    adaptx_neighbor_table_t* my_table,
    adaptx_holo_t my_holo_id,
    adaptx_id_t my_node_id,
    uint8_t my_device_class,
    const uint8_t* join_data, uint16_t join_len,
    const uint8_t* from_addr, uint8_t addr_len,
    const uint8_t neighbor_addrs[][ADAPTX_ADDR_SIZE],
    const uint8_t* neighbor_addr_lens,
    uint8_t* out_buf, uint16_t out_buf_len,
    uint16_t* out_len);

ADAPTX_EXPORT("adaptx_bootstrap_compute_holoid")
adaptx_holo_t adaptx_bootstrap_compute_holoid(
    const uint16_t* anchor_rtts, uint8_t k);

ADAPTX_EXPORT("adaptx_bootstrap_write_anchor_rsp")
int32_t adaptx_bootstrap_write_anchor_rsp(
    uint8_t* buf, uint16_t buf_len,
    uint32_t src_id,
    const adaptx_holo_t* anchor_ids,
    const uint16_t* anchor_rtts,
    uint8_t k);

/* ═══════════════════════════════════════════════════════════
 * Virtual Networks (VNET) — overlay groups
 * ═══════════════════════════════════════════════════════════ */

/* Wire format */
ADAPTX_EXPORT("adaptx_wire_write_vnet_join")
int32_t adaptx_wire_write_vnet_join(uint8_t* buf, uint16_t buf_len,
                                     uint32_t src_id, uint32_t vnet_id,
                                     adaptx_holo_t node_holo);

ADAPTX_EXPORT("adaptx_wire_read_vnet_join")
int32_t adaptx_wire_read_vnet_join(const uint8_t* buf, uint16_t buf_len,
                                    uint32_t* vnet_id, adaptx_holo_t* node_holo);

ADAPTX_EXPORT("adaptx_wire_write_vnet_leave")
int32_t adaptx_wire_write_vnet_leave(uint8_t* buf, uint16_t buf_len,
                                      uint32_t src_id, uint32_t vnet_id,
                                      adaptx_holo_t node_holo);

ADAPTX_EXPORT("adaptx_wire_read_vnet_leave")
int32_t adaptx_wire_read_vnet_leave(const uint8_t* buf, uint16_t buf_len,
                                     uint32_t* vnet_id, adaptx_holo_t* node_holo);

ADAPTX_EXPORT("adaptx_wire_write_vnet_members_req")
int32_t adaptx_wire_write_vnet_members_req(uint8_t* buf, uint16_t buf_len,
                                            uint32_t src_id, uint32_t vnet_id,
                                            adaptx_holo_t requester_holo);

ADAPTX_EXPORT("adaptx_wire_read_vnet_members_req")
int32_t adaptx_wire_read_vnet_members_req(const uint8_t* buf, uint16_t buf_len,
                                           uint32_t* vnet_id,
                                           adaptx_holo_t* requester_holo);

ADAPTX_EXPORT("adaptx_wire_write_vnet_members_rsp")
int32_t adaptx_wire_write_vnet_members_rsp(uint8_t* buf, uint16_t buf_len,
                                            uint32_t src_id, uint32_t vnet_id,
                                            const adaptx_holo_t* members, uint8_t count);

ADAPTX_EXPORT("adaptx_wire_read_vnet_members_rsp")
int32_t adaptx_wire_read_vnet_members_rsp(const uint8_t* buf, uint16_t buf_len,
                                           uint32_t* vnet_id,
                                           adaptx_holo_t* members, uint8_t max_count,
                                           uint8_t* out_count);
 int32_t adaptx_wire_write_vnet_store(uint8_t* buf, uint16_t buf_len,
                                      uint32_t src_id, uint32_t vnet_id,
                                      const adaptx_holo_t* members, uint8_t count);
 int32_t adaptx_wire_read_vnet_store(const uint8_t* buf, uint16_t buf_len,
                                     uint32_t* vnet_id,
                                     adaptx_holo_t* members, uint8_t max_count,
                                     uint8_t* out_count);

ADAPTX_EXPORT("adaptx_wire_write_vnet_broadcast")
int32_t adaptx_wire_write_vnet_broadcast(uint8_t* buf, uint16_t buf_len,
                                          uint32_t src_id, uint8_t ttl,
                                          uint32_t vnet_id,
                                          adaptx_holo_t src_holo,
                                          uint32_t bcast_seq,
                                          const uint8_t* payload, uint16_t payload_len);

ADAPTX_EXPORT("adaptx_wire_read_vnet_broadcast")
int32_t adaptx_wire_read_vnet_broadcast(const uint8_t* data, uint16_t len,
                                         uint32_t* out_vnet_id,
                                         adaptx_holo_t* out_src_holo,
                                         uint32_t* out_bcast_seq,
                                         const uint8_t** out_payload,
                                         uint16_t* out_payload_len);

/* Explicit gather (phase 1). REQ carries want_count; RSP layout mirrors MEMBERS_RSP. */
ADAPTX_EXPORT("adaptx_wire_write_vnet_gather_req")
int32_t adaptx_wire_write_vnet_gather_req(uint8_t* buf, uint16_t buf_len,
                                           uint32_t src_id, uint32_t vnet_id,
                                           adaptx_holo_t requester_holo,
                                           uint8_t want_count);

ADAPTX_EXPORT("adaptx_wire_read_vnet_gather_req")
int32_t adaptx_wire_read_vnet_gather_req(const uint8_t* buf, uint16_t buf_len,
                                          uint32_t* vnet_id,
                                          adaptx_holo_t* requester_holo,
                                          uint8_t* want_count);

ADAPTX_EXPORT("adaptx_wire_write_vnet_gather_rsp")
int32_t adaptx_wire_write_vnet_gather_rsp(uint8_t* buf, uint16_t buf_len,
                                           uint32_t src_id, uint32_t vnet_id,
                                           const adaptx_holo_t* members, uint8_t count);

ADAPTX_EXPORT("adaptx_wire_read_vnet_gather_rsp")
int32_t adaptx_wire_read_vnet_gather_rsp(const uint8_t* buf, uint16_t buf_len,
                                          uint32_t* vnet_id,
                                          adaptx_holo_t* members, uint8_t max_count,
                                          uint8_t* out_count);

/* VNET management API (called from node.c or platform) */
ADAPTX_EXPORT("adaptx_vnet_join")
int32_t adaptx_vnet_join(adaptx_vnet_t* vnets, uint32_t vnet_id, adaptx_holo_t my_holo);

ADAPTX_EXPORT("adaptx_vnet_leave")
int32_t adaptx_vnet_leave(adaptx_vnet_t* vnets, uint32_t vnet_id, adaptx_holo_t my_holo);

ADAPTX_EXPORT("adaptx_vnet_find")
int32_t adaptx_vnet_find(const adaptx_vnet_t* vnets, uint32_t vnet_id);

ADAPTX_EXPORT("adaptx_vnet_find_any")
int32_t adaptx_vnet_find_any(const adaptx_vnet_t* vnets, uint32_t vnet_id);

ADAPTX_EXPORT("adaptx_vnet_track")
int32_t adaptx_vnet_track(adaptx_vnet_t* vnets, uint32_t vnet_id);

ADAPTX_EXPORT("adaptx_vnet_anchor_holo")
adaptx_holo_t adaptx_vnet_anchor_holo(uint32_t vnet_id);

ADAPTX_EXPORT("adaptx_vnet_anchor_holo_k")
adaptx_holo_t adaptx_vnet_anchor_holo_k(uint32_t vnet_id, uint8_t k);

ADAPTX_EXPORT("adaptx_vnet_add_member")
int32_t adaptx_vnet_add_member(adaptx_vnet_t* vnet, adaptx_holo_t member_holo);
ADAPTX_EXPORT("adaptx_vnet_add_member_tracked")
int32_t adaptx_vnet_add_member_tracked(adaptx_vnet_t* vnet, adaptx_holo_t member_holo, uint8_t* is_new);

ADAPTX_EXPORT("adaptx_vnet_remove_member")
int32_t adaptx_vnet_remove_member(adaptx_vnet_t* vnet, adaptx_holo_t member_holo);

ADAPTX_EXPORT("adaptx_vnet_is_member")
int32_t adaptx_vnet_is_member(const adaptx_vnet_t* vnet, adaptx_holo_t member_holo);
uint8_t adaptx_vnet_sample_members(const adaptx_vnet_t* vnet, uint64_t seed,
                                   adaptx_holo_t* out_members, uint8_t max_out);

ADAPTX_EXPORT("adaptx_vnet_check_dedup")
int32_t adaptx_vnet_check_dedup(adaptx_vnet_t* vnet, adaptx_holo_t src_holo, uint32_t seq);

/* Pending multicast queue (phase 1). Pure table mechanics — sending is node-level. */
int32_t adaptx_vnet_tx_enqueue(adaptx_vnet_t* vnet, uint32_t vnet_id,
                               adaptx_holo_t src_holo, uint32_t seq,
                               const uint8_t* wire_pkt, uint16_t wire_len,
                               uint8_t limit, uint32_t now_ms);
int32_t adaptx_vnet_tx_is_sent(const adaptx_vnet_tx_t* tx, adaptx_holo_t holo);
int32_t adaptx_vnet_tx_log_sent(adaptx_vnet_tx_t* tx, adaptx_holo_t holo);
uint32_t adaptx_vnet_tx_expire(adaptx_vnet_t* vnet, uint32_t now_ms);
uint8_t adaptx_vnet_tx_pending(const adaptx_vnet_t* vnet);

/* Node-level VNET API (operates on node's VNET array) */
ADAPTX_EXPORT("adaptx_node_vnet_join")
int32_t adaptx_node_vnet_join(adaptx_node_t* node, uint32_t vnet_id);

ADAPTX_EXPORT("adaptx_node_vnet_leave")
int32_t adaptx_node_vnet_leave(adaptx_node_t* node, uint32_t vnet_id);

ADAPTX_EXPORT("adaptx_node_vnet_broadcast")
int32_t adaptx_node_vnet_broadcast(adaptx_node_t* node, uint32_t vnet_id,
                                    const uint8_t* payload, uint16_t payload_len,
                                    uint32_t now_ms);

ADAPTX_EXPORT("adaptx_node_vnet_get_members")
int32_t adaptx_node_vnet_get_members(const adaptx_node_t* node, uint32_t vnet_id,
                                      adaptx_holo_t* out_members, uint8_t max_count);

/* Debug: dump neighbor table (holo_lo8 + addr_len + last_seen_age per entry).
 * out_buf layout per entry (12B): holo_lo[8] + addr_len[1] + age_sec[2] + flags[1].
 * Returns entries written. For simulators and diagnostics only. */
ADAPTX_EXPORT("adaptx_debug_nb_dump")
int32_t adaptx_debug_nb_dump(const adaptx_node_t* node, uint8_t* out_buf,
                             uint16_t out_buf_len, uint16_t now_sec);

/* ═══════════════════════════════════════════════════════════
 * Zero-Config: Transport Abstraction Layer
 *
 * Platform registers transport vtables. Core dispatches send/recv
 * through the vtable based on peer_addr.transport_type.
 * Core never calls sockets/timers directly.
 * ═══════════════════════════════════════════════════════════ */

typedef struct {
    uint8_t  addr[ADAPTX_ADDR_SIZE];
    uint8_t  addr_len;
    uint8_t  transport_type;   /* ADAPTX_TRANSPORT_* */
    uint8_t  is_relay;         /* 1 = traffic goes through relay */
    uint32_t rtt_estimate;     /* estimated RTT in ms for scoring */
} adaptx_peer_addr_t;

typedef struct {
    uint8_t transport_type;
    void*   ctx;
    bool    (*init)(void* ctx);
    bool    (*send)(void* ctx, const adaptx_peer_addr_t* to,
                    const uint8_t* data, uint16_t len);
    bool    (*recv)(void* ctx, adaptx_peer_addr_t* from,
                    uint8_t* buf, uint16_t max, uint16_t* out_len);
    void    (*tick)(void* ctx, uint32_t now_ms);
    void    (*deinit)(void* ctx);
} adaptx_transport_vtable_t;

#define ADAPTX_MAX_TRANSPORTS 4

ADAPTX_EXPORT("adaptx_transport_register")
int32_t adaptx_transport_register(adaptx_node_t* node,
                                   const adaptx_transport_vtable_t* vt);

ADAPTX_EXPORT("adaptx_transport_send")
bool adaptx_transport_send(adaptx_node_t* node,
                            const adaptx_peer_addr_t* to,
                            const uint8_t* data, uint16_t len);

ADAPTX_EXPORT("adaptx_transport_recv")
bool adaptx_transport_recv(adaptx_node_t* node,
                            uint8_t transport_type,
                            adaptx_peer_addr_t* from,
                            uint8_t* buf, uint16_t max, uint16_t* out_len);

ADAPTX_EXPORT("adaptx_transport_tick")
void adaptx_transport_tick(adaptx_node_t* node, uint32_t now_ms);

/* ═══════════════════════════════════════════════════════════
 * Zero-Config: Discovery Cascade FSM
 *
 * States: IDLE → LAN_BEACON → MULTICAST → DNS_SRV → HTTPS_RELAY → HARDCODED
 * Each state has a timeout. Finding peers advances to ONLINE.
 * Failure at any level falls through to next level.
 * All levels exhausted → RETRY with exponential backoff.
 * ═══════════════════════════════════════════════════════════ */

typedef struct {
    uint8_t  state;             /* ADAPTX_ZC_CASCADE_* */
    uint32_t state_enter_ms;    /* when current state was entered */
    uint32_t retry_backoff_ms;  /* current backoff interval */
    uint8_t  retries;           /* total cascade retry count */
    uint8_t  found_peers;       /* peers found at current level */
} adaptx_zc_cascade_t;

ADAPTX_EXPORT("adaptx_zc_cascade_init")
void adaptx_zc_cascade_init(adaptx_zc_cascade_t* c);

ADAPTX_EXPORT("adaptx_zc_cascade_step")
int32_t adaptx_zc_cascade_step(adaptx_node_t* node,
                                adaptx_zc_cascade_t* c,
                                uint32_t now_ms);

ADAPTX_EXPORT("adaptx_zc_cascade_on_peer_found")
void adaptx_zc_cascade_on_peer_found(adaptx_zc_cascade_t* c);

/* ═══════════════════════════════════════════════════════════
 * Zero-Config: NAT Classification Engine
 *
 * Classifies NAT type by comparing local vs reflexive address
 * from STUN/NAT_ACK responses. Drives hole-punch vs relay decision.
 * ═══════════════════════════════════════════════════════════ */

typedef struct {
    uint8_t  nat_type;           /* ADAPTX_NAT_* */
    uint8_t  local_addr[ADAPTX_ADDR_SIZE];
    uint8_t  reflexive_addr[ADAPTX_ADDR_SIZE];
    uint8_t  addr_len;
    uint32_t last_probe_ms;
    uint32_t last_classify_ms;
    uint8_t  probe_pending;      /* 1 = waiting for NAT_ACK */
    uint8_t  classify_count;     /* number of successful classifications */
} adaptx_nat_classify_t;

ADAPTX_EXPORT("adaptx_nat_classify_init")
void adaptx_nat_classify_init(adaptx_nat_classify_t* nc);

ADAPTX_EXPORT("adaptx_nat_classify_probe")
int32_t adaptx_nat_classify_probe(adaptx_node_t* node,
                                   adaptx_nat_classify_t* nc,
                                   uint32_t now_ms);

ADAPTX_EXPORT("adaptx_nat_classify_on_ack")
int32_t adaptx_nat_classify_on_ack(adaptx_nat_classify_t* nc,
                                    const uint8_t* reflexive_addr,
                                    uint8_t addr_len,
                                    const uint8_t* local_addr);

ADAPTX_EXPORT("adaptx_nat_get_type")
uint8_t adaptx_nat_get_type(const adaptx_nat_classify_t* nc);

/* ═══════════════════════════════════════════════════════════
 * Zero-Config: Fast Rejoin from saved state
 *
 * On wake/reset, ping saved neighbors. If ≥2 respond → ONLINE.
 * Otherwise fall through to full cascade.
 * ═══════════════════════════════════════════════════════════ */

#define ADAPTX_ZC_SAVED_NEIGHBORS_MAX 8

typedef struct {
    adaptx_holo_t holo_id;
    uint8_t       addr[ADAPTX_ADDR_SIZE];
    uint8_t       addr_len;
    uint16_t      rtt_ema;
} adaptx_zc_saved_neighbor_t;

typedef struct {
    adaptx_zc_saved_neighbor_t neighbors[ADAPTX_ZC_SAVED_NEIGHBORS_MAX];
    uint8_t  count;
    uint8_t  pings_sent;
    uint8_t  pongs_received;
    uint32_t rejoin_start_ms;
    uint8_t  active;            /* 1 = fast rejoin in progress */
} adaptx_zc_fast_rejoin_t;

ADAPTX_EXPORT("adaptx_zc_fast_rejoin_init")
void adaptx_zc_fast_rejoin_init(adaptx_zc_fast_rejoin_t* fr);

ADAPTX_EXPORT("adaptx_zc_fast_rejoin_start")
int32_t adaptx_zc_fast_rejoin_start(adaptx_node_t* node,
                                     adaptx_zc_fast_rejoin_t* fr,
                                     uint32_t now_ms);

ADAPTX_EXPORT("adaptx_zc_fast_rejoin_on_pong")
void adaptx_zc_fast_rejoin_on_pong(adaptx_zc_fast_rejoin_t* fr,
                                    adaptx_holo_t peer_holo);

ADAPTX_EXPORT("adaptx_zc_fast_rejoin_check")
int32_t adaptx_zc_fast_rejoin_check(const adaptx_zc_fast_rejoin_t* fr,
                                     uint32_t now_ms);

/* Serialize/deserialize fast-rejoin peers for NVS persistence (ESP32 reboot < 200ms). */
ADAPTX_EXPORT("adaptx_zc_fast_rejoin_save")
int32_t adaptx_zc_fast_rejoin_save(const adaptx_zc_fast_rejoin_t* fr,
                                   uint8_t* out_buf, uint16_t max_len);

ADAPTX_EXPORT("adaptx_zc_fast_rejoin_load")
int32_t adaptx_zc_fast_rejoin_load(adaptx_zc_fast_rejoin_t* fr,
                                   const uint8_t* in_buf, uint16_t len);

/* Diagnostics & v9 helper exports for scale testing and ESP32 NVS. */
ADAPTX_EXPORT("adaptx_get_node_sizeof")
int32_t adaptx_get_node_sizeof(void);

ADAPTX_EXPORT("adaptx_punch_introduce")
int32_t adaptx_punch_introduce(adaptx_node_t* node,
                               adaptx_holo_t target_holo,
                               const uint8_t* introducer_addr,
                               uint8_t introducer_addr_len,
                               uint32_t now_ms);

ADAPTX_EXPORT("adaptx_node_get_nb_addr")
int32_t adaptx_node_get_nb_addr(const adaptx_node_t* node,
                                adaptx_holo_t holo_id,
                                uint8_t* out_addr,
                                uint8_t max_len);

ADAPTX_EXPORT("adaptx_node_snapshot_rejoin")
int32_t adaptx_node_snapshot_rejoin(const adaptx_node_t* node,
                                    uint8_t* out_buf, uint16_t max_len);

ADAPTX_EXPORT("adaptx_node_restore_rejoin")
int32_t adaptx_node_restore_rejoin(adaptx_node_t* node,
                                   const uint8_t* in_buf, uint16_t len,
                                   uint32_t now_ms);

/* ═══════════════════════════════════════════════════════════
 * Mesh Relay Protocol
 *
 * Load-aware relay selection: any CAN_RELAY neighbor with load < 80%.
 * Score = (255 - load) × 100 / 255 - rtt_ema.
 * RELAY_BIND establishes session + sends RELAY_OFFER to peer.
 * RELAY_FORWARD wraps inner data in RELAY_REQ via best relay.
 * ═══════════════════════════════════════════════════════════ */

ADAPTX_EXPORT("adaptx_mesh_relay_bind")
int32_t adaptx_mesh_relay_bind(adaptx_node_t* node,
                                adaptx_holo_t peer_holo,
                                uint32_t now_ms);

ADAPTX_EXPORT("adaptx_mesh_relay_forward")
int32_t adaptx_mesh_relay_forward(adaptx_node_t* node,
                                   adaptx_holo_t peer_holo,
                                   const uint8_t* inner_data,
                                   uint16_t inner_len,
                                   uint32_t now_ms);

#endif /* ADAPT_X_H */
