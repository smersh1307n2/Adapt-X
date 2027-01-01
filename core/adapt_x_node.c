/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Node Orchestrator
 * Main state machine: handles all events, produces outgoing packets.
 * No I/O — pure logic with outbox/inbox pattern.
 */

#include "adapt_x.h"
#include "adapt_x_socket.h"
#include <string.h>  /* memcpy, memset — available in both WASM and ESP-IDF */

/* Forward declarations for pending packet functions */
static bool pending_add(adaptx_node_t* node,
                        adaptx_holo_t dst_holo,
                        const uint8_t* dst_addr, uint8_t dst_addr_len,
                        const uint8_t* data, uint16_t data_len,
                        uint32_t msg_id, uint32_t now_ms);
static void pending_remove(adaptx_node_t* node, adaptx_holo_t dst_holo, uint32_t msg_id);
static void pending_tick(adaptx_node_t* node, uint32_t now_ms);

static int adaptx_memcmp_local(const uint8_t* a, const uint8_t* b, uint16_t len) {
    for (uint16_t i = 0; i < len; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
    }
    return 0;
}

/* ═══════════════════════════════════════════
 * Node structure (opaque to platform)
 * ═══════════════════════════════════════════ */

struct adaptx_node {
    /* Identity */
    adaptx_id_t             node_id;
    adaptx_holo_t           holo_id;
    adaptx_device_class_t   device_class;
    adaptx_state_t          state;
    uint8_t                 my_load;

    /* NAT traversal */
    adaptx_nat_state_t      nat;
    adaptx_ice_state_t      ice;

    /* Neighbors */
    adaptx_neighbor_table_t neighbors;

    /* Address map: network address for each neighbor (parallel to entries[]) */
    uint8_t                 nb_addrs[ADAPTX_MAX_NEIGHBORS][ADAPTX_ADDR_SIZE];
    uint8_t                 nb_addr_lens[ADAPTX_MAX_NEIGHBORS];

    /* Peer bloom filters (from FIND_NODE_RSP — their neighbor sets) */
    adaptx_bloom_t          nb_blooms[ADAPTX_MAX_NEIGHBORS];  /* 128-bit per peer */

    /* Anchors (for HoloID computation via RTT) */
    adaptx_holo_t           anchor_ids[ADAPTX_K_ANCHORS];     /* 128-bit anchor HoloIDs */
    uint16_t                anchor_rtt[ADAPTX_K_ANCHORS];
    uint8_t                 anchors_discovered;
    uint8_t                 holoid_computed;     /* 1 = HoloID was computed from RTT anchors */

    /* Bloom filter (128-bit, rebuilt from neighbor set) */
    adaptx_bloom_t          bloom;

    /* Virtual Networks */
    adaptx_vnet_t           vnets[ADAPTX_MAX_VNETS];
    uint32_t                last_vnet_sync_ms;

    /* Seeds (for bootstrap) */
    uint8_t                 seed_addrs[ADAPTX_MAX_SEEDS][ADAPTX_ADDR_SIZE];
    uint8_t                 seed_addr_lens[ADAPTX_MAX_SEEDS];
    uint8_t                 seed_count;
    uint8_t                 seed_probe_cursor; /* bounded round-robin probes across candidates */

    /* Timing */
    uint32_t                last_tick_ms;
    uint32_t                last_ping_ms;
    uint32_t                last_expire_ms;
    uint32_t                last_finger_ms;
    uint32_t                last_holoid_check_ms; /* v9: periodic HoloID drift re-evaluation */
    uint8_t                 finger_probe_idx;  /* round-robin finger index */
    uint8_t                 ping_probe_idx;    /* round-robin direct-neighbor keepalive */
    uint32_t                boot_ms;
    uint32_t                bootstrap_start_ms;

    /* Control Outbox: PING, PONG, JOIN, STUN, BEACON — compact slots (88B each).
     * High-priority queue: always drained before data_outbox.
     * Separate from data to prevent small control packets from evicting
     * large data packets and vice versa.
     * RAM: ESP32=8×88=704B, MCU_STD=16×88=1408B, Desktop=32×88=2816B
     * vs old prio slots: ESP32=4×265=1060B, MCU_STD=8×521=4168B → significant saving */
    adaptx_ctrl_slot_t      ctrl_outbox[ADAPTX_CTRL_OUTBOX_SIZE];
    uint8_t                 ctrl_head;
    uint8_t                 ctrl_tail;
    uint8_t                 ctrl_count;

    /* Data Outbox: ROUTE, VNET_BROADCAST, APP — full packet slots.
     * Lower priority than ctrl_outbox. */
    adaptx_outgoing_t       outbox[ADAPTX_DATA_OUTBOX_SIZE];
    uint8_t                 outbox_head;
    uint8_t                 outbox_tail;
    uint8_t                 outbox_count;

#if ADAPTX_RETX_MAX > 0
    /* Bounded retransmission queue (ADAPTX_RETX_MAX=1 keeps ESP32 RAM small). */
    adaptx_pending_packet_t  pending[ADAPTX_RETX_MAX];
    uint8_t                 pending_count;
#endif

    /* Inbox: delivered messages for application (ring buffer) */
    adaptx_delivered_t      inbox[ADAPTX_INBOX_SIZE];
    uint8_t                 inbox_head;
    uint8_t                 inbox_tail;
    uint8_t                 inbox_count;

    /* Stats */
    adaptx_stats_t          stats;

    /* Bootstrap state machine */
    uint32_t    bootstrap_last_ms;
    uint32_t    seed_keepalive_ms;
    uint8_t     bootstrap_retries;

    /* Platform HAL (optional, ESP32 native use) */
    adaptx_platform_t           platform;

    /* UDP Hole Punching */
    adaptx_punch_state_table_t  punch;

    /* TURN Relay sessions */
    adaptx_relay_table_t        relay;

    /* ChaCha20 E2E crypto */

    /* NodeID → HoloID resolve cache (v8.1) */
    adaptx_node_map_entry_t     node_map[ADAPTX_NODE_MAP_SIZE];
    uint8_t                     node_map_count;

    /* Zero-Config state */
    adaptx_zc_cascade_t         zc_cascade;
    adaptx_nat_classify_t       nat_classify;
    adaptx_zc_fast_rejoin_t     zc_fast_rejoin;

    /* v10: Direct Shortcut Cache (264B), Rate-Limiter (64B) & Anti-Sybil counters */
    adaptx_shortcut_cache_t     shortcuts;
    adaptx_find_rl_t            find_rl;
    uint32_t                    sybil_drops;
    uint32_t                    rl_drops;
    uint32_t                    cookie_secret;
    /* v10b: 8-slot route dedup ring (64B) for duplicate-free ADAPTX_RETX_MAX=1 */
    uint64_t                    dedup_hashes[ADAPTX_ROUTE_DEDUP_SLOTS];
    uint8_t                     dedup_head;
    uint32_t                    dedup_drops;
    uint32_t                    route_msg_seq; /* monotonic non-zero ROUTE msg_id counter */
    /* v11: Standalone constant-time X25519 keypair (65B) & active lookup state */
    uint8_t                     x25519_priv[32];
    uint8_t                     x25519_pub[32];
    uint8_t                     x25519_ready;
    adaptx_lookup_t             active_lookup;
    uint8_t                     active_lookup_on;
    uint32_t                    active_lookup_last_ms;

    /* Socket layer — dual mode: static pool OR dynamic via platform allocator.
     * When platform.mem_alloc is set: sock_active/sock_free are linked lists
     * of dynamically allocated adaptx_sock_entry_t (unlimited).
     * When NULL: uses static sock_pool[] as fallback (ADAPTX_SOCK_MAX limit). */
    adaptx_sock_entry_t         sock_pool[ADAPTX_SOCK_MAX];  /* static fallback pool */
    adaptx_sock_entry_t*        sock_active;                  /* head of active list */
    adaptx_sock_entry_t*        sock_free;                    /* head of free list */
    uint8_t                     sock_dynamic;                 /* 1 = using allocator, 0 = static pool */
};

/* Node-level add wrapper: adaptx_nb_add() may evict and overwrite a full-table
 * slot. Keep address and peer-bloom metadata aligned with the new HoloID. */
static int32_t node_nb_add(adaptx_node_t* node, adaptx_holo_t holo_id,
                           uint64_t node_id_lo, uint16_t rtt_ema,
                           uint8_t load, int8_t curvature,
                           uint8_t flags, uint8_t subnet_id) {
    if (!node) return -1;
    int32_t existing = adaptx_nb_find(&node->neighbors, holo_id);
    uint8_t was_full = node->neighbors.count >= ADAPTX_MAX_NEIGHBORS;
    int32_t idx = adaptx_nb_add(&node->neighbors, holo_id, node_id_lo,
                                  rtt_ema, load, curvature, flags, subnet_id);
    if (idx >= 0 && existing < 0 && was_full) {
        memset(node->nb_addrs[idx], 0, ADAPTX_ADDR_SIZE);
        node->nb_addr_lens[idx] = 0;
        node->nb_blooms[idx] = (adaptx_bloom_t){0};
        adaptx_nb_rebuild_bloom(&node->neighbors);
    }
    return idx;
}


/* ═══════════════════════════════════════════
 * Static allocation for WASM (single node)
 * On ESP32: also static, or caller-allocated
 * ═══════════════════════════════════════════ */

static struct adaptx_node g_node;

/* ═══════════════════════════════════════════
 * Internal helpers
 * ═══════════════════════════════════════════ */

/* Truncate 128-bit NodeID to 32-bit for use in wire header src_id field */
static uint32_t truncate_id(adaptx_id_t id) {
    return (uint32_t)(id.lo & 0xFFFFFFFF)
         ^ (uint32_t)(id.lo >> 32)
         ^ (uint32_t)(id.hi & 0xFFFFFFFF)
         ^ (uint32_t)(id.hi >> 32);
}

/* Truncate 128-bit NodeID to 64-bit for wire header (src_id/dst_id fields are uint64) */
static uint64_t truncate_id64(adaptx_id_t id) {
    return id.lo ^ id.hi;
}

/* ── Control Outbox push (PING, PONG, JOIN, STUN, BEACON) ──────────────────
 * Uses compact adaptx_ctrl_slot_t (88B) instead of full adaptx_outgoing_t (521B).
 * High priority: evicts oldest ctrl entry if full (keepalive must never drop).
 * data MUST fit in ADAPTX_CTRL_MAX_PACKET (80B). If larger — falls back to data outbox.
 * RAM savings vs old prio slots:
 *   MCU_STD: 16×88B=1408B vs old 8×521B=4168B → saves 2760B
 *   ESP32:    8×88B= 704B vs old 4×265B=1060B → saves  356B */
static bool outbox_push_ctrl(adaptx_node_t* node,
                              const uint8_t* addr, uint8_t addr_len,
                              const uint8_t* data, uint16_t data_len) {
    /* If platform registered on_tx callback — call directly, skip outbox */
    if (node->platform.on_tx) {
        node->platform.on_tx(addr, addr_len, data, data_len, node->platform.ctx);
        return true;
    }

    if (data_len <= ADAPTX_CTRL_MAX_PACKET) {
        /* Normal path: fits in compact ctrl slot */
        if (node->ctrl_count >= ADAPTX_CTRL_OUTBOX_SIZE) {
            /* Evict oldest ctrl entry (control storm protection) */
            node->ctrl_head = (node->ctrl_head + 1) % ADAPTX_CTRL_OUTBOX_SIZE;
            node->ctrl_count--;
        }
        adaptx_ctrl_slot_t* slot = &node->ctrl_outbox[node->ctrl_tail];
        uint8_t al = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
        memcpy(slot->addr, addr, al);
        memcpy(slot->data, data, data_len);
        slot->addr_len = al;
        slot->data_len = (uint8_t)data_len;
        node->ctrl_tail = (node->ctrl_tail + 1) % ADAPTX_CTRL_OUTBOX_SIZE;
        node->ctrl_count++;
        return true;
    }

    /* Fallback: oversized ctrl packet → data outbox */
    if (data_len > ADAPTX_MAX_PACKET) return false;
    if (node->outbox_count >= ADAPTX_DATA_OUTBOX_SIZE) return false;
    adaptx_outgoing_t* slot = &node->outbox[node->outbox_tail];
    uint8_t al = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
    memcpy(slot->addr, addr, al);
    memcpy(slot->data, data, data_len);
    slot->addr_len = al;
    slot->data_len = data_len;
    node->outbox_tail = (node->outbox_tail + 1) % ADAPTX_DATA_OUTBOX_SIZE;
    node->outbox_count++;
    return true;
}

/* Alias for backward compatibility within this file */
#define outbox_push_prio outbox_push_ctrl

/* ── Data Outbox push (ROUTE, VNET_BROADCAST, APP payload) ─────────────────
 * Uses full adaptx_outgoing_t slots (521B) for large application payloads.
 * Lower priority than ctrl_outbox — drops if data outbox is full.
 * Control traffic (keepalive) is never sacrificed for data. */
static bool outbox_push(adaptx_node_t* node,
                         const uint8_t* addr, uint8_t addr_len,
                         const uint8_t* data, uint16_t data_len) {
    if (data_len > ADAPTX_MAX_PACKET) return false;

    /* If platform registered on_tx callback — call directly, skip outbox */
    if (node->platform.on_tx) {
        node->platform.on_tx(addr, addr_len, data, data_len, node->platform.ctx);
        node->stats.packets_sent++;
        return true;
    }

    if (node->outbox_count >= ADAPTX_DATA_OUTBOX_SIZE) return false;

    adaptx_outgoing_t* slot = &node->outbox[node->outbox_tail];
    memcpy(slot->addr, addr, addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE);
    slot->addr_len = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
    memcpy(slot->data, data, data_len);
    slot->data_len = data_len;

    node->outbox_tail = (node->outbox_tail + 1) % ADAPTX_DATA_OUTBOX_SIZE;
    node->outbox_count++;
    node->stats.packets_sent++;
    return true;
}

static bool inbox_push(adaptx_node_t* node,
                        const uint8_t* from_addr, uint8_t addr_len,
                        const uint8_t* data, uint16_t data_len) {
    if (node->inbox_count >= ADAPTX_INBOX_SIZE) return false;
    if (data_len > ADAPTX_MAX_PACKET) return false;

    adaptx_delivered_t* slot = &node->inbox[node->inbox_tail];
    uint8_t stored_addr_len = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
    memset(slot->from_addr, 0, sizeof(slot->from_addr));
    memcpy(slot->from_addr, from_addr, stored_addr_len);
    slot->from_addr_len = stored_addr_len;
    memcpy(slot->data, data, data_len);
    slot->data_len = data_len;

    node->inbox_tail = (node->inbox_tail + 1) % ADAPTX_INBOX_SIZE;
    node->inbox_count++;
    return true;
}

static uint16_t uptime_sec(adaptx_node_t* node, uint32_t now_ms) {
    return (uint16_t)((now_ms - node->boot_ms) / 1000);
}

/* VNET shard: deterministic bucket for scalable membership */
static uint8_t vnet_shard_id(uint32_t vnet_id, adaptx_holo_t holo) {
    uint64_t x = holo.lo ^ holo.hi ^ ((uint64_t)vnet_id * 0x9E3779B97F4A7C15ULL);
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCDULL;
    x ^= x >> 33;
    return (uint8_t)(x % ADAPTX_VNET_SHARDS);
}

/* Collect bounded sample of members for a specific shard (based on requester holo). */
static uint8_t vnet_collect_shard_sample(const adaptx_node_t* node, const adaptx_vnet_t* vnet,
                                         uint32_t vnet_id,
                                         adaptx_holo_t requester_holo,
                                         uint64_t seed,
                                         adaptx_holo_t* out_members,
                                         uint8_t max_out) {
    if (!vnet->active || vnet->member_count == 0 || max_out == 0) return 0;
    uint8_t target_shard = vnet_shard_id(vnet_id, requester_holo);

    /* Gather candidates in shard */
    adaptx_holo_t tmp[ADAPTX_MAX_VNET_MEMBERS];
    uint8_t tmp_count = 0;
    for (uint8_t i = 0; i < vnet->member_count; i++) {
        adaptx_holo_t mh = vnet->members[i];
        if (vnet_shard_id(vnet_id, mh) == target_shard) {
            tmp[tmp_count++] = mh;
        }
    }

    uint8_t n = vnet->member_count;
    if (n == 0) return 0;

    uint8_t count = 0;
    if (tmp_count > 0) {
        uint8_t take = tmp_count < max_out ? tmp_count : max_out;
        for (uint8_t i = 0; i < take; i++) {
            out_members[count++] = tmp[i];
        }
    }

    if (count < max_out) {
        uint8_t start = (uint8_t)(seed % n);
        uint8_t stride = (uint8_t)(((seed >> 8) | 1u) % n);
        if (stride == 0) stride = 1;
        for (uint8_t i = 0; i < n && count < max_out; i++) {
            uint8_t idx = (uint8_t)((start + i * stride) % n);
            adaptx_holo_t mh = vnet->members[idx];
            uint8_t dup = 0;
            for (uint8_t j = 0; j < count; j++) {
                if (ADAPTX_HOLO_EQ(out_members[j], mh)) { dup = 1; break; }
            }
            if (!dup) out_members[count++] = mh;
        }
    }

    if (count < 5) {
        uint8_t shard_a = (uint8_t)((target_shard + 1) % ADAPTX_VNET_SHARDS);
        uint8_t shard_b = (uint8_t)((target_shard + 2) % ADAPTX_VNET_SHARDS);
        for (uint8_t i = 0; i < vnet->member_count && count < max_out; i++) {
            adaptx_holo_t mh = vnet->members[i];
            uint8_t sh = vnet_shard_id(vnet_id, mh);
            if (sh != shard_a && sh != shard_b) continue;
            uint8_t dup = 0;
            for (uint8_t j = 0; j < count; j++) {
                if (ADAPTX_HOLO_EQ(out_members[j], mh)) { dup = 1; break; }
            }
            if (!dup) out_members[count++] = mh;
        }
    }

    /* Seed with neighbors ONLY if they are known VNET members (not random
     * neighbors from the global table — those could belong to a different VNET,
     * causing cross-VNET member list pollution via VNET_STORE). */
    if (count < 5) {
        for (uint8_t i = 0; i < node->neighbors.count && count < max_out; i++) {
            adaptx_holo_t nh = node->neighbors.entries[i].holo_id;
            /* Only include neighbor if it is actually a member of THIS vnet */
            if (!adaptx_vnet_is_member(vnet, nh)) continue;
            uint8_t dup = 0;
            for (uint8_t j = 0; j < count; j++) {
                if (ADAPTX_HOLO_EQ(out_members[j], nh)) { dup = 1; break; }
            }
            if (!dup) out_members[count++] = nh;
        }
    }

    return count;
}

/* ═══════════════════════════════════════════
 * Phase 1: pending multicast + gather helpers
 * (ZeroTier Multicaster pattern adapted to ADAPT-X)
 * ═══════════════════════════════════════════ */

/* xorshift32 — deterministic per-call PRNG for random permutations (no global state) */
static uint32_t vnet_rand32(uint32_t* s) {
    uint32_t x = *s ? *s : 0x9E3779B9u;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    *s = x;
    return x;
}

/* Random member subset (gather pattern): random permutation, first max_out. Excludes self. */
static uint8_t vnet_random_subset(const adaptx_node_t* node, const adaptx_vnet_t* vnet,
                                  uint32_t seed, adaptx_holo_t* out, uint8_t max_out) {
    uint8_t idx[ADAPTX_MAX_VNET_MEMBERS];
    uint8_t n = 0;
    for (uint8_t i = 0; i < vnet->member_count; i++) {
        if (ADAPTX_HOLO_EQ(vnet->members[i], node->holo_id)) continue;
        if (n < ADAPTX_MAX_VNET_MEMBERS) idx[n++] = i;
    }
    uint32_t rs = seed ? seed : 0x9E3779B9u;
    for (uint8_t i = n; i > 1; i--) {
        uint8_t j = (uint8_t)(vnet_rand32(&rs) % i);
        uint8_t t = idx[j]; idx[j] = idx[i - 1]; idx[i - 1] = t;
    }
    uint8_t count = 0;
    for (uint8_t i = 0; i < n && count < max_out; i++)
        out[count++] = vnet->members[idx[i]];
    return count;
}

/* Shared member-list merge (MEMBERS_RSP + GATHER_RSP).
 * Appends flush-worthy holos (fresh adds + replacements) to out_new[].
 * Returns count appended; *out_fresh = fresh adds among them (for stats). */
static uint8_t vnet_merge_members(adaptx_node_t* node, adaptx_vnet_t* vnet,
                                  const adaptx_holo_t* members, uint8_t mcount,
                                  uint32_t now_ms,
                                  adaptx_holo_t* out_new, uint8_t max_new,
                                  uint8_t* out_fresh) {
    uint8_t n = 0, fresh = 0;
    uint64_t seed = (uint64_t)now_ms ^ node->holo_id.lo ^ node->holo_id.hi;
    adaptx_holo_t zero_h = {0, 0};
    for (uint8_t i = 0; i < mcount; i++) {
        adaptx_holo_t mh = members[i];
        if (ADAPTX_HOLO_EQ(mh, zero_h)) continue;
        if (adaptx_vnet_is_member(vnet, mh)) {
            int32_t midx = adaptx_vnet_add_member(vnet, mh);
            if (midx >= 0) vnet->member_last_seen[midx] = uptime_sec(node, now_ms);
            continue;
        }
        if (vnet->member_count < ADAPTX_MAX_VNET_MEMBERS) {
            uint8_t is_new = 0;
            int32_t midx = adaptx_vnet_add_member_tracked(vnet, mh, &is_new);
            if (midx >= 0) {
                vnet->member_last_seen[midx] = uptime_sec(node, now_ms);
                if (is_new) {
                    fresh++;
                    if (n < max_new) out_new[n++] = mh;
                }
            }
        } else {
            /* Bounded replacement: replace a pseudo-random slot */
            uint8_t ridx = (uint8_t)(((mh.lo ^ seed) ^ mh.hi) % ADAPTX_MAX_VNET_MEMBERS);
            vnet->members[ridx] = mh;
            vnet->member_last_seen[ridx] = uptime_sec(node, now_ms);
            if (n < max_new) out_new[n++] = mh;
        }
    }
    if (out_fresh) *out_fresh = fresh;
    return n;
}

/* Send a raw VNET_BROADCAST wire packet to one member: direct push if the
 * address is known, else DHT route. Returns 1 if handed to any transport. */
static int vnet_send_to_member(adaptx_node_t* node, adaptx_holo_t mholo,
                               const uint8_t* pkt, uint16_t len, uint32_t now_ms) {
    int32_t nb_idx = adaptx_nb_find(&node->neighbors, mholo);
    if (nb_idx >= 0 && node->nb_addr_lens[nb_idx] > 0) {
        return outbox_push(node, node->nb_addrs[nb_idx],
                           node->nb_addr_lens[nb_idx], pkt, len) ? 1 : 0;
    }
    return adaptx_send(node, mholo, pkt, len, now_ms) ? 1 : 0;
}

/* Flush pending queue to one newly learned member. Returns deliveries. */
static uint32_t vnet_flush_tx_to(adaptx_node_t* node, adaptx_vnet_t* vnet,
                                 adaptx_holo_t mholo, uint32_t now_ms) {
    uint32_t delivered = 0;
    for (uint8_t q = 0; q < ADAPTX_VNET_TX_QUEUE; q++) {
        adaptx_vnet_tx_t* tx = &vnet->tx_queue[q];
        if (!tx->active) continue;
        if (adaptx_vnet_tx_is_sent(tx, mholo)) continue;
        if (vnet_send_to_member(node, mholo, tx->payload, tx->payload_len, now_ms)) {
            /* Saturated log counts as served — avoids dup storms */
            adaptx_vnet_tx_log_sent(tx, mholo);
            delivered++;
        }
    }
    node->stats.vnet_tx_flushed += delivered;
    return delivered;
}

/* Unified relay with cap (ZeroTier multicastLimit pattern).
 * Random permutation, skip src/self, at most ADAPTX_VNET_RELAY_LIMIT sends.
 * pkt must already carry decremented TTL. */
static void vnet_relay_broadcast(adaptx_node_t* node, adaptx_vnet_t* vnet,
                                 adaptx_holo_t src_holo,
                                 const uint8_t* pkt, uint16_t len,
                                 uint32_t now_ms) {
    uint8_t idx[ADAPTX_MAX_VNET_MEMBERS];
    uint8_t n = 0;
    for (uint8_t i = 0; i < vnet->member_count; i++) {
        adaptx_holo_t mh = vnet->members[i];
        if (ADAPTX_HOLO_EQ(mh, src_holo)) continue;
        if (ADAPTX_HOLO_EQ(mh, node->holo_id)) continue;
        if (n < ADAPTX_MAX_VNET_MEMBERS) idx[n++] = i;
    }
    uint32_t rs = (uint32_t)(node->holo_id.lo ^ node->holo_id.hi ^ src_holo.lo ^ now_ms);
    for (uint8_t i = n; i > 1; i--) {
        uint8_t j = (uint8_t)(vnet_rand32(&rs) % i);
        uint8_t t = idx[j]; idx[j] = idx[i - 1]; idx[i - 1] = t;
    }
    uint8_t sent = 0;
    for (uint8_t i = 0; i < n && sent < ADAPTX_VNET_RELAY_LIMIT; i++) {
        if (vnet_send_to_member(node, vnet->members[idx[i]], pkt, len, now_ms))
            sent++;
    }
}

/* Auto-select replicator: alive server/relay-capable member with min RTT.
 * Validates the cached choice before reuse. Returns 1 if usable. */
static int vnet_pick_replicator(adaptx_node_t* node, adaptx_vnet_t* vnet) {
    if (vnet->replicator_valid) {
        int32_t ri = adaptx_nb_find(&node->neighbors, vnet->replicator);
        if (ri >= 0 && !ADAPTX_HOLO_EQ(vnet->replicator, node->holo_id) &&
            (node->neighbors.entries[ri].flags &
             (ADAPTX_FLAG_CAN_RELAY | ADAPTX_FLAG_IS_GATEWAY))) {
            return 1;
        }
        vnet->replicator_valid = 0;
    }
    uint16_t best_rtt = 0xFFFF;
    int32_t best = -1;
    for (uint8_t i = 0; i < vnet->member_count; i++) {
        adaptx_holo_t mh = vnet->members[i];
        if (ADAPTX_HOLO_EQ(mh, node->holo_id)) continue;
        int32_t ni = adaptx_nb_find(&node->neighbors, mh);
        if (ni < 0) continue;
        if (!(node->neighbors.entries[ni].flags &
              (ADAPTX_FLAG_CAN_RELAY | ADAPTX_FLAG_IS_GATEWAY))) continue;
        if (node->nb_addr_lens[ni] == 0) continue;
        uint16_t rtt = node->neighbors.entries[ni].rtt_ema;
        if (rtt < best_rtt) { best_rtt = rtt; best = ni; }
    }
    if (best < 0) return 0;
    vnet->replicator = node->neighbors.entries[best].holo_id;
    vnet->replicator_valid = 1;
    return 1;
}

/* Explicit gather on demand: GATHER_REQ to anchors + direct neighbors +
 * up to 2 known members. Fires only when useful (pending tx or thin
 * membership) and throttled. The direct-neighbor leg is the most reliable:
 * neighbors answer from whatever they track, no DHT lottery involved. */
static int vnet_maybe_gather(adaptx_node_t* node, adaptx_vnet_t* vnet,
                             uint32_t now_ms) {
    if ((now_ms - vnet->last_gather_ms) < ADAPTX_VNET_GATHER_DELAY_MS) return 0;
    if (vnet->tx_count == 0 && vnet->member_count > 1) return 0;
    vnet->last_gather_ms = now_ms;

    uint8_t buf[64];
    int32_t req_len = adaptx_wire_write_vnet_gather_req(
        buf, sizeof(buf), truncate_id(node->node_id),
        vnet->vnet_id, node->holo_id, ADAPTX_VNET_GATHER_WANT_MAX);
    if (req_len <= 0) return 0;

    int sent = 0;
    for (uint8_t k = 0; k < ADAPTX_VNET_ANCHORS; k++) {
        adaptx_holo_t anchor = adaptx_vnet_anchor_holo_k(vnet->vnet_id, k);
        if (adaptx_send(node, anchor, buf, (uint16_t)req_len, now_ms)) sent++;
    }
    /* Direct neighbors with known address (up to 4): cheapest reliable leg.
     * Any neighbor that tracks this VNET answers from its registry. */
    uint8_t direct_n = 0;
    for (uint8_t i = 0; i < node->neighbors.count && direct_n < 4; i++) {
        if (node->nb_addr_lens[i] == 0) continue;
        if (outbox_push(node, node->nb_addrs[i], node->nb_addr_lens[i],
                        buf, (uint16_t)req_len)) {
            sent++;
            direct_n++;
        }
    }
    /* Plus up to 2 random known members (gossip leg) */
    adaptx_holo_t sub[2];
    uint8_t sc = vnet_random_subset(node, vnet,
        (uint32_t)(node->holo_id.lo ^ now_ms), sub, 2);
    for (uint8_t i = 0; i < sc; i++) {
        if (vnet_send_to_member(node, sub[i], buf, (uint16_t)req_len, now_ms))
            sent++;
    }
    node->stats.vnet_gather_sent += (uint32_t)sent;
    return sent;
}

/* Per-tick maintenance for one VNET slot: expire, retry unserved, gather. */
static void vnet_tx_tick_one(adaptx_node_t* node, adaptx_vnet_t* vnet,
                             uint32_t now_ms) {
    if (!vnet->active) return;

    node->stats.vnet_tx_expired += adaptx_vnet_tx_expire(vnet, now_ms);

    /* Quiet lost leaf: no pending traffic but (almost) nobody known —
     * gather anyway (throttled inside), otherwise a listen-only node can
     * never discover anyone. */
    if (vnet->tx_count == 0) {
        if (vnet->is_member && vnet->member_count <= 1)
            vnet_maybe_gather(node, vnet, now_ms);
        return;
    }
    /* Retry unserved members at most once per second */
    if ((now_ms - vnet->last_tx_retry_ms) < 1000) return;
    vnet->last_tx_retry_ms = now_ms;

    for (uint8_t q = 0; q < ADAPTX_VNET_TX_QUEUE; q++) {
        adaptx_vnet_tx_t* tx = &vnet->tx_queue[q];
        if (!tx->active) continue;
        for (uint8_t i = 0; i < vnet->member_count; i++) {
            adaptx_holo_t mh = vnet->members[i];
            if (ADAPTX_HOLO_EQ(mh, node->holo_id)) continue;
            if (adaptx_vnet_tx_is_sent(tx, mh)) continue;
            if (vnet_send_to_member(node, mh, tx->payload, tx->payload_len, now_ms)) {
                adaptx_vnet_tx_log_sent(tx, mh);
                node->stats.vnet_tx_flushed++;
            }
        }
    }

    /* Still pending and thin membership → ask around */
    vnet_maybe_gather(node, vnet, now_ms);
}

/* ═══════════════════════════════════════════
 * Generate a default HoloID from node_id
 * Used when anchor-based RTT mapping is not available.
 * Spreads bits for good LCP diversity.
 * Exported as adaptx_holo_from_node_id_parts for C# access.
 * ═══════════════════════════════════════════ */
static adaptx_holo_t holoid_from_node_id(adaptx_id_t node_id) {
    /* Hash-mix lo and hi independently, then combine for 128-bit HoloID */
    uint64_t h0 = node_id.lo;
    h0 ^= h0 >> 17;
    h0 *= 0xBF58476D1CE4E5B9ULL;
    h0 ^= h0 >> 31;
    h0 *= 0x94D049BB133111EBULL;
    h0 ^= h0 >> 32;

    uint64_t h1 = node_id.hi ^ node_id.lo;
    h1 ^= h1 >> 17;
    h1 *= 0xFF51AFD7ED558CCDULL;
    h1 ^= h1 >> 31;
    h1 *= 0xC4CEB9FE1A85EC53ULL;
    h1 ^= h1 >> 32;

    adaptx_holo_t result;
    result.lo = h0;
    result.hi = h1;
    return result;
}

/* Exported WASM-friendly wrapper: compute HoloID from NodeID parts without sret. */
void adaptx_holo_from_node_id_parts(uint64_t node_id_lo, uint64_t node_id_hi,
                                     uint64_t* out_lo, uint64_t* out_hi) {
    adaptx_id_t id;
    id.lo = node_id_lo;
    id.hi = node_id_hi;
    adaptx_holo_t h = holoid_from_node_id(id);
    if (out_lo) *out_lo = h.lo;
    if (out_hi) *out_hi = h.hi;
}

/* ═══════════════════════════════════════════
 * Lifecycle
 * ═══════════════════════════════════════════ */

adaptx_node_t* adaptx_create(adaptx_id_t node_id, uint8_t device_class) {
    adaptx_node_t* node = &g_node;
    memset(node, 0, sizeof(struct adaptx_node));
    /* Explicitly ensure holoid_computed = 0 after memset (defence-in-depth) */
    node->holoid_computed = 0;
    node->anchors_discovered = 0;

    node->node_id = node_id;
    node->device_class = (adaptx_device_class_t)device_class;
    node->state = ADAPTX_STATE_INIT;
    node->my_load = 0;
    memset(&node->nat, 0, sizeof(node->nat));
    node->nat.nat_status = ADAPTX_FLAG_NAT_NONE;
    memset(&node->ice, 0, sizeof(node->ice));
    node->ice.enabled = 0;
    node->ice.state = ADAPTX_ICE_OFF;

    adaptx_zc_cascade_init(&node->zc_cascade);
    adaptx_nat_classify_init(&node->nat_classify);
    adaptx_zc_fast_rejoin_init(&node->zc_fast_rejoin);

    /* Initialize control and data outboxes */
    node->outbox_head  = 0;
    node->outbox_tail  = 0;
    node->outbox_count = 0;
    memset(node->outbox, 0, sizeof(node->outbox));
    node->ctrl_head  = 0;
    node->ctrl_tail  = 0;
    node->ctrl_count = 0;
    memset(node->ctrl_outbox, 0, sizeof(node->ctrl_outbox));

    /* Assign a default HoloID from node_id (will be refined with RTT anchors later) */
    node->holo_id = holoid_from_node_id(node_id);

    /* Initialize neighbor table with NodeID ring position (LAN-safe fallback).
     * If RTT/Hilbert produces geo-diverse HoloID later, ring_mode will switch
     * to HoloID-based ring automatically. */
    uint32_t ring_pos = adaptx_ring_position_from_node_id(node->node_id.lo);
    adaptx_nb_init(&node->neighbors, ring_pos);
    node->neighbors.self_holo = node->holo_id;
    node->neighbors.ring_mode = 1;
    /* v11: non-zero initial cookie_secret (upgraded via platform.random_bytes in set_platform) */
    node->cookie_secret = truncate_id(node->node_id) ^ 0xA5A55A5Au;
    if (node->cookie_secret == 0) node->cookie_secret = 0xC0FFEE42u;
    node->route_msg_seq = node->cookie_secret ^ 0x5A3C9E17u;
    if (node->route_msg_seq == 0) node->route_msg_seq = 1u;

    /* Socket layer: initialize static pool free list */
    node->sock_active = NULL;
    node->sock_free = NULL;
    node->sock_dynamic = 0;
    for (int i = 0; i < ADAPTX_SOCK_MAX; i++) {
        node->sock_pool[i].next = node->sock_free;
        node->sock_pool[i].prev = NULL;
        node->sock_pool[i].state = ADAPTX_SOCK_CLOSED;
        node->sock_free = &node->sock_pool[i];
    }

    return node;
}

adaptx_node_t* adaptx_create_parts(uint64_t node_id_lo, uint64_t node_id_hi, uint8_t device_class) {
    adaptx_id_t id = { .lo = node_id_lo, .hi = node_id_hi };
    return adaptx_create(id, device_class);
}

void adaptx_destroy(adaptx_node_t* node) {
    if (node) {
        memset(node, 0, sizeof(struct adaptx_node));
    }
}

void adaptx_node_set_platform(adaptx_node_t* node, const adaptx_platform_t* platform) {
    if (!node || !platform) return;
    node->platform = *platform;
    /* v11: upgrade cookie_secret & initialize X25519 keypair from platform CSPRNG */
    if (node->platform.random_bytes) {
        uint8_t r4[4];
        if (node->platform.random_bytes(r4, 4, node->platform.ctx) == 4) {
            uint32_t s = ((uint32_t)r4[0] << 24) | ((uint32_t)r4[1] << 16) |
                         ((uint32_t)r4[2] << 8)  |  (uint32_t)r4[3];
            node->cookie_secret = s ? s : 0xC0FFEE42u;
            node->route_msg_seq = s ^ 0x5A3C9E17u;
            if (node->route_msg_seq == 0) node->route_msg_seq = 1u;
        }
        if (!node->x25519_ready) {
            (void)adaptx_node_x25519_init(node);
        }
    }
}

/* ═══════════════════════════════════════════
 * NodeID → HoloID resolve cache (v8.1)
 * ═══════════════════════════════════════════ */

/* Forward declaration helper */
static inline uint8_t node_map_count_max(const adaptx_node_t* node) {
    (void)node;
    return ADAPTX_NODE_MAP_SIZE;
}

int32_t adaptx_node_map_update(adaptx_node_t* node,
                                uint64_t node_id,
                                adaptx_holo_t holo_id,
                                uint16_t now_sec) {
    if (!node || node_id == 0) return -1;

    /* Search for existing entry */
    for (uint8_t i = 0; i < node_map_count_max(node); i++) {
        adaptx_node_map_entry_t* e = &node->node_map[i];
        if ((e->flags & ADAPTX_NODE_MAP_FLAG_VALID) && e->node_id == node_id) {
            e->holo_id = holo_id;
            e->age_sec = now_sec;
            e->flags = ADAPTX_NODE_MAP_FLAG_VALID;
            return i;
        }
    }

    /* Find empty or oldest stale slot */
    int32_t slot = -1;
    uint16_t oldest_age = 0;
    int32_t oldest_slot = 0;

    for (uint8_t i = 0; i < ADAPTX_NODE_MAP_SIZE; i++) {
        adaptx_node_map_entry_t* e = &node->node_map[i];
        if (!(e->flags & ADAPTX_NODE_MAP_FLAG_VALID)) {
            slot = i;
            break;
        }
        /* Track oldest for eviction */
        uint16_t age = (now_sec >= e->age_sec) ? (now_sec - e->age_sec) : (uint16_t)(65535u - e->age_sec + now_sec);
        if (age > oldest_age) {
            oldest_age = age;
            oldest_slot = i;
        }
    }

    if (slot < 0) {
        /* Evict oldest entry */
        slot = oldest_slot;
    }

    node->node_map[slot].node_id = node_id;
    node->node_map[slot].holo_id = holo_id;
    node->node_map[slot].age_sec = now_sec;
    node->node_map[slot].flags   = ADAPTX_NODE_MAP_FLAG_VALID;
    if (node->node_map_count < ADAPTX_NODE_MAP_SIZE) node->node_map_count++;
    return slot;
}

int32_t adaptx_node_map_get_all(const adaptx_node_t* node,
                                  uint8_t* out_buf,
                                  int32_t max_entries) {
    if (!node || !out_buf || max_entries <= 0) return 0;
    int32_t count = 0;
    for (uint8_t i = 0; i < ADAPTX_NODE_MAP_SIZE && count < max_entries; i++) {
        const adaptx_node_map_entry_t* e = &node->node_map[i];
        if (!(e->flags & ADAPTX_NODE_MAP_FLAG_VALID)) continue;
        uint8_t* dst = out_buf + count * 24;
        /* node_id (8B LE) */
        dst[0] = (uint8_t)(e->node_id);
        dst[1] = (uint8_t)(e->node_id >> 8);
        dst[2] = (uint8_t)(e->node_id >> 16);
        dst[3] = (uint8_t)(e->node_id >> 24);
        dst[4] = (uint8_t)(e->node_id >> 32);
        dst[5] = (uint8_t)(e->node_id >> 40);
        dst[6] = (uint8_t)(e->node_id >> 48);
        dst[7] = (uint8_t)(e->node_id >> 56);
        /* holo_lo (8B LE) */
        dst[8]  = (uint8_t)(e->holo_id.lo);
        dst[9]  = (uint8_t)(e->holo_id.lo >> 8);
        dst[10] = (uint8_t)(e->holo_id.lo >> 16);
        dst[11] = (uint8_t)(e->holo_id.lo >> 24);
        dst[12] = (uint8_t)(e->holo_id.lo >> 32);
        dst[13] = (uint8_t)(e->holo_id.lo >> 40);
        dst[14] = (uint8_t)(e->holo_id.lo >> 48);
        dst[15] = (uint8_t)(e->holo_id.lo >> 56);
        /* holo_hi (8B LE) */
        dst[16] = (uint8_t)(e->holo_id.hi);
        dst[17] = (uint8_t)(e->holo_id.hi >> 8);
        dst[18] = (uint8_t)(e->holo_id.hi >> 16);
        dst[19] = (uint8_t)(e->holo_id.hi >> 24);
        dst[20] = (uint8_t)(e->holo_id.hi >> 32);
        dst[21] = (uint8_t)(e->holo_id.hi >> 40);
        dst[22] = (uint8_t)(e->holo_id.hi >> 48);
        dst[23] = (uint8_t)(e->holo_id.hi >> 56);
        count++;
    }
    return count;
}

int32_t adaptx_node_map_update_parts(adaptx_node_t* node,
                                      uint64_t node_id,
                                      uint64_t holo_lo,
                                      uint64_t holo_hi,
                                      uint16_t now_sec) {
    adaptx_holo_t holo;
    holo.lo = holo_lo;
    holo.hi = holo_hi;
    return adaptx_node_map_update(node, node_id, holo, now_sec);
}

int32_t adaptx_node_map_lookup(const adaptx_node_t* node,
                                uint64_t node_id,
                                adaptx_holo_t* out_holo) {
    if (!node || !out_holo || node_id == 0) return 0;
    for (uint8_t i = 0; i < ADAPTX_NODE_MAP_SIZE; i++) {
        const adaptx_node_map_entry_t* e = &node->node_map[i];
        if ((e->flags & ADAPTX_NODE_MAP_FLAG_VALID) && e->node_id == node_id) {
            *out_holo = e->holo_id;
            return 1;
        }
    }
    return 0;
}

int32_t adaptx_node_map_lookup_parts(const adaptx_node_t* node,
                                      uint64_t node_id,
                                      uint64_t* out_lo,
                                      uint64_t* out_hi) {
    if (!node || !out_lo || !out_hi || node_id == 0) return 0;
    for (uint8_t i = 0; i < ADAPTX_NODE_MAP_SIZE; i++) {
        const adaptx_node_map_entry_t* e = &node->node_map[i];
        if ((e->flags & ADAPTX_NODE_MAP_FLAG_VALID) && e->node_id == node_id) {
            *out_lo = e->holo_id.lo;
            *out_hi = e->holo_id.hi;
            return 1;
        }
    }
    return 0;
}

int32_t adaptx_node_resolve_req(adaptx_node_t* node,
                                 uint64_t target_node_id,
                                 uint32_t now_ms) {
    if (!node || target_node_id == 0) return 0;

    /* Mark as PENDING in cache */
    for (uint8_t i = 0; i < ADAPTX_NODE_MAP_SIZE; i++) {
        adaptx_node_map_entry_t* e = &node->node_map[i];
        if ((e->flags & ADAPTX_NODE_MAP_FLAG_VALID) && e->node_id == target_node_id) {
            e->flags |= ADAPTX_NODE_MAP_FLAG_PENDING;
            break;
        }
    }

    /* Broadcast RESOLVE_REQ to all direct neighbors */
    uint8_t buf[ADAPTX_HEADER_SIZE + 8];
    int32_t len = adaptx_wire_write_resolve_req(buf, sizeof(buf),
                    node->node_id.lo, target_node_id);
    if (len <= 0) return 0;

    uint8_t sent = 0;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (node->nb_addr_lens[i] > 0) {
            outbox_push_ctrl(node, node->nb_addrs[i], node->nb_addr_lens[i],
                             buf, (uint16_t)len);
            sent++;
        }
    }
    return sent > 0 ? 1 : 0;
}

/* ═══════════════════════════════════════════
 * Add seed node
 * ═══════════════════════════════════════════ */

int32_t adaptx_add_seed(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len) {
    if (!node || !addr || addr_len < 4 || addr_len > ADAPTX_ADDR_SIZE) return -1;
    uint8_t len = addr_len;
    for (uint8_t i = 0; i < node->seed_count; i++) {
        if (node->seed_addr_lens[i] != len) continue;
        uint8_t same = 1;
        for (uint8_t b = 0; b < len; b++) {
            if (node->seed_addrs[i][b] != addr[b]) { same = 0; break; }
        }
        if (same) return 0;
    }
    if (node->seed_count >= ADAPTX_MAX_SEEDS) return 0;
    memcpy(node->seed_addrs[node->seed_count], addr, len);
    node->seed_addr_lens[node->seed_count] = len;
    node->seed_count++;

    /* A newly discovered candidate must wake bootstrap even when this node
     * already has cached neighbors. Otherwise Tracker peers are never tried
     * after Fast Rejoin puts the node ONLINE. */
    node->bootstrap_last_ms = 0;
    node->bootstrap_retries = 0;
    return 1;
}

static uint8_t seed_matches_verified_neighbor(const adaptx_node_t* node,
                                              const uint8_t* addr, uint8_t addr_len) {
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (node->nb_addr_lens[i] != addr_len) continue;
        if (!(node->neighbors.entries[i].flags & ADAPTX_FLAG_BIDIRECTIONAL)) continue;
        if (adaptx_memcmp_local(node->nb_addrs[i], addr, addr_len) == 0)
            return 1;
    }
    return 0;
}

int32_t adaptx_upsert_seed(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len) {
    if (!node || !addr || addr_len < 4 || addr_len > ADAPTX_ADDR_SIZE) return -1;
    int32_t added = adaptx_add_seed(node, addr, addr_len);
    if (added != 0) return added;

    for (uint8_t i = 0; i < node->seed_count; i++) {
        if (node->seed_addr_lens[i] == addr_len &&
            adaptx_memcmp_local(node->seed_addrs[i], addr, addr_len) == 0) {
            return 0;
        }
    }
    if (node->seed_count < ADAPTX_MAX_SEEDS) return 0;

    /* Prefer evicting a seed that is not a confirmed bidirectional neighbor. */
    uint8_t evict_idx = 0xFF;
    for (uint8_t off = 0; off < node->seed_count; off++) {
        uint8_t idx = (uint8_t)((node->seed_probe_cursor + off) % node->seed_count);
        if (!seed_matches_verified_neighbor(node, node->seed_addrs[idx],
                                            node->seed_addr_lens[idx])) {
            evict_idx = idx;
            break;
        }
    }
    if (evict_idx == 0xFF)
        evict_idx = (uint8_t)(node->seed_probe_cursor % node->seed_count);

    memset(node->seed_addrs[evict_idx], 0, ADAPTX_ADDR_SIZE);
    memcpy(node->seed_addrs[evict_idx], addr, addr_len);
    node->seed_addr_lens[evict_idx] = addr_len;
    node->seed_probe_cursor = (uint8_t)((evict_idx + 1u) % node->seed_count);
    node->bootstrap_last_ms = 0;
    node->bootstrap_retries = 0;
    return 1;
}

uint8_t adaptx_count_verified_neighbors(const adaptx_node_t* node) {
    if (!node) return 0;
    uint8_t verified = 0;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (node->nb_addr_lens[i] > 0 &&
            (node->neighbors.entries[i].flags & ADAPTX_FLAG_BIDIRECTIONAL)) {
            verified++;
        }
    }
    return verified;
}
#define ADAPTX_SEED_PROBE_BATCH 2u

/* The seed table is a candidate pool, not a set of 30 live connections.
 * Probe only a small rotating batch; JOIN retries select one entry at a time. */
static int32_t adaptx_seed_send_probe_batch(adaptx_node_t* node,
                                             const uint8_t* data,
                                             uint16_t data_len,
                                             uint8_t max_targets) {
    if (!node || !data || data_len == 0 || node->seed_count == 0 || max_targets == 0)
        return 0;

    int32_t sent = 0;
    uint8_t checked = 0;
    while (checked < node->seed_count && sent < max_targets) {
        uint8_t idx = (uint8_t)(node->seed_probe_cursor % node->seed_count);
        node->seed_probe_cursor = (uint8_t)((idx + 1u) % node->seed_count);
        checked++;
        if (node->seed_addr_lens[idx] == 0) continue;
        if (outbox_push_prio(node, node->seed_addrs[idx],
                             node->seed_addr_lens[idx], data, data_len))
            sent++;
    }
    return sent;
}

/* ═══════════════════════════════════════════
 * Handle incoming packet
 * ═══════════════════════════════════════════ */

static void handle_ping(adaptx_node_t* node, const uint8_t* data, uint16_t len,
                         const uint8_t* from_addr, uint8_t addr_len, uint32_t now_ms) {
    uint32_t timestamp;
    uint64_t sender_node_id_lo = 0;
    if (adaptx_wire_read_ping(data, len, &timestamp, &sender_node_id_lo) < 0) return;

    /* Bidirectional link enforcement:
     * If we received a PING from a node, they consider us a neighbor.
     * Add them back (using src_id from header) to ensure bidirectional link.
     * The actual holo_id exchange happens via PONG response. */
    adaptx_packet_header_t ping_hdr;
    if (adaptx_wire_read_header(data, len, &ping_hdr) >= 0) {
        /* Check if sender is already known by address */
        int32_t found = -1;
        for (uint8_t i = 0; i < node->neighbors.count; i++) {
            if (node->nb_addr_lens[i] >= addr_len) {
                uint8_t match = 1;
                for (uint8_t b = 0; b < addr_len && b < ADAPTX_ADDR_SIZE; b++) {
                    if (node->nb_addrs[i][b] != from_addr[b]) {
                        match = 0;
                        break;
                    }
                }
                if (match) { found = i; break; }
            }
        }

        /* If sender is unknown by address, check by src_id-derived holo before adding */
        if (found < 0) {
            /* Use src_id as temporary holo_id — real holo comes via PONG. */
            adaptx_holo_t temp_holo;
            temp_holo.lo = ping_hdr.src_id;
            temp_holo.hi = ping_hdr.src_id ^ 0xDEADBEEFCAFEBABEULL;
            int32_t existing = adaptx_nb_find(&node->neighbors, temp_holo);
            if (existing < 0) {
                /* Truly unknown — add placeholder (will be updated by PONG) */
                int32_t idx = node_nb_add(node, temp_holo, sender_node_id_lo, 0, 0, 0, 0, 0);
                if (idx >= 0) {
                    uint8_t al = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
                    memcpy(node->nb_addrs[idx], from_addr, al);
                    node->nb_addr_lens[idx] = al;
                    adaptx_nb_touch(&node->neighbors, (uint8_t)idx, uptime_sec(node, now_ms));
                }
            } else {
                /* temp_holo slot exists — update its address and touch */
                if (sender_node_id_lo != 0)
                    node->neighbors.entries[existing].node_id_lo = sender_node_id_lo;
                uint8_t al = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
                memcpy(node->nb_addrs[existing], from_addr, al);
                node->nb_addr_lens[existing] = al;
                adaptx_nb_touch(&node->neighbors, (uint8_t)existing, uptime_sec(node, now_ms));
            }
        } else {
            /* Touch existing — update last_seen */
            adaptx_nb_touch(&node->neighbors, (uint8_t)found, uptime_sec(node, now_ms));
        }
    }

    /* Reply with PONG (includes our holo_id — sender will update/add us) */
    uint8_t buf[64];
    int32_t pong_len = adaptx_wire_write_pong(buf, sizeof(buf),
                        truncate_id(node->node_id),
                        timestamp, node->node_id.lo, node->holo_id, node->my_load);
    if (pong_len > 0) {
        /* PONG is a control packet (~60B) — use ctrl outbox for priority delivery */
        outbox_push_ctrl(node, from_addr, addr_len, buf, (uint16_t)pong_len);
    }
}

/* ═══════════════════════════════════════════
 * Anchor selection: Farthest-Point Greedy with spread
 *
 * Matches simulator's _select_anchors algorithm:
 *   1. Anchor[0] = neighbor with highest RTT (farthest)
 *   2. Anchor[k] = neighbor whose min |RTT - RTT_anchor[j]| for all j<k
 *      is MAXIMUM (most different from existing anchors)
 *
 * This guarantees maximum spread in RTT-space,
 * producing diverse Hilbert coordinates and avoiding HoloID collisions.
 * ═══════════════════════════════════════════ */
static void try_update_anchors(adaptx_node_t* node) {
    if (node->neighbors.count < ADAPTX_K_ANCHORS) return;
    if (node->holoid_computed) return; /* already done */

    /* Require at least K neighbors with valid RTT > 0 for real topology.
     * In simulation RTT may be 0 — use all neighbors in that case. */
    uint8_t valid_count = 0;
    uint8_t any_nonzero = 0;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (node->neighbors.entries[i].rtt_ema > 0) any_nonzero++;
        valid_count++;
    }
    /* If we have real RTT data, require at least K valid entries */
    if (any_nonzero > 0 && any_nonzero < ADAPTX_K_ANCHORS) return;
    if (valid_count < ADAPTX_K_ANCHORS) return;

    uint8_t selected[ADAPTX_K_ANCHORS];
    uint16_t selected_rtt[ADAPTX_K_ANCHORS];

    /* Step 1: Anchor[0] = neighbor with highest RTT (farthest from us) */
    uint16_t max_rtt = 0;
    uint8_t max_idx = 0;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        uint16_t rtt = node->neighbors.entries[i].rtt_ema;
        if (rtt > max_rtt) {
            max_rtt = rtt;
            max_idx = i;
        }
    }
    selected[0] = max_idx;
    selected_rtt[0] = max_rtt;

    /* Step 2..K-1: Each next anchor = neighbor most different from existing anchors.
     * "Most different" = maximize min |rtt_candidate - rtt_anchor_j| over all j.
     * This is the farthest-point greedy in RTT-space. */
    for (uint8_t k = 1; k < ADAPTX_K_ANCHORS; k++) {
        int32_t best_spread = -1;
        uint8_t best_idx = 0;

        for (uint8_t i = 0; i < node->neighbors.count; i++) {
            uint16_t rtt = node->neighbors.entries[i].rtt_ema;
            /* Don't skip rtt==0: in simulation all RTTs may be 0, jitter handles uniqueness */

            /* Skip already selected */
            uint8_t already = 0;
            for (uint8_t j = 0; j < k; j++) {
                if (selected[j] == i) { already = 1; break; }
            }
            if (already) continue;

            /* Min RTT-distance to any existing anchor */
            int32_t min_dist = 0x7FFF;
            for (uint8_t j = 0; j < k; j++) {
                int32_t dist = (int32_t)rtt - (int32_t)selected_rtt[j];
                if (dist < 0) dist = -dist;
                if (dist < min_dist) min_dist = dist;
            }

            /* Maximize this minimum distance (farthest point) */
            if (min_dist > best_spread) {
                best_spread = min_dist;
                best_idx = i;
            }
        }

        selected[k] = best_idx;
        selected_rtt[k] = node->neighbors.entries[best_idx].rtt_ema;
    }

    /* Store anchor RTT data and compute RTT-based HoloID.
     *
     * HoloID = Hilbert(RTT[k] + jitter(node_id, k))
     *
     * The per-axis jitter is deterministic and derived from node_id:
     *   jitter[k] = (hash(node_id ^ k*0x9E3779B97F4A7C15) >> 40) % ADAPTX_HOLOID_JITTER_MS
     *
     * This guarantees:
     * - Uniqueness for co-located devices (same RTT, DIN-rail, LAN closet)
     * - Topological coherence for geographically spread devices
     *   (jitter is small relative to inter-region RTT differences)
     * - Deterministic: same node_id always → same HoloID
     * - No external state needed: works offline, on ESP32, in simulation
     */
    for (uint8_t k = 0; k < ADAPTX_K_ANCHORS; k++) {
        node->anchor_ids[k] = node->neighbors.entries[selected[k]].holo_id;
        node->anchor_rtt[k] = selected_rtt[k];
    }
    node->anchors_discovered = ADAPTX_K_ANCHORS;

    /* Deterministic per-node jitter is applied inside
     * adaptx_rtt_to_holoid_jittered() when geographic RTT diversity exists. */

    /* Store anchor RTT data for future reference.
     * HoloID switching to RTT-based Hilbert mapping is done only when
     * we have real geographic RTT diversity (ratio ≥ 3, spread ≥ 50ms).
     * For co-located devices (DIN-rail, LAN, simulation): hash(node_id)
     * already provides uniqueness — no need to change HoloID.
     *
     * Real RTT diversity check: max/min ratio and spread */
    uint16_t rtt_min = selected_rtt[0], rtt_max = selected_rtt[0];
    for (uint8_t k = 1; k < ADAPTX_K_ANCHORS; k++) {
        if (selected_rtt[k] < rtt_min) rtt_min = selected_rtt[k];
        if (selected_rtt[k] > rtt_max) rtt_max = selected_rtt[k];
    }
    uint16_t rtt_spread = rtt_max - rtt_min;
    /* Only switch HoloID if RTT spread ≥ 50ms AND ratio ≥ 2 AND min RTT ≥ 10ms.
     *
     * rtt_min >= 10ms исключает localhost/LAN сценарии (RTT 0-5ms) где случайный
     * джиттер может ложно сработать как "географическое разнообразие" и дать
     * near-zero HoloID из Hilbert-кодирования крошечных RTT значений.
     *
     * 10ms = нижняя граница межгородского RTT (например Москва-СПб ~7ms,
     * Москва-Берлин ~40ms). Всё что ниже — локальная сеть, Hilbert не нужен,
     * holoid_from_node_id уже обеспечивает равномерное распределение. */
    bool has_geo_diversity = (rtt_spread >= 50) && (rtt_min >= 10) && (rtt_max >= rtt_min * 2);
    if (has_geo_diversity) {
        adaptx_holo_t new_holo = adaptx_rtt_to_holoid_jittered(selected_rtt,
                                     ADAPTX_K_ANCHORS, node->node_id);
        adaptx_holo_t zero_holo = {0, 0};
        if (ADAPTX_HOLO_EQ(new_holo, zero_holo)) new_holo = holoid_from_node_id(node->node_id);
        node->holo_id = new_holo;
        node->neighbors.self_holo = new_holo;
        node->neighbors.ring_position = adaptx_ring_position(node->holo_id);
        node->neighbors.ring_mode = 0; /* HoloID ring */
        /* v9: notify direct neighbors when HoloID changes */
        uint8_t hupd[ADAPTX_HEADER_SIZE + 24];
        int32_t hlen = adaptx_wire_write_holo_update(hupd, sizeof(hupd), node->node_id.lo, new_holo);
        if (hlen > 0) {
            for (uint8_t hi = 0; hi < node->neighbors.count; hi++) {
                if (node->nb_addr_lens[hi] > 0) {
                    outbox_push_ctrl(node, node->nb_addrs[hi], node->nb_addr_lens[hi],
                                     hupd, (uint16_t)hlen);
                }
            }
        }
    } else {
        /* LAN fallback: keep NodeID ring position */
        node->neighbors.ring_position = adaptx_ring_position_from_node_id(node->node_id.lo);
        node->neighbors.ring_mode = 1;
    }
    /* Always mark as computed to avoid repeated anchor selection */
    node->holoid_computed = 1;
}

static void handle_pong(adaptx_node_t* node, const uint8_t* data, uint16_t len,
                         const uint8_t* from_addr, uint8_t addr_len, uint32_t now_ms) {
    uint32_t timestamp;
    adaptx_holo_t holo_id;
    uint8_t load;
    uint64_t sender_node_id_lo = 0;
    if (adaptx_wire_read_pong(data, len, &timestamp, &sender_node_id_lo, &holo_id, &load) < 0) return;

    /* Calculate RTT */
    uint16_t rtt = (uint16_t)(now_ms - timestamp);

    /* Find or add neighbor */
    int32_t idx = adaptx_nb_find(&node->neighbors, holo_id);
    if (idx >= 0) {
        /* Update existing */
        adaptx_nb_update_rtt(&node->neighbors, (uint8_t)idx, rtt);
        node->neighbors.entries[idx].load = load;
        node->neighbors.entries[idx].flags |= ADAPTX_FLAG_BIDIRECTIONAL;
        if (sender_node_id_lo != 0)
            node->neighbors.entries[idx].node_id_lo = sender_node_id_lo;
        adaptx_nb_touch(&node->neighbors, (uint8_t)idx, uptime_sec(node, now_ms));
        /* Update address */
        uint8_t al = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
        memcpy(node->nb_addrs[idx], from_addr, al);
        node->nb_addr_lens[idx] = al;
    } else {
        /* Add new */
        /* node_id_lo unknown from PONG — will be set when JOIN arrives */
        idx = node_nb_add(node, holo_id, sender_node_id_lo, rtt, load, 0,
                          ADAPTX_FLAG_BIDIRECTIONAL, 0);
        if (idx >= 0) {
            uint8_t al = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
            memcpy(node->nb_addrs[idx], from_addr, al);
            node->nb_addr_lens[idx] = al;
            adaptx_nb_touch(&node->neighbors, (uint8_t)idx, uptime_sec(node, now_ms));
        }
    }

    /* v9: feed fast-rejoin tracker on every PONG while active */
    if (node->zc_fast_rejoin.active) {
        adaptx_zc_fast_rejoin_on_pong(&node->zc_fast_rejoin, holo_id);
    }

    /* v10/v12: record verified direct dual-stack peer endpoint in 8-slot Shortcut Cache */
    if (from_addr && adaptx_addr_is_valid(addr_len)) {
        uint16_t rtt_val = 0;
        if (idx >= 0) rtt_val = node->neighbors.entries[idx].rtt_ema;
        adaptx_shortcut_put_ex(&node->shortcuts, holo_id, from_addr, addr_len, rtt_val, uptime_sec(node, now_ms));
    }

    /* Try anchor selection + HoloID recomputation */
    try_update_anchors(node);

    node->stats.packets_received++;
}

static void handle_neighbors(adaptx_node_t* node, const uint8_t* data, uint16_t len,
                               const uint8_t* from_addr, uint8_t addr_len,
                               uint32_t now_ms) {
    adaptx_neighbor_t entries[ADAPTX_MAX_NEIGHBORS];
    uint8_t entry_addrs[ADAPTX_MAX_NEIGHBORS][ADAPTX_ADDR_SIZE];
    uint8_t entry_addr_lens[ADAPTX_MAX_NEIGHBORS];
    uint8_t pinged[ADAPTX_MAX_NEIGHBORS] = {0};
    uint8_t count;
    if (adaptx_wire_read_neighbors_addrs(data, len, entries, entry_addrs,
                                          entry_addr_lens, ADAPTX_MAX_NEIGHBORS,
                                          &count) < 0) return;

    /* Entry zero is the responder itself. Its observed UDP source is authoritative. */
    if (count > 0 && from_addr && addr_len > 0 && addr_len <= ADAPTX_ADDR_SIZE &&
        !ADAPTX_HOLO_EQ(entries[0].holo_id, node->holo_id)) {
        int32_t sender_idx = adaptx_nb_find(&node->neighbors, entries[0].holo_id);
        if (sender_idx < 0) {
            sender_idx = node_nb_add(node, entries[0].holo_id,
                                     entries[0].node_id_lo,
                                     entries[0].rtt_ema, entries[0].load,
                                     entries[0].curvature, entries[0].flags,
                                     entries[0].subnet_id);
        } else {
            node->neighbors.entries[sender_idx].node_id_lo = entries[0].node_id_lo;
            node->neighbors.entries[sender_idx].rtt_ema = entries[0].rtt_ema;
            node->neighbors.entries[sender_idx].load = entries[0].load;
            node->neighbors.entries[sender_idx].curvature = entries[0].curvature;
            node->neighbors.entries[sender_idx].flags |= entries[0].flags;
            node->neighbors.entries[sender_idx].subnet_id = entries[0].subnet_id;
        }
        if (sender_idx >= 0) {
            memcpy(node->nb_addrs[sender_idx], from_addr, addr_len);
            if (addr_len < ADAPTX_ADDR_SIZE)
                memset(node->nb_addrs[sender_idx] + addr_len, 0, ADAPTX_ADDR_SIZE - addr_len);
            node->nb_addr_lens[sender_idx] = addr_len;
            adaptx_nb_touch(&node->neighbors, (uint8_t)sender_idx, uptime_sec(node, now_ms));
        }
    }

    /* Admit only referrals that carry an endpoint; don't store unreachable entries. */
    for (uint8_t i = 1; i < count; i++) {
        if (ADAPTX_HOLO_EQ(entries[i].holo_id, node->holo_id)) continue;
        uint8_t al = entry_addr_lens[i];
        if ((al != ADAPTX_ADDR_SIZE_V4 && al != ADAPTX_ADDR_SIZE_V6) ||
            al > ADAPTX_ADDR_SIZE) continue;

        int32_t idx = adaptx_nb_find(&node->neighbors, entries[i].holo_id);
        uint8_t needs_address = (idx < 0 || node->nb_addr_lens[idx] == 0);
        uint8_t ref_flags = (uint8_t)(entries[i].flags & ~ADAPTX_FLAG_BIDIRECTIONAL);
        if (idx < 0) {
            idx = node_nb_add(node, entries[i].holo_id,
                              entries[i].node_id_lo,
                              entries[i].rtt_ema, entries[i].load,
                              entries[i].curvature, ref_flags,
                              entries[i].subnet_id);
        } else {
            node->neighbors.entries[idx].node_id_lo = entries[i].node_id_lo;
            node->neighbors.entries[idx].rtt_ema = entries[i].rtt_ema;
            node->neighbors.entries[idx].load = entries[i].load;
            node->neighbors.entries[idx].curvature = entries[i].curvature;
            node->neighbors.entries[idx].flags |= ref_flags;
            node->neighbors.entries[idx].subnet_id = entries[i].subnet_id;
        }

        if (idx < 0) continue;
        if (needs_address) {
            memcpy(node->nb_addrs[idx], entry_addrs[i], al);
            if (al < ADAPTX_ADDR_SIZE)
                memset(node->nb_addrs[idx] + al, 0, ADAPTX_ADDR_SIZE - al);
            node->nb_addr_lens[idx] = al;

            /* Probe newly learned endpoints immediately to validate direct reachability. */
            uint8_t ping_buf[64];
            int32_t ping_len = adaptx_wire_write_ping(ping_buf, sizeof(ping_buf),
                                truncate_id(node->node_id), now_ms, node->node_id.lo);
            if (ping_len > 0) {
                outbox_push_ctrl(node, node->nb_addrs[idx], node->nb_addr_lens[idx],
                                 ping_buf, (uint16_t)ping_len);
                pinged[idx] = 1;
            }
        }
    }

    adaptx_chord_update_successor(&node->neighbors);

    if (node->state == ADAPTX_STATE_INIT ||
        node->state == ADAPTX_STATE_JOINING ||
        node->state == ADAPTX_STATE_DISCOVERING ||
        node->state == ADAPTX_STATE_ONLINE) {
        if (node->state != ADAPTX_STATE_ONLINE)
            node->state = ADAPTX_STATE_ONLINE;

        uint8_t ping_batch = node->neighbors.count < 8 ? node->neighbors.count : 8;
        for (uint8_t pi = 0; pi < ping_batch; pi++) {
            uint8_t i = (node->finger_probe_idx + pi) % node->neighbors.count;
            if (node->nb_addr_lens[i] > 0 && !pinged[i]) {
                uint8_t buf[64];
                int32_t ping_len = adaptx_wire_write_ping(buf, sizeof(buf),
                                    truncate_id(node->node_id), now_ms, node->node_id.lo);
                if (ping_len > 0) {
                    outbox_push_ctrl(node, node->nb_addrs[i], node->nb_addr_lens[i],
                                     buf, (uint16_t)ping_len);
                }
            }
        }
        node->finger_probe_idx = (node->finger_probe_idx + ping_batch) % (node->neighbors.count + 1);
    }
}
/* Record an authoritative address for a peer we just heard DIRECTLY.
 * Direct UDP packets carry the true origin in from_addr (unlike ROUTE-unwrapped
 * ones, where from_addr is the last hop). Mirrors MSG_JOIN address learning —
 * without this the VNET membership plane and the underlay address table stay
 * disconnected and flush/relay fall back to (often failing) DHT routes. */
static void vnet_note_peer_addr(adaptx_node_t* node, adaptx_holo_t holo,
                                const uint8_t* from_addr, uint8_t addr_len,
                                uint32_t now_ms) {
    if (addr_len == 0 || addr_len > ADAPTX_ADDR_SIZE) return;
    adaptx_holo_t zero_h = {0, 0};
    if (ADAPTX_HOLO_EQ(holo, zero_h)) return;
    if (ADAPTX_HOLO_EQ(holo, node->holo_id)) return;
    int32_t idx = adaptx_nb_find(&node->neighbors, holo);
    if (idx < 0) {
        idx = node_nb_add(node, holo, 0, 0, 0, 0, 0, 0);
        if (idx < 0) return;
    }
    uint8_t al = addr_len;
    for (uint8_t b = 0; b < al; b++) node->nb_addrs[idx][b] = from_addr[b];
    node->nb_addr_lens[idx] = al;
    adaptx_nb_touch(&node->neighbors, (uint8_t)idx, uptime_sec(node, now_ms));
}

/* Try to handle VNET-specific payload (routed to anchor or member).
 * is_anchor_delivery: 1 if this is greedy terminus delivery (we act as DHT anchor),
 *                     0 if this is exact HoloID match (direct delivery to us).
 * direct: 1 if this arrived as a direct UDP packet (from_addr is authoritative).
 * Returns 1 if handled (caller should return), 0 if not VNET payload. */
static int try_handle_vnet_payload(adaptx_node_t* node,
                                    const uint8_t* payload, uint16_t payload_len,
                                    const uint8_t* from_addr, uint8_t addr_len,
                                    uint32_t now_ms,
                                    uint8_t is_anchor_delivery,
                                    uint8_t direct) {
    if (payload_len < ADAPTX_HEADER_SIZE) return 0;

    adaptx_packet_header_t ph;
    if (adaptx_wire_read_header(payload, payload_len, &ph) < 0) return 0;

    if (ph.type == ADAPTX_MSG_VNET_JOIN) {
        uint32_t vnet_id;
        adaptx_holo_t joiner_holo;
        if (adaptx_wire_read_vnet_join(payload, payload_len,
                &vnet_id, &joiner_holo) >= 0) {
            node->stats.vnet_join_recv++;
            /* Direct JOIN: author's address is authoritative — feed the underlay */
            if (direct)
                vnet_note_peer_addr(node, joiner_holo, from_addr, addr_len, now_ms);
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            /* Rendezvous duty: a DHT anchor terminus that never heard of this
             * VNET starts tracking it so the registry exists where JOINs land.
             * Without this, anchor-routed JOINs die on random non-members and
             * no MEMBERS_RSP is ever sent (rsp=0 network-wide). */
            if (vi < 0 && is_anchor_delivery)
                vi = adaptx_vnet_track(node->vnets, vnet_id);
            if (vi >= 0 && (node->vnets[vi].is_member || is_anchor_delivery)) {
                /* Members serve direct JOINs; anchor termini serve routed JOINs
                 * as registry keepers (tracking, no local delivery).
                 * Other non-members silently ignore to avoid list pollution. */
                uint8_t join_is_new = 0;
                int32_t midx = adaptx_vnet_add_member_tracked(&node->vnets[vi], joiner_holo, &join_is_new);
                if (join_is_new) node->stats.vnet_new_join++;
                if (midx >= 0) node->vnets[vi].member_last_seen[midx] = uptime_sec(node, now_ms);

                /* Respond with ALL known members (not shard sample).
                 * Shard sampling is for large networks; with ≤MAX_VNET_MEMBERS
                 * we send everyone so the joiner learns the full membership
                 * in one round-trip instead of waiting for multiple gossip cycles. */
                adaptx_holo_t sample[ADAPTX_MAX_VNET_MEMBERS];
                uint8_t sample_count = node->vnets[vi].member_count;
                if (sample_count > ADAPTX_MAX_VNET_MEMBERS)
                    sample_count = ADAPTX_MAX_VNET_MEMBERS;
                for (uint8_t si = 0; si < sample_count; si++)
                    sample[si] = node->vnets[vi].members[si];
                uint8_t rsp[ADAPTX_MAX_PACKET];
                int32_t rsp_len = adaptx_wire_write_vnet_members_rsp(
                    rsp, sizeof(rsp),
                    truncate_id(node->node_id), vnet_id,
                    sample,
                    sample_count);
                if (rsp_len > 0) {
                    /* Direct requester: reply straight back (DHT-routing a
                     * reply to a directly-connected peer is pure loss). */
                    if (direct) {
                        if (outbox_push(node, from_addr, addr_len,
                                        rsp, (uint16_t)rsp_len))
                            node->stats.vnet_rsp_sent++;
                    } else if (adaptx_send(node, joiner_holo, rsp,
                                           (uint16_t)rsp_len, now_ms)) {
                        node->stats.vnet_rsp_sent++;
                    }
                }
            }
        }
        node->stats.routes_success++;
        return 1;
    }

    if (ph.type == ADAPTX_MSG_VNET_LEAVE) {
        uint32_t vnet_id;
        adaptx_holo_t leaver_holo;
        if (adaptx_wire_read_vnet_leave(payload, payload_len,
                &vnet_id, &leaver_holo) >= 0) {
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            if (vi >= 0) {
                adaptx_vnet_remove_member(&node->vnets[vi], leaver_holo);
                if (node->vnets[vi].member_count == 0 && !node->vnets[vi].is_member) {
                    node->vnets[vi].active = 0;
                }
            }
        }
        node->stats.routes_success++;
        return 1;
    }

    if (ph.type == ADAPTX_MSG_VNET_MEMBERS_REQ) {
        uint32_t vnet_id;
        adaptx_holo_t requester_holo;
        if (adaptx_wire_read_vnet_members_req(payload, payload_len,
                &vnet_id, &requester_holo) >= 0) {
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            if (vi >= 0 && node->vnets[vi].is_member) {
                if (node->vnets[vi].leave_until_sec > uptime_sec(node, now_ms)) {
                    node->stats.routes_success++;
                    return 1;
                }
                uint8_t req_is_new = 0;
                int32_t midx = adaptx_vnet_add_member_tracked(&node->vnets[vi], requester_holo, &req_is_new);
                if (req_is_new) node->stats.vnet_new_req++;
                if (midx >= 0) node->vnets[vi].member_last_seen[midx] = uptime_sec(node, now_ms);

                adaptx_holo_t sample[ADAPTX_VNET_SAMPLE_MAX];
                uint8_t sample_count = vnet_collect_shard_sample(node, &node->vnets[vi], vnet_id,
                    requester_holo,
                    requester_holo.lo ^ (uint64_t)now_ms,
                    sample, ADAPTX_VNET_SAMPLE_MAX);
                uint8_t rsp[ADAPTX_MAX_PACKET];
                int32_t rsp_len = adaptx_wire_write_vnet_members_rsp(
                    rsp, sizeof(rsp),
                    truncate_id(node->node_id), vnet_id,
                    sample,
                    sample_count);
                if (rsp_len > 0) {
                    /* Direct requester: reply straight back. */
                    if (direct) {
                        if (outbox_push(node, from_addr, addr_len,
                                        rsp, (uint16_t)rsp_len))
                            node->stats.vnet_rsp_sent++;
                    } else if (adaptx_send(node, requester_holo, rsp,
                                           (uint16_t)rsp_len, now_ms)) {
                        node->stats.vnet_rsp_sent++;
                    }
                }
            }
        }
        node->stats.routes_success++;
        return 1;
    }

    if (ph.type == ADAPTX_MSG_VNET_STORE) {
        uint32_t vnet_id;
        adaptx_holo_t members[ADAPTX_MAX_VNET_MEMBERS];
        uint8_t mcount = 0;
        if (adaptx_wire_read_vnet_store(payload, payload_len,
                &vnet_id, members, ADAPTX_MAX_VNET_MEMBERS, &mcount) >= 0) {
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            /* Rendezvous duty (same as JOIN): anchor termini accumulate
             * replicated member lists even without being members. */
            if (vi < 0 && is_anchor_delivery)
                vi = adaptx_vnet_track(node->vnets, vnet_id);
            if (vi >= 0 && (node->vnets[vi].is_member || is_anchor_delivery)) {
                /* Ignore store if we recently left this vnet */
                if (node->vnets[vi].leave_until_sec > uptime_sec(node, now_ms)) {
                    node->stats.routes_success++;
                    return 1;
                }
                /* Treat STORE as replication only.
                 * Do NOT clear is_member — this node may have explicitly joined this VNET
                 * via adaptx_node_vnet_join(). STORE is purely additive gossip. */
                for (uint8_t i = 0; i < mcount; i++) {
                    adaptx_holo_t mh = members[i];
                    adaptx_holo_t zero_h = {0, 0};
                    if (ADAPTX_HOLO_EQ(mh, zero_h)) continue;
                    uint8_t st_is_new = 0;
                    int32_t midx = adaptx_vnet_add_member_tracked(&node->vnets[vi], mh, &st_is_new);
                    if (midx >= 0) node->vnets[vi].member_last_seen[midx] = uptime_sec(node, now_ms);
                    if (st_is_new) node->stats.vnet_new_store++;
                }
                /* Do not bridge neighbors here to avoid cross-VNET leakage */
            }
        }
        node->stats.routes_success++;
        return 1;
    }

    if (ph.type == ADAPTX_MSG_VNET_MEMBERS_RSP) {
        /* MEMBERS_RSP: only accept if we are a member of this VNET.
         * Non-members drop to avoid polluting member lists. */

        uint32_t vnet_id;
        adaptx_holo_t members[ADAPTX_MAX_VNET_MEMBERS];
        uint8_t mcount = 0;
        if (adaptx_wire_read_vnet_members_rsp(payload, payload_len,
                &vnet_id, members, ADAPTX_MAX_VNET_MEMBERS, &mcount) >= 0) {
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            if (vi >= 0 && node->vnets[vi].is_member) {
                if (node->vnets[vi].leave_until_sec > uptime_sec(node, now_ms)) {
                    node->stats.routes_success++;
                    return 1;
                }
                /* Merge bounded member list (shared helper with GATHER_RSP). */
                adaptx_holo_t fresh[ADAPTX_VNET_TX_SENTLOG];
                uint8_t fresh_cnt = 0;
                uint8_t n = vnet_merge_members(node, &node->vnets[vi],
                    members, mcount, now_ms, fresh, ADAPTX_VNET_TX_SENTLOG,
                    &fresh_cnt);
                node->stats.vnet_new_rsp += fresh_cnt;
                for (uint8_t i = 0; i < n; i++)
                    vnet_flush_tx_to(node, &node->vnets[vi], fresh[i], now_ms);
                /* Ensure we keep ourselves in the list */
                int32_t self_idx = adaptx_vnet_add_member(&node->vnets[vi], node->holo_id);
                if (self_idx >= 0) node->vnets[vi].member_last_seen[self_idx] = uptime_sec(node, now_ms);

                node->stats.vnet_rsp_received++;
                node->stats.vnet_anchors_reached++;
                node->stats.routes_success++;
                return 1;
            }
        }
        return 0;
    }

    if (ph.type == ADAPTX_MSG_VNET_GATHER_REQ) {
        uint32_t vnet_id;
        adaptx_holo_t requester_holo;
        uint8_t want = 0;
        if (adaptx_wire_read_vnet_gather_req(payload, payload_len,
                &vnet_id, &requester_holo, &want) >= 0) {
            if (direct)
                vnet_note_peer_addr(node, requester_holo, from_addr, addr_len, now_ms);
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            /* Trackers answer too (unlike MEMBERS_REQ): the node closest to an
             * anchor often only tracks the VNET, yet holds useful members.
             * A virgin anchor terminus starts tracking (rendezvous duty). */
            if (vi < 0 && is_anchor_delivery)
                vi = adaptx_vnet_track(node->vnets, vnet_id);
            if (vi >= 0 && node->vnets[vi].active &&
                node->vnets[vi].leave_until_sec <= uptime_sec(node, now_ms)) {
                node->stats.vnet_gather_recv++;
                uint8_t rq_is_new = 0;
                int32_t midx = adaptx_vnet_add_member_tracked(
                    &node->vnets[vi], requester_holo, &rq_is_new);
                if (midx >= 0)
                    node->vnets[vi].member_last_seen[midx] = uptime_sec(node, now_ms);

                uint8_t n = want;
                if (n == 0 || n > ADAPTX_VNET_GATHER_WANT_MAX) n = ADAPTX_VNET_GATHER_WANT_MAX;
                if (n > ADAPTX_VNET_SAMPLE_MAX) n = ADAPTX_VNET_SAMPLE_MAX;
                adaptx_holo_t sub[ADAPTX_VNET_SAMPLE_MAX];
                uint8_t sc = vnet_random_subset(node, &node->vnets[vi],
                    (uint32_t)(requester_holo.lo ^ now_ms), sub, n);
                uint8_t rsp[ADAPTX_MAX_PACKET];
                int32_t rsp_len = adaptx_wire_write_vnet_gather_rsp(
                    rsp, sizeof(rsp), truncate_id(node->node_id),
                    vnet_id, sub, sc);
                if (rsp_len > 0 &&
                    vnet_send_to_member(node, requester_holo, rsp,
                                        (uint16_t)rsp_len, now_ms)) {
                    node->stats.vnet_gather_rsp_sent++;
                }
            }
        }
        node->stats.routes_success++;
        return 1;
    }

    if (ph.type == ADAPTX_MSG_VNET_GATHER_RSP) {
        uint32_t vnet_id;
        adaptx_holo_t members[ADAPTX_MAX_VNET_MEMBERS];
        uint8_t mcount = 0;
        if (adaptx_wire_read_vnet_gather_rsp(payload, payload_len,
                &vnet_id, members, ADAPTX_MAX_VNET_MEMBERS, &mcount) >= 0) {
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            if (vi >= 0 && node->vnets[vi].active &&
                node->vnets[vi].leave_until_sec <= uptime_sec(node, now_ms)) {
                node->stats.vnet_gather_rsp_recv++;
                adaptx_holo_t fresh[ADAPTX_VNET_TX_SENTLOG];
                uint8_t fresh_cnt = 0;
                uint8_t n = vnet_merge_members(node, &node->vnets[vi],
                    members, mcount, now_ms, fresh, ADAPTX_VNET_TX_SENTLOG,
                    &fresh_cnt);
                node->stats.vnet_new_gather += fresh_cnt;
                /* Core of phase 1: late-learned members get pending packets */
                for (uint8_t i = 0; i < n; i++)
                    vnet_flush_tx_to(node, &node->vnets[vi], fresh[i], now_ms);
            }
        }
        node->stats.routes_success++;
        return 1;
    }

    if (ph.type == ADAPTX_MSG_VNET_BROADCAST) {
        uint32_t vnet_id;
        adaptx_holo_t src_holo;
        uint32_t seq;
        const uint8_t* bcast_payload;
        uint16_t bcast_payload_len;
        if (payload_len < ADAPTX_HEADER_SIZE) return 0;
        if (adaptx_wire_read_vnet_broadcast(payload + ADAPTX_HEADER_SIZE,
                (uint16_t)(payload_len - ADAPTX_HEADER_SIZE),
                &vnet_id, &src_holo, &seq,
                &bcast_payload, &bcast_payload_len) >= 0) {
            /* Use find_any to also match active=0 slots (freshly joined via NodeVnetJoin
             * before first VNET sync; is_active is set lazily by sync/RSP handler). */
            int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
            if (vi < 0) {
                node->stats.routes_success++;
                return 1;
            }
            if (!node->vnets[vi].is_member) {
                /* Rendezvous relay: a DHT anchor terminus that only tracks the
                 * VNET still relays to known members (no local delivery).
                 * Without this the anchor leg of broadcast is dead. */
                if (is_anchor_delivery && node->vnets[vi].active && ph.ttl > 0 &&
                    payload_len <= ADAPTX_MAX_PACKET) {
                    uint8_t tr_is_new = 0;
                    int32_t tmidx = adaptx_vnet_add_member_tracked(
                        &node->vnets[vi], src_holo, &tr_is_new);
                    if (tmidx >= 0)
                        node->vnets[vi].member_last_seen[tmidx] = uptime_sec(node, now_ms);
                    if (adaptx_vnet_check_dedup(&node->vnets[vi], src_holo, seq) == 0) {
                        uint8_t fwd[ADAPTX_MAX_PACKET];
                        for (uint16_t i = 0; i < payload_len; i++) fwd[i] = payload[i];
                        fwd[2] = (uint8_t)(ph.ttl - 1);
                        vnet_relay_broadcast(node, &node->vnets[vi], src_holo,
                                             fwd, payload_len, now_ms);
                    }
                }
                /* Otherwise drop to avoid cross-VNET leakage */
                node->stats.routes_success++;
                return 1;
            }
            /* Track sender as member */
            uint8_t bc_is_new = 0;
            int32_t midx = adaptx_vnet_add_member_tracked(&node->vnets[vi], src_holo, &bc_is_new);
            if (bc_is_new) node->stats.vnet_new_bc++;
            if (midx >= 0) node->vnets[vi].member_last_seen[midx] = uptime_sec(node, now_ms);

            if (adaptx_vnet_check_dedup(&node->vnets[vi], src_holo, seq) == 0) {
                /* Deliver locally if we are a member */
                inbox_push(node, from_addr, addr_len, bcast_payload, bcast_payload_len);

                /* Capped relay with decremented TTL (storm fix: the old code
                 * forwarded without decrement on this path). */
                if (ph.ttl > 0 && payload_len <= ADAPTX_MAX_PACKET) {
                    uint8_t fwd[ADAPTX_MAX_PACKET];
                    for (uint16_t i = 0; i < payload_len; i++) fwd[i] = payload[i];
                    fwd[2] = (uint8_t)(ph.ttl - 1);
                    vnet_relay_broadcast(node, &node->vnets[vi], src_holo,
                                         fwd, payload_len, now_ms);
                }
            }
            /* A member we just learned may still miss our own pending packets */
            if (bc_is_new)
                vnet_flush_tx_to(node, &node->vnets[vi], src_holo, now_ms);
        }
        node->stats.routes_success++;
        return 1;
    }

    return 0; /* not a VNET payload */
}

/* Best-effort escape relay at a greedy terminus: forward to the neighbor
 * with smallest XOR distance to target that has a known address and isn't
 * the sender. Excludes 2-cycles; TTL bounds longer walks. Returns 1 if
 * relayed (stats updated inside). */
static int route_escape_relay(adaptx_node_t* node,
                              const uint8_t* data, uint16_t len,
                              const adaptx_packet_header_t* hdr,
                              adaptx_holo_t final_dst_holo, uint64_t dst_node_id,
                              const uint8_t* from_addr, uint8_t addr_len) {
    uint8_t fwd_buf2[ADAPTX_MAX_PACKET];
    int8_t best_relay = -1;
    adaptx_holo_t best_relay_xor;
    best_relay_xor.hi = 0xFFFFFFFFFFFFFFFFULL;
    best_relay_xor.lo = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t best_relay_node_xor = 0xFFFFFFFFFFFFFFFFULL;

    if (len <= ADAPTX_MAX_PACKET) {
        uint8_t ri;
        for (uint16_t ci = 0; ci < len; ci++) fwd_buf2[ci] = data[ci];
        fwd_buf2[2] = hdr->ttl > 0 ? (uint8_t)(hdr->ttl - 1) : 0;
        fwd_buf2[3] = (uint8_t)(hdr->hop_count + 1);
        /* Find best relay neighbor (closest XOR to dst, with known address, not sender) */
        for (ri = 0; ri < node->neighbors.count; ri++) {
            uint8_t b;
            uint8_t is_sender2;
            adaptx_holo_t nb_xor2;
            int is_better;
            if (node->nb_addr_lens[ri] == 0) continue;
            /* Skip sender to avoid loop */
            is_sender2 = (node->nb_addr_lens[ri] == addr_len && addr_len > 0) ? 1 : 0;
            if (is_sender2) {
                for (b = 0; b < addr_len && b < ADAPTX_ADDR_SIZE; b++) {
                    if (node->nb_addrs[ri][b] != from_addr[b]) { is_sender2 = 0; break; }
                }
            }
            if (is_sender2) continue;

            if (node->neighbors.ring_mode == 1 && dst_node_id != 0 && node->neighbors.entries[ri].node_id_lo != 0) {
                uint64_t nb_node_xor = node->neighbors.entries[ri].node_id_lo ^ dst_node_id;
                is_better = (nb_node_xor < best_relay_node_xor);
                if (best_relay < 0 || is_better) {
                    best_relay = (int8_t)ri;
                    best_relay_node_xor = nb_node_xor;
                }
            } else {
                nb_xor2 = ADAPTX_HOLO_XOR(node->neighbors.entries[ri].holo_id, final_dst_holo);
                is_better = (nb_xor2.hi < best_relay_xor.hi) ||
                            (nb_xor2.hi == best_relay_xor.hi && nb_xor2.lo < best_relay_xor.lo);
                if (best_relay < 0 || is_better) {
                    best_relay = (int8_t)ri;
                    best_relay_xor = nb_xor2;
                }
            }
        }
        if (best_relay >= 0) {
            outbox_push(node, node->nb_addrs[best_relay], node->nb_addr_lens[best_relay], fwd_buf2, len);
            node->stats.packets_forwarded++;
            return 1;
        }
    }
    node->stats.routes_failed++;
    return 0;
}

/* Peek whether a ROUTE payload is a VNET message we have no anchor duty for.
 * All VNET bodies start with vnet_id u32 right after the 20B header.
 * Returns 1 if it is a VNET packet for an unknown/inactive slot (recovery
 * candidate), 0 otherwise. */
static int vnet_needs_recovery(const adaptx_node_t* node,
                               const uint8_t* payload, uint16_t payload_len) {
    if (payload_len < (uint16_t)(ADAPTX_HEADER_SIZE + 4)) return 0;
    uint8_t t = payload[0];
    /* VNET block 0x40-0x45 + gather 0x4A-0x4B (NAT 0x46-0x47 and relay
     * 0x48-0x49 have different body layouts — excluded). */
    if (!((t >= ADAPTX_MSG_VNET_JOIN && t <= ADAPTX_MSG_VNET_STORE) ||
          (t >= ADAPTX_MSG_VNET_GATHER_REQ && t <= ADAPTX_MSG_VNET_GATHER_RSP)))
        return 0;
    uint32_t vnet_id = (uint32_t)payload[ADAPTX_HEADER_SIZE]
                     | ((uint32_t)payload[ADAPTX_HEADER_SIZE + 1] << 8)
                     | ((uint32_t)payload[ADAPTX_HEADER_SIZE + 2] << 16)
                     | ((uint32_t)payload[ADAPTX_HEADER_SIZE + 3] << 24);
    int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
    if (vi < 0 || !node->vnets[vi].active) return 1;
    return 0;
}

/* Handle an incoming ROUTE packet. Transport security (Noise IK) is applied
 * hop-by-hop on direct links; this core owns routing, optional NODE_ID/MSG_ID
 * extensions, deduplication, and ROUTE_ACK generation. */
static void handle_route(adaptx_node_t* node, const uint8_t* data, uint16_t len,
                          const uint8_t* from_addr, uint8_t addr_len, uint32_t now_ms) {
    adaptx_packet_header_t hdr;
    if (adaptx_wire_read_header(data, len, &hdr) < 0) return;

    adaptx_holo_t final_dst_holo;
    const uint8_t* payload;
    uint16_t payload_len;
    if (adaptx_wire_read_route(data, len, &final_dst_holo, &payload, &payload_len) < 0) return;

    /* Optional extensions immediately after final_dst_holo(16B):
     *   [0x40 NODE_ID] dst_node_id (8B LE)
     *   [0x04 MSG_ID]  msg_id      (4B LE) */
    uint64_t dst_node_id = 0;
    uint32_t msg_id = 0;
    const uint8_t* real_payload = payload;
    uint16_t real_payload_len = payload_len;
    if (hdr.flags & ADAPTX_PKT_FLAG_NODE_ID) {
        if (real_payload_len < 8) return;
        dst_node_id = (uint64_t)real_payload[0] | ((uint64_t)real_payload[1] << 8) |
                      ((uint64_t)real_payload[2] << 16) | ((uint64_t)real_payload[3] << 24) |
                      ((uint64_t)real_payload[4] << 32) | ((uint64_t)real_payload[5] << 40) |
                      ((uint64_t)real_payload[6] << 48) | ((uint64_t)real_payload[7] << 56);
        real_payload += 8;
        real_payload_len = (uint16_t)(real_payload_len - 8);

        /* Check if we have an updated HoloID for this NodeID in our node_map */
        if (dst_node_id != 0) {
            adaptx_holo_t corrected_holo;
            if (adaptx_node_map_lookup(node, dst_node_id, &corrected_holo)) {
                final_dst_holo = corrected_holo;
            }
        }
    }
    if (hdr.flags & ADAPTX_PKT_FLAG_MSG_ID) {
        if (real_payload_len < 4) return;
        msg_id = (uint32_t)real_payload[0]
               | ((uint32_t)real_payload[1] << 8)
               | ((uint32_t)real_payload[2] << 16)
               | ((uint32_t)real_payload[3] << 24);
        real_payload += 4;
        real_payload_len = (uint16_t)(real_payload_len - 4);
    }

    /* Is this packet for us? Check both HoloID match AND NodeID match. */
    int for_us = ADAPTX_HOLO_EQ(final_dst_holo, node->holo_id) ||
                 (dst_node_id != 0 && dst_node_id == node->node_id.lo);

    if (for_us) {
        /* Strip extension prefixes before delivering */
        payload     = real_payload;
        payload_len = real_payload_len;
    }

    if (for_us) {
        /* Echo msg_id in ROUTE_ACK so sender clears the exact pending entry. */
        uint8_t ack[ADAPTX_MAX_PACKET];
        int32_t ack_len = adaptx_wire_write_route_ack_ex(ack, sizeof(ack),
                                    truncate_id(node->node_id), hdr.src_id,
                                    node->holo_id, msg_id);
        if (ack_len > 0) {
            outbox_push_prio(node, from_addr, addr_len, ack, (uint16_t)ack_len);
        }

        /* Deduplicate retried ROUTE packets (64B ring) AFTER sending ACK.
         * With MSG_ID: hash (0xA1, src_id, msg_id) so identical consecutive
         * messages are delivered while retransmits drop cleanly.
         * Without MSG_ID (legacy peer): fall back to (src_id, payload) hash. */
        if (msg_id != 0u || payload_len > 0) {
            uint64_t dhash;
            if (msg_id != 0u) {
                dhash = 14695981039346656037ULL ^ 0xA100000000000000ULL ^ (uint64_t)hdr.src_id;
                dhash *= 1099511628211ULL;
                dhash ^= (uint64_t)msg_id;
                dhash *= 1099511628211ULL;
            } else {
                dhash = 14695981039346656037ULL ^ (uint64_t)hdr.src_id;
                for (uint16_t di = 0; di < payload_len; di++) {
                    dhash ^= (uint64_t)payload[di];
                    dhash *= 1099511628211ULL;
                }
            }
            if (dhash == 0) dhash = 1;
            uint8_t dup = 0;
            for (uint8_t di = 0; di < ADAPTX_ROUTE_DEDUP_SLOTS; di++) {
                if (node->dedup_hashes[di] == dhash) { dup = 1; break; }
            }
            if (dup) {
                node->dedup_drops++;
                return;
            }
            node->dedup_hashes[node->dedup_head] = dhash;
            node->dedup_head = (uint8_t)((node->dedup_head + 1u) % ADAPTX_ROUTE_DEDUP_SLOTS);
        }

        /* Try VNET payload first — exact match = direct delivery, not anchor */
        if (try_handle_vnet_payload(node, payload, payload_len, from_addr, addr_len, now_ms, 0, 0))
            return;

        /* Check for raw socket chunk (sent without APP wrapper).
         * Socket msg types: SYN=0x01, SYNACK=0x02, DATA=0x03, ACK=0x04, FIN=0x05, RST=0x06 */
        if (payload_len >= ADAPTX_SOCK_HEADER_SIZE &&
            payload[0] >= ADAPTX_SOCK_MSG_SYN && payload[0] <= ADAPTX_SOCK_MSG_RST) {
            /* Raw socket chunk — route directly to socket layer */
            adaptx_holo_t from_holo = ADAPTX_HOLO_ZERO;
            int32_t nb_idx = -1;
            for (int i = 0; i < node->neighbors.count; i++) {
                if (node->nb_addr_lens[i] == addr_len &&
                    adaptx_memcmp_local(node->nb_addrs[i], from_addr, addr_len) == 0) {
                    from_holo = node->neighbors.entries[i].holo_id;
                    nb_idx = i;
                    break;
                }
            }
            if (nb_idx < 0) {
                for (int i = 0; i < node->neighbors.count; i++) {
                    uint32_t nb_trunc = adaptx_holo_truncate32(node->neighbors.entries[i].holo_id);
                    if (nb_trunc == hdr.src_id) {
                        from_holo = node->neighbors.entries[i].holo_id;
                        nb_idx = i;
                        break;
                    }
                }
            }
            if (nb_idx >= 0) {
                adaptx_sock_on_chunk(node, &from_holo, payload, payload_len, now_ms);
            }
            return;
        }

        /* Deliver to application (non-VNET payload) */
        const uint8_t* app_payload = NULL;
        uint16_t app_len = 0;
        if (adaptx_wire_read_app(payload, payload_len, &app_payload, &app_len) == 0) {
            /* Route socket messages to socket layer instead of app inbox */
            if (app_len >= ADAPTX_SOCK_HEADER_SIZE &&
                (app_payload[0] == ADAPTX_SOCK_MSG_SYN    ||
                 app_payload[0] == ADAPTX_SOCK_MSG_SYNACK ||
                 app_payload[0] == ADAPTX_SOCK_MSG_DATA   ||
                 app_payload[0] == ADAPTX_SOCK_MSG_ACK    ||
                 app_payload[0] == ADAPTX_SOCK_MSG_FIN    ||
                 app_payload[0] == ADAPTX_SOCK_MSG_RST)) {
                adaptx_holo_t from_holo = ADAPTX_HOLO_ZERO;
                int32_t nb_idx = -1;
                for (int i = 0; i < node->neighbors.count; i++) {
                    if (node->nb_addr_lens[i] == addr_len &&
                        adaptx_memcmp_local(node->nb_addrs[i], from_addr, addr_len) == 0) {
                        from_holo = node->neighbors.entries[i].holo_id;
                        nb_idx = i;
                        break;
                    }
                }
                /* Resolve sender HoloID: prefer neighbor table lookup by addr,
                 * fallback to src_id from ROUTE header (for multi-hop delivery
                 * where from_addr is the intermediate next-hop, not the originator). */
                if (nb_idx < 0) {
                    /* Try to find neighbor by truncated src_id from header */
                    for (int i = 0; i < node->neighbors.count; i++) {
                        uint32_t nb_trunc = adaptx_holo_truncate32(node->neighbors.entries[i].holo_id);
                        if (nb_trunc == hdr.src_id) {
                            from_holo = node->neighbors.entries[i].holo_id;
                            nb_idx = i;
                            break;
                        }
                    }
                }
                if (nb_idx >= 0) {
                    adaptx_sock_on_chunk(node, &from_holo, app_payload, app_len, now_ms);
                }
            } else {
                if (inbox_push(node, from_addr, addr_len, app_payload, app_len))
                    node->stats.routes_success++;
                else
                    node->stats.routes_failed++;
            }
        }
        return;
    }

    /* Direct delivery: do we know the exact destination in our neighbor table? */
    int32_t direct_idx = adaptx_nb_find(&node->neighbors, final_dst_holo);
    if (direct_idx >= 0 && node->nb_addr_lens[direct_idx] > 0) {
        /* We know this node directly — forward to it */
        uint8_t fwd_buf2[ADAPTX_MAX_PACKET];
        if (len <= ADAPTX_MAX_PACKET) {
            memcpy(fwd_buf2, data, len);
            fwd_buf2[2] = hdr.ttl - 1;
            fwd_buf2[3] = hdr.hop_count + 1;
            outbox_push(node, node->nb_addrs[direct_idx],
                        node->nb_addr_lens[direct_idx],
                        fwd_buf2, len);
            node->stats.packets_forwarded++;
            return;
        }
    }

    /* TTL check */
    if (hdr.ttl <= 1) {
        node->stats.routes_failed++;
        return;
    }

    /* Forwarding: use convergent strategies only (LCP + XOR).
     * Ring/Chord strategies don't guarantee convergence toward target_holo
     * and can overshoot anchor/destination. They are only used by adaptx_send
     * for the initial hop when no closer neighbor is known. */
    uint32_t target_ring = (node->neighbors.ring_mode == 1 && dst_node_id != 0)
                            ? adaptx_ring_position_from_node_id(dst_node_id)
                            : adaptx_ring_position(final_dst_holo);
    adaptx_bloom_t visited_zero = {0};
    int32_t route_result = -1;

    /* LAN mode: prefer NodeID-XOR routing when dst_node_id is known */
    if (node->neighbors.ring_mode == 1 && dst_node_id != 0 && dst_node_id != node->node_id.lo) {
        int8_t best_idx = -1;
        uint64_t best_xor = 0xFFFFFFFFFFFFFFFFULL;
        for (uint8_t ri = 0; ri < node->neighbors.count; ri++) {
            if (node->nb_addr_lens[ri] == 0) continue;
            uint64_t nb_id = node->neighbors.entries[ri].node_id_lo;
            if (nb_id == 0) continue;
            uint64_t nx = nb_id ^ dst_node_id;
            if (best_idx < 0 || nx < best_xor) {
                best_idx = (int8_t)ri;
                best_xor = nx;
            }
        }
        if (best_idx >= 0) {
            route_result = (2 << 8) | (best_idx & 0xFF); /* Strategy 2: XOR */
        }
    }

    if (route_result < 0) {
        route_result = adaptx_find_next_hop(&node->neighbors,
                                                 node->holo_id,
                                                 final_dst_holo,
                                                 target_ring, visited_zero, hdr.hop_count);
    }

    int idx = -1;
    if (route_result >= 0) {
        int strategy = (route_result >> 8) & 0xFF;
        /* Accept strategies 1 (greedy LCP) and 2 (XOR): they converge.
         * For NODE_ID routing, also allow strategy 4 (Chord closest) to escape local minima.
         * Strategy 3 (ring successor) is allowed as last resort.
         */
        if (strategy <= 3 || ((hdr.flags & ADAPTX_PKT_FLAG_NODE_ID) && strategy == 4)) {
            idx = route_result & 0xFF;
            if (idx >= node->neighbors.count) idx = -1;
        }
    }

    if (idx < 0) {
        /* Greedy terminus: no valid next hop found.
         * If NODE_ID flag is set and this is NOT the target, attempt best-effort relay
         * to escape XOR local minima before giving up. Forward to any neighbor with a
         * known address that is not the sender. This handles random HoloID topologies
         * where greedy XOR routing gets stuck. */
        if ((hdr.flags & ADAPTX_PKT_FLAG_NODE_ID) && dst_node_id != 0 && dst_node_id != node->node_id.lo) {
            route_escape_relay(node, data, len, &hdr, final_dst_holo, dst_node_id,
                               from_addr, addr_len);
            return;
        }
            if (try_handle_vnet_payload(node, real_payload, real_payload_len, from_addr, addr_len, now_ms, 1, 0)) {
                /* Recursive-DHT recovery: a VNET packet for an unknown/inactive
                 * slot had no anchor duty here — escape-relay toward the target
                 * instead of dying at this local minimum. */
                if (vnet_needs_recovery(node, real_payload, real_payload_len)) {
                    route_escape_relay(node, data, len, &hdr, final_dst_holo,
                                       dst_node_id, from_addr, addr_len);
                }
                return;
            }
        {
            const uint8_t* app_payload2 = NULL; uint16_t app_len2 = 0;
            if (adaptx_wire_read_app(real_payload, real_payload_len, &app_payload2, &app_len2) == 0) {
                if (inbox_push(node, from_addr, addr_len, app_payload2, app_len2))
                    node->stats.routes_success++;
                else
                    node->stats.routes_failed++; /* inbox full */
            }
        }
        return;
    }

    /* Loop avoidance: if best next hop is the sender, deliver here instead */
    if (node->nb_addr_lens[idx] >= addr_len && addr_len > 0) {
        uint8_t is_sender = 1;
        for (uint8_t b = 0; b < addr_len && b < ADAPTX_ADDR_SIZE; b++) {
            if (node->nb_addrs[idx][b] != from_addr[b]) { is_sender = 0; break; }
        }
        if (is_sender) {
            /* If NODE_ID flag set and this isn't the target, do NOT deliver locally.
             * Instead try best-effort relay to escape XOR local minimum. */
            if ((hdr.flags & ADAPTX_PKT_FLAG_NODE_ID) && dst_node_id != 0 && dst_node_id != node->node_id.lo) {
                if (hdr.ttl <= 1) { node->stats.routes_failed++; return; }
                /* Escape relay: find best neighbor != sender with known address.
                 * Mutate TTL/hop in-place (data is in rx_buf, safe to modify). */
                if (len <= ADAPTX_MAX_PACKET) {
                    ((uint8_t*)data)[2] = hdr.ttl - 1;
                    ((uint8_t*)data)[3] = hdr.hop_count + 1;
                    int best_esc = -1;
                    uint64_t best_esc_xor = 0xFFFFFFFFFFFFFFFFULL;
                    for (uint8_t ei = 0; ei < node->neighbors.count; ei++) {
                        if (node->nb_addr_lens[ei] == 0) continue;
                        uint8_t is_snd = (node->nb_addr_lens[ei] == addr_len && addr_len > 0) ? 1 : 0;
                        if (is_snd) {
                            for (uint8_t b = 0; b < addr_len && b < ADAPTX_ADDR_SIZE; b++) {
                                if (node->nb_addrs[ei][b] != from_addr[b]) { is_snd = 0; break; }
                            }
                        }
                        if (is_snd) continue;
                        uint64_t ex = node->neighbors.entries[ei].node_id_lo ^ dst_node_id;
                        if (best_esc < 0 || ex < best_esc_xor) { best_esc = (int)ei; best_esc_xor = ex; }
                    }
                    if (best_esc >= 0) {
                        outbox_push(node, node->nb_addrs[best_esc], node->nb_addr_lens[best_esc], data, len);
                        node->stats.packets_forwarded++;
                        return;
                    }
                }
                node->stats.routes_failed++;
                return;
            }
            if (try_handle_vnet_payload(node, real_payload, real_payload_len, from_addr, addr_len, now_ms, 1, 0)) {
                /* Same recovery as the greedy-terminus path above. */
                if (vnet_needs_recovery(node, real_payload, real_payload_len)) {
                    route_escape_relay(node, data, len, &hdr, final_dst_holo,
                                       dst_node_id, from_addr, addr_len);
                }
                return;
            }
            {
                const uint8_t* app_payload3 = NULL; uint16_t app_len3 = 0;
                if (adaptx_wire_read_app(real_payload, real_payload_len, &app_payload3, &app_len3) == 0) {
                    if (inbox_push(node, from_addr, addr_len, app_payload3, app_len3))
                        node->stats.routes_success++;
                    else
                        node->stats.routes_failed++; /* inbox full */
                }
            }
            return;
        }
    }

    /* Build forwarded packet (update TTL and hop_count) */
    uint8_t fwd_buf[ADAPTX_MAX_PACKET];
    if (len > ADAPTX_MAX_PACKET) return;
    memcpy(fwd_buf, data, len);

    /* Update header in-place */
    fwd_buf[2] = hdr.ttl - 1;          /* TTL-- */
    fwd_buf[3] = hdr.hop_count + 1;    /* hops++ */

    /* Forward to neighbor's address.
     * Fix: if we have no direct address for the chosen next hop,
     * try the next best neighbor instead of bouncing back to sender
     * (which causes routing loops and stalls). Only fall back to sender
     * as absolute last resort when no other neighbor has a known address. */
    if (node->nb_addr_lens[idx] > 0) {
        outbox_push(node, node->nb_addrs[idx], node->nb_addr_lens[idx], fwd_buf, len);
        node->stats.packets_forwarded++;
    } else {
        /* Chosen hop has no address — scan for any neighbor with known address
         * that is not the sender, to avoid routing loop. */
        uint8_t forwarded = 0;
        for (uint8_t fi = 0; fi < node->neighbors.count; fi++) {
            if (fi == (uint8_t)idx) continue;
            if (node->nb_addr_lens[fi] == 0) continue;
            /* Skip sender to avoid loop */
            uint8_t is_sender = (node->nb_addr_lens[fi] == addr_len);
            if (is_sender && addr_len > 0) {
                for (uint8_t b = 0; b < addr_len && b < ADAPTX_ADDR_SIZE; b++) {
                    if (node->nb_addrs[fi][b] != from_addr[b]) { is_sender = 0; break; }
                }
            }
            if (is_sender) continue;
            outbox_push(node, node->nb_addrs[fi], node->nb_addr_lens[fi], fwd_buf, len);
            node->stats.packets_forwarded++;
            forwarded = 1;
            break;
        }
        if (!forwarded) {
            /* Absolute last resort: send back to sender */
            outbox_push(node, from_addr, addr_len, fwd_buf, len);
            node->stats.packets_forwarded++;
        }
    }
}

static void handle_anchor_rsp(adaptx_node_t* node, const uint8_t* data, uint16_t len,
                                uint32_t now_ms) {
    uint64_t anchor_ids[ADAPTX_K_ANCHORS];
    uint16_t anchor_rtts[ADAPTX_K_ANCHORS];
    uint8_t k;

    if (adaptx_wire_read_anchor_rsp(data, len, anchor_ids, anchor_rtts, ADAPTX_K_ANCHORS, &k) < 0)
        return;

    /* Store anchor data for future use (geographic probing).
     * Do NOT overwrite hash-based HoloID here.
     * RTT-based HoloID will only be applied when full geographic anchor
     * probing is implemented and confirms real diversity. */
    for (uint8_t i = 0; i < k && i < ADAPTX_K_ANCHORS; i++) {
        node->anchor_ids[i].lo = anchor_ids[i];  /* anchor_ids[] is uint64_t from wire */
        node->anchor_ids[i].hi = 0;
        node->anchor_rtt[i] = anchor_rtts[i];
    }
    node->anchors_discovered = k;

    /* Transition to ONLINE if we have enough anchors.
     * HoloID remains hash-based — preserves routing diversity
     * in LAN / simulation / same-region deployments. */
    if (k >= ADAPTX_K_ANCHORS) {
        node->state = ADAPTX_STATE_ONLINE;
    }
}

void adaptx_on_receive(adaptx_node_t* node,
                        const uint8_t* data, uint16_t len,
                        const uint8_t* from_addr, uint8_t addr_len,
                        uint32_t now_ms) {
    if (len < 12) return; /* Minimum header size */
    /* v12: canonicalize ::ffff:a.b.c.d:port -> 6B IPv4:port for consistent DHT/Sybil/RL */
    uint8_t norm_from[ADAPTX_ADDR_SIZE];
    if (from_addr && addr_len > 0 && addr_len <= ADAPTX_ADDR_SIZE) {
        memcpy(norm_from, from_addr, addr_len);
        adaptx_addr_normalize(norm_from, &addr_len);
        from_addr = norm_from;
    }

    node->stats.packets_received++;

    uint8_t msg_type = data[0];

    switch (msg_type) {
        case ADAPTX_MSG_PING:
            handle_ping(node, data, len, from_addr, addr_len, now_ms);
            break;
        case ADAPTX_MSG_PONG:
            handle_pong(node, data, len, from_addr, addr_len, now_ms);
            break;
        case ADAPTX_MSG_NEIGHBORS:
            handle_neighbors(node, data, len, from_addr, addr_len, now_ms);
            break;
        case ADAPTX_MSG_ROUTE:
            handle_route(node, data, len, from_addr, addr_len, now_ms);
            break;
        case ADAPTX_MSG_ROUTE_ACK: {
            /* Remove from pending queue - delivery confirmed */
            adaptx_packet_header_t ahdr;
            adaptx_holo_t ack_dst;
            uint32_t ack_msg_id = 0;
            if (adaptx_wire_read_header(data, len, &ahdr) >= 0 &&
                adaptx_wire_read_route_ack_dst(data, len, &ack_dst) >= 0 &&
                adaptx_wire_read_route_ack_msg_id(data, len, &ack_msg_id) >= 0) {
                pending_remove(node, ack_dst, ack_msg_id);
                /* v10b: forward ROUTE_ACK back along path when addressed to another node */
                uint32_t my_trunc = truncate_id(node->node_id);
                if (ahdr.dst_id != 0 && ahdr.dst_id != my_trunc && ahdr.ttl > 1) {
                    int32_t fwd_idx = -1;
                    for (uint8_t ni = 0; ni < node->neighbors.count; ni++) {
                        if (node->nb_addr_lens[ni] == 0) continue;
                        uint64_t nid_lo = node->neighbors.entries[ni].node_id_lo;
                        uint32_t t_lo = (uint32_t)(nid_lo & 0xFFFFFFFFu) ^ (uint32_t)(nid_lo >> 32);
                        if (t_lo == (uint32_t)ahdr.dst_id || nid_lo == ahdr.dst_id) {
                            fwd_idx = (int32_t)ni;
                            break;
                        }
                    }
                    if (fwd_idx < 0) {
                        for (uint8_t mi = 0; mi < ADAPTX_NODE_MAP_SIZE; mi++) {
                            const adaptx_node_map_entry_t* me = &node->node_map[mi];
                            if (!(me->flags & ADAPTX_NODE_MAP_FLAG_VALID)) continue;
                            uint32_t t_lo = (uint32_t)(me->node_id & 0xFFFFFFFFu) ^ (uint32_t)(me->node_id >> 32);
                            if (t_lo == (uint32_t)ahdr.dst_id || me->node_id == ahdr.dst_id) {
                                adaptx_bloom_t vz = {0};
                                int32_t r = adaptx_find_next_hop(&node->neighbors, node->holo_id,
                                                                 me->holo_id,
                                                                 adaptx_ring_position(me->holo_id), vz, 0);
                                int8_t ci = (r >= 0) ? (int8_t)(r & 0xFF) : -1;
                                if (ci >= 0 && node->nb_addr_lens[ci] > 0) fwd_idx = (int32_t)ci;
                                break;
                            }
                        }
                    }
                    if (fwd_idx >= 0 && len <= ADAPTX_MAX_PACKET) {
                        uint8_t fbuf[ADAPTX_MAX_PACKET];
                        memcpy(fbuf, data, len);
                        fbuf[2] = (uint8_t)(ahdr.ttl - 1);
                        fbuf[3] = (uint8_t)(ahdr.hop_count + 1);
                        outbox_push_prio(node, node->nb_addrs[fwd_idx],
                                         node->nb_addr_lens[fwd_idx], fbuf, len);
                    }
                }
            }
            break;
        }
        case ADAPTX_MSG_ANCHOR_RSP:
            handle_anchor_rsp(node, data, len, now_ms);
            break;
        case ADAPTX_MSG_JOIN: {
            /* Passive cache: parse JOIN packet using wire API and update node_map.
             * This gives us NodeID→HoloID mapping for free on every JOIN we receive. */
            {
                adaptx_id_t   joiner_node_id;
                adaptx_holo_t joiner_holo_id;
                uint8_t       joiner_dev_class;
                if (adaptx_wire_read_join(data, (uint16_t)len,
                                          &joiner_node_id, &joiner_holo_id,
                                          &joiner_dev_class) >= 0) {
                    uint64_t key = joiner_node_id.lo ? joiner_node_id.lo : joiner_node_id.hi;
                    if (key != 0) {
                        adaptx_node_map_update(node, key, joiner_holo_id,
                                               (uint16_t)(now_ms / 1000));
                        /* Keep the endpoint array aligned if JOIN insertion evicts a full-table slot. */
                        int32_t joiner_idx = node_nb_add(node, joiner_holo_id, joiner_node_id.lo,
                                                        0, 0, 0, adaptx_dc_cap_flags(joiner_dev_class), 0);
                        if (joiner_idx >= 0 && from_addr && addr_len > 0 && addr_len <= ADAPTX_ADDR_SIZE) {
                            memcpy(node->nb_addrs[joiner_idx], from_addr, addr_len);
                            if (addr_len < ADAPTX_ADDR_SIZE)
                                memset(node->nb_addrs[joiner_idx] + addr_len, 0, ADAPTX_ADDR_SIZE - addr_len);
                            node->nb_addr_lens[joiner_idx] = addr_len;
                        }
                    }
                }
            }
            /* Respond with our NEIGHBORS list */
            uint8_t resp_buf[ADAPTX_MAX_PACKET];
            uint16_t resp_len = 0;
            int32_t rc = adaptx_bootstrap_handle_join(
                &node->neighbors, node->holo_id, node->node_id,
                (uint8_t)node->device_class,
                data, len, from_addr, addr_len,
                (const uint8_t (*)[ADAPTX_ADDR_SIZE])node->nb_addrs,
                node->nb_addr_lens,
                resp_buf, sizeof(resp_buf), &resp_len);
            if (rc == 0 && resp_len > 0) {
                outbox_push(node, from_addr, addr_len, resp_buf, resp_len);
            }
            /* Save joiner's address so we can ping them later */
            {
                adaptx_holo_t joiner_holo;
                adaptx_id_t   joiner_nid;
                uint8_t       joiner_dc;
                if (adaptx_wire_read_join(data, len, &joiner_nid, &joiner_holo, &joiner_dc) >= 0) {
                    int32_t jidx = adaptx_nb_find(&node->neighbors, joiner_holo);
                    if (jidx < 0) {
                        /* Joiner not yet in table — add with known node_id */
                        jidx = node_nb_add(node, joiner_holo,
                                             joiner_nid.lo, 0, 0, 0,
                                             adaptx_dc_cap_flags(joiner_dc), 0);
                    } else {
                        /* Known joiner — accumulate capability flags from device class */
                        node->neighbors.entries[jidx].flags |=
                            adaptx_dc_cap_flags(joiner_dc);
                    }
                    if (jidx >= 0) {
                        /* Store node_id_lo for Chord ring routing */
                        if (joiner_nid.lo != 0) {
                            node->neighbors.entries[jidx].node_id_lo = joiner_nid.lo;
                            adaptx_chord_update_successor(&node->neighbors);
                        }
                        uint8_t al = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;
                        memcpy(node->nb_addrs[jidx], from_addr, al);
                        node->nb_addr_lens[jidx] = al;
                    }
                }
            }
            break;
        }
        case ADAPTX_MSG_NAT_PROBE: {
            /* Respond with observed address (from_addr) */
            uint8_t ack[ADAPTX_MAX_PACKET];
            int32_t ack_len = adaptx_wire_write_nat_ack(ack, sizeof(ack),
                                truncate_id(node->node_id), from_addr, addr_len);
            if (ack_len > 0) {
                outbox_push_prio(node, from_addr, addr_len, ack, (uint16_t)ack_len);
            }
            break;
        }
        case ADAPTX_MSG_NAT_ACK: {
            const uint8_t* addr;
            uint8_t al = 0;
            if (adaptx_wire_read_nat_ack(data, len, &addr, &al) >= 0) {
                if (al > 0 && al <= ADAPTX_ADDR_SIZE) {
                    memcpy(node->nat.public_addr, addr, al);
                    node->nat.public_addr_len = al;
                    node->nat.nat_status = ADAPTX_FLAG_NAT_FULL;
                }
            }
            break;
        }
        case ADAPTX_MSG_RELAY_OFFER: {
            /* Peer address offered by relay: send PUNCH to peer */
            const uint8_t* peer;
            uint8_t al = 0;
            if (adaptx_wire_read_relay_offer(data, len, &peer, &al) >= 0) {
                uint8_t punch[ADAPTX_MAX_PACKET];
                int32_t plen = adaptx_wire_write_relay_punch(punch, sizeof(punch),
                                truncate_id(node->node_id), peer, al);
                if (plen > 0) {
                    outbox_push_prio(node, peer, al, punch, (uint16_t)plen);
                }
            }
            break;
        }
        case ADAPTX_MSG_RELAY_PUNCH: {
            /* Treat as keepalive to open NAT mapping */
            break;
        }
        case ADAPTX_MSG_PUNCH_INTRODUCE: {
            /* v9: A asks us (C) to introduce it to target B so both start simultaneous punch */
            adaptx_holo_t target_holo, req_holo;
            uint8_t req_srflx[ADAPTX_ADDR_SIZE];
            uint8_t req_alen = 0;
            if (adaptx_wire_read_punch_introduce(data, len, &target_holo, &req_holo,
                                                 req_srflx, &req_alen) >= 0 && req_alen > 0) {
                int32_t tidx = adaptx_nb_find(&node->neighbors, target_holo);
                if (tidx >= 0 && node->nb_addr_lens[tidx] > 0) {
                    uint8_t trig[64];
                    int32_t tlen = adaptx_wire_write_punch_trigger(
                        trig, sizeof(trig), truncate_id(node->node_id),
                        req_holo, req_srflx, req_alen);
                    if (tlen > 0) {
                        outbox_push_ctrl(node, node->nb_addrs[tidx],
                                         node->nb_addr_lens[tidx],
                                         trig, (uint16_t)tlen);
                    }
                    /* Also return target's endpoint back to requester as TRIGGER */
                    tlen = adaptx_wire_write_punch_trigger(
                        trig, sizeof(trig), truncate_id(node->node_id),
                        target_holo, node->nb_addrs[tidx], node->nb_addr_lens[tidx]);
                    if (tlen > 0) {
                        outbox_push_ctrl(node, from_addr, addr_len,
                                         trig, (uint16_t)tlen);
                    }
                }
            }
            break;
        }
        case ADAPTX_MSG_PUNCH_TRIGGER: {
            /* v9: Introducer C tells us to punch directly toward peer_srflx */
            adaptx_holo_t peer_holo;
            uint8_t peer_srflx[ADAPTX_ADDR_SIZE];
            uint8_t peer_alen = 0;
            if (adaptx_wire_read_punch_trigger(data, len, &peer_holo,
                                               peer_srflx, &peer_alen) >= 0 && peer_alen > 0) {
                adaptx_punch_start(node, peer_srflx, peer_alen, peer_holo, now_ms);
            }
            break;
        }
        case ADAPTX_MSG_RELAY_REQ: {
            /* v9: Edge routers (ESP32/MCU) do not serve third-party transit relay */
            if (!ADAPTX_DC_CAN_RELAY((uint8_t)node->device_class)) break;
            /* Relay request: another node can't reach target directly,
             * asking us to forward. Convert to ROUTE and send via routing. */
            adaptx_holo_t relay_target;
            const uint8_t* relay_payload;
            uint16_t relay_payload_len;
            if (adaptx_wire_read_relay_req(data, len, &relay_target,
                    &relay_payload, &relay_payload_len) >= 0) {
                /* If we know target address, send RELAY_OFFER to both sides */
                int32_t tidx = adaptx_nb_find(&node->neighbors, relay_target);
                if (tidx >= 0 && node->nb_addr_lens[tidx] > 0) {
                    uint8_t offer[ADAPTX_MAX_PACKET];
                    int32_t olen = adaptx_wire_write_relay_offer(offer, sizeof(offer),
                                    truncate_id(node->node_id),
                                    node->nb_addrs[tidx], node->nb_addr_lens[tidx]);
                    if (olen > 0) {
                        /* Offer target addr to requester */
                        outbox_push_prio(node, from_addr, addr_len, offer, (uint16_t)olen);
                    }
                    /* Offer requester addr to target */
                    olen = adaptx_wire_write_relay_offer(offer, sizeof(offer),
                                truncate_id(node->node_id), from_addr, addr_len);
                    if (olen > 0) {
                        outbox_push_prio(node, node->nb_addrs[tidx], node->nb_addr_lens[tidx],
                                         offer, (uint16_t)olen);
                    }
                }
                /* Build ROUTE packet from relay payload */
                adaptx_packet_header_t relay_hdr;
                adaptx_wire_read_header(data, len, &relay_hdr);

                uint8_t route_buf[ADAPTX_MAX_PACKET];
                int32_t route_len = adaptx_wire_write_route(
                    route_buf, sizeof(route_buf),
                    relay_hdr.src_id, adaptx_holo_truncate32(relay_target),
                    ADAPTX_MAX_TTL - 1, 1, /* already 1 hop (relay) */
                    relay_target, relay_payload, relay_payload_len);

                if (route_len > 0) {
                    /* Find next hop for target */
                    uint32_t target_ring = adaptx_ring_position(relay_target);
                    adaptx_bloom_t visited_zero = {0};
                    int32_t result = adaptx_find_next_hop(&node->neighbors,
                                        node->holo_id,
                                        relay_target,
                                        target_ring, visited_zero, 1);
                    if (result >= 0) {
                        int idx = result & 0xFF;
                        if (idx < node->neighbors.count && node->nb_addr_lens[idx] > 0) {
                            outbox_push(node, node->nb_addrs[idx],
                                        node->nb_addr_lens[idx],
                                        route_buf, (uint16_t)route_len);
                            node->stats.packets_forwarded++;
                        }
                    }
                }
            }
            break;
        }

        case ADAPTX_MSG_FIND_NODE_REQ: {
            /* Respond with our K closest neighbors to the target HoloID.
             * If packet has VNET flag, also include VNET member info. */
            adaptx_packet_header_t hdr;
            if (adaptx_wire_read_header(data, len, &hdr) < 0) break;
            /* v10/v11/v12: Dual-stack per-IP rate-limit (4/2s); valid 8B cookie passes */
            if (from_addr && addr_len >= 4 &&
                !adaptx_rate_limit_check_addr(&node->find_rl, from_addr, addr_len, now_ms)) {
                uint8_t cookie_ok = 0;
                if (adaptx_addr_is_valid(addr_len) && len >= ADAPTX_HEADER_SIZE + 16 + 8 &&
                    !(hdr.flags & ADAPTX_PKT_FLAG_VNET)) {
                    cookie_ok = adaptx_node_verify_cookie_addr(node, from_addr, addr_len, now_ms,
                                                               data + ADAPTX_HEADER_SIZE + 16);
                }
                if (!cookie_ok) {
                    node->rl_drops++;
                    break;
                }
            }

            adaptx_holo_t target_holo;
            uint32_t vnet_id = 0;
            adaptx_holo_t sender_holo = {0, 0};

            uint8_t want_compact = (hdr.flags & ADAPTX_PKT_FLAG_COMPACT) ? 1u : 0u;
            if (hdr.flags & ADAPTX_PKT_FLAG_VNET) {
                if (adaptx_wire_read_find_node_req_vnet(data, len,
                        &target_holo, &vnet_id, &sender_holo) < 0) break;
            } else {
                if (adaptx_wire_read_find_node_req(data, len, &target_holo) < 0) break;
            }

            /* v9 FIX: compute exact wire capacity (32B legacy / 38B with endpoint)
             * and select K CLOSEST neighbors to target_holo by 128-bit XOR distance. */
            uint8_t resp_buf[ADAPTX_MAX_PACKET];
            uint8_t max_entries = (hdr.flags & ADAPTX_PKT_FLAG_VNET)
                                  ? (uint8_t)((ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 16 - 4 - 1) / ADAPTX_NEIGHBOR_WIRE_SIZE_CFG)
                                  : (want_compact ? 12u : (uint8_t)ADAPTX_FIND_NODE_MAX_EXT);
            if (max_entries > ADAPTX_MAX_NEIGHBORS) max_entries = ADAPTX_MAX_NEIGHBORS;
            uint8_t closest_idx[ADAPTX_MAX_NEIGHBORS];
            uint8_t send_count = adaptx_nb_select_closest(&node->neighbors, target_holo,
                                                          closest_idx, max_entries);

            adaptx_neighbor_t tmp[ADAPTX_MAX_NEIGHBORS + 1];
            uint8_t tmp_addrs[ADAPTX_MAX_NEIGHBORS + 1][ADAPTX_ADDR_SIZE];
            uint8_t tmp_addr_lens[ADAPTX_MAX_NEIGHBORS + 1];
            for (uint8_t i = 0; i < send_count; i++) {
                uint8_t ci = closest_idx[i];
                tmp[i] = node->neighbors.entries[ci];
                tmp_addr_lens[i] = node->nb_addr_lens[ci];
                if (tmp_addr_lens[i] > 0) {
                    memcpy(tmp_addrs[i], node->nb_addrs[ci], ADAPTX_ADDR_SIZE);
                } else {
                    memset(tmp_addrs[i], 0, ADAPTX_ADDR_SIZE);
                }
            }

            if (hdr.flags & ADAPTX_PKT_FLAG_VNET) {
                /* Search all active VNET slots for this vnet_id (track if needed).
                 * Bug fix: on nodes with limited VNET slots (ESP32: MAX_VNETS=1),
                 * adaptx_vnet_track may fail. We still scan known slots for members
                 * before giving up — so intermediate nodes with full slots can still
                 * mark VNET members they happen to know about. */
                int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
                if (vi < 0) {
                    /* If recently left, ignore */
                    for (uint8_t s = 0; s < ADAPTX_MAX_VNETS; s++) {
                        if (node->vnets[s].vnet_id == vnet_id && node->vnets[s].leave_until_sec > uptime_sec(node, now_ms)) {
                            node->stats.routes_success++;
                            return;
                        }
                    }
                    /* Try to open a tracking slot */
                    vi = adaptx_vnet_track(node->vnets, vnet_id);
                }

                if (vi >= 0 && node->vnets[vi].is_member) {
                    /* Ignore if we recently left this VNET */
                    if (node->vnets[vi].leave_until_sec > uptime_sec(node, now_ms)) {
                        node->stats.routes_success++;
                        return;
                    }
                    /* Only members register sender and respond */
                    if (!ADAPTX_HOLO_EQ(sender_holo, ADAPTX_HOLO_ZERO)) {
                        uint8_t fr_is_new = 0;
                        int32_t midx = adaptx_vnet_add_member_tracked(&node->vnets[vi], sender_holo, &fr_is_new);
                        if (midx >= 0) {
                            node->vnets[vi].member_last_seen[midx] = uptime_sec(node, now_ms);
                            if (fr_is_new) node->stats.vnet_new_findreq++;
                        }
                    }

                    /* Ensure we include ourselves as member */
                    int32_t self_idx = adaptx_vnet_add_member(&node->vnets[vi], node->holo_id);
                    if (self_idx >= 0) {
                        node->vnets[vi].member_last_seen[self_idx] = uptime_sec(node, now_ms);
                    }

                    /* Mark VNET members in response */
                    for (uint8_t i = 0; i < send_count; i++) {
                        if (adaptx_vnet_is_member(&node->vnets[vi], tmp[i].holo_id)) {
                            tmp[i].flags |= ADAPTX_FLAG_VNET_MEMBER;
                        }
                    }

                    /* Always reply with MEMBERS_RSP to aid convergence.
                     * Build response list from known members + any neighbors flagged as members. */
                    if (!ADAPTX_HOLO_EQ(sender_holo, ADAPTX_HOLO_ZERO)) {
                        adaptx_holo_t resp_members[ADAPTX_MAX_VNET_MEMBERS];
                        uint8_t resp_count = 0;
                        /* helper to add unique */
                        #define ADD_MEMBER(_h) do { \
                            adaptx_holo_t _val = (_h); \
                            bool _dup = false; \
                            for (uint8_t _j = 0; _j < resp_count; _j++) { if (ADAPTX_HOLO_EQ(resp_members[_j], _val)) { _dup = true; break; } } \
                            if (!_dup && resp_count < ADAPTX_MAX_VNET_MEMBERS) resp_members[resp_count++] = _val; \
                        } while(0)
                        ADD_MEMBER(sender_holo);
                        ADD_MEMBER(node->holo_id);
                        /* include members from tracked vnet list */
                        for (uint8_t mi = 0; mi < node->vnets[vi].member_count && resp_count < ADAPTX_MAX_VNET_MEMBERS; mi++) {
                            ADD_MEMBER(node->vnets[vi].members[mi]);
                        }
                        /* include neighbors flagged as members */
                        for (uint8_t i = 0; i < send_count && resp_count < ADAPTX_MAX_VNET_MEMBERS; i++) {
                            if (tmp[i].flags & ADAPTX_FLAG_VNET_MEMBER) {
                                ADD_MEMBER(tmp[i].holo_id);
                            }
                        }
                        adaptx_holo_t sample[ADAPTX_VNET_SAMPLE_MAX];
                        uint8_t sample_count = resp_count;
                        if (sample_count > ADAPTX_VNET_SAMPLE_MAX) sample_count = ADAPTX_VNET_SAMPLE_MAX;
                        if (sample_count > 0) {
                            uint8_t stride = (uint8_t)(resp_count / sample_count);
                            if (stride == 0) stride = 1;
                            for (uint8_t i = 0; i < sample_count; i++) {
                                uint8_t idx = (uint8_t)((i * stride) % resp_count);
                                sample[i] = resp_members[idx];
                            }
                        }
                        uint8_t rsp[ADAPTX_MAX_PACKET];
                        int32_t rsp_len = adaptx_wire_write_vnet_members_rsp(
                            rsp, sizeof(rsp),
                            truncate_id(node->node_id), vnet_id,
                            sample,
                            sample_count);
                        if (rsp_len > 0) {
                            adaptx_send(node, sender_holo, rsp, (uint16_t)rsp_len, now_ms);
                        }
                        #undef ADD_MEMBER
                    }

                    /* Include ourselves in FIND_NODE_RSP neighbor list if space */
                    if (send_count < ADAPTX_MAX_NEIGHBORS) {
                        tmp[send_count].holo_id = node->holo_id;
                        tmp[send_count].rtt_ema = 0;
                        tmp[send_count].last_seen = 0;
                        tmp[send_count].load = node->my_load;
                        tmp[send_count].curvature = 0;
                        tmp[send_count].flags = ADAPTX_FLAG_VNET_MEMBER;
                        tmp[send_count].subnet_id = 0;
                        tmp[send_count].node_id_lo = node->node_id.lo;
                        send_count++;
                    }
                } else {
                    /* Non-member or no slot: do NOT flag any neighbors as VNET_MEMBER.
                     * We are not a member of this VNET, so we should not assert
                     * membership of others. */
                }
            }

            int32_t rsp_len;
            if (hdr.flags & ADAPTX_PKT_FLAG_VNET) {
                rsp_len = adaptx_wire_write_find_node_rsp_vnet(
                    resp_buf, sizeof(resp_buf),
                    truncate_id(node->node_id),
                    target_holo, vnet_id,
                    tmp, send_count);
            } else if (want_compact) {
                /* v10/v12: use legacy 24B COMPACT if all peers are IPv4 (309B for 12 peers),
                 * otherwise upgrade transparently to COMPACT_V6 dual-stack tagged format. */
                uint8_t any_v6 = 0;
                for (uint8_t i = 0; i < send_count; i++) {
                    if (tmp_addr_lens[i] == 18) { any_v6 = 1; break; }
                }
                if (!any_v6) {
                    adaptx_compact_peer_t cpeers[12];
                    uint8_t cn = 0;
                    for (uint8_t i = 0; i < send_count && cn < 12; i++) {
                        if (tmp_addr_lens[i] != 6) continue;
                        cpeers[cn].holo_id = tmp[i].holo_id;
                        memcpy(cpeers[cn].addr, tmp_addrs[i], 6);
                        cpeers[cn].flags = tmp[i].flags;
                        uint16_t rq = (uint16_t)(tmp[i].rtt_ema / 4u);
                        cpeers[cn].rtt_q = (uint8_t)(rq > 255u ? 255u : rq);
                        cn++;
                    }
                    rsp_len = adaptx_wire_write_find_node_rsp_compact(
                        resp_buf, sizeof(resp_buf),
                        truncate_id(node->node_id),
                        cpeers, cn);
                } else {
                    adaptx_compact_peer_ds_t dpeers[12];
                    uint8_t cn = 0;
                    for (uint8_t i = 0; i < send_count && cn < 12; i++) {
                        if (!adaptx_addr_is_valid(tmp_addr_lens[i])) continue;
                        dpeers[cn].holo_id = tmp[i].holo_id;
                        memset(dpeers[cn].addr, 0, ADAPTX_ADDR_SIZE);
                        memcpy(dpeers[cn].addr, tmp_addrs[i], tmp_addr_lens[i]);
                        dpeers[cn].addr_len = tmp_addr_lens[i];
                        dpeers[cn].flags = tmp[i].flags;
                        uint16_t rq = (uint16_t)(tmp[i].rtt_ema / 4u);
                        dpeers[cn].rtt_q = (uint8_t)(rq > 255u ? 255u : rq);
                        cn++;
                    }
                    rsp_len = adaptx_wire_write_find_node_rsp_compact_ds(
                        resp_buf, sizeof(resp_buf),
                        truncate_id(node->node_id),
                        dpeers, cn);
                }
            } else {
                /* v9: embed real IPv4:port endpoints in FIND_NODE_RSP */
                rsp_len = adaptx_wire_write_find_node_rsp_addrs(
                    resp_buf, sizeof(resp_buf),
                    truncate_id(node->node_id),
                    target_holo,
                    tmp, tmp_addrs, tmp_addr_lens, send_count);
            }
            if (rsp_len > 0) {
                /* Route RSP back via HoloID if sender_holo is known.
                 * This ensures RSP reaches the originator even if the REQ
                 * arrived via an intermediate relay hop (from_addr != originator).
                 * Falls back to direct from_addr reply if sender_holo is unknown
                 * or if sender is a direct neighbor (same as from_addr). */
                if ((hdr.flags & ADAPTX_PKT_FLAG_VNET)
                    && !ADAPTX_HOLO_EQ(sender_holo, ADAPTX_HOLO_ZERO)
                    && !ADAPTX_HOLO_EQ(sender_holo, node->holo_id)) {
                    /* Check if sender is a direct neighbor (direct reply is fine) */
                    int32_t direct = adaptx_nb_find(&node->neighbors, sender_holo);
                    if (direct >= 0 && node->nb_addr_lens[direct] > 0) {
                        /* Direct neighbor — reply directly */
                        outbox_push(node, node->nb_addrs[direct],
                                    node->nb_addr_lens[direct],
                                    resp_buf, (uint16_t)rsp_len);
                    } else {
                        /* Not a direct neighbor — route via HoloID */
                        adaptx_send(node, sender_holo,
                                    resp_buf, (uint16_t)rsp_len, now_ms);
                    }
                } else {
                    /* Non-VNET request or no sender_holo — reply directly to from_addr */
                    outbox_push(node, from_addr, addr_len, resp_buf, (uint16_t)rsp_len);
                }
            }
            break;
        }

        case ADAPTX_MSG_FIND_NODE_RSP: {
            /* Received K closest neighbors to a target — merge into our table.
             * If VNET flag is set, update VNET membership from flags. */
            adaptx_packet_header_t hdr;
            if (adaptx_wire_read_header(data, len, &hdr) < 0) break;

            adaptx_holo_t target_holo;
            uint32_t vnet_id = 0;
            adaptx_neighbor_t found[ADAPTX_MAX_NEIGHBORS];
            uint8_t found_addrs[ADAPTX_MAX_NEIGHBORS][ADAPTX_ADDR_SIZE];
            uint8_t found_addr_lens[ADAPTX_MAX_NEIGHBORS];
            memset(found_addr_lens, 0, sizeof(found_addr_lens));
            uint8_t found_count = 0;

            int rc;
            if (hdr.flags & ADAPTX_PKT_FLAG_VNET) {
                rc = adaptx_wire_read_find_node_rsp_vnet(data, len,
                        &target_holo, &vnet_id,
                        found, ADAPTX_MAX_NEIGHBORS, &found_count);
            } else if (hdr.flags & ADAPTX_PKT_FLAG_COMPACT_V6) {
                adaptx_compact_peer_ds_t dpeers[ADAPTX_MAX_NEIGHBORS];
                uint64_t sid = 0;
                rc = adaptx_wire_read_find_node_rsp_compact_ds(data, len, &sid, dpeers, ADAPTX_MAX_NEIGHBORS);
                if (rc >= 0) {
                    found_count = (uint8_t)rc;
                    memset(&target_holo, 0, sizeof(target_holo));
                    for (uint8_t i = 0; i < found_count; i++) {
                        memset(&found[i], 0, sizeof(found[i]));
                        found[i].holo_id = dpeers[i].holo_id;
                        found[i].rtt_ema = (uint16_t)((uint16_t)dpeers[i].rtt_q * 4u);
                        found[i].flags = dpeers[i].flags;
                        uint8_t al = dpeers[i].addr_len;
                        memcpy(found_addrs[i], dpeers[i].addr, al);
                        adaptx_addr_normalize(found_addrs[i], &al);
                        found_addr_lens[i] = al;
                    }
                }
            } else if (hdr.flags & ADAPTX_PKT_FLAG_COMPACT) {
                adaptx_compact_peer_t cpeers[ADAPTX_MAX_NEIGHBORS];
                uint64_t sid = 0;
                rc = adaptx_wire_read_find_node_rsp_compact(data, len, &sid, cpeers, ADAPTX_MAX_NEIGHBORS);
                if (rc >= 0) {
                    found_count = (uint8_t)rc;
                    memset(&target_holo, 0, sizeof(target_holo));
                    for (uint8_t i = 0; i < found_count; i++) {
                        memset(&found[i], 0, sizeof(found[i]));
                        found[i].holo_id = cpeers[i].holo_id;
                        found[i].rtt_ema = (uint16_t)((uint16_t)cpeers[i].rtt_q * 4u);
                        found[i].flags = cpeers[i].flags;
                        memset(found_addrs[i], 0, ADAPTX_ADDR_SIZE);
                        memcpy(found_addrs[i], cpeers[i].addr, 6);
                        found_addr_lens[i] = 6;
                    }
                }
            } else if (hdr.flags & ADAPTX_PKT_FLAG_WITH_ADDRS) {
                rc = adaptx_wire_read_find_node_rsp_addrs(data, len,
                        &target_holo,
                        found, found_addrs, found_addr_lens,
                        ADAPTX_MAX_NEIGHBORS, &found_count);
            } else {
                rc = adaptx_wire_read_find_node_rsp(data, len,
                        &target_holo,
                        found, ADAPTX_MAX_NEIGHBORS, &found_count);
            }
            if (rc < 0) break;

            /* Build bloom filter of the responding peer's neighbor set */
            adaptx_bloom_t peer_bloom = {0};
            for (uint8_t i = 0; i < found_count; i++) {
                peer_bloom = adaptx_bloom_add(peer_bloom, found[i].holo_id);
            }

            /* Find the responding peer in our table (by canonical dual-stack addr) */
            for (uint8_t i = 0; i < node->neighbors.count; i++) {
                if (adaptx_addr_eq(node->nb_addrs[i], node->nb_addr_lens[i], from_addr, addr_len)) {
                    node->nb_blooms[i] = peer_bloom;
                    break;
                }
            }

            /* Merge neighbors — v9/v12 FIX: accept real IPv4 (6B) or IPv6 (18B) endpoints,
             * never poison unrelated peers with the responder's from_addr! */
            for (uint8_t i = 0; i < found_count; i++) {
                if (ADAPTX_HOLO_EQ(found[i].holo_id, node->holo_id)) continue;
                uint8_t ep_len = found_addr_lens[i];
                uint8_t has_real_ep = adaptx_addr_is_valid(ep_len);
                int32_t idx = adaptx_nb_find(&node->neighbors, found[i].holo_id);
                if (idx >= 0 && node->nb_addr_lens[idx] == 0 && has_real_ep) {
                    memset(node->nb_addrs[idx], 0, ADAPTX_ADDR_SIZE);
                    memcpy(node->nb_addrs[idx], found_addrs[i], ep_len);
                    node->nb_addr_lens[idx] = ep_len;
                }
                if (idx < 0) {
                    /* v10/v12: Anti-Sybil public /24 (IPv4) & /64 (IPv6) subnet cap */
                    if (has_real_ep && !adaptx_node_check_subnet(node, found_addrs[i], ep_len)) {
                        continue;
                    }
                    idx = node_nb_add(node,
                              found[i].holo_id,
                              found[i].node_id_lo,
                              found[i].rtt_ema,
                              found[i].load,
                              found[i].curvature,
                              found[i].flags,
                              found[i].subnet_id);
                    if (idx >= 0) {
                        if (has_real_ep) {
                            memset(node->nb_addrs[idx], 0, ADAPTX_ADDR_SIZE);
                            memcpy(node->nb_addrs[idx], found_addrs[i], ep_len);
                            node->nb_addr_lens[idx] = ep_len;
                        } else {
                            node->nb_addr_lens[idx] = 0;
                        }
                    }
                }

                                /* VNET membership: if this entry has VNET flag, add to VNET list */
                if ((hdr.flags & ADAPTX_PKT_FLAG_VNET) && (found[i].flags & ADAPTX_FLAG_VNET_MEMBER)) {
                    int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
                    if (vi >= 0 && node->vnets[vi].is_member) {
                        uint8_t is_new = 0;
                        int32_t vidx = adaptx_vnet_add_member_tracked(&node->vnets[vi], found[i].holo_id, &is_new);
                        if (vidx >= 0) {
                            node->vnets[vi].member_last_seen[vidx] = uptime_sec(node, now_ms);
                            if (is_new) node->stats.vnet_new_fnrsp++;
                        }
                    }
                }
            }
            adaptx_chord_update_successor(&node->neighbors);
            /* v11: drive active zero-alloc iterative Kademlia lookup (alpha=3, K=32) */
            if (node->active_lookup_on) {
                for (uint8_t li = 0; li < found_count; li++) {
                    if (adaptx_addr_is_valid(found_addr_lens[li])) {
                        uint64_t cid = found[li].node_id_lo ? found[li].node_id_lo : found[li].holo_id.lo;
                        (void)adaptx_lookup_add_candidate(&node->active_lookup, found[li].holo_id,
                                                          cid, found_addrs[li], found_addr_lens[li]);
                    }
                }
                /* Mark responder queried by matching hdr.src_id */
                for (uint8_t qi = 0; qi < node->active_lookup.count; qi++) {
                    if (node->active_lookup.entries[qi].state == ADAPTX_LOOKUP_INFLIGHT) {
                        uint64_t ql = node->active_lookup.entries[qi].node_id_lo;
                        uint32_t qt = (uint32_t)(ql & 0xFFFFFFFFu) ^ (uint32_t)(ql >> 32);
                        if (qt == (uint32_t)hdr.src_id || (uint32_t)ql == (uint32_t)hdr.src_id) {
                            adaptx_lookup_mark_queried_id(&node->active_lookup, ql);
                            break;
                        }
                    }
                }
                node->active_lookup_last_ms = now_ms;
                if (!adaptx_lookup_is_done(&node->active_lookup)) {
                    uint8_t qidx[ADAPTX_LOOKUP_ALPHA];
                    uint8_t qn = adaptx_lookup_next_queries(&node->active_lookup,
                                                            ADAPTX_LOOKUP_ALPHA, qidx);
                    for (uint8_t k = 0; k < qn; k++) {
                        const adaptx_lookup_entry_t* e = &node->active_lookup.entries[qidx[k]];
                        if (adaptx_addr_is_valid(e->addr_len)) {
                            uint8_t qb[48];
                            int32_t ql = adaptx_wire_write_find_node_req(
                                qb, sizeof(qb), truncate_id(node->node_id),
                                node->active_lookup.target_holo);
                            if (ql > 0) {
                                qb[1] |= ADAPTX_PKT_FLAG_COMPACT;
                                (void)outbox_push(node, e->addr, e->addr_len, qb, (uint16_t)ql);
                            }
                        }
                    }
                }
            }
            break;
        }

        /* VNET discovery now uses FIND_NODE rendezvous (no JOIN/LEAVE flood). */
        case ADAPTX_MSG_VNET_BROADCAST: {
            adaptx_packet_header_t ph;
            if (adaptx_wire_read_header(data, len, &ph) < 0) break;

            uint32_t vnet_id;
            adaptx_holo_t src_holo;
            uint32_t seq;
            const uint8_t* bcast_payload;
            uint16_t bcast_payload_len;
            if (len < ADAPTX_HEADER_SIZE) break;
            if (adaptx_wire_read_vnet_broadcast(data + ADAPTX_HEADER_SIZE,
                    (uint16_t)(len - ADAPTX_HEADER_SIZE), &vnet_id,
                    &src_holo, &seq, &bcast_payload, &bcast_payload_len) >= 0) {
                /* Direct packet: author's address is authoritative for the underlay */
                vnet_note_peer_addr(node, src_holo, from_addr, addr_len, now_ms);
                /* Always use flood-based relay: track VNET if we're a member or want to track.
                 * This ensures broadcast propagates through the network regardless of
                 * whether intermediate nodes are VNET members. */
                int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
                
                if (vi < 0 && node->neighbors.count > 0) {
                    /* Track this VNET so we can participate in relay */
                    vi = adaptx_vnet_track(node->vnets, vnet_id);
                }
                
                if (vi >= 0) {
                    /* Debug: log for BETA VNET (0xBB = 187) */
                    // printf not available in WASM - use stats counter for debugging
                    // if (vnet_id == 0xBB) {
                    //     printf("[BETA DEBUG] Node %llu: is_member=%d, member_count=%d, src_holo=%llx\n",
                    //            (unsigned long long)node->node_id, node->vnets[vi].is_member,
                    //            node->vnets[vi].member_count, (unsigned long long)src_holo);
                    // }
                    
                    /* Track sender as member */
                    uint8_t bc2_is_new = 0;
                    int32_t midx = adaptx_vnet_add_member_tracked(&node->vnets[vi], src_holo, &bc2_is_new);
                    if (bc2_is_new) node->stats.vnet_new_bc++;
                    if (midx >= 0) node->vnets[vi].member_last_seen[midx] = uptime_sec(node, now_ms);

                    if (adaptx_vnet_check_dedup(&node->vnets[vi], src_holo, seq) == 0) {
                        /* Deliver locally if we are a member */
                        if (node->vnets[vi].is_member) {
                            inbox_push(node, from_addr, addr_len, bcast_payload, bcast_payload_len);
                        }

                        /* Capped relay to VNET members (not all neighbors).
                         * TTL is decremented in the forwarded copy. */
                        if (ph.ttl > 0 && vi >= 0 && len <= ADAPTX_MAX_PACKET) {
                            uint8_t fwd[ADAPTX_MAX_PACKET];
                            memcpy(fwd, data, len);
                            fwd[2] = (uint8_t)(ph.ttl - 1);
                            vnet_relay_broadcast(node, &node->vnets[vi], src_holo,
                                                 fwd, (uint16_t)len, now_ms);
                        }

                        /* Opportunistic greet (implicit gather, no wire change):
                         * a brand-new sender gets a bounded member subset back,
                         * rate-limited. Helps both sides converge without explicit gather. */
                        if (bc2_is_new &&
                            (now_ms - node->vnets[vi].last_greet_ms) >= ADAPTX_VNET_GATHER_DELAY_MS) {
                            node->vnets[vi].last_greet_ms = now_ms;
                            adaptx_holo_t sub[ADAPTX_VNET_SAMPLE_MAX];
                            uint8_t sc = vnet_random_subset(node, &node->vnets[vi],
                                (uint32_t)(src_holo.lo ^ now_ms), sub,
                                ADAPTX_VNET_GATHER_WANT_MAX);
                            uint8_t grsp[ADAPTX_MAX_PACKET];
                            int32_t grsp_len = adaptx_wire_write_vnet_gather_rsp(
                                grsp, sizeof(grsp), truncate_id(node->node_id),
                                vnet_id, sub, sc);
                            if (grsp_len > 0 &&
                                vnet_send_to_member(node, src_holo, grsp,
                                                    (uint16_t)grsp_len, now_ms)) {
                                node->stats.vnet_gather_rsp_sent++;
                            }
                        }
                    }
                    /* Late-learned sender may miss our own pending packets */
                    if (bc2_is_new)
                        vnet_flush_tx_to(node, &node->vnets[vi], src_holo, now_ms);
                }
            }
            break;
        }

        /* VNET messages sent directly to neighbors (not ROUTE-wrapped).
         * These arrive via ctrl_outbox (outbox_push_prio) from periodic sync. */
        case ADAPTX_MSG_VNET_JOIN:
        case ADAPTX_MSG_VNET_LEAVE:
        case ADAPTX_MSG_VNET_MEMBERS_REQ:
        case ADAPTX_MSG_VNET_MEMBERS_RSP:
        case ADAPTX_MSG_VNET_STORE:
        case ADAPTX_MSG_VNET_GATHER_REQ:
        case ADAPTX_MSG_VNET_GATHER_RSP: {
            try_handle_vnet_payload(node, data, len, from_addr, addr_len, now_ms, 0, 1);
            break;
        }

        case ADAPTX_MSG_RESOLVE_REQ: {
            /* "Who has NodeID=X?" — if that's us, reply with RESOLVE_RSP */
            uint64_t target_node_id = 0;
            if (adaptx_wire_read_resolve_req(data, (uint16_t)len, &target_node_id) > 0 &&
                target_node_id == node->node_id.lo) {
                uint8_t rsp_buf[ADAPTX_HEADER_SIZE + 8 + 16];
                int32_t rsp_len = adaptx_wire_write_resolve_rsp(
                    rsp_buf, sizeof(rsp_buf), node->node_id.lo, node->holo_id);
                if (rsp_len > 0) {
                    outbox_push(node, from_addr, addr_len,
                                rsp_buf, (uint16_t)rsp_len);
                }
            }
            break;
        }

        case ADAPTX_MSG_RESOLVE_RSP:
        case ADAPTX_MSG_HOLO_UPDATE: {
            /* "I am NodeID=X, HoloID=Y" — update our local cache */
            uint64_t rsp_node_id = 0;
            adaptx_holo_t rsp_holo;
            if (adaptx_wire_read_resolve_rsp(data, (uint16_t)len,
                                              &rsp_node_id, &rsp_holo) > 0 &&
                rsp_node_id != 0) {
                adaptx_node_map_update(node, rsp_node_id, rsp_holo,
                                       (uint16_t)(now_ms / 1000));
                /* For HOLO_UPDATE: also update neighbor table */
                if (data[0] == ADAPTX_MSG_HOLO_UPDATE) {
                    adaptx_neighbor_update_holo(&node->neighbors, rsp_node_id, rsp_holo);
                }
            }
            break;
        }

        default:
            break;
    }
}

/* Remove a neighbor and keep every parallel per-neighbor array aligned.
 * adaptx_nb_remove() compacts only the topology table; callers at node level
 * must compact addresses and peer bloom filters in the same operation. */
static void node_nb_remove(adaptx_node_t* node, uint8_t idx) {
    if (!node || idx >= node->neighbors.count) return;
    adaptx_nb_remove(&node->neighbors, idx);
    for (uint8_t i = idx; i < node->neighbors.count; i++) {
        memcpy(node->nb_addrs[i], node->nb_addrs[i + 1], ADAPTX_ADDR_SIZE);
        node->nb_addr_lens[i] = node->nb_addr_lens[i + 1];
        node->nb_blooms[i] = node->nb_blooms[i + 1];
    }
    memset(node->nb_addrs[node->neighbors.count], 0, ADAPTX_ADDR_SIZE);
    node->nb_addr_lens[node->neighbors.count] = 0;
    node->nb_blooms[node->neighbors.count] = (adaptx_bloom_t){0};
    /* Removal changes the neighbor set; discard bits belonging only to the
     * removed peer so Bloom-based referral filtering cannot retain ghosts. */
    adaptx_nb_rebuild_bloom(&node->neighbors);
}

/* ═══════════════════════════════════════════
 * Tick — periodic maintenance
 * ═══════════════════════════════════════════ */

/* Ping interval: 10 seconds */
#define ADAPTX_PING_INTERVAL_MS    10000
/* Finger probe: every 30s — avoids flooding table with unreachable external nodes */
#define ADAPTX_FINGER_PROBE_MS      30000
/* Neighbor expire: check every 5s, evict after 25s without response */
#define ADAPTX_EXPIRE_INTERVAL_MS  5000
#define ADAPTX_EXPIRE_TIMEOUT_SEC  25
/* Bootstrap retry: 3 seconds */
#define ADAPTX_BOOTSTRAP_RETRY_MS  3000

#ifndef ADAPTX_LOOKUP_TIMEOUT_MS
#define ADAPTX_LOOKUP_TIMEOUT_MS 1500u
#endif
static void active_lookup_tick(adaptx_node_t* node, uint32_t now_ms) {
    if (!node || !node->active_lookup_on) return;
    if (adaptx_lookup_is_done(&node->active_lookup)) {
        node->active_lookup_on = 0;
        return;
    }
    if ((uint32_t)(now_ms - node->active_lookup_last_ms) < ADAPTX_LOOKUP_TIMEOUT_MS) return;
    /* Fail timed-out INFLIGHT queries so UDP drops cannot stall iterative lookup */
    uint8_t timed_out = 0;
    uint64_t ids[ADAPTX_LOOKUP_K];
    uint8_t n_ids = 0;
    for (uint8_t i = 0; i < node->active_lookup.count; i++) {
        if (node->active_lookup.entries[i].state == ADAPTX_LOOKUP_INFLIGHT) {
            ids[n_ids++] = node->active_lookup.entries[i].node_id_lo;
        }
    }
    for (uint8_t i = 0; i < n_ids; i++) {
        adaptx_lookup_mark_failed_id(&node->active_lookup, ids[i]);
        timed_out++;
    }
    node->active_lookup_last_ms = now_ms;
    if (!timed_out || adaptx_lookup_is_done(&node->active_lookup)) {
        if (adaptx_lookup_is_done(&node->active_lookup)) node->active_lookup_on = 0;
        return;
    }
    uint8_t qidx[ADAPTX_LOOKUP_ALPHA];
    uint8_t qn = adaptx_lookup_next_queries(&node->active_lookup, ADAPTX_LOOKUP_ALPHA, qidx);
    for (uint8_t k = 0; k < qn; k++) {
        const adaptx_lookup_entry_t* e = &node->active_lookup.entries[qidx[k]];
        if (adaptx_addr_is_valid(e->addr_len)) {
            uint8_t qb[48];
            int32_t ql = adaptx_wire_write_find_node_req(
                qb, sizeof(qb), truncate_id(node->node_id),
                node->active_lookup.target_holo);
            if (ql > 0) {
                qb[1] |= ADAPTX_PKT_FLAG_COMPACT;
                (void)outbox_push(node, e->addr, e->addr_len, qb, (uint16_t)ql);
            }
        }
    }
}

void adaptx_tick(adaptx_node_t* node, uint32_t now_ms) {
    if (node->boot_ms == 0) {
        node->boot_ms = now_ms;
        node->last_tick_ms = now_ms;
        node->last_ping_ms = now_ms;
        node->last_expire_ms = now_ms;
        node->ping_probe_idx = 0;
    }

    node->stats.uptime_sec = uptime_sec(node, now_ms);
    node->stats.neighbor_count = node->neighbors.count;
    node->stats.state = (uint8_t)node->state;

    /* Retransmission: check pending packets for timeout */
    pending_tick(node, now_ms);
    active_lookup_tick(node, now_ms);

    /* NAT keepalive / probe */
    if ((now_ms - node->nat.last_probe_ms) > 10000) { /* 10s */
        uint8_t probe[ADAPTX_MAX_PACKET];
        int32_t plen = adaptx_wire_write_nat_probe(probe, sizeof(probe),
                        truncate_id(node->node_id));
        if (plen > 0) {
            adaptx_seed_send_probe_batch(node, probe, (uint16_t)plen, ADAPTX_SEED_PROBE_BATCH);
        }
        node->nat.last_probe_ms = now_ms;
    }

    /* Optional ICE step (STUN) */
    if (node->ice.enabled) {
        adaptx_ice_step(node, now_ms);
    }

    /* NAT keepalive punch to known relay (seed) if we have public addr */
    if (node->nat.public_addr_len > 0 &&
        (now_ms - node->nat.last_keepalive_ms) > 15000) { /* 15s */
        uint8_t punch[ADAPTX_MAX_PACKET];
        int32_t plen = adaptx_wire_write_relay_punch(punch, sizeof(punch),
                        truncate_id(node->node_id), node->nat.public_addr,
                        node->nat.public_addr_len);
        if (plen > 0) {
            adaptx_seed_send_probe_batch(node, punch, (uint16_t)plen, ADAPTX_SEED_PROBE_BATCH);
        }
        node->nat.last_keepalive_ms = now_ms;
    }

    /* ── Zero-Config Discovery Cascade ── */
    adaptx_zc_cascade_step(node, &node->zc_cascade, now_ms);

    /* ── NAT Classification Probe ── */
    adaptx_nat_classify_probe(node, &node->nat_classify, now_ms);

    /* ── Fast Rejoin Check ── */
    if (node->zc_fast_rejoin.active) {
        int32_t rejoin_result = adaptx_zc_fast_rejoin_check(&node->zc_fast_rejoin, now_ms);
        if (rejoin_result > 0) {
            node->state = ADAPTX_STATE_ONLINE;
            node->zc_fast_rejoin.active = 0;
            adaptx_zc_cascade_on_peer_found(&node->zc_cascade);
        } else if (rejoin_result < 0) {
            node->zc_fast_rejoin.active = 0;
        }
    }

    /* ── Bootstrap ── */
    if (node->state == ADAPTX_STATE_INIT) {
        if (node->seed_count > 0) {
            /* We have seeds — start joining */
            node->state = ADAPTX_STATE_JOINING;
            node->bootstrap_start_ms = now_ms;

            /* Send JOIN to first seed */
            uint8_t buf[64];
            int32_t join_len = adaptx_wire_write_join(buf, sizeof(buf),
                                truncate_id(node->node_id),
                                node->node_id, node->holo_id,
                                (uint8_t)node->device_class);
            if (join_len > 0) {
                outbox_push_ctrl(node, node->seed_addrs[0], node->seed_addr_lens[0],
                            buf, (uint16_t)join_len);
            }
        } else {
            /* No seeds — we ARE the seed. Go directly ONLINE. */
            node->state = ADAPTX_STATE_ONLINE;
        }
    }

    /* ── Bootstrap retry ── */
    if (node->state == ADAPTX_STATE_JOINING &&
        (now_ms - node->bootstrap_start_ms) > ADAPTX_BOOTSTRAP_RETRY_MS) {
        /* Retry JOIN to next seed */
        node->bootstrap_start_ms = now_ms;
        uint8_t seed_idx = (uint8_t)((now_ms / ADAPTX_BOOTSTRAP_RETRY_MS) % node->seed_count);

        uint8_t buf[64];
        int32_t join_len = adaptx_wire_write_join(buf, sizeof(buf),
                            truncate_id(node->node_id),
                            node->node_id, node->holo_id,
                            (uint8_t)node->device_class);
        if (join_len > 0) {
            outbox_push_ctrl(node, node->seed_addrs[seed_idx], node->seed_addr_lens[seed_idx],
                        buf, (uint16_t)join_len);
        }
    }

    /* ── Periodic ping (when online) ── */
    /* Ping multiple neighbors per interval for:
     * 1. RTT measurement → scoring
     * 2. Bidirectional link enforcement (handle_ping adds sender)
     * 3. Address discovery (PONG from_addr → real addr) */
    if (node->state >= ADAPTX_STATE_ONLINE &&
        (now_ms - node->last_ping_ms) >= ADAPTX_PING_INTERVAL_MS) {
        node->last_ping_ms = now_ms;

        /* Ping direct neighbors round-robin without overflowing the control queue.
         * ESP32 has 12 neighbor slots but only 8 control slots; use the remaining
         * queue capacity each interval and continue from the next neighbor. */
        if (node->neighbors.count > 0) {
            uint8_t count = node->neighbors.count;
            uint8_t max_hot = (count < ADAPTX_MAX_HOT_PEERS) ? count : ADAPTX_MAX_HOT_PEERS;
            uint8_t budget = node->platform.on_tx
                ? max_hot
                : (uint8_t)(ADAPTX_CTRL_OUTBOX_SIZE - node->ctrl_count);
            if (budget > max_hot) budget = max_hot;
            uint8_t scanned = 0;
            uint8_t sent = 0;
            uint8_t start_idx = (uint8_t)(node->ping_probe_idx % count);

            while (scanned < count && sent < budget) {
                uint8_t ping_idx = (uint8_t)((start_idx + scanned) % count);
                scanned++;
                if (node->nb_addr_lens[ping_idx] == 0) continue;

                uint8_t buf[64];
                int32_t ping_len = adaptx_wire_write_ping(buf, sizeof(buf),
                                    truncate_id(node->node_id), now_ms, node->node_id.lo);
                if (ping_len > 0 &&
                    outbox_push_ctrl(node, node->nb_addrs[ping_idx],
                                     node->nb_addr_lens[ping_idx],
                                     buf, (uint16_t)ping_len)) {
                    sent++;
                }
            }
            node->ping_probe_idx = (uint8_t)((start_idx + scanned) % count);
        }
        /* A 30-entry tracker result is a failover pool, not 30 neighbor links.
         * Keep direct neighbors alive above. Only when none remain, probe one
         * candidate at a time so a lost bootstrap path can be recovered. */
        uint8_t has_direct_neighbor = 0;
        for (uint8_t i = 0; i < node->neighbors.count; i++) {
            if (node->nb_addr_lens[i] > 0) { has_direct_neighbor = 1; break; }
        }
        if (!has_direct_neighbor && node->seed_count > 0) {
            uint8_t buf[64];
            int32_t ping_len = adaptx_wire_write_ping(buf, sizeof(buf),
                                truncate_id(node->node_id), now_ms, node->node_id.lo);
            if (ping_len > 0)
                adaptx_seed_send_probe_batch(node, buf, (uint16_t)ping_len, 1);
        }
    }

    /* ── Periodic finger probe via FIND_NODE ── */
    /* Two modes:
     * 1. Angular coverage: check which HoloID sectors are uncovered,
     *    probe for nodes in uncovered sectors first.
     * 2. Kademlia fingers: XOR-based exponential probing for O(log N) links.
     *
     * HoloID space is divided into 8 sectors (top 3 bits = sector 0..7).
     * We alternate: probe uncovered sector if any, else Kademlia finger. */
    uint8_t direct_neighbor_count = 0;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (node->nb_addr_lens[i] > 0) direct_neighbor_count++;
    }
    /* Converge faster while joining or after losing links; return to the
     * low-traffic 30s cadence once at least three direct links are healthy. */
    uint32_t finger_probe_interval = direct_neighbor_count < 3 ? 5000u :
                                    ADAPTX_FINGER_PROBE_MS;
    if (node->state >= ADAPTX_STATE_ONLINE &&
        direct_neighbor_count > 0 &&
        (now_ms - node->last_finger_ms) >= finger_probe_interval) {
        node->last_finger_ms = now_ms;

        adaptx_holo_t target_holo = {0, 0};
        uint8_t use_coverage = 0;

        /* Check angular coverage: which sectors are covered? */
        uint8_t sector_covered = 0;
        for (uint8_t i = 0; i < node->neighbors.count; i++) {
            uint8_t sector = (uint8_t)(node->neighbors.entries[i].holo_id.hi >> 61) & 0x07;
            sector_covered |= (1 << sector);
        }

        /* Find first uncovered sector */
        for (uint8_t s = 0; s < 8; s++) {
            if (!(sector_covered & (1 << s))) {
                /* Place target in uncovered sector: flip top 3 bits of hi word */
                target_holo.hi = ((uint64_t)s << 61) | ((uint64_t)1 << 60);
                target_holo.lo = 0;
                use_coverage = 1;
                break;
            }
        }

        /* v9b: On join/online (finger_probe_idx == 0), run Kademlia self-lookup
         * FIND_NODE(self_holo) first so the node registers with its closest XOR peers. */
        if (!use_coverage && node->finger_probe_idx == 0 && node->holoid_computed) {
            target_holo = node->holo_id;
            node->finger_probe_idx = 1;
            use_coverage = 2;
        }
        if (!use_coverage) {
            /* v9b: Prioritize empty top-20 CLZ distance buckets (covers N <= 1M+ nodes).
             * Once all 20 prefix buckets are populated, gently refresh 0..23 round-robin. */
            adaptx_nb_bucket_stats_t bstats;
            adaptx_nb_bucket_stats(&node->neighbors, &bstats);
            uint8_t bkt;
            uint8_t start = (uint8_t)(node->finger_probe_idx % 20);
            bkt = start;
            if (bstats.first_empty_top20 != 255) {
                /* Rotate across empty buckets in 0..19 so one sparse bucket never starves others */
                for (uint8_t off = 0; off < 20; off++) {
                    uint8_t cand_b = (uint8_t)((start + off) % 20);
                    if (!(bstats.top24_mask & (1u << cand_b))) {
                        bkt = cand_b;
                        node->finger_probe_idx = (uint8_t)((cand_b + 1) % 20);
                        break;
                    }
                }
            } else {
                uint8_t fidx = (uint8_t)(node->finger_probe_idx % 24);
                bkt = fidx;
                node->finger_probe_idx = (uint8_t)((fidx + 1) % 24);
            }
            target_holo = adaptx_nb_make_bucket_probe(node->holo_id, bkt);
        }

        /* Send FIND_NODE_REQ to a neighbor that can route us closer */
        int32_t best_lcp = -1;
        uint8_t send_idx = 0;
        for (uint8_t i = 0; i < node->neighbors.count; i++) {
            if (node->nb_addr_lens[i] == 0) continue;
            int32_t lcp = adaptx_lcp(node->neighbors.entries[i].holo_id, target_holo);
            if (lcp > best_lcp) {
                best_lcp = lcp;
                send_idx = i;
            }
        }

        if (node->nb_addr_lens[send_idx] > 0) {
            /* Regular finger probe.
             * VNET discovery uses periodic VNET_JOIN to anchors. */
            uint8_t buf[48];
            int32_t req_len = adaptx_wire_write_find_node_req(buf, sizeof(buf),
                truncate_id(node->node_id), target_holo);
            if (req_len > 0) {
                /* v11: request compact 24B/peer FIND_NODE_RSP (309B for 12 peers, -37% Wi-Fi airtime) */
                buf[1] |= ADAPTX_PKT_FLAG_COMPACT;
                outbox_push(node, node->nb_addrs[send_idx],
                            node->nb_addr_lens[send_idx],
                            buf, (uint16_t)req_len);
            }
        }
    }

    /* ── v9: Periodic HoloID drift check (re-enable recomputation when RTT shifts >15%) ── */
    if (node->state >= ADAPTX_STATE_ONLINE &&
        node->anchors_discovered >= ADAPTX_K_ANCHORS &&
        (now_ms - node->last_holoid_check_ms) >= ADAPTX_HOLOID_DRIFT_MS) {
        node->last_holoid_check_ms = now_ms;
        uint8_t drifted = 0;
        for (uint8_t k = 0; k < ADAPTX_K_ANCHORS; k++) {
            int32_t aidx = adaptx_nb_find(&node->neighbors, node->anchor_ids[k]);
            if (aidx < 0) { drifted = 1; break; }
            uint16_t cur = node->neighbors.entries[aidx].rtt_ema;
            uint16_t prev = node->anchor_rtt[k];
            if (prev > 0) {
                uint32_t diff = (cur > prev) ? (cur - prev) : (prev - cur);
                if (diff * 100 >= (uint32_t)prev * ADAPTX_HOLOID_DRIFT_PCT) {
                    drifted = 1;
                    break;
                }
            }
        }
        if (drifted) {
            node->holoid_computed = 0;
            try_update_anchors(node);
        }
    }

    /* ── Expire stale neighbors ── */
    if ((now_ms - node->last_expire_ms) >= ADAPTX_EXPIRE_INTERVAL_MS) {
        node->last_expire_ms = now_ms;
        uint16_t now_sec = uptime_sec(node, now_ms);

        /* First: remove ghost neighbors (addr_len==0, last_seen==0) that never
         * replied to a PING. Keep them only for 20 seconds after adding.
         * These are learned via NEIGHBORS but never directly reachable. */
        for (int gi = (int)node->neighbors.count - 1; gi >= 0; gi--) {
            if (node->nb_addr_lens[gi] == 0) {
                uint16_t age;
                uint16_t ls = node->neighbors.entries[gi].last_seen;
                if (now_sec >= ls) age = now_sec - ls;
                else age = (65535 - ls) + now_sec + 1;
                if (age > 20) {
                    /* Ghost — never responded, clean up */
                    node_nb_remove(node, (uint8_t)gi);
                }
            }
        }

        /* Expire through the node-level remover so address and bloom arrays
         * cannot become detached from their neighbor entries. Iterate backward
         * because each removal compacts the remaining table. */
        for (int ei = (int)node->neighbors.count - 1; ei >= 0; ei--) {
            uint16_t age = (uint16_t)(now_sec - node->neighbors.entries[ei].last_seen);
            if (age > ADAPTX_EXPIRE_TIMEOUT_SEC)
                node_nb_remove(node, (uint8_t)ei);
        }
        adaptx_chord_update_successor(&node->neighbors);
    }

    /* ── Rebuild bloom filter + compute Ricci curvature ── */
    if (node->state >= ADAPTX_STATE_ONLINE && node->neighbors.count > 0) {
        /* Rebuild our bloom from neighbor set using proper hash positions */
        adaptx_bloom_t my_bloom = {0};
        for (uint8_t i = 0; i < node->neighbors.count; i++) {
            my_bloom = adaptx_bloom_add(my_bloom, node->neighbors.entries[i].holo_id);
        }
        node->bloom = my_bloom;

        /* Compute Ricci curvature κ for each neighbor:
         * κ = popcount(bloom_AND) / popcount(bloom_OR)
         * Stored as int8_t: κ * 100 → range -128..+127
         * High κ = many shared neighbors = highway/cluster = preferred path */
        for (uint8_t i = 0; i < node->neighbors.count; i++) {
            /* Check if peer bloom is empty (no data yet) */
            adaptx_bloom_t peer_bloom = node->nb_blooms[i];
#if ADAPTX_BLOOM_BITS == 256
            if (peer_bloom.w0 == 0 && peer_bloom.w1 == 0 &&
                peer_bloom.w2 == 0 && peer_bloom.w3 == 0) continue;
#else
            if (peer_bloom.lo == 0 && peer_bloom.hi == 0) continue;
#endif

            int32_t shared = adaptx_bloom_overlap(my_bloom, peer_bloom);

            /* or_count via adaptx_bloom_overlap internals — use popcount of union */
#if ADAPTX_BLOOM_BITS == 256
            int or_count = __builtin_popcountll(my_bloom.w0 | peer_bloom.w0)
                         + __builtin_popcountll(my_bloom.w1 | peer_bloom.w1)
                         + __builtin_popcountll(my_bloom.w2 | peer_bloom.w2)
                         + __builtin_popcountll(my_bloom.w3 | peer_bloom.w3);
#else
            int or_count = __builtin_popcountll(my_bloom.lo | peer_bloom.lo)
                         + __builtin_popcountll(my_bloom.hi | peer_bloom.hi);
#endif

            int8_t kappa;
            if (or_count > 0) {
                /* Scale to 0..100 range */
                kappa = (int8_t)((shared * 100) / or_count);
            } else {
                kappa = 0;
            }
            node->neighbors.entries[i].curvature = kappa;
        }
    }

    /* ── VNET periodic sync: re-register at anchors via VNET_JOIN ──
     * This serves as keep-alive (anchor refreshes last_seen) and
     * discovery (anchor replies with current member list).
     * Only for VNETs where we are a member (not just tracking).
     *
     * Adaptive interval: sync every 2s while discovering (< 8 members known),
     * then every ADAPTX_VNET_SYNC_MS (10s) for steady-state keep-alive. */
    if (node->state >= ADAPTX_STATE_ONLINE) {
        /* Determine if any VNET needs fast sync (discovery phase) */
        uint8_t need_fast_sync = 0;
        for (uint8_t v = 0; v < ADAPTX_MAX_VNETS; v++) {
            if (node->vnets[v].active && node->vnets[v].is_member &&
                node->vnets[v].member_count < 10) {
                need_fast_sync = 1;
                break;
            }
        }
        uint32_t sync_interval = need_fast_sync ? 1000 : ADAPTX_VNET_SYNC_MS;

        if ((now_ms - node->last_vnet_sync_ms) >= sync_interval) {
            node->last_vnet_sync_ms = now_ms;

            for (uint8_t v = 0; v < ADAPTX_MAX_VNETS; v++) {
                if (!node->vnets[v].active || !node->vnets[v].is_member) continue;

                node->stats.vnet_tick_count++;
                node->stats.vnet_tick_state = (uint8_t)node->state;

                uint8_t buf[64];
                int32_t join_len = adaptx_wire_write_vnet_join(buf, sizeof(buf),
                                    truncate_id(node->node_id), node->vnets[v].vnet_id,
                                    node->holo_id);
                if (join_len > 0) {
                    /* Routed VNET_JOIN to anchors */
                    for (uint8_t k = 0; k < ADAPTX_VNET_ANCHORS; k++) {
                        adaptx_holo_t target_holo = adaptx_vnet_anchor_holo_k(node->vnets[v].vnet_id, k);
                        if (adaptx_send(node, target_holo, buf, (uint16_t)join_len, now_ms)) {
                            node->stats.vnet_join_sent++;
                            node->stats.vnet_anchors_reached++;
                        }
                    }
                    /* Periodically store bounded membership at anchors (VNET_STORE) */
                    adaptx_holo_t sample[ADAPTX_VNET_SAMPLE_MAX];
                    uint8_t sample_count = vnet_collect_shard_sample(node, &node->vnets[v], node->vnets[v].vnet_id,
                        node->holo_id, (node->holo_id.lo ^ node->holo_id.hi) ^ (uint64_t)now_ms, sample, ADAPTX_VNET_SAMPLE_MAX);
                    /* Do not seed store with neighbors to avoid cross-VNET leakage */
                    uint8_t store_buf[ADAPTX_MAX_PACKET];
                    int32_t store_len = adaptx_wire_write_vnet_store(store_buf, sizeof(store_buf),
                        truncate_id(node->node_id), node->vnets[v].vnet_id, sample, sample_count);
                    if (store_len > 0) {
                        for (uint8_t k = 0; k < ADAPTX_VNET_ANCHORS; k++) {
                            adaptx_holo_t target_holo = adaptx_vnet_anchor_holo_k(node->vnets[v].vnet_id, k);
                            adaptx_send(node, target_holo, store_buf, (uint16_t)store_len, now_ms);
                        }
                        /* Also store to seeds for local fallback */
                        for (uint8_t s = 0; s < node->seed_count; s++) {
                            if (node->seed_addr_lens[s] == 0) continue;
                            outbox_push_prio(node, node->seed_addrs[s], node->seed_addr_lens[s],
                                             store_buf, (uint16_t)store_len);
                        }
                    }
                    /* Direct VNET_JOIN to ALL neighbors for local gossip propagation.
                     * Uses data outbox (not ctrl) to avoid eviction when > 8 neighbors. */
                    {
                        uint8_t sent_to = 0;
                        uint8_t fail_to = 0;
                        for (uint8_t ni = 0; ni < node->neighbors.count; ni++) {
                            if (node->nb_addr_lens[ni] == 0) continue;
                            if (outbox_push(node, node->nb_addrs[ni], node->nb_addr_lens[ni],
                                             buf, (uint16_t)join_len)) {
                                node->stats.vnet_join_sent++;
                                sent_to++;
                            } else {
                                fail_to++;
                                node->stats.vnet_flood_failed++;
                            }
                        }
                        node->stats.vnet_flood_sent += sent_to;
                    }
                    /* FIND_NODE_REQ_VNET routed toward each anchor via HoloID.
                     * Uses adaptx_send (routing) to probe all 3 rendezvous points. */
                    for (uint8_t ak = 0; ak < ADAPTX_VNET_ANCHORS; ak++) {
                        uint8_t fn_buf[64];
                        adaptx_holo_t anchor_holo = adaptx_vnet_anchor_holo_k(node->vnets[v].vnet_id, ak);
                        int32_t fn_len = adaptx_wire_write_find_node_req_vnet(fn_buf, sizeof(fn_buf),
                            truncate_id(node->node_id), anchor_holo,
                            node->vnets[v].vnet_id, node->holo_id);
                        if (fn_len > 0) {
                            /* Route toward anchor — passes through intermediate nodes that
                             * respond with FIND_NODE_RSP containing VNET member flags. */
                            if (adaptx_send(node, anchor_holo,
                                            fn_buf, (uint16_t)fn_len, now_ms)) {
                                node->stats.vnet_join_sent++;
                            }
                        }
                    }
                }
            }
        }
    }

    /* ── VNET member expiration ── */
    for (uint8_t v = 0; v < ADAPTX_MAX_VNETS; v++) {
        if (!node->vnets[v].active) continue;

        /* Keep self alive */
        for (uint8_t i = 0; i < node->vnets[v].member_count; i++) {
            if (ADAPTX_HOLO_EQ(node->vnets[v].members[i], node->holo_id)) {
                node->vnets[v].member_last_seen[i] = uptime_sec(node, now_ms);
            }
        }

        /* Expire stale members */
        for (uint8_t i = 0; i < node->vnets[v].member_count; ) {
            uint16_t last = node->vnets[v].member_last_seen[i];
            if (!ADAPTX_HOLO_EQ(node->vnets[v].members[i], node->holo_id) &&
                last > 0 &&
                (uptime_sec(node, now_ms) - last) > ADAPTX_VNET_MEMBER_TIMEOUT_SEC) {
                /* Drop cached replicator if it just expired */
                if (node->vnets[v].replicator_valid &&
                    ADAPTX_HOLO_EQ(node->vnets[v].members[i],
                                   node->vnets[v].replicator)) {
                    node->vnets[v].replicator_valid = 0;
                }
                adaptx_vnet_remove_member(&node->vnets[v], node->vnets[v].members[i]);
                continue; /* do not increment i, list shifted */
            }
            i++;
        }

        /* Phase 1: pending-queue expiry, unserved retry, on-demand gather */
        vnet_tx_tick_one(node, &node->vnets[v], now_ms);
    }

    /* ── Detect degraded state ── */
    /* DEGRADED: lost all neighbors (isolated). Threshold = 1 so that
     * even a 2-node network stays ONLINE as long as one neighbor is reachable. */
    if (node->state == ADAPTX_STATE_ONLINE && node->neighbors.count == 0) {
        node->state = ADAPTX_STATE_DEGRADED;
    }
    if (node->state == ADAPTX_STATE_DEGRADED && node->neighbors.count > 0) {
        node->state = ADAPTX_STATE_ONLINE;
    }

    node->last_tick_ms = now_ms;
}

/* ═══════════════════════════════════════════
 * Send — route a message to destination
 * ═══════════════════════════════════════════ */

static uint32_t next_route_msg_id(adaptx_node_t* node) {
    uint32_t id = ++node->route_msg_seq;
    if (id == 0u) id = ++node->route_msg_seq;
    return id;
}

bool adaptx_send(adaptx_node_t* node,
                  adaptx_holo_t dest_holo,
                  const uint8_t* payload, uint16_t payload_len,
                  uint32_t now_ms) {
    if (!node || (!payload && payload_len)) return false;
    if (node->state < ADAPTX_STATE_ONLINE && node->neighbors.count == 0) return false;
    if (payload_len > ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 16 - 4) return false;

    /* Build ROUTE packet in-place: header(20) + dst_holo(16) + msg_id(4) + payload */
    uint8_t buf[ADAPTX_MAX_PACKET];
    int32_t hdr_len = adaptx_wire_write_route(buf, sizeof(buf),
                        truncate_id(node->node_id),
                        adaptx_holo_truncate32(dest_holo),
                        ADAPTX_MAX_TTL, 0,
                        dest_holo, NULL, 0);
    if (hdr_len < 0 || (uint32_t)hdr_len + 4u + payload_len > sizeof(buf)) return false;
    uint32_t msg_id = next_route_msg_id(node);
    buf[1] |= ADAPTX_PKT_FLAG_MSG_ID;
    buf[hdr_len + 0] = (uint8_t)(msg_id & 0xFFu);
    buf[hdr_len + 1] = (uint8_t)((msg_id >> 8) & 0xFFu);
    buf[hdr_len + 2] = (uint8_t)((msg_id >> 16) & 0xFFu);
    buf[hdr_len + 3] = (uint8_t)((msg_id >> 24) & 0xFFu);
    if (payload_len > 0) memcpy(buf + hdr_len + 4, payload, payload_len);
    uint16_t pkt_len = (uint16_t)((uint16_t)hdr_len + 4u + payload_len);

    /* v11/v12: Dual-stack fast-path check in 8-slot Direct Shortcut Cache (1-hop) */
    {
        uint8_t sc_addr[ADAPTX_ADDR_SIZE];
        uint8_t sc_len = 0;
        if (adaptx_shortcut_get_ex(&node->shortcuts, dest_holo, uptime_sec(node, now_ms), sc_addr, &sc_len) >= 0) {
            if (outbox_push(node, sc_addr, sc_len, buf, pkt_len)) {
                pending_add(node, dest_holo, sc_addr, sc_len,
                            buf, pkt_len, msg_id, now_ms);
                return true;
            }
        }
    }

    /* Find next hop */
    /* For adaptx_send (no NodeID), always use HoloID-based ring position */
    uint32_t target_ring = adaptx_ring_position(dest_holo);
    adaptx_bloom_t visited_zero = {0};
    int32_t result = adaptx_find_next_hop(&node->neighbors,
                                           node->holo_id,
                                           dest_holo,
                                           target_ring, visited_zero, 0);
    if (result < 0) {
        node->stats.routes_failed++;
        return false;
    }

    int idx = result & 0xFF;
    if (idx >= node->neighbors.count) {
        node->stats.routes_failed++;
        return false;
    }

    /* Send via neighbor's address.
     * If chosen hop has no known address (learned via FIND_NODE_RSP without direct contact),
     * fall back to any neighbor with known address that is closer to dest than us. */
    if (node->nb_addr_lens[idx] > 0) {
        if (!outbox_push(node, node->nb_addrs[idx], node->nb_addr_lens[idx], buf, pkt_len)) {
            node->stats.outbox_blocked++;
            node->stats.routes_failed++;
            return false;
        }
        /* Track for retransmission */
        pending_add(node, dest_holo,
                    node->nb_addrs[idx], node->nb_addr_lens[idx],
                    buf, pkt_len, msg_id, now_ms);
        return true;
    }

    /* Fallback: best hop has no known address — find closest neighbor WITH address.
     * Use UINT64_MAX as threshold so any neighbor with address qualifies.
     * The ROUTE packet will continue routing from that neighbor. */
    {
        adaptx_holo_t best_xor = {UINT64_MAX, UINT64_MAX};
        int best_fb = -1;
        for (uint8_t fi = 0; fi < node->neighbors.count; fi++) {
            if (node->nb_addr_lens[fi] == 0) continue;
            adaptx_holo_t nb_xor;
            nb_xor.hi = node->neighbors.entries[fi].holo_id.hi ^ dest_holo.hi;
            nb_xor.lo = node->neighbors.entries[fi].holo_id.lo ^ dest_holo.lo;
            /* Compare 128-bit XOR: hi first, then lo */
            if (nb_xor.hi < best_xor.hi || (nb_xor.hi == best_xor.hi && nb_xor.lo < best_xor.lo)) {
                best_xor = nb_xor; best_fb = fi;
            }
        }
        if (best_fb >= 0) {
            if (!outbox_push(node, node->nb_addrs[best_fb], node->nb_addr_lens[best_fb],
                             buf, pkt_len)) {
                node->stats.outbox_blocked++;
                node->stats.routes_failed++;
                return false;
            }
            /* Track for retransmission */
            pending_add(node, dest_holo,
                        node->nb_addrs[best_fb], node->nb_addr_lens[best_fb],
                        buf, pkt_len, msg_id, now_ms);
            return true;
        }
    }

    node->stats.routes_failed++;
    node->stats.vnet_join_failed++; /* count send failures in routing */
    return false;
}

/* ═══════════════════════════════════════════
 * Send by stable NodeID (v8.1)
 *
 * Algorithm:
 * 1. Compute deterministic HoloID = holoid_from_node_id(dst_node_id)
 *    Works without network — any node can compute this.
 * 2. Check local node_map for updated HoloID (if target switched to Hilbert).
 * 3. Build ROUTE packet with ADAPTX_PKT_FLAG_NODE_ID:
 *    header(20B) + final_dst_holo(16B) + dst_node_id(8B) + payload
 * 4. Intermediate nodes that know target's real HoloID correct routing on-the-fly.
 *
 * For DIN-rail/LAN: HoloID = hash(NodeID) always → works with zero overhead.
 * For global network: node_map lookup corrects HoloID if Hilbert switch happened.
 * ═══════════════════════════════════════════ */
int32_t adaptx_send_by_node_id(adaptx_node_t* node,
                                 uint64_t       dst_node_id_lo,
                                 uint64_t       dst_node_id_hi,
                                 const uint8_t* payload,
                                 uint16_t       payload_len,
                                 uint32_t       now_ms) {
    if (!node || !payload || dst_node_id_lo == 0) return 0;

    /* Step 1: compute deterministic HoloID from NodeID */
    adaptx_id_t dst_node_id;
    dst_node_id.lo = dst_node_id_lo;
    dst_node_id.hi = dst_node_id_hi;
    adaptx_holo_t dst_holo = holoid_from_node_id(dst_node_id);

    /* Step 2: check node_map for updated HoloID (Hilbert switch case) */
    adaptx_holo_t cached_holo;
    if (adaptx_node_map_lookup(node, dst_node_id_lo, &cached_holo)) {
        dst_holo = cached_holo;
    }

    /* Step 3: build ROUTE packet in a single stack buffer (saves 512B stack on ESP32):
     * header(20) + dst_holo(16) + dst_node_id(8 LE) + msg_id(4 LE) + payload.
     * Direct-neighbor UDP transport applies Noise IK before socket transmission. */
    if (payload_len > ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 16 - 12) return 0;

    uint8_t pkt_buf[ADAPTX_MAX_PACKET];
    int32_t hdr_len = adaptx_wire_write_route(pkt_buf, (uint16_t)sizeof(pkt_buf),
                            truncate_id(node->node_id),
                            adaptx_holo_truncate32(dst_holo),
                            ADAPTX_MAX_TTL, 0,
                            dst_holo, NULL, 0);
    if (hdr_len < 0 || (uint32_t)hdr_len + 12u + payload_len > sizeof(pkt_buf)) return 0;

    uint32_t msg_id = next_route_msg_id(node);
    pkt_buf[1] |= (uint8_t)(ADAPTX_PKT_FLAG_NODE_ID | ADAPTX_PKT_FLAG_MSG_ID);
    for (uint8_t b = 0; b < 8; b++)
        pkt_buf[hdr_len + b] = (uint8_t)(dst_node_id_lo >> (b * 8));
    pkt_buf[hdr_len + 8]  = (uint8_t)(msg_id & 0xFFu);
    pkt_buf[hdr_len + 9]  = (uint8_t)((msg_id >> 8) & 0xFFu);
    pkt_buf[hdr_len + 10] = (uint8_t)((msg_id >> 16) & 0xFFu);
    pkt_buf[hdr_len + 11] = (uint8_t)((msg_id >> 24) & 0xFFu);
    if (payload_len > 0)
        memcpy(pkt_buf + hdr_len + 12, payload, payload_len);
    uint16_t pkt_len = (uint16_t)((uint16_t)hdr_len + 12u + payload_len);

    /* Prefer an exact NodeID neighbor before geometric routing. This avoids
     * sending an already-known direct peer's APP packet through a different
     * neighbor (and therefore through a different per-hop Noise session). */
    for (uint8_t ni = 0; ni < node->neighbors.count; ni++) {
        if (node->nb_addr_lens[ni] == 0 ||
            node->neighbors.entries[ni].node_id_lo != dst_node_id_lo)
            continue;
        if (outbox_push_prio(node, node->nb_addrs[ni], node->nb_addr_lens[ni],
                             pkt_buf, pkt_len)) {
            pending_add(node, dst_holo, node->nb_addrs[ni], node->nb_addr_lens[ni],
                        pkt_buf, pkt_len, msg_id, now_ms);
            return 1;
        }
        node->stats.routes_failed++;
        return 0;
    }

    /* Find next hop using same logic as adaptx_send */
    uint32_t target_ring = (node->neighbors.ring_mode == 1 && dst_node_id_lo != 0)
                            ? adaptx_ring_position_from_node_id(dst_node_id_lo)
                            : adaptx_ring_position(dst_holo);
    adaptx_bloom_t visited_zero = {0};
    int32_t result = adaptx_find_next_hop(&node->neighbors,
                                           node->holo_id,
                                           dst_holo,
                                           target_ring, visited_zero, 0);
    if (result < 0) {
        node->stats.routes_failed++;
        return 0;
    }

    int idx = result & 0xFF;
    if (idx >= node->neighbors.count) {
        node->stats.routes_failed++;
        return 0;
    }

    /* Send via neighbor's address (same fallback behavior as adaptx_send) */
    if (node->nb_addr_lens[idx] > 0) {
        if (!outbox_push_prio(node, node->nb_addrs[idx], node->nb_addr_lens[idx],
                              pkt_buf, pkt_len)) {
            node->stats.routes_failed++;
            return 0;
        }
        pending_add(node, dst_holo, node->nb_addrs[idx], node->nb_addr_lens[idx],
                    pkt_buf, pkt_len, msg_id, now_ms);
        return 1;
    }

    /* Fallback: best hop has no known address — find closest neighbor WITH address.
     * Use UINT64_MAX as threshold so any neighbor with address qualifies.
     * The ROUTE packet will continue routing from that neighbor. */
    {
        adaptx_holo_t best_xor = {UINT64_MAX, UINT64_MAX};
        int best_fb = -1;
        for (uint8_t fi = 0; fi < node->neighbors.count; fi++) {
            if (node->nb_addr_lens[fi] == 0) continue;
            adaptx_holo_t nb_xor;
            nb_xor.hi = node->neighbors.entries[fi].holo_id.hi ^ dst_holo.hi;
            nb_xor.lo = node->neighbors.entries[fi].holo_id.lo ^ dst_holo.lo;
            /* Compare 128-bit XOR: hi first, then lo */
            if (nb_xor.hi < best_xor.hi || (nb_xor.hi == best_xor.hi && nb_xor.lo < best_xor.lo)) {
                best_xor = nb_xor; best_fb = fi;
            }
        }
        if (best_fb >= 0) {
            if (outbox_push_prio(node, node->nb_addrs[best_fb], node->nb_addr_lens[best_fb],
                                  pkt_buf, pkt_len)) {
                pending_add(node, dst_holo, node->nb_addrs[best_fb], node->nb_addr_lens[best_fb],
                            pkt_buf, pkt_len, msg_id, now_ms);
                return 1;
            }
        }
    }

    node->stats.routes_failed++;
    return 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Poll outgoing / delivered
 * ═══════════════════════════════════════════════════════════════ */

bool adaptx_poll_outgoing(adaptx_node_t* node, adaptx_outgoing_t* out) {
    if (!node || !out) return false;

    /* Drain ctrl_outbox first (PING, PONG, JOIN, STUN — high priority) */
    if (node->ctrl_count > 0) {
        adaptx_ctrl_slot_t* slot = &node->ctrl_outbox[node->ctrl_head];
        uint8_t al = slot->addr_len < ADAPTX_ADDR_SIZE ? slot->addr_len : ADAPTX_ADDR_SIZE;
        memcpy(out->addr, slot->addr, al);
        out->addr_len = al;
        memcpy(out->data, slot->data, slot->data_len);
        out->data_len = slot->data_len;
        node->ctrl_head = (node->ctrl_head + 1) % ADAPTX_CTRL_OUTBOX_SIZE;
        node->ctrl_count--;
        node->stats.packets_sent++;
        return true;
    }

    /* Then drain data outbox (ROUTE, VNET, APP payload — lower priority) */
    if (node->outbox_count == 0) return false;
    adaptx_outgoing_t* slot = &node->outbox[node->outbox_head];
    memcpy(out->addr, slot->addr, slot->addr_len < ADAPTX_ADDR_SIZE ? slot->addr_len : ADAPTX_ADDR_SIZE);
    out->addr_len = slot->addr_len;
    memcpy(out->data, slot->data, slot->data_len);
    out->data_len = slot->data_len;
    node->outbox_head = (node->outbox_head + 1) % ADAPTX_DATA_OUTBOX_SIZE;
    node->outbox_count--;
    return true;
}

int32_t adaptx_node_inbox_count(adaptx_node_t* node) {
    return (int32_t)node->inbox_count;
}

bool adaptx_poll_delivered(adaptx_node_t* node, adaptx_delivered_t* msg) {
    if (node->inbox_count == 0) return false;

    *msg = node->inbox[node->inbox_head];
    node->inbox_head = (node->inbox_head + 1) % ADAPTX_INBOX_SIZE;
    node->inbox_count--;
    return true;
}

/* ═══════════════════════════════════════════
 * Stats
 * ═══════════════════════════════════════════ */

void adaptx_get_stats(const adaptx_node_t* node, adaptx_stats_t* stats) {
    *stats = node->stats;
    /* Append live fields not tracked in node->stats counters */
    stats->neighbor_count     = node->neighbors.count;
    stats->state              = (uint8_t)node->state;
    stats->holoid_computed    = node->holoid_computed;
    stats->anchors_discovered = node->anchors_discovered;
    for (uint8_t k = 0; k < ADAPTX_K_ANCHORS; k++) {
        stats->anchor_rtt[k] = node->anchor_rtt[k];
    }
}

int32_t adaptx_node_get_public_addr(const adaptx_node_t* node, uint8_t* out, uint8_t max_len) {
    if (node->nat.public_addr_len == 0) return 0;
    uint8_t n = node->nat.public_addr_len < max_len ? node->nat.public_addr_len : max_len;
    memcpy(out, node->nat.public_addr, n);
    return n;
}

int32_t adaptx_node_set_public_addr(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len) {
    if (addr_len == 0 || addr_len > ADAPTX_ADDR_SIZE) return -1;
    memcpy(node->nat.public_addr, addr, addr_len);
    node->nat.public_addr_len = addr_len;
    node->nat.nat_status = ADAPTX_FLAG_NAT_FULL;
    return addr_len;
}

int32_t adaptx_node_send_nat_probe(adaptx_node_t* node, uint32_t now_ms) {
    if (!node) return -1;
    uint8_t probe[ADAPTX_MAX_PACKET];
    int32_t plen = adaptx_wire_write_nat_probe(probe, sizeof(probe),
                    truncate_id(node->node_id));
    if (plen <= 0) return -1;
    int32_t sent = adaptx_seed_send_probe_batch(
        node, probe, (uint16_t)plen, ADAPTX_SEED_PROBE_BATCH);
    node->nat.last_probe_ms = now_ms;
    return sent;
}

int32_t adaptx_ice_enable(adaptx_node_t* node, uint8_t enabled) {
    if (!node) return -1;
    node->ice.enabled = enabled;
    return 0;
}

int32_t adaptx_ice_set_stun_server(adaptx_node_t* node, const uint8_t* addr, uint8_t len) {
    if (len == 0 || len > ADAPTX_ADDR_SIZE) return -1;
    memcpy(node->ice.stun_server, addr, len);
    node->ice.stun_len = len;
    node->ice.enabled = 1;
    if (node->ice.state == ADAPTX_ICE_OFF) node->ice.state = ADAPTX_ICE_INIT;
    return len;
}

#define ADAPTX_STUN_RESPONSE_TIMEOUT_MS 3000u
#define ADAPTX_STUN_RETRY_BASE_MS       1000u
#define ADAPTX_STUN_RETRY_MAX_MS        8000u

int32_t adaptx_ice_prepare_request(adaptx_node_t* node, uint32_t now_ms,
                                   uint8_t* out, uint16_t max_len) {
    if (!node || !out || !node->ice.enabled || node->ice.stun_len == 0) return 0;

    /* A lost STUN response must never freeze discovery forever. Retire the
     * transaction after a bounded timeout, then retry with capped backoff. */
    if (node->ice.stun_pending) {
        if ((uint32_t)(now_ms - node->ice.stun_pending_since_ms) <
            ADAPTX_STUN_RESPONSE_TIMEOUT_MS)
            return 0;
        node->ice.stun_pending = 0;
        if (node->ice.stun_retry_count < 4) node->ice.stun_retry_count++;
    }

    uint32_t retry_delay = ADAPTX_STUN_RETRY_BASE_MS;
    if (node->ice.stun_retry_count > 0) {
        uint8_t shift = node->ice.stun_retry_count > 3 ? 3 : node->ice.stun_retry_count;
        retry_delay <<= shift;
        if (retry_delay > ADAPTX_STUN_RETRY_MAX_MS)
            retry_delay = ADAPTX_STUN_RETRY_MAX_MS;
    }
    if ((uint32_t)(now_ms - node->ice.last_step_ms) < retry_delay) return 0;

    /* Once connected, refresh the same UDP socket's NAT mapping every 15s.
     * last_keepalive_ms is updated only by a valid STUN response, not by an
     * attempted send; otherwise a lost response could silently stop refreshes. */
    if (node->ice.state == ADAPTX_ICE_CONNECTED &&
        (uint32_t)(now_ms - node->ice.last_keepalive_ms) < ADAPTX_KEEPALIVE_INTERVAL_MS)
        return 0;

    uint64_t mix = (node->node_id.lo ^ node->node_id.hi) ^ ((uint64_t)now_ms << 32) ^
                   ((uint64_t)node->ice.stun_retry_count << 17);
    for (uint8_t i = 0; i < 12; i++)
        node->ice.stun_txid[i] = (uint8_t)(mix >> ((i & 7) * 8));

    int32_t slen = adaptx_stun_build_binding_request(out, max_len, node->ice.stun_txid);
    if (slen <= 0) return -1;

    node->ice.last_step_ms = now_ms;
    node->ice.stun_pending_since_ms = now_ms;
    node->ice.stun_pending = 1;
    node->ice.state = ADAPTX_ICE_GATHER;
    return slen;
}

int32_t adaptx_ice_get_stun_server(const adaptx_node_t* node, uint8_t* out, uint8_t max_len) {
    if (node->ice.stun_len == 0) return 0;
    uint8_t n = node->ice.stun_len < max_len ? node->ice.stun_len : max_len;
    memcpy(out, node->ice.stun_server, n);
    return n;
}

int32_t adaptx_ice_step(adaptx_node_t* node, uint32_t now_ms) {
    if (!node->ice.enabled || node->ice.stun_len == 0) return 0;
    if (node->ice.state == ADAPTX_ICE_CONNECTED) return 1;

    uint8_t stun_req[ADAPTX_MAX_PACKET];
    int32_t slen = adaptx_ice_prepare_request(node, now_ms, stun_req, sizeof(stun_req));
    if (slen <= 0) return slen;

    /* If platform registered on_stun_tx — call directly (ESP32 native mode) */
    if (node->platform.on_stun_tx) {
        node->platform.on_stun_tx(node->ice.stun_server, node->ice.stun_len,
                                  stun_req, (uint16_t)slen,
                                  node->platform.ctx);
        return 1;
    }

    /* WASM polling mode: put in outbox, platform drains via next_tx */
    if (outbox_push_prio(node, node->ice.stun_server, node->ice.stun_len,
                         stun_req, (uint16_t)slen)) {
        return 1;
    }
    return -1;
}

int32_t adaptx_ice_on_packet(adaptx_node_t* node, const uint8_t* data, uint16_t len, uint32_t now_ms) {
    if (!node->ice.enabled) return 0;
    if (len < 20) return 0;
    /* Check STUN txid match */
    if (node->ice.stun_pending) {
        if (adaptx_memcmp_local(data + 8, node->ice.stun_txid, 12) != 0) return 0;
    }
    uint8_t addr[ADAPTX_ADDR_SIZE];
    uint8_t al = 0;
    if (adaptx_stun_parse_binding_response(data, len, addr, &al) == 0) {
        memcpy(node->ice.srflx_addr, addr, al);
        node->ice.srflx_len = al;
        memcpy(node->nat.public_addr, addr, al);
        node->nat.public_addr_len = al;
        node->nat.nat_status = ADAPTX_FLAG_NAT_FULL;
        node->ice.state = ADAPTX_ICE_CONNECTED;
        node->ice.stun_pending = 0;
        node->ice.stun_pending_since_ms = 0;
        node->ice.stun_retry_count = 0;
        node->ice.last_step_ms = now_ms;
        node->ice.last_keepalive_ms = now_ms;
        return 1;
    }
    return 0;
}

int32_t adaptx_ice_get_srflx(const adaptx_node_t* node, uint8_t* out, uint8_t max_len) {
    if (node->ice.srflx_len == 0) return 0;
    uint8_t n = node->ice.srflx_len < max_len ? node->ice.srflx_len : max_len;
    memcpy(out, node->ice.srflx_addr, n);
    return n;
}

int32_t adaptx_ice_get_relay(const adaptx_node_t* node, uint8_t* out, uint8_t max_len) {
    if (node->ice.relay_len == 0) return 0;
    uint8_t n = node->ice.relay_len < max_len ? node->ice.relay_len : max_len;
    memcpy(out, node->ice.relay_addr, n);
    return n;
}

/* ═══════════════════════════════════════════
 * Get node's current HoloID
 * ═══════════════════════════════════════════ */

adaptx_holo_t adaptx_get_holo_id(const adaptx_node_t* node) {
    if (!node) return ADAPTX_HOLO_ZERO;
    return node->holo_id;
}

void adaptx_get_holo_id_parts(const adaptx_node_t* node, uint64_t* out_lo, uint64_t* out_hi) {
    if (!out_lo || !out_hi) return;
    if (!node) { *out_lo = 0; *out_hi = 0; return; }
    *out_lo = node->holo_id.lo;
    *out_hi = node->holo_id.hi;
}

/* Debug: test if routing to given target is possible WITHOUT sending anything.
 * Returns 1 if a next-hop with a valid address exists, 0 otherwise. */
/* Pre-populate node_id_lo in the neighbor entry matching addr/addr_len.
 * Called from C# AddSeed when the peer NodeId is known in advance,
 * so adaptx_chord_closest can use this peer as a chord shortcut
 * immediately — without waiting for PONG to carry node_id_lo.
 * Also updates ring_position and ring_successor_idx in ring_mode=1. */
ADAPTX_EXPORT("adaptx_set_neighbor_node_id")
void adaptx_set_neighbor_node_id(adaptx_node_t* node,
                                  const uint8_t* addr, uint8_t addr_len,
                                  uint64_t node_id_lo)
{
    uint8_t count = node->neighbors.count;
    for (uint8_t i = 0; i < count; i++) {
        if (node->nb_addr_lens[i] == addr_len) {
            bool match = true;
            for (uint8_t b = 0; b < addr_len; b++) {
                if (node->nb_addrs[i][b] != addr[b]) { match = false; break; }
            }
            if (!match) continue;
        } else {
            continue;
        }
        {
            if (node->neighbors.entries[i].node_id_lo == 0) {
                node->neighbors.entries[i].node_id_lo = node_id_lo;
                if (node->neighbors.ring_mode == 1) {
                    adaptx_chord_update_successor(&node->neighbors);
                }
            }
            return;
        }
    }
}

int32_t adaptx_debug_can_route(adaptx_node_t* node, adaptx_holo_t target_holo) {
    if (node->state < ADAPTX_STATE_ONLINE && node->neighbors.count == 0) return 0;
    if (node->neighbors.count == 0) return 0;
    uint32_t dest_ring = adaptx_ring_position(target_holo);
    adaptx_bloom_t vzero = {0};
    int32_t idx = adaptx_find_next_hop(&node->neighbors, node->holo_id,
                                        target_holo, dest_ring, vzero, 0);
    if (idx >= 0 && node->nb_addr_lens[idx] > 0) return 1;
    /* Fallback: any neighbor with a valid address */
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (node->nb_addr_lens[i] > 0) return 1;
    }
    return 0;
}

/* Debug: test routing step by step, returns stage that failed:
 * 0=state, 1=pkt_build, 2=find_hop, 3=addr_len, 4=outbox, 5=ok */
int32_t adaptx_debug_route_stage(adaptx_node_t* node, adaptx_holo_t target_holo) {
    if (node->state < ADAPTX_STATE_ONLINE) return 0;
    uint8_t payload[32] = {0};
    uint8_t buf[ADAPTX_MAX_PACKET];
    uint32_t src_id32 = truncate_id(node->node_id);
    uint32_t dst_id32 = adaptx_holo_truncate32(target_holo);
    int32_t pkt_len = adaptx_wire_write_route(buf, sizeof(buf),
        src_id32, dst_id32,
        ADAPTX_MAX_TTL, 0, target_holo, payload, 8);
    if (pkt_len < 0) return 1;
    uint32_t dest_ring = adaptx_ring_position(target_holo);
    adaptx_bloom_t vzero2 = {0};
    int32_t idx = adaptx_find_next_hop(&node->neighbors, node->holo_id,
                                        target_holo, dest_ring, vzero2, 0);
    if (idx < 0) return 2; /* no next hop at all */
    if (node->nb_addr_lens[idx] == 0) {
        /* Check fallback */
        adaptx_holo_t dest_holo = target_holo;
        adaptx_holo_t best_xr = {UINT64_MAX, UINT64_MAX};
        int fb = -1;
        for (uint8_t fi = 0; fi < node->neighbors.count; fi++) {
            if (node->nb_addr_lens[fi] == 0) continue;
            adaptx_holo_t nx;
            nx.hi = node->neighbors.entries[fi].holo_id.hi ^ dest_holo.hi;
            nx.lo = node->neighbors.entries[fi].holo_id.lo ^ dest_holo.lo;
            if (nx.hi < best_xr.hi || (nx.hi == best_xr.hi && nx.lo < best_xr.lo)) {
                best_xr = nx; fb = fi;
            }
        }
        if (fb < 0) {
        /* Count how many have addresses */
        uint8_t with_addr = 0;
        for (uint8_t fi2 = 0; fi2 < node->neighbors.count; fi2++)
            if (node->nb_addr_lens[fi2] > 0) with_addr++;
        return -(int32_t)(with_addr * 1000 + node->neighbors.count); /* encode: -(addr_count*1000 + nb_count) */
    }
        /* Fallback found — check if outbox would accept it */
        if (node->outbox_count >= ADAPTX_OUTBOX_SIZE) return 41; /* outbox full */
        /* Simulate route packet write */
        uint8_t test_buf[ADAPTX_MAX_PACKET];
        uint8_t dummy_payload[4] = {0};
        uint64_t fb_dst = node->neighbors.entries[fb].holo_id.lo ^ node->neighbors.entries[fb].holo_id.hi;
        int32_t tlen = adaptx_wire_write_route(test_buf, sizeof(test_buf),
                           truncate_id64(node->node_id),
                           fb_dst,
                           ADAPTX_MAX_TTL, 0, target_holo,
                           dummy_payload, 4);
        if (tlen < 0) return 42; /* route write failed */
        return 31; /* all good */
    }
    if (node->outbox_count >= ADAPTX_OUTBOX_SIZE) return 4;
    return 5;
}

/* Debug: return holoid_computed flag and node_id packed into uint64 */
uint64_t adaptx_debug_holoid_info(const adaptx_node_t* node) {
    /* upper 8 bits = holoid_computed, lower 56 bits = node_id lower 7 bytes */
    return ((uint64_t)node->holoid_computed << 56) | (node->node_id.lo & 0x00FFFFFFFFFFFFFFULL);
}

/* ═══════════════════════════════════════════
 * VNET node-level API
 * ═══════════════════════════════════════════ */

/* Join a VNET and register at rendezvous anchors (DHT-style).
 * Marks VNET for immediate sync — the next tick will send VNET_JOIN
 * routed to each anchor. This ensures routing table is used at tick time
 * (not at arbitrary call time when routing may not be ready). */
int32_t adaptx_node_vnet_join(adaptx_node_t* node, uint32_t vnet_id) {
    int32_t slot = adaptx_vnet_join(node->vnets, vnet_id, node->holo_id);
    if (slot < 0) return -1;

    /* Trigger immediate sync on next tick by resetting last_vnet_sync_ms.
     * The periodic sync in adaptx_tick will send VNET_JOIN to all anchors. */
    node->last_vnet_sync_ms = 0;
    return slot;
}

/* Leave a VNET and notify rendezvous anchors (DHT-style).
 * Sends VNET_LEAVE routed to each anchor — anchor removes us from member list. */
int32_t adaptx_node_vnet_leave(adaptx_node_t* node, uint32_t vnet_id) {
    /* Route VNET_LEAVE to anchors before removing locally */
    if (node->state >= ADAPTX_STATE_ONLINE) {
        uint8_t buf[32];
        int32_t leave_len = adaptx_wire_write_vnet_leave(
            buf, sizeof(buf),
            truncate_id(node->node_id), vnet_id,
            node->holo_id);
        if (leave_len > 0) {
            for (uint8_t ak = 0; ak < ADAPTX_VNET_ANCHORS; ak++) {
                adaptx_holo_t target_holo = adaptx_vnet_anchor_holo_k(vnet_id, ak);
                adaptx_send(node, target_holo, buf, (uint16_t)leave_len, 0);
            }
        }
    }

    int32_t vi = adaptx_vnet_find(node->vnets, vnet_id);
    if (vi >= 0) {
        node->vnets[vi].leave_until_sec = node->stats.uptime_sec + 120; /* 120s grace */
    }
    int32_t res = adaptx_vnet_leave(node->vnets, vnet_id, node->holo_id);
    return res;
}

/* Broadcast payload to all members of a VNET (phase 1).
 *
 * Delivery strategy, in order:
 *   1. Replicator offload: if a server/relay-capable member is known, send
 *      ONCE to it (it fans out). O(1) from sender.
 *   2. Otherwise: route to K rendezvous anchors + fan out to all known
 *      members in random order (direct push or DHT route).
 *   3. Always: enqueue into the pending queue so members learned late
 *      (gather/gossip/join in flight) still receive it via send-if-new flush.
 *   4. If membership is thin: fire an explicit GATHER_REQ.
 *
 * Returns number of anchors reached, or -1 if not in VNET. */
int32_t adaptx_node_vnet_broadcast(adaptx_node_t* node, uint32_t vnet_id,
                                    const uint8_t* payload, uint16_t payload_len,
                                    uint32_t now_ms) {
    int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
    if (vi < 0) return -1;

    adaptx_vnet_t* vnet = &node->vnets[vi];
    if (!vnet->is_member) return -1;
    uint32_t seq = vnet->bcast_seq++;

    /* Record our own broadcast in dedup (so we don't deliver to ourselves) */
    adaptx_vnet_check_dedup(vnet, node->holo_id, seq);

    /* Build VNET_BROADCAST packet (with header since phase 1) */
    uint8_t bcast_buf[ADAPTX_MAX_PACKET];
    int32_t bcast_len = adaptx_wire_write_vnet_broadcast(
        bcast_buf, sizeof(bcast_buf),
        truncate_id(node->node_id), ADAPTX_VNET_BCAST_TTL,
        vnet_id,
        node->holo_id, seq, payload, payload_len);
    if (bcast_len < 0) return -1;

    /* Pending queue first: sent-log is seeded as we hand the packet out below */
    int32_t qrc = adaptx_vnet_tx_enqueue(vnet, vnet_id, node->holo_id, seq,
        bcast_buf, (uint16_t)bcast_len, ADAPTX_VNET_RELAY_LIMIT, now_ms);
    if (qrc == 0) node->stats.vnet_tx_queued++;
    else if (qrc == -2) node->stats.vnet_tx_evicted++;
    adaptx_vnet_tx_t* my_tx = NULL;
    if (qrc >= -2 && vnet->tx_count > 0) {
        /* Locate the slot we just filled (matches src+seq, most recent) */
        for (uint8_t q = 0; q < ADAPTX_VNET_TX_QUEUE; q++) {
            adaptx_vnet_tx_t* tx = &vnet->tx_queue[q];
            if (tx->active && tx->seq == seq &&
                ADAPTX_HOLO_EQ(tx->src_holo, node->holo_id)) { my_tx = tx; break; }
        }
    }

    /* Count this broadcast attempt */
    node->stats.vnet_broadcast_sent++;

    /* 1. Replicator offload */
    if (vnet_pick_replicator(node, vnet)) {
        if (vnet_send_to_member(node, vnet->replicator,
                                bcast_buf, (uint16_t)bcast_len, now_ms)) {
            if (my_tx) adaptx_vnet_tx_log_sent(my_tx, vnet->replicator);
            node->stats.vnet_replicated++;
            if (vnet->member_count <= 1) vnet_maybe_gather(node, vnet, now_ms);
            return 1;
        }
        vnet->replicator_valid = 0; /* send failed — fall through to fan-out */
    }

    /* 2a. Route to each rendezvous anchor */
    int32_t anchors_reached = 0;
    for (uint8_t k = 0; k < ADAPTX_VNET_ANCHORS; k++) {
        adaptx_holo_t anchor_holo = adaptx_vnet_anchor_holo_k(vnet_id, k);
        if (adaptx_send(node, anchor_holo, bcast_buf, (uint16_t)bcast_len, now_ms)) {
            anchors_reached++;
        }
    }

    /* 2b. Fan-out to known members in random order.
     * We do NOT flood to non-members — that inflates neighbor tables. */
    if (vnet->member_count > 0) {
        node->stats.vnet_broadcast_fallback++;
        uint8_t idx[ADAPTX_MAX_VNET_MEMBERS];
        uint8_t n = 0;
        for (uint8_t mi = 0; mi < vnet->member_count; mi++) {
            if (ADAPTX_HOLO_EQ(vnet->members[mi], node->holo_id)) continue;
            if (n < ADAPTX_MAX_VNET_MEMBERS) idx[n++] = mi;
        }
        uint32_t rs = (uint32_t)(node->holo_id.lo ^ node->holo_id.hi ^ now_ms ^ seq);
        for (uint8_t i = n; i > 1; i--) {
            uint8_t j = (uint8_t)(vnet_rand32(&rs) % i);
            uint8_t t = idx[j]; idx[j] = idx[i - 1]; idx[i - 1] = t;
        }
        for (uint8_t i = 0; i < n; i++) {
            adaptx_holo_t mholo = vnet->members[idx[i]];
            if (vnet_send_to_member(node, mholo, bcast_buf,
                                    (uint16_t)bcast_len, now_ms)) {
                if (my_tx) adaptx_vnet_tx_log_sent(my_tx, mholo);
            }
        }
    }

    /* 4. Thin membership → ask around (throttled inside) */
    if (vnet->member_count <= 1) vnet_maybe_gather(node, vnet, now_ms);

    return anchors_reached;
}

/* Get VNET member list. Returns count or -1 if not in VNET. */
int32_t adaptx_node_vnet_get_members(const adaptx_node_t* node, uint32_t vnet_id,
                                      adaptx_holo_t* out_members, uint8_t max_count) {
    int32_t vi = adaptx_vnet_find_any(node->vnets, vnet_id);
    if (vi < 0) return -1;

    const adaptx_vnet_t* vnet = &node->vnets[vi];
    if (!vnet->is_member) return -1;
    if (vnet->leave_until_sec > node->stats.uptime_sec) return -1;
    uint8_t count = vnet->member_count < max_count ? vnet->member_count : max_count;
    for (uint8_t i = 0; i < count; i++) {
        out_members[i] = vnet->members[i];
    }
    return count;
}

int32_t adaptx_debug_nb_dump(const adaptx_node_t* node, uint8_t* out_buf,
                             uint16_t out_buf_len, uint16_t now_sec) {
    if (!node || !out_buf) return -1;
    uint8_t n = 0;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if ((uint16_t)(n + 1) * 12 > out_buf_len) break;
        uint8_t* e = out_buf + (uint16_t)n * 12;
        uint64_t lo = node->neighbors.entries[i].holo_id.lo;
        for (uint8_t b = 0; b < 8; b++) e[b] = (uint8_t)(lo >> (b * 8));
        e[8] = node->nb_addr_lens[i];
        uint16_t last = node->neighbors.entries[i].last_seen;
        uint16_t age = (now_sec >= last) ? (uint16_t)(now_sec - last) : 0;
        e[9] = (uint8_t)(age & 0xFF);
        e[10] = (uint8_t)(age >> 8);
        e[11] = node->neighbors.entries[i].flags;
        n++;
    }
    return n;
}

/* ═══════════════════════════════════════════
 * Retransmission & Congestion Control
 * ═══════════════════════════════════════════ */

/* Add packet to pending queue for retransmission tracking */
static bool pending_add(adaptx_node_t* node,
                        adaptx_holo_t dst_holo,
                        const uint8_t* dst_addr, uint8_t dst_addr_len,
                        const uint8_t* data, uint16_t data_len,
                        uint32_t msg_id, uint32_t now_ms) {
#if ADAPTX_RETX_MAX > 0
    if (node->pending_count >= ADAPTX_RETX_MAX) return false;
    for (uint8_t i = 0; i < ADAPTX_RETX_MAX; i++) {
        if (!node->pending[i].active) {
            node->pending[i].dst_holo = dst_holo;
            memcpy(node->pending[i].dst_addr, dst_addr,
                   dst_addr_len < ADAPTX_ADDR_SIZE ? dst_addr_len : ADAPTX_ADDR_SIZE);
            node->pending[i].dst_addr_len = dst_addr_len < ADAPTX_ADDR_SIZE ? dst_addr_len : ADAPTX_ADDR_SIZE;
            memcpy(node->pending[i].data, data, data_len);
            node->pending[i].data_len = data_len;
            node->pending[i].first_send_ms = now_ms;
            node->pending[i].last_send_ms = now_ms;
            node->pending[i].msg_id = msg_id;
            node->pending[i].retries = 0;
            node->pending[i].active = 1;
            node->pending_count++;
            return true;
        }
    }
    return false;
#else
    (void)node; (void)dst_holo; (void)dst_addr; (void)dst_addr_len;
    (void)data; (void)data_len; (void)msg_id; (void)now_ms;
    return false;
#endif
}

/* Remove packet from pending queue (acknowledged).
 * When msg_id != 0, match exact msg_id so stale ACKs cannot clear newer
 * messages and Hilbert HoloID drift still acknowledges NODE_ID sends.
 * When msg_id == 0 (legacy peer), fall back to dst_holo matching. */
static void pending_remove(adaptx_node_t* node, adaptx_holo_t dst_holo, uint32_t msg_id) {
#if ADAPTX_RETX_MAX > 0
    for (uint8_t i = 0; i < ADAPTX_RETX_MAX; i++) {
        if (!node->pending[i].active) continue;
        if (msg_id != 0u) {
            if (node->pending[i].msg_id != msg_id) continue;
            /* For HoloID routes, also require matching dst_holo. */
            if (!(node->pending[i].data[1] & ADAPTX_PKT_FLAG_NODE_ID) &&
                !ADAPTX_HOLO_EQ(node->pending[i].dst_holo, dst_holo))
                continue;
        } else if (!ADAPTX_HOLO_EQ(node->pending[i].dst_holo, dst_holo)) {
            continue;
        }
        node->pending[i].active = 0;
        node->pending[i].msg_id = 0u;
        node->pending_count--;
        return;
    }
#else
    (void)node; (void)dst_holo; (void)msg_id;
#endif
}

/* Check pending packets for timeout and retransmit if needed */
static void pending_tick(adaptx_node_t* node, uint32_t now_ms) {
#if ADAPTX_RETX_MAX > 0
    if (node->pending_count == 0) return;

    /* Rate limit: only retry max 1 packet per tick to reduce congestion */
    uint8_t retry_count = 0;
    uint8_t max_retries_per_tick = 1;

    for (uint8_t i = 0; i < ADAPTX_RETX_MAX && retry_count < max_retries_per_tick; i++) {
        if (!node->pending[i].active) continue;

        uint32_t elapsed = now_ms - node->pending[i].last_send_ms;

        /* Simple backoff: timeout = base * (1 + retries * 0.5) */
        uint32_t timeout = (ADAPTX_RETX_TIMEOUT_MS * (100 + node->pending[i].retries * 50)) / 100;

        if (elapsed >= timeout) {
            if (node->pending[i].retries >= ADAPTX_RETX_MAX_RETRIES) {
                /* Give up - max retries exhausted */
                node->pending[i].active = 0;
                node->pending_count--;
                node->stats.retransmit_failed++;
                continue;
            }

            /* Retransmit: find new route instead of using cached address */
            node->pending[i].retries++;
            node->pending[i].last_send_ms = now_ms;
            node->stats.retransmit_sent++;
            retry_count++;

            /* Rebuild route: prefer exact NodeID neighbor for NODE_ID packets
             * (matches adaptx_send_by_node_id and keeps the right per-hop Noise session). */
            adaptx_holo_t dst_holo = node->pending[i].dst_holo;
            uint64_t dst_node_id_lo = 0;
            int8_t new_idx = -1;
            if ((node->pending[i].data[1] & ADAPTX_PKT_FLAG_NODE_ID) &&
                node->pending[i].data_len >= ADAPTX_HEADER_SIZE + 16 + 8) {
                const uint8_t* nidp = node->pending[i].data + ADAPTX_HEADER_SIZE + 16;
                for (uint8_t b = 0; b < 8; b++)
                    dst_node_id_lo |= ((uint64_t)nidp[b] << (b * 8));
                for (uint8_t ni = 0; ni < node->neighbors.count; ni++) {
                    if (node->nb_addr_lens[ni] > 0 &&
                        node->neighbors.entries[ni].node_id_lo == dst_node_id_lo) {
                        new_idx = (int8_t)ni;
                        break;
                    }
                }
            }
            if (new_idx < 0) {
                uint32_t target_ring = (node->neighbors.ring_mode == 1 && dst_node_id_lo != 0)
                                        ? adaptx_ring_position_from_node_id(dst_node_id_lo)
                                        : adaptx_ring_position(dst_holo);
                adaptx_bloom_t visited_zero = {0};
                int32_t result = adaptx_find_next_hop(&node->neighbors,
                                                       node->holo_id, dst_holo,
                                                       target_ring, visited_zero, 0);
                if (result >= 0) new_idx = (int8_t)(result & 0xFF);
            }
            if (new_idx >= 0 && new_idx < (int8_t)node->neighbors.count &&
                node->nb_addr_lens[new_idx] > 0) {
                /* Update address for future retries */
                node->pending[i].dst_addr_len = node->nb_addr_lens[new_idx];
                memcpy(node->pending[i].dst_addr, node->nb_addrs[new_idx],
                       node->nb_addr_lens[new_idx]);

                if (!outbox_push(node,
                            node->pending[i].dst_addr,
                            node->pending[i].dst_addr_len,
                            node->pending[i].data,
                            node->pending[i].data_len)) {
                    /* Outbox full - will retry on next tick */
                }
            } else if (node->pending[i].dst_addr_len > 0) {
                /* v10b: fallback to last known next-hop addr (e.g. direct peer / shortcut) */
                (void)outbox_push(node,
                                  node->pending[i].dst_addr,
                                  node->pending[i].dst_addr_len,
                                  node->pending[i].data,
                                  node->pending[i].data_len);
            } else {
                /* No route found - give up earlier */
                node->pending[i].active = 0;
                node->pending_count--;
                node->stats.retransmit_failed++;
            }
        }
    }
#else
    (void)node; (void)now_ms;
#endif
}

/* Check if we have pending packets to this destination */
bool adaptx_has_pending(const adaptx_node_t* node, adaptx_holo_t dst_holo) {
#if ADAPTX_RETX_MAX > 0
    for (uint8_t i = 0; i < ADAPTX_RETX_MAX; i++) {
        if (node->pending[i].active &&
            ADAPTX_HOLO_EQ(node->pending[i].dst_holo, dst_holo)) {
            return true;
        }
    }
    return false;
#else
    (void)node; (void)dst_holo;
    return false;
#endif
}

/* Acknowledge successful delivery (called by ROUTE_ACK handler) */
void adaptx_ack_packet(adaptx_node_t* node, adaptx_holo_t dst_holo) {
    pending_remove(node, dst_holo, 0u);
}

/* ═══════════════════════════════════════════
 * v9 Diagnostics, Coordinated Punch & NVS Fast Rejoin Helpers
 * ═══════════════════════════════════════════ */
int32_t adaptx_get_node_sizeof(void) {
    return (int32_t)sizeof(struct adaptx_node);
}

int32_t adaptx_punch_introduce(adaptx_node_t* node,
                               adaptx_holo_t target_holo,
                               const uint8_t* introducer_addr,
                               uint8_t introducer_addr_len,
                               uint32_t now_ms) {
    (void)now_ms;
    if (!node || !introducer_addr || introducer_addr_len == 0) return -1;
    uint8_t my_srflx[ADAPTX_ADDR_SIZE];
    uint8_t my_alen = 0;
    if (node->ice.srflx_len > 0) {
        my_alen = node->ice.srflx_len;
        memcpy(my_srflx, node->ice.srflx_addr, my_alen);
    } else if (node->nat.public_addr_len > 0) {
        my_alen = node->nat.public_addr_len;
        memcpy(my_srflx, node->nat.public_addr, my_alen);
    } else {
        return -1;
    }
    uint8_t buf[64];
    int32_t len = adaptx_wire_write_punch_introduce(
        buf, sizeof(buf), truncate_id(node->node_id),
        target_holo, node->holo_id, my_srflx, my_alen);
    if (len <= 0) return -1;
    return outbox_push_ctrl(node, introducer_addr, introducer_addr_len,
                            buf, (uint16_t)len) ? 1 : -1;
}

int32_t adaptx_node_get_nb_addr(const adaptx_node_t* node,
                                adaptx_holo_t holo_id,
                                uint8_t* out_addr,
                                uint8_t max_len) {
    if (!node || !out_addr || max_len == 0) return -1;
    int32_t idx = adaptx_nb_find(&node->neighbors, holo_id);
    if (idx < 0 || node->nb_addr_lens[idx] == 0) return 0;
    uint8_t n = node->nb_addr_lens[idx];
    if (max_len < n) return -1;
    memcpy(out_addr, node->nb_addrs[idx], n);
    return (int32_t)n;
}

int32_t adaptx_node_snapshot_rejoin(const adaptx_node_t* node,
                                    uint8_t* out_buf, uint16_t max_len) {
    if (!node || !out_buf) return -1;
    adaptx_zc_fast_rejoin_t fr;
    adaptx_zc_fast_rejoin_init(&fr);
    for (uint8_t i = 0; i < node->neighbors.count && fr.count < ADAPTX_ZC_SAVED_NEIGHBORS_MAX; i++) {
        uint8_t al = node->nb_addr_lens[i];
        if (!adaptx_addr_is_valid(al)) continue;
        uint8_t f = node->neighbors.entries[i].flags;
        if ((f & (ADAPTX_FLAG_CAN_RELAY | ADAPTX_FLAG_IS_GATEWAY)) &&
            !(f & ADAPTX_FLAG_NO_TRANSIT_RELAY)) {
            adaptx_zc_saved_neighbor_t* s = &fr.neighbors[fr.count++];
            s->holo_id = node->neighbors.entries[i].holo_id;
            memset(s->addr, 0, ADAPTX_ADDR_SIZE);
            memcpy(s->addr, node->nb_addrs[i], al);
            s->addr_len = al;
            s->rtt_ema = node->neighbors.entries[i].rtt_ema;
        }
    }
    for (uint8_t i = 0; i < node->neighbors.count && fr.count < ADAPTX_ZC_SAVED_NEIGHBORS_MAX; i++) {
        uint8_t al = node->nb_addr_lens[i];
        if (!adaptx_addr_is_valid(al)) continue;
        uint8_t dup = 0;
        for (uint8_t j = 0; j < fr.count; j++) {
            if (ADAPTX_HOLO_EQ(fr.neighbors[j].holo_id, node->neighbors.entries[i].holo_id)) {
                dup = 1; break;
            }
        }
        if (dup) continue;
        adaptx_zc_saved_neighbor_t* s = &fr.neighbors[fr.count++];
        s->holo_id = node->neighbors.entries[i].holo_id;
        memset(s->addr, 0, ADAPTX_ADDR_SIZE);
        memcpy(s->addr, node->nb_addrs[i], al);
        s->addr_len = al;
        s->rtt_ema = node->neighbors.entries[i].rtt_ema;
    }
    return adaptx_zc_fast_rejoin_save(&fr, out_buf, max_len);
}

int32_t adaptx_node_restore_rejoin(adaptx_node_t* node,
                                   const uint8_t* in_buf, uint16_t len,
                                   uint32_t now_ms) {
    if (!node || !in_buf) return -1;
    int32_t loaded = adaptx_zc_fast_rejoin_load(&node->zc_fast_rejoin, in_buf, len);
    if (loaded <= 0) return loaded;
    node->zc_fast_rejoin.active = 1;
    node->zc_fast_rejoin.rejoin_start_ms = now_ms;
    node->zc_fast_rejoin.pings_sent = 0;
    node->zc_fast_rejoin.pongs_received = 0;
    uint8_t ping_buf[64];
    int32_t ping_len = adaptx_wire_write_ping(ping_buf, sizeof(ping_buf),
                        truncate_id(node->node_id), now_ms, node->node_id.lo);
    if (ping_len > 0) {
        for (uint8_t i = 0; i < node->zc_fast_rejoin.count; i++) {
            uint8_t al = node->zc_fast_rejoin.neighbors[i].addr_len;
            if (adaptx_addr_is_valid(al)) {
                if (outbox_push_ctrl(node,
                                     node->zc_fast_rejoin.neighbors[i].addr,
                                     al,
                                     ping_buf, (uint16_t)ping_len)) {
                    node->zc_fast_rejoin.pings_sent++;
                }
            }
        }
    }
    return loaded;
}

/* ═══════════════════════════════════════════
 * Platform extensions: included here so they
 * have access to static helpers (outbox_push,
 * outbox_push_prio, truncate_id, pending_add, pending_remove)
 * and the full struct adaptx_node definition.
 * ═══════════════════════════════════════════ */
#include "adapt_x_punch.c"
#include "adapt_x_relay.c"
#include "adapt_x_x25519.c"
#include "adapt_x_aead.c"
#include "adapt_x_noise.c"
#include "adapt_x_noise_session.c"
#include "adapt_x_noise_peer_table.c"
#include "adapt_x_node_bootstrap.c"
#include "adapt_x_socket.c"

/* ── v10/v12: Dual-stack anti-Sybil guard (/24 IPv4, /64 IPv6; LAN/ULA/LL exempt) ── */
uint8_t adaptx_node_check_subnet(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len) {
    if (!node || !addr || addr_len < 4) return 1;
    if (adaptx_addr_is_lan(addr, addr_len)) return 1;
    uint8_t cap = (addr_len >= 16 && !adaptx_addr_is_v4_mapped(addr, addr_len))
                  ? ADAPTX_MAX_PER_SUBNET64
                  : ADAPTX_MAX_PER_SUBNET24;
    uint8_t same = 0;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (adaptx_addr_same_subnet(node->nb_addrs[i], node->nb_addr_lens[i], addr, addr_len)) {
            same++;
            if (same >= cap) {
                node->sybil_drops++;
                return 0;
            }
        }
    }
    return 1;
}

uint8_t adaptx_node_check_subnet24(adaptx_node_t* node, const uint8_t* addr, uint8_t addr_len) {
    return adaptx_node_check_subnet(node, addr, addr_len);
}

int32_t adaptx_node_shortcut_get_ex(adaptx_node_t* node, adaptx_holo_t dst,
                                    uint32_t now_ms, uint8_t* out_addr, uint8_t* out_len) {
    if (!node || !out_addr) return -1;
    return adaptx_shortcut_get_ex(&node->shortcuts, dst, uptime_sec(node, now_ms), out_addr, out_len);
}

int32_t adaptx_node_shortcut_get(adaptx_node_t* node, adaptx_holo_t dst,
                                 uint32_t now_ms, uint8_t out_addr[6]) {
    if (!node || !out_addr) return -1;
    return adaptx_shortcut_get(&node->shortcuts, dst, uptime_sec(node, now_ms), out_addr);
}

void adaptx_node_get_security_stats(const adaptx_node_t* node,
                                    uint32_t* out_sybil_drops,
                                    uint32_t* out_rl_drops,
                                    uint32_t* out_shortcut_hits) {
    if (!node) return;
    if (out_sybil_drops) *out_sybil_drops = node->sybil_drops;
    if (out_rl_drops) *out_rl_drops = node->rl_drops;
    if (out_shortcut_hits) *out_shortcut_hits = node->shortcuts.total_hits;
}

uint32_t adaptx_node_get_dedup_drops(const adaptx_node_t* node) {
    return node ? node->dedup_drops : 0;
}

/* ── v11: X25519 key management, stateless cookie & active Kademlia lookup APIs ── */
int32_t adaptx_node_x25519_init(adaptx_node_t* node) {
    if (!node) return -1;
    if (!node->platform.random_bytes) return -2; /* require real CSPRNG */
    uint8_t loaded = 0;
    if (node->platform.identity_load) {
        int32_t rc = node->platform.identity_load(node->x25519_priv, node->platform.ctx);
        if (rc == 32) loaded = 1;
        else if (rc != 0) return -3; /* storage failure: fail closed */
    }
    if (!loaded) {
        if (node->platform.random_bytes(node->x25519_priv, 32, node->platform.ctx) != 32) return -1;
    }
    if (adaptx_x25519_public(node->x25519_pub, node->x25519_priv) != 0) {
        memset(node->x25519_priv, 0, sizeof(node->x25519_priv));
        return -1;
    }
    if (!loaded && node->platform.identity_store) {
        if (node->platform.identity_store(node->x25519_priv, node->platform.ctx) != 0) {
            memset(node->x25519_priv, 0, sizeof(node->x25519_priv));
            memset(node->x25519_pub, 0, sizeof(node->x25519_pub));
            return -4; /* do not run with an identity that won't survive reboot */
        }
    }
    node->x25519_ready = 1;
    return 0;
}

int32_t adaptx_node_x25519_set_identity(adaptx_node_t* node, const uint8_t private_key[32]) {
    if (!node || !private_key) return -1;
    uint8_t public_key[32];
    if (adaptx_x25519_public(public_key, private_key) != 0) return -2;
    memset(node->x25519_priv, 0, sizeof(node->x25519_priv));
    memset(node->x25519_pub, 0, sizeof(node->x25519_pub));
    memcpy(node->x25519_priv, private_key, 32);
    memcpy(node->x25519_pub, public_key, 32);
    node->x25519_ready = 1;
    memset(public_key, 0, sizeof(public_key));
    return 0;
}

int32_t adaptx_node_x25519_get_pubkey(const adaptx_node_t* node, uint8_t out_pub[32]) {
    if (!node || !out_pub || !node->x25519_ready) return -1;
    memcpy(out_pub, node->x25519_pub, 32);
    return 0;
}

void adaptx_node_make_cookie(const adaptx_node_t* node, const uint8_t ip4[4],
                             uint16_t port_be, uint32_t now_ms, uint8_t out_cookie[8]) {
    if (!node || !ip4 || !out_cookie) return;
    adaptx_cookie_make(node->cookie_secret, ip4, port_be, now_ms / 60000u, out_cookie);
}

uint8_t adaptx_node_verify_cookie(const adaptx_node_t* node, const uint8_t ip4[4],
                                  uint16_t port_be, uint32_t now_ms, const uint8_t cookie[8]) {
    if (!node || !ip4 || !cookie) return 0;
    return adaptx_cookie_verify(node->cookie_secret, ip4, port_be, now_ms / 60000u, cookie);
}

void adaptx_node_make_cookie_addr(const adaptx_node_t* node, const uint8_t* addr,
                                  uint8_t addr_len, uint32_t now_ms, uint8_t out_cookie[8]) {
    if (!node || !addr || !out_cookie) return;
    adaptx_cookie_make_addr(node->cookie_secret, addr, addr_len, now_ms / 60000u, out_cookie);
}

uint8_t adaptx_node_verify_cookie_addr(const adaptx_node_t* node, const uint8_t* addr,
                                       uint8_t addr_len, uint32_t now_ms, const uint8_t cookie[8]) {
    if (!node || !addr || !cookie) return 0;
    return adaptx_cookie_verify_addr(node->cookie_secret, addr, addr_len, now_ms / 60000u, cookie);
}

int32_t adaptx_node_start_lookup(adaptx_node_t* node, adaptx_holo_t target_holo,
                                 uint8_t max_rounds, uint32_t now_ms) {
    if (!node) return -1;
    adaptx_lookup_init(&node->active_lookup, target_holo, max_rounds);
    node->active_lookup_on = 1;
    node->active_lookup_last_ms = now_ms;
    for (uint8_t i = 0; i < node->neighbors.count; i++) {
        if (adaptx_addr_is_valid(node->nb_addr_lens[i])) {
            uint64_t nid = node->neighbors.entries[i].node_id_lo
                         ? node->neighbors.entries[i].node_id_lo
                         : node->neighbors.entries[i].holo_id.lo;
            (void)adaptx_lookup_add_candidate(&node->active_lookup,
                                              node->neighbors.entries[i].holo_id,
                                              nid, node->nb_addrs[i], node->nb_addr_lens[i]);
        }
    }
    uint8_t qidx[ADAPTX_LOOKUP_ALPHA];
    uint8_t qn = adaptx_lookup_next_queries(&node->active_lookup, ADAPTX_LOOKUP_ALPHA, qidx);
    uint8_t sent = 0;
    for (uint8_t k = 0; k < qn; k++) {
        const adaptx_lookup_entry_t* e = &node->active_lookup.entries[qidx[k]];
        uint8_t qb[48];
        int32_t ql = adaptx_wire_write_find_node_req(qb, sizeof(qb),
                                                     truncate_id(node->node_id), target_holo);
        if (ql > 0) {
            qb[1] |= ADAPTX_PKT_FLAG_COMPACT;
            if (outbox_push(node, e->addr, e->addr_len, qb, (uint16_t)ql)) sent++;
        }
    }
    return (int32_t)sent;
}

uint8_t adaptx_node_lookup_status(const adaptx_node_t* node,
                                  adaptx_holo_t* out_best_holo,
                                  uint8_t* out_done) {
    if (!node || node->active_lookup.count == 0) {
        if (out_done) *out_done = 1;
        return 0;
    }
    int32_t best = adaptx_lookup_best(&node->active_lookup);
    if (out_best_holo && best >= 0) {
        *out_best_holo = node->active_lookup.entries[best].holo_id;
    }
    if (out_done) *out_done = adaptx_lookup_is_done(&node->active_lookup);
    return node->active_lookup.count;
}
