/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Neighbor Table
 * Fixed-size array, no malloc. All operations O(N) where N = MAX_NEIGHBORS.
 */

#include "adapt_x.h"
#include <string.h>

/* Static table for WASM testing (single-node context) */
#if !defined(ADAPTX_PROFILE_ESP32) || defined(ADAPTX_ENABLE_TEST_TABLE)
static adaptx_neighbor_table_t g_test_table;
#endif

adaptx_neighbor_table_t* adaptx_nb_get_table_ptr(void) {
#if !defined(ADAPTX_PROFILE_ESP32) || defined(ADAPTX_ENABLE_TEST_TABLE)
    return &g_test_table;
#else
    return (adaptx_neighbor_table_t*)0;
#endif
}

/* === Init === */

void adaptx_nb_init(adaptx_neighbor_table_t* table, uint32_t ring_pos) {
    adaptx_holo_t zero_holo = {0, 0};
    adaptx_bloom_t zero_bloom = {0};
    for (int i = 0; i < ADAPTX_MAX_NEIGHBORS; i++) {
        table->entries[i].holo_id  = zero_holo;
        table->entries[i].rtt_ema  = 0;
        table->entries[i].last_seen = 0;
        table->entries[i].load     = 0;
        table->entries[i].curvature = 0;
        table->entries[i].flags    = 0;
        table->entries[i].subnet_id = 0;
        table->entries[i].node_id_lo = 0;
    }
    table->count = 0;
    table->self_holo = zero_holo;
    table->my_bloom = zero_bloom;
    table->ring_position = ring_pos;
    table->ring_mode = 0;
    table->ring_successor_idx = -1;
}

/* === Find neighbor by holo_id, return index or -1 === */

int32_t adaptx_nb_find(const adaptx_neighbor_table_t* table, adaptx_holo_t holo_id) {
    for (uint8_t i = 0; i < table->count; i++) {
        if (ADAPTX_HOLO_EQ(table->entries[i].holo_id, holo_id)) {
            return i;
        }
    }
    return -1;
}

/* === Count === */

int32_t adaptx_nb_count(const adaptx_neighbor_table_t* table) {
    return table->count;
}

/* === Add neighbor. Returns index, or -1 if full and no eviction candidate === */

int32_t adaptx_nb_add(adaptx_neighbor_table_t* table,
                       adaptx_holo_t holo_id, uint64_t node_id_lo, uint16_t rtt_ema,
                       uint8_t load, int8_t curvature, uint8_t flags, uint8_t subnet_id) {
    /* Check if already exists — update.
     * Capability flags accumulate (OR): they come from sources that PING/PONG
     * don't carry (JOIN device class, NEIGHBORS entries). Expiry/eviction bounds
     * staleness; a bare re-add must not wipe known capabilities. */
    for (uint8_t i = 0; i < table->count; i++) {
        if (ADAPTX_HOLO_EQ(table->entries[i].holo_id, holo_id)) {
            table->entries[i].rtt_ema    = rtt_ema;
            table->entries[i].load       = load;
            table->entries[i].curvature  = curvature;
            table->entries[i].flags     |= flags;
            table->entries[i].subnet_id  = subnet_id;
            if (node_id_lo != 0)
                table->entries[i].node_id_lo = node_id_lo;
            return i;
        }
    }

    /* Add to empty slot */
    if (table->count < ADAPTX_MAX_NEIGHBORS) {
        uint8_t idx = table->count;
        table->entries[idx].holo_id    = holo_id;
        table->entries[idx].node_id_lo = node_id_lo;
        table->entries[idx].rtt_ema    = rtt_ema;
        table->entries[idx].last_seen  = 0;
        table->entries[idx].load       = load;
        table->entries[idx].curvature  = curvature;
        table->entries[idx].flags      = flags;
        table->entries[idx].subnet_id  = subnet_id;
        table->count++;
        if (table->ring_mode == 1 && node_id_lo != 0) {
            adaptx_chord_update_successor(table);
        }

        /* Update bloom using proper k=4 hash (supports 128-bit and 256-bit) */
        table->my_bloom = adaptx_bloom_add(table->my_bloom, holo_id);

        return idx;
    }

    /* Table full — try eviction */
    int32_t worst = adaptx_nb_find_worst(table);
    if (worst >= 0) {
        table->entries[worst].holo_id    = holo_id;
        table->entries[worst].node_id_lo = node_id_lo;
        table->entries[worst].rtt_ema    = rtt_ema;
        table->entries[worst].last_seen  = 0;
        table->entries[worst].load       = load;
        table->entries[worst].curvature  = curvature;
        table->entries[worst].flags      = flags;
        table->entries[worst].subnet_id  = subnet_id;
        /* Bloom rebuild required after eviction — caller must invoke adaptx_nb_rebuild_bloom */
        /* Update ring successor: eviction may have replaced the current successor */
        if (table->ring_mode == 1 && node_id_lo != 0) {
            adaptx_chord_update_successor(table);
        }
        return worst;
    }

    return -1;  /* No room */
}

/* === Remove neighbor by index === */

void adaptx_nb_remove(adaptx_neighbor_table_t* table, uint8_t idx) {
    if (idx >= table->count) return;

    /* Shift remaining entries left */
    for (uint8_t i = idx; i < table->count - 1; i++) {
        table->entries[i] = table->entries[i + 1];
    }
    table->count--;

    /* Clear the freed slot */
    adaptx_holo_t zero_holo = {0, 0};
    table->entries[table->count].holo_id = zero_holo;

    /* Fix ring successor index */
    if (table->ring_successor_idx == (int8_t)idx) {
        table->ring_successor_idx = -1;
    } else if (table->ring_successor_idx > (int8_t)idx) {
        table->ring_successor_idx--;
    }
}

/* === Find worst candidate for eviction === */
/*
 * HENO v1.1 §2.2 Zone K — CLZ Distance-Bucket Diversity Eviction.
 *
 * Each neighbor slot should cover a unique XOR distance-bucket:
 *   bucket = clz(XOR(self_holo, neighbor_holo))
 *   bucket 0 → distance 2^127..2^128 (far)
 *   bucket 63 → distance 2^64..2^65
 *   bucket 127 → distance 0..2^64 (near)
 *
 * This maps to HENO Zone K: P(u) ∝ 1/d(self,u) — one neighbor per
 * distance-bucket guarantees O(log N) routing for ANY N.
 *
 * Critical for ESP32 (MAX_NEIGHBORS=8): with only 8 slots, we need
 * exactly one neighbor per bucket covering the full XOR range.
 * Old quadrant eviction (top 4 bits of holo_id.hi) gave 16 regions
 * but ignored XOR distance → routing holes at large N.
 *
 * Eviction policy:
 *   1. Find neighbors sharing the same CLZ bucket as another neighbor.
 *   2. Among duplicates: evict the one with highest (RTT + load).
 *   3. Never evict: ring_successor, gateways, last representative of a bucket.
 *
 * If all buckets are unique (ideal state): evict highest RTT+load neighbor
 * from the most populated quadrant (legacy fallback for crowded tables).
 */
static int nb_xor_lt(adaptx_holo_t a, adaptx_holo_t b, adaptx_holo_t target);

int32_t adaptx_nb_find_worst(const adaptx_neighbor_table_t* table) {
    if (table->count == 0) return -1;

    /* Compute CLZ bucket for each neighbor relative to the table's ring position.
     * We use a synthetic self_holo derived from ring_position for bucket computation.
     * In practice, self_holo is not stored here — we approximate using the
     * XOR between pairs of neighbors to find duplicates in the same bucket.
     *
     * Algorithm: for each neighbor i, compute its bucket. Count how many
     * other neighbors share the same bucket. Prefer evicting from crowded buckets.
     */

    /* Compute per-neighbor bucket using XOR distance between neighbor HoloIDs.
     * Since we don't have self_holo here, use the ring_successor as reference
     * when available, otherwise use entry[0] as reference point. */
    uint8_t  buckets[ADAPTX_MAX_NEIGHBORS];
    uint8_t  bucket_count[128];  /* CLZ can be 0..127 for 128-bit */
    for (int b = 0; b < 128; b++) bucket_count[b] = 0;

    /* v9 FIX: use owner's true self_holo for CLZ distance-bucket diversity.
     * Falls back to entry[0] only when self_holo was never initialized. */
    adaptx_holo_t ref = (!ADAPTX_HOLO_EQ(table->self_holo, ADAPTX_HOLO_ZERO))
                        ? table->self_holo
                        : ((table->count > 0) ? table->entries[0].holo_id : ADAPTX_HOLO_ZERO);

    for (uint8_t i = 0; i < table->count; i++) {
        adaptx_holo_t dist = ADAPTX_HOLO_XOR(ref, table->entries[i].holo_id);
        int clz;
        if (dist.hi != 0)      clz = __builtin_clzll(dist.hi);
        else if (dist.lo != 0) clz = 64 + __builtin_clzll(dist.lo);
        else                   clz = 127;
        buckets[i] = (uint8_t)clz;
        if (clz < 128) bucket_count[clz]++;
    }

    /* v9c: Single-pass top-ADAPTX_CLOSE_SLOTS selection (avoid O(N^2) in inner loop) */
    uint8_t close_mask[ADAPTX_MAX_NEIGHBORS];
    memset(close_mask, 0, sizeof(close_mask));
    {
        uint8_t k_lim = table->count < ADAPTX_CLOSE_SLOTS ? table->count : ADAPTX_CLOSE_SLOTS;
        for (uint8_t s = 0; s < k_lim; s++) {
            int32_t best = -1;
            for (uint8_t j = 0; j < table->count; j++) {
                if (close_mask[j]) continue;
                if (best < 0 || nb_xor_lt(table->entries[j].holo_id, table->entries[best].holo_id, ref)) {
                    best = (int32_t)j;
                }
            }
            if (best >= 0) close_mask[best] = 1;
        }
    }

    /* Two-pass eviction.
     * Pass 0 purges never-directly-observed entries first (last_seen == 0):
     * gossip ghosts must not displace live links, and evicting an unobserved
     * entry can never create a routing hole (it was never usable). Bucket
     * protection is skipped here for that reason; successor/gateway stay
     * protected. A fresh real entry shares this risk briefly until its first
     * PONG touches it (re-added automatically if lost).
     * Pass 1 is the original policy for live entries. */
    int32_t worst_idx = -1;
    int32_t worst_score = -1;

    for (uint8_t pass = 0; pass < 2 && worst_idx < 0; pass++) {
        for (uint8_t i = 0; i < table->count; i++) {
            const adaptx_neighbor_t* nb = &table->entries[i];

            /* Never evict ring successor, gateways, or the last relay anchors */
            if (i == (uint8_t)table->ring_successor_idx) continue;
            if (nb->flags & ADAPTX_FLAG_IS_GATEWAY)      continue;
            if ((nb->flags & ADAPTX_FLAG_CAN_RELAY) && !(nb->flags & ADAPTX_FLAG_NO_TRANSIT_RELAY)) {
                uint8_t relay_cnt = 0;
                for (uint8_t r = 0; r < table->count; r++) {
                    if ((table->entries[r].flags & ADAPTX_FLAG_CAN_RELAY) &&
                        !(table->entries[r].flags & ADAPTX_FLAG_NO_TRANSIT_RELAY)) relay_cnt++;
                }
                if (relay_cnt <= ADAPTX_RELAY_ANCHOR_SLOTS) continue;
            }

            if (pass == 0) {
                if (nb->last_seen != 0) continue;
            } else {
                uint8_t bkt = buckets[i];

                /* v9c: 2-Zone Hybrid Eviction (Express + Close neighborhood)
                 * 1) Protect last representative of a CLZ bucket (O(log N) jumps up to 1M+ nodes).
                 * 2) Never evict a peer in the closest ADAPTX_CLOSE_SLOTS to self_holo
                 *    so every node remains guaranteed-reachable by its XOR neighborhood! */
                if (bkt < 128 && bucket_count[bkt] <= 1) continue;
                if (close_mask[i]) continue;
            }

            /* Eviction score: crowded bucket = strong candidate, high RTT+load = weak link */
            int32_t diversity_penalty = 0;
            if (pass == 1) {
                uint8_t bkt = buckets[i];
                diversity_penalty = (bkt < 128 && bucket_count[bkt] > 1)
                                    ? (int32_t)(bucket_count[bkt] - 1) * 64
                                    : 0;
            }
            int32_t ev_score = diversity_penalty
                             + (int32_t)nb->rtt_ema
                             + (int32_t)nb->load * 16;

            if (ev_score > worst_score) {
                worst_score = ev_score;
                worst_idx   = i;
            }
        }

        /* Fallback: if all buckets unique, evict highest RTT+load (no routing hole) */
        if (worst_idx < 0 && pass == 1) {
            /* Pass 1b: respect close_mask even when all CLZ buckets are unique */
            for (uint8_t sub = 0; sub < 2 && worst_idx < 0; sub++) {
                for (uint8_t i = 0; i < table->count; i++) {
                    const adaptx_neighbor_t* nb = &table->entries[i];
                    if (i == (uint8_t)table->ring_successor_idx) continue;
                    if (nb->flags & ADAPTX_FLAG_IS_GATEWAY)      continue;
                    if (nb->last_seen == 0) continue; /* handled in pass 0 */
                    if (sub == 0 && close_mask[i]) continue;
                    int32_t ev_score = (int32_t)nb->rtt_ema + (int32_t)nb->load * 16;
                    if (ev_score > worst_score) {
                        worst_score = ev_score;
                        worst_idx   = i;
                    }
                }
            }
        }
    }

    return worst_idx;
}

/* === Update RTT EMA for neighbor === */

void adaptx_nb_update_rtt(adaptx_neighbor_table_t* table, uint8_t idx, uint16_t new_rtt) {
    if (idx >= table->count) return;

    /* EMA: new = old * 7/8 + sample * 1/8 */
    uint16_t old = table->entries[idx].rtt_ema;
    if (old == 0) {
        table->entries[idx].rtt_ema = new_rtt;
    } else {
        table->entries[idx].rtt_ema = (uint16_t)(((uint32_t)old * 7 + (uint32_t)new_rtt) >> 3);
    }
}

/* === Expire stale neighbors, return count removed === */

int32_t adaptx_nb_expire(adaptx_neighbor_table_t* table,
                          uint16_t now_sec, uint16_t timeout_sec) {
    int32_t removed = 0;

    for (int i = (int)table->count - 1; i >= 0; i--) {
        uint16_t age;
        if (now_sec >= table->entries[i].last_seen) {
            age = now_sec - table->entries[i].last_seen;
        } else {
            age = (65535 - table->entries[i].last_seen) + now_sec + 1;  /* wrap */
        }

        if (age > timeout_sec) {
            adaptx_nb_remove(table, (uint8_t)i);
            removed++;
        }
    }

    return removed;
}

/* === Rebuild bloom from scratch === */

void adaptx_nb_rebuild_bloom(adaptx_neighbor_table_t* table) {
    adaptx_bloom_t bloom = {0};
    for (uint8_t i = 0; i < table->count; i++) {
        bloom = adaptx_bloom_add(bloom, table->entries[i].holo_id);
    }
    table->my_bloom = bloom;
}

/* === Update last_seen for neighbor === */

void adaptx_nb_touch(adaptx_neighbor_table_t* table, uint8_t idx, uint16_t now_sec) {
    if (idx >= table->count) return;
    table->entries[idx].last_seen = now_sec;
}

/* === Update HoloID in neighbor table for a given NodeID (v8.1 HOLO_UPDATE) ===
 *
 * When a node broadcasts HOLO_UPDATE ("my HoloID changed"), we need to update
 * our neighbor table so routing stays valid. We identify the neighbor by their
 * old HoloID stored in the node_map, then update to the new one.
 *
 * NOTE: adaptx_neighbors_t* is an alias for adaptx_neighbor_table_t* here.
 * The search uses node_id_lo stored in the neighbor entry flags reserved area.
 * For now we search by finding the entry whose node_id matches — this requires
 * that we added node_id tracking to adaptx_neighbor_t. Until that field is
 * added (future), this is a no-op placeholder that is safe to call.
 */
void adaptx_neighbor_update_holo(adaptx_neighbor_table_t* nb,
                                  uint64_t node_id_lo,
                                  adaptx_holo_t new_holo) {
    if (!nb || node_id_lo == 0) return;
    for (uint8_t i = 0; i < nb->count; i++) {
        if (nb->entries[i].node_id_lo == node_id_lo) {
            nb->entries[i].holo_id = new_holo;
            return;
        }
    }
}

/* === v9: set owner HoloID for exact CLZ distance-bucket eviction === */
void adaptx_nb_set_self_holo(adaptx_neighbor_table_t* table, adaptx_holo_t self_holo) {
    if (!table) return;
    table->self_holo = self_holo;
}

/* === v9: select up to max_count neighbors sorted by 128-bit XOR proximity to target === */
static int nb_xor_lt(adaptx_holo_t a, adaptx_holo_t b, adaptx_holo_t target) {
    uint64_t ah = a.hi ^ target.hi, al = a.lo ^ target.lo;
    uint64_t bh = b.hi ^ target.hi, bl = b.lo ^ target.lo;
    if (ah != bh) return ah < bh;
    return al < bl;
}

uint8_t adaptx_nb_select_closest(const adaptx_neighbor_table_t* table,
                                 adaptx_holo_t target_holo,
                                 uint8_t* out_indices,
                                 uint8_t max_count) {
    if (!table || !out_indices || max_count == 0 || table->count == 0) return 0;
    uint8_t n = table->count;
    uint8_t out_n = 0;
    for (uint8_t i = 0; i < n; i++) {
        uint8_t pos = out_n;
        if (pos < max_count) {
            out_n++;
        } else if (!nb_xor_lt(table->entries[i].holo_id,
                              table->entries[out_indices[max_count - 1]].holo_id,
                              target_holo)) {
            continue;
        } else {
            pos = max_count - 1;
        }
        while (pos > 0 && nb_xor_lt(table->entries[i].holo_id,
                                    table->entries[out_indices[pos - 1]].holo_id,
                                    target_holo)) {
            out_indices[pos] = out_indices[pos - 1];
            pos--;
        }
        out_indices[pos] = i;
    }
    return out_n;
}

/* === v9b: CLZ prefix-bucket coverage diagnostics === */
void adaptx_nb_bucket_stats(const adaptx_neighbor_table_t* table,
                            adaptx_nb_bucket_stats_t* out) {
    if (!out) return;
    out->unique_buckets = 0;
    out->top20_covered = 0;
    out->first_empty_top20 = 0;
    out->top24_mask = 0;
    if (!table || table->count == 0) return;

    adaptx_holo_t ref = (!ADAPTX_HOLO_EQ(table->self_holo, ADAPTX_HOLO_ZERO))
                        ? table->self_holo
                        : table->entries[0].holo_id;
    uint8_t seen[128];
    memset(seen, 0, sizeof(seen));
    for (uint8_t i = 0; i < table->count; i++) {
        adaptx_holo_t d = ADAPTX_HOLO_XOR(ref, table->entries[i].holo_id);
        int b = (d.hi != 0) ? __builtin_clzll(d.hi)
              : (d.lo != 0) ? (64 + __builtin_clzll(d.lo))
              : 127;
        if (!seen[b]) {
            seen[b] = 1;
            out->unique_buckets++;
            if (b < 20) out->top20_covered++;
            if (b < 24) out->top24_mask |= (1u << b);
        }
    }
    out->first_empty_top20 = 255;
    for (uint8_t b = 0; b < 20; b++) {
        if (!(out->top24_mask & (1u << b))) {
            out->first_empty_top20 = b;
            break;
        }
    }
}

/* === v9b: deterministic target HoloID to populate CLZ distance bucket b === */
adaptx_holo_t adaptx_nb_make_bucket_probe(adaptx_holo_t self_holo, uint8_t bucket) {
    adaptx_holo_t target = self_holo;
    if (bucket < 64) {
        target.hi ^= (1ULL << (63 - bucket));
    } else if (bucket < 128) {
        target.lo ^= (1ULL << (127 - bucket));
    }
    return target;
}
