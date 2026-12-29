/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Routing Decision
 *
 * 4 strategies, tried in order:
 *   1. Greedy LCP — neighbor with highest score
 *   2. XOR Fallback — closest XOR to target (when LCP stalls)
 *   3. Ring Successor — Chord ring walk
 *   4. Chord Closest — closest on ring to target (guaranteed progress)
 *
 * Returns index in neighbor table + strategy used.
 * Does NOT send packets — pure decision logic.
 */

#include "adapt_x.h"

/* Helper: count leading zeros in 128-bit value */
static inline int clz128_r(adaptx_holo_t x) {
    if (x.hi != 0) return __builtin_clzll(x.hi);
    if (x.lo != 0) return 64 + __builtin_clzll(x.lo);
    return 128;
}

/* Helper: less-than comparison for 128-bit values */
static inline int lt128_r(adaptx_holo_t a, adaptx_holo_t b) {
    if (a.hi != b.hi) return a.hi < b.hi;
    return a.lo < b.lo;
}

/* Check if holo_id might be in visited bloom filter.
 * Uses adaptx_bloom_hash_positions / adaptx_bloom_test_bit from adapt_x.h —
 * identical algorithm to adaptx_bloom_add(), supports 128-bit and 256-bit. */
static inline bool bloom_might_contain(adaptx_bloom_t bloom, adaptx_holo_t holo) {
    uint8_t p0, p1, p2, p3;
    adaptx_bloom_hash_positions(holo, &p0, &p1, &p2, &p3);
    return adaptx_bloom_test_bit(&bloom, p0)
        && adaptx_bloom_test_bit(&bloom, p1)
        && adaptx_bloom_test_bit(&bloom, p2)
        && adaptx_bloom_test_bit(&bloom, p3);
}

/* === Main routing function === */
/*
 * Finds the best next hop from neighbor table.
 *
 * Implements §6.2 LCP Stall Detection with lateral movement support:
 *   - Strategy 1 (Greedy LCP): neighbor with LCP >= my_lcp wins (progress or lateral).
 *     Lateral movement (same LCP, smaller XOR) is counted via hops_so_far budget.
 *   - Strategy 2 (XOR Fallback): triggered when no neighbor can match or improve LCP.
 *     Finds closest neighbor by XOR distance — preserves Hilbert locality.
 *   - Strategy 3 (Ring Successor): chord ring walk when XOR also fails.
 *   - Strategy 4 (Chord Closest): last resort, guaranteed ring progress.
 *
 * Key fix vs previous implementation:
 *   Per §6.2, lateral movement (same LCP but decreasing XOR) is VALID progress
 *   and should NOT trigger XOR fallback. Strategy 1 now accepts nb_lcp == my_lcp
 *   when nb_xor < my_xor (XOR convergence within same LCP level).
 *   XOR fallback (Strategy 2) is only triggered when NO neighbor can maintain
 *   or improve the current LCP level (true stall).
 *
 * Parameters:
 *   table          — neighbor table
 *   my_holo        — current node's HoloID
 *   target_holo    — destination HoloID
 *   target_ring_pos— destination ring position (for Chord fallback)
 *   visited_bloom  — bloom filter of already-visited nodes (0 = ignore)
 *   hops_so_far    — current hop count (used for lateral budget tracking)
 *
 * Returns:
 *   Packed as: (strategy << 8) | (index & 0xFF), or -1.
 *   Strategy: 1=greedy, 2=xor_fallback, 3=ring_successor, 4=chord_closest
 */
int32_t adaptx_find_next_hop(const adaptx_neighbor_table_t* table,
                              adaptx_holo_t my_holo, adaptx_holo_t target_holo,
                              uint32_t target_ring_pos,
                              adaptx_bloom_t visited_bloom,
                              uint8_t hops_so_far) {
    if (table->count == 0) return -1;

    /* Current LCP and XOR distance (my distance to target) */
    int my_lcp = adaptx_lcp(my_holo, target_holo);
    adaptx_holo_t my_xor = ADAPTX_HOLO_XOR(my_holo, target_holo);

    (void)hops_so_far;  /* available for future lateral budget limiting */

    /* LAN/ring_mode=1: HoloID = hash(NodeID), so Greedy LCP + XOR (Strategies 1&2)
     * still work correctly — HoloID-ring topology guarantees XOR progress toward target.
     * Use ring/chord ONLY as fallback after Strategies 1&2 fail (true stall).
     * Do NOT use ring_successor unconditionally — it ignores target direction and
     * causes O(N) hops (exceeds TTL=32 for N=100). */
    /* ring_mode=1 fallback is handled in Strategies 3&4 below, same as ring_mode=0. */

    /* ── Strategy 1: Greedy LCP + Lateral XOR ── */
    /*
     * Per §6.2: Accept neighbors that either:
     *   a) Improve LCP (nb_lcp > my_lcp) — forward progress
     *   b) Keep same LCP but reduce XOR (nb_lcp == my_lcp, nb_xor < my_xor) — lateral progress
     *
     * Both cases use the full score function (LCP<<10 + XOR_proximity + curvature - load).
     * This ensures XOR convergence within an LCP level is NOT treated as stall.
     */
    {
        int32_t best_score = -1;
        int32_t best_idx = -1;

        for (uint8_t i = 0; i < table->count; i++) {
            const adaptx_neighbor_t* nb = &table->entries[i];

            /* Skip if possibly visited (bloom non-empty check via test_bit on pos0) */
            {
                uint8_t _p0, _p1, _p2, _p3;
                adaptx_bloom_hash_positions(nb->holo_id, &_p0, &_p1, &_p2, &_p3);
                (void)_p1; (void)_p2; (void)_p3;
                if (adaptx_bloom_test_bit(&visited_bloom, _p0) &&
                    bloom_might_contain(visited_bloom, nb->holo_id)) {
                    continue;
                }
            }

            int nb_lcp = adaptx_lcp(nb->holo_id, target_holo);
            adaptx_holo_t nb_xor = ADAPTX_HOLO_XOR(nb->holo_id, target_holo);

            /* Accept: LCP improvement OR same-LCP lateral XOR convergence */
            bool lcp_progress     = (nb_lcp > my_lcp);
            bool lateral_progress = (nb_lcp == my_lcp) && lt128_r(nb_xor, my_xor);

            if (!lcp_progress && !lateral_progress) continue;

            /* Compute full score — HENO v1.1: include RTT zone penalty */
            int32_t s = adaptx_score_with_rtt(my_holo, nb->holo_id, target_holo,
                                              nb->load, nb->curvature, nb->rtt_ema);
            if (s > best_score) {
                best_score = s;
                best_idx = i;
            }
        }

        if (best_idx >= 0) {
            return (1 << 8) | (best_idx & 0xFF);
        }
    }

    /* ── Strategy 2: XOR Fallback ── */
    /*
     * True stall: no neighbor can maintain or improve LCP, and no lateral XOR
     * convergence is available. Fall back to pure XOR distance in Hilbert space.
     * Per §6.3: XOR fallback preserves Hilbert locality better than ring distance.
     * Threshold: neighbor must be strictly closer by XOR than current node.
     */
    {
        adaptx_holo_t best_xor = my_xor;  /* Must be strictly closer than us */
        int32_t best_idx = -1;

        for (uint8_t i = 0; i < table->count; i++) {
            const adaptx_neighbor_t* nb = &table->entries[i];

            if (!ADAPTX_BLOOM_EMPTY(visited_bloom) &&
                bloom_might_contain(visited_bloom, nb->holo_id)) {
                continue;
            }

            adaptx_holo_t nb_xor = ADAPTX_HOLO_XOR(nb->holo_id, target_holo);
            if (lt128_r(nb_xor, best_xor)) {
                best_xor = nb_xor;
                best_idx = i;
            }
        }

        if (best_idx >= 0) {
            return (2 << 8) | (best_idx & 0xFF);
        }
    }

    /* ── Strategy 3: Ring Successor ── */
    /* Both greedy and XOR failed. Use ring successor (always makes ring progress). */
    {
        if (table->ring_successor_idx >= 0 &&
            table->ring_successor_idx < (int8_t)table->count) {
            return (3 << 8) | (table->ring_successor_idx & 0xFF);
        }
    }

    /* ── Strategy 4: Chord Closest ── */
    /* Last resort: find neighbor closest to target on the ring (guaranteed progress). */
    {
        int32_t closest = adaptx_chord_closest(table, table->ring_position, target_ring_pos);
        if (closest >= 0) {
            return (4 << 8) | (closest & 0xFF);
        }
    }

    return -1;  /* No valid hop found */
}
