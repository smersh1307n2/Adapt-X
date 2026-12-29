/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Scoring (LCP + XOR proximity + Load + Curvature)
 * Updated for 128-bit HoloID support
 */

#include "adapt_x.h"

/* === 128-bit Helper Functions === */

/* 128-bit CLZ: count leading zeros across {hi, lo} */
static inline int clz128(adaptx_holo_t x) {
    if (x.hi != 0) return __builtin_clzll(x.hi);
    if (x.lo != 0) return 64 + __builtin_clzll(x.lo);
    return 128;
}

/* 128-bit XOR */
static inline adaptx_holo_t xor128(adaptx_holo_t a, adaptx_holo_t b) {
    adaptx_holo_t r;
    r.hi = a.hi ^ b.hi;
    r.lo = a.lo ^ b.lo;
    return r;
}

/* 128-bit less-than comparison */
static inline int lt128(adaptx_holo_t a, adaptx_holo_t b) {
    if (a.hi != b.hi) return a.hi < b.hi;
    return a.lo < b.lo;
}

/* 128-bit zero check */
static inline int zero128(adaptx_holo_t x) {
    return x.hi == 0 && x.lo == 0;
}

/* === LCP: Longest Common Prefix === */

int32_t adaptx_lcp(adaptx_holo_t a, adaptx_holo_t b) {
    adaptx_holo_t d = xor128(a, b);
    return clz128(d);
}

/* === Scoring: main routing metric === */
/*
 * Score = (LCP << 10) + XOR_proximity + curvature - load_penalty
 * Higher = better next hop toward target.
 *
 * Components:
 *   LCP:           0..128 → shifted to 0..131072 (dominant factor)
 *   XOR proximity: 0..1023 (tiebreaker within same LCP)
 *   Curvature:     -128..+127 (prefer positive curvature = well-connected)
 *   Load penalty:  0..-127 (prefer less loaded nodes)
 */
int32_t adaptx_score(adaptx_holo_t current_holo, adaptx_holo_t neighbor_holo,
                     adaptx_holo_t target_holo, int32_t load, int32_t curvature) {
    (void)current_holo;  /* reserved for future use */

    /* 1. LCP component (dominant) */
    adaptx_holo_t nb_xor = xor128(neighbor_holo, target_holo);
    int lcp = clz128(nb_xor);
    int32_t score = lcp << 10;

    /* 2. XOR proximity tiebreaker: low bits of XOR differentiate candidates
     *    that share the same LCP (their top bits are identical). */
    int32_t xor_prox = (int32_t)((~nb_xor.lo) & 0x3FF);  /* 0..1023 */
    score += xor_prox;

    /* 3. Curvature adjustment */
    score += curvature;

    /* 4. Load penalty (HENO Zone T: prefer low-load = high q_score) */
    score -= (load >> 1);  /* 0..-127 */

    /* 5. Hub avoidance: penalize overloaded hubs to distribute traffic */
    if (load > ADAPTX_HUB_LOAD_THRESHOLD) {
        score -= ADAPTX_HUB_AVOIDANCE_PENALTY;
    }

    return score;
}

/*
 * HENO v1.1 Q-Score aware scoring.
 * Extends adaptx_score() with RTT EMA (EWMA channel quality metric).
 *
 * RTT Zone mapping (HENO §2.2 Zone R/L/K/T):
 *   rtt=0      → unknown, neutral
 *   rtt < 20ms → Zone L (Local/LAN):   bonus  +32  (fast local cluster)
 *   rtt < 50ms → Zone K (Kleinberg):   no penalty  (good shortcut)
 *   rtt < 200ms→ Zone T (Transit):     penalty -32  (use when needed)
 *   rtt ≥ 200ms→ Zone R / poor:        penalty -128 (avoid if possible)
 *
 * Prevents packet queuing on saturated hops under concurrent load
 * (fixes intermittent timeout in Test-3 at N=200, 50 pairs).
 */
int32_t adaptx_score_with_rtt(adaptx_holo_t current_holo, adaptx_holo_t neighbor_holo,
                               adaptx_holo_t target_holo, int32_t load, int32_t curvature,
                               uint16_t rtt_ema) {
    int32_t score = adaptx_score(current_holo, neighbor_holo, target_holo, load, curvature);

    if (rtt_ema == 0) {
        /* Unknown RTT: neutral (new neighbor, no measurement yet) */
    } else if (rtt_ema < 200) {          /* < 20ms (rtt_ema in 0.1ms units) */
        score += 32;   /* Zone L — Local/LAN */
    } else if (rtt_ema < 500) {          /* < 50ms */
        /* Zone K — Kleinberg: no penalty */
    } else if (rtt_ema < 2000) {         /* < 200ms */
        score -= 32;   /* Zone T — Transit */
    } else {
        score -= 128;  /* Poor channel */
    }

    return score;
}

/*
 * Extended score with relay penalty.
 * Via-relay connections get a penalty because they have higher latency
 * and lower reliability (+50% loss rate).
 */
int32_t adaptx_score_ext(adaptx_holo_t current_holo, adaptx_holo_t neighbor_holo,
                         adaptx_holo_t target_holo, int32_t load, int32_t curvature,
                         uint8_t flags) {
    int32_t score = adaptx_score(current_holo, neighbor_holo,
                                  target_holo, load, curvature);

    /* Relay penalty: prefer direct connections */
    if (flags & ADAPTX_FLAG_VIA_RELAY) {
        score -= 512;  /* Significant penalty, but not more than 1 LCP level (1024) */
    }

    /* Gateway bonus: prefer gateways when routing to unknown areas */
    if (flags & ADAPTX_FLAG_IS_GATEWAY) {
        score += 64;   /* Small bonus for well-connected gateways */
    }

    return score;
}

/* === Bloom filter === */

/*
 * Ricci curvature estimate between two nodes via Bloom filter overlap.
 *
 * Per §3.4:
 *   kappa_raw = popcount(B_u AND B_v) / popcount(B_u OR B_v)
 *   FP_est    = popcount(B_u)/M * popcount(B_v)/M  (M = ADAPTX_BLOOM_BITS)
 *   kappa_adj = max(0, kappa_raw - FP_est)
 *
 * Returns kappa_adj in range [0..128] (scaled by 128 for integer math).
 *   > 0  → shared neighborhood = cluster/highway → prefer this neighbor
 *   = 0  → sparse overlap = cluster boundary → potential bottleneck
 *
 * Supports both 128-bit (ESP32/MCU) and 256-bit (Desktop) bloom filters
 * via conditional compilation on ADAPTX_BLOOM_BITS.
 */
int32_t adaptx_bloom_overlap(adaptx_bloom_t bloom_a, adaptx_bloom_t bloom_b) {
#if ADAPTX_BLOOM_BITS == 256
    /* 256-bit: 4 × uint64_t words */
    int pop_and = __builtin_popcountll(bloom_a.w0 & bloom_b.w0)
                + __builtin_popcountll(bloom_a.w1 & bloom_b.w1)
                + __builtin_popcountll(bloom_a.w2 & bloom_b.w2)
                + __builtin_popcountll(bloom_a.w3 & bloom_b.w3);
    int pop_or  = __builtin_popcountll(bloom_a.w0 | bloom_b.w0)
                + __builtin_popcountll(bloom_a.w1 | bloom_b.w1)
                + __builtin_popcountll(bloom_a.w2 | bloom_b.w2)
                + __builtin_popcountll(bloom_a.w3 | bloom_b.w3);
    int pop_a   = __builtin_popcountll(bloom_a.w0) + __builtin_popcountll(bloom_a.w1)
                + __builtin_popcountll(bloom_a.w2) + __builtin_popcountll(bloom_a.w3);
    int pop_b   = __builtin_popcountll(bloom_b.w0) + __builtin_popcountll(bloom_b.w1)
                + __builtin_popcountll(bloom_b.w2) + __builtin_popcountll(bloom_b.w3);
    int m = 256;
#else
    /* 128-bit: lo + hi words */
    int pop_and = __builtin_popcountll(bloom_a.hi & bloom_b.hi)
                + __builtin_popcountll(bloom_a.lo & bloom_b.lo);
    int pop_or  = __builtin_popcountll(bloom_a.hi | bloom_b.hi)
                + __builtin_popcountll(bloom_a.lo | bloom_b.lo);
    int pop_a   = __builtin_popcountll(bloom_a.hi) + __builtin_popcountll(bloom_a.lo);
    int pop_b   = __builtin_popcountll(bloom_b.hi) + __builtin_popcountll(bloom_b.lo);
    int m = 128;
#endif

    if (pop_or == 0) return 0;

    /* kappa_raw × 128 (scaled integer) */
    int32_t kappa_raw_128 = (pop_and * 128) / pop_or;

    /* Expected Jaccard of two independent random sets (scaled by 128):
     *   p_a·p_b / (p_a + p_b − p_a·p_b)
     * = pop_a·pop_b / ((pop_a+pop_b)·m − pop_a·pop_b) */
    int32_t fp_den = (pop_a + pop_b) * m - pop_a * pop_b;
    int32_t fp_est_128 = (fp_den > 0) ? ((pop_a * pop_b * 128) / fp_den) : 0;

    /* kappa_adj = max(0, kappa_raw - FP_est), scaled by 128 */
    int32_t kappa_adj = kappa_raw_128 - fp_est_128;
    if (kappa_adj < 0) kappa_adj = 0;
    if (kappa_adj > 127) kappa_adj = 127;  /* curvature is int8: -128..+127 */

    return kappa_adj;  /* 0..127 */
}

/*
 * Add a HoloID to a 128-bit bloom filter.
 *
 * Uses 4 independent hash positions derived from all 128 bits of the ID.
 * Each hash mixes both lo and hi words via a different multiplicative constant
 * (Knuth-style), so positions are spread uniformly across bits 0..127.
 *
 * FPR for n=12 elements, k=4, m=128:
 *   FPR = (1 - e^(-kn/m))^k ≈ (1 - e^(-0.375))^4 ≈ 10%   (vs 48% for k=3,m=64)
 * FPR for n=24 elements (MCU_STD):
 *   FPR ≈ (1 - e^(-0.75))^4 ≈ 28%
 */
adaptx_bloom_t adaptx_bloom_add(adaptx_bloom_t bloom, adaptx_holo_t id) {
    /* Uses adaptx_bloom_hash_positions / adaptx_bloom_set_bit from adapt_x.h.
     * Supports 128-bit (ESP32/MCU) and 256-bit (Desktop) via ADAPTX_BLOOM_BITS. */
    uint8_t p0, p1, p2, p3;
    adaptx_bloom_hash_positions(id, &p0, &p1, &p2, &p3);
    adaptx_bloom_set_bit(&bloom, p0);
    adaptx_bloom_set_bit(&bloom, p1);
    adaptx_bloom_set_bit(&bloom, p2);
    adaptx_bloom_set_bit(&bloom, p3);
    return bloom;
}
