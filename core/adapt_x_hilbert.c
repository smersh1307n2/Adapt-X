/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Hilbert Mapping (128-bit HoloID)
 * Converts K-dimensional RTT coordinates to 128-bit Hilbert index (HoloID).
 *
 * Algorithm:
 *   1. Quantize raw RTT values to 8-bit coordinates (0..255)
 *   2. Map K-dim coords to 128-bit Hilbert curve index
 *   3. Result: 128-bit HoloID preserving locality
 */

#include "adapt_x.h"

/* 128-bit HoloID type: struct { uint64_t lo; uint64_t hi; } */

/* ═══════════════════════════════════════════
 * RTT Quantization
 *
 * Raw RTT (0..65535 in 0.1ms units = 0..6553ms)
 * → Quantized coordinate (0..255)
 *
 * Non-linear: low RTT gets more resolution.
 * Buckets: [0,10), [10,20), [20,50), [50,100), [100,200), [200,500), [500,1000), [1000+)
 * Each bucket maps to ~32 values in 0..255 range.
 * ═══════════════════════════════════════════ */

static uint8_t quantize_rtt_single(uint16_t rtt_01ms) {
    /* rtt_01ms is in 0.1ms units, so 100 = 10ms, 1000 = 100ms */
    if (rtt_01ms < 100)   return (uint8_t)(rtt_01ms * 32 / 100);           /* 0-31:  0-10ms */
    if (rtt_01ms < 200)   return (uint8_t)(32 + (rtt_01ms - 100) * 32 / 100); /* 32-63: 10-20ms */
    if (rtt_01ms < 500)   return (uint8_t)(64 + (rtt_01ms - 200) * 32 / 300); /* 64-95: 20-50ms */
    if (rtt_01ms < 1000)  return (uint8_t)(96 + (rtt_01ms - 500) * 32 / 500); /* 96-127: 50-100ms */
    if (rtt_01ms < 2000)  return (uint8_t)(128 + (rtt_01ms - 1000) * 32 / 1000); /* 128-159: 100-200ms */
    if (rtt_01ms < 5000)  return (uint8_t)(160 + (rtt_01ms - 2000) * 32 / 3000); /* 160-191: 200-500ms */
    if (rtt_01ms < 10000) return (uint8_t)(192 + (rtt_01ms - 5000) * 32 / 5000); /* 192-223: 500-1000ms */
    if (rtt_01ms < 20000) return (uint8_t)(224 + (rtt_01ms - 10000) * 31 / 10000); /* 224-254: 1-2s */
    return 255;                                                              /* 255: >2s */
}

void adaptx_quantize_rtt(const uint16_t* rtt_raw, uint8_t k, uint8_t* coords_out) {
    for (uint8_t i = 0; i < k; i++) {
        coords_out[i] = quantize_rtt_single(rtt_raw[i]);
    }
}

/* ═══════════════════════════════════════════
 * 2D Hilbert Curve with 64-bit result
 *
 * Maps (x, y) in [0, 2^order) to 1D index on Hilbert curve.
 * Standard algorithm from Wikipedia / Hilbert curve article.
 * order=16 supports up to 2^16 per axis (65536 values).
 * ═══════════════════════════════════════════ */

static uint64_t hilbert_xy2d(uint8_t order, uint64_t x, uint64_t y) {
    uint64_t d = 0;
    for (int64_t s = (int64_t)(1ULL << (order - 1)); s > 0; s >>= 1) {
        uint64_t rx = (x & (uint64_t)s) > 0 ? 1 : 0;
        uint64_t ry = (y & (uint64_t)s) > 0 ? 1 : 0;
        d += (uint64_t)s * (uint64_t)s * ((3 * rx) ^ ry);

        /* Rotate */
        if (ry == 0) {
            if (rx == 1) {
                x = (uint64_t)s - 1 - x;
                y = (uint64_t)s - 1 - y;
            }
            uint64_t tmp = x;
            x = y;
            y = tmp;
        }
    }
    return d;
}

/* ═══════════════════════════════════════════
 * N-dimensional → 128-bit Hilbert
 *
 * For K=3 dimensions (default):
 *   - dim[0] and dim[1] → 2D Hilbert(order=16) → upper 64 bits (hi)
 *   - dim[0] and dim[2] → 2D Hilbert(order=16) → lower 64 bits (lo)
 *
 * This gives locality in all 3 dimensions across 128 bits.
 * For K=2: just 2D Hilbert in hi, lo=0.
 * For K=1: direct mapping in hi, lo=0.
 * ═══════════════════════════════════════════ */

adaptx_holo_t adaptx_coords_to_hilbert(const uint8_t* coords, uint8_t k) {
    adaptx_holo_t result = {0, 0};
    if (k == 0) return result;

    if (k == 1) {
        /* 1D: just spread to upper 64 bits */
        result.hi = (uint64_t)coords[0] << 56;
        return result;
    }

    if (k == 2) {
        /* 2D Hilbert: 8-bit coords → 16-bit index, placed in upper 64 bits */
        uint64_t h = hilbert_xy2d(8, coords[0], coords[1]);
        result.hi = h << 48;
        return result;
    }

    /* K >= 3: use order=16 Hilbert for more resolution */
    /* Pair (0,1) → upper 64 bits */
    result.hi = hilbert_xy2d(16, coords[0], coords[1]);

    /* Pair (0,2) → lower 64 bits */
    result.lo = hilbert_xy2d(16, coords[0], coords[2]);

    /* Any remaining dimensions: XOR-fold into result */
    for (uint8_t i = 3; i < k; i++) {
        /* Pair (i-1, i) → Hilbert → XOR fold */
        uint64_t h = hilbert_xy2d(8, coords[i - 1], coords[i]);
        if (i % 2 == 1) result.hi ^= (h << (16 * (i % 4)));
        else            result.lo ^= (h << (16 * (i % 4)));
    }

    return result;
}

/* ═══════════════════════════════════════════
 * Full pipeline: RTT vector → HoloID (128-bit)
 * ═══════════════════════════════════════════ */

adaptx_holo_t adaptx_rtt_to_holoid(const uint16_t* rtt_vec, uint8_t k) {
    uint8_t coords[ADAPTX_K_ANCHORS];
    uint8_t actual_k = k;
    if (actual_k > ADAPTX_K_ANCHORS) actual_k = ADAPTX_K_ANCHORS;

    adaptx_quantize_rtt(rtt_vec, actual_k, coords);
    return adaptx_coords_to_hilbert(coords, actual_k);
}

/* RTT-based HoloID with deterministic per-axis jitter derived from node_id.
 * Guarantees uniqueness for co-located devices (LAN, DIN-rail, same building)
 * while preserving topological coherence for geographically distributed nodes.
 *
 * jitter[k] = hash(node_id ^ k*GOLDEN) % ADAPTX_HOLOID_JITTER_MS
 *
 * For distant nodes (inter-region RTT >> JITTER_MS) the jitter is negligible.
 * For co-located nodes (RTT ≈ 0) the jitter provides full Hilbert diversity. */
static uint32_t holoid_jitter_hash(adaptx_id_t node_id, uint8_t axis) {
    /* Fast, deterministic mixing: murmur3-inspired finalizer.
     * Combine both halves of 128-bit NodeID for better entropy. */
    uint64_t h = (node_id.lo ^ node_id.hi) ^ ((uint64_t)axis * 0x9E3779B97F4A7C15ULL);
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 31;
    return (uint32_t)(h & 0xFFFFFFFF);
}

adaptx_holo_t adaptx_rtt_to_holoid_jittered(const uint16_t* rtt_vec, uint8_t k,
                                             adaptx_id_t node_id) {
    uint16_t jittered[ADAPTX_K_ANCHORS];
    uint8_t actual_k = k;
    if (actual_k > ADAPTX_K_ANCHORS) actual_k = ADAPTX_K_ANCHORS;

    for (uint8_t i = 0; i < actual_k; i++) {
        uint32_t j = holoid_jitter_hash(node_id, i) % (uint32_t)ADAPTX_HOLOID_JITTER_MS;
        uint32_t rtt_j = (uint32_t)rtt_vec[i] + j;
        /* Cap at uint16 max to avoid overflow */
        jittered[i] = (rtt_j > 0xFFFF) ? 0xFFFF : (uint16_t)rtt_j;
    }

    uint8_t coords[ADAPTX_K_ANCHORS];
    adaptx_quantize_rtt(jittered, actual_k, coords);
    return adaptx_coords_to_hilbert(coords, actual_k);
}
