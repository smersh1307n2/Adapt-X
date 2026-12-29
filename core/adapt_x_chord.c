/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Chord Ring
 * Ring position, distance, successor lookup.
 * Updated for 128-bit HoloID support.
 */

#include "adapt_x.h"

/* === Ring position from 128-bit HoloID === */
/*
 * Uses upper 32 bits of the hi word of HoloID as ring position.
 * This gives uniform distribution on the ring.
 */
uint32_t adaptx_ring_position(adaptx_holo_t id) {
    /* Use upper 32 bits of hi word */
    return (uint32_t)(id.hi >> 32);
}

/* === Ring position from NodeID (LAN fallback) === */
/*
 * Uses upper 32 bits of node_id_lo. This preserves uniformity for
 * LAN/embedded scenarios where RTT/Hilbert is not available.
 */
uint32_t adaptx_ring_position_from_node_id(uint64_t node_id_lo) {
    return (uint32_t)(node_id_lo >> 32);
}

/* === Clockwise distance on the ring === */
/*
 * Distance from 'from' to 'to' going clockwise.
 * Ring is [0, 2^32). Wraps around.
 */
uint32_t adaptx_ring_distance(uint32_t from, uint32_t to) {
    if (to >= from) {
        return to - from;
    } else {
        return (0xFFFFFFFF - from) + to + 1;
    }
}

/* === Find closest neighbor to target_ring_pos on the ring === */
/*
 * Returns index in neighbor table, or -1 if no neighbors.
 * Uses clockwise distance: smaller = closer.
 */
int32_t adaptx_chord_closest(const adaptx_neighbor_table_t* table,
                              uint32_t my_ring_pos,
                              uint32_t target_ring_pos) {
    if (table->count == 0) return -1;

    uint32_t my_dist = adaptx_ring_distance(my_ring_pos, target_ring_pos);
    int32_t best_idx = -1;
    uint32_t best_dist = my_dist;  /* Only consider neighbors closer than us */

    for (uint8_t i = 0; i < table->count; i++) {
        uint32_t nb_ring;
        if (table->ring_mode == 1) {
            /* In NodeID ring mode, skip neighbors without known node_id_lo.
             * Using HoloID as fallback causes routing loops because HoloID
             * ring position is unrelated to NodeID ring ordering. */
            if (table->entries[i].node_id_lo == 0) continue;
            nb_ring = adaptx_ring_position_from_node_id(table->entries[i].node_id_lo);
        } else {
            nb_ring = adaptx_ring_position(table->entries[i].holo_id);
        }
        uint32_t nb_dist = adaptx_ring_distance(nb_ring, target_ring_pos);

        if (nb_dist < best_dist) {
            best_dist = nb_dist;
            best_idx = i;
        }
    }

    return best_idx;
}

/* === Update ring successor in neighbor table === */
/*
 * Ring successor = neighbor whose ring_position is closest
 * clockwise from my_ring_pos.
 */
void adaptx_chord_update_successor(adaptx_neighbor_table_t* table) {
    if (table->count == 0) {
        table->ring_successor_idx = -1;
        return;
    }

    uint32_t my_pos = table->ring_position;
    int8_t best_idx = -1;
    uint32_t best_dist = 0xFFFFFFFF;

    for (uint8_t i = 0; i < table->count; i++) {
        uint32_t nb_pos;
        if (table->ring_mode == 1) {
            /* In NodeID ring mode, skip neighbors without known node_id_lo. */
            if (table->entries[i].node_id_lo == 0) continue;
            nb_pos = adaptx_ring_position_from_node_id(table->entries[i].node_id_lo);
        } else {
            nb_pos = adaptx_ring_position(table->entries[i].holo_id);
        }
        uint32_t dist = adaptx_ring_distance(my_pos, nb_pos);

        if (dist > 0 && dist < best_dist) {
            best_dist = dist;
            best_idx = (int8_t)i;
        }
    }

    table->ring_successor_idx = best_idx;
}
