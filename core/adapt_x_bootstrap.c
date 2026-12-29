/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Bootstrap State Machine
 *
 * Handles node entry into the network:
 *   INIT → JOINING → DISCOVERING → COMPUTING → ONLINE
 *
 * On incoming JOIN from another node:
 *   → responds with NEIGHBORS list
 *
 * This module is called from adapt_x_node.c (tick + on_receive dispatchers).
 */

#include "adapt_x.h"
#include <string.h>

/* ═══════════════════════════════════════════
 * Forward declarations for node internals
 * (defined in adapt_x_node.c, used here)
 * ═══════════════════════════════════════════ */

/* Internal node struct accessors — bootstrap needs to:
 *   - read/write state, seeds, anchors
 *   - push packets to outbox
 * We use the public API + exported helpers for this.
 *
 * Since bootstrap is linked in the same compilation unit,
 * we access the node struct directly via the header.
 */

/* ═══════════════════════════════════════════
 * Bootstrap: handle incoming JOIN
 *
 * When a new node sends JOIN to us, we respond with:
 *   1. NEIGHBORS — our neighbor list
 *   2. ANCHOR_RSP — RTT to our anchors (if we have them)
 * ═══════════════════════════════════════════ */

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
    uint16_t* out_len)
{
    /* Parse JOIN */
    adaptx_id_t  joiner_node_id;
    adaptx_holo_t joiner_holo_id;
    uint8_t       joiner_dev_class;

    if (adaptx_wire_read_join(join_data, join_len,
                               &joiner_node_id, &joiner_holo_id,
                               &joiner_dev_class) < 0) {
        return -1;
    }

    /* Add the joiner as a neighbor (with unknown RTT initially).
     * Capability flags come from the JOIN device class (phase 1). */
    adaptx_nb_add(my_table, joiner_holo_id, joiner_node_id.lo, 0, 0, 0,
                  adaptx_dc_cap_flags(joiner_dev_class), 0);
    adaptx_chord_update_successor(my_table);

    /* Build NEIGHBORS response with our current neighbors.
     * We prepend ourselves as entry[0] so the joiner always learns at least one
     * reachable peer (us), even if our neighbor table is empty (bootstrap edge case).
     * This fixes the case where N0 has no neighbors yet when N1 first joins. */
    uint32_t src_id = (uint32_t)(my_node_id.lo & 0xFFFFFFFF)
                    ^ (uint32_t)(my_node_id.lo >> 32)
                    ^ (uint32_t)(my_node_id.hi & 0xFFFFFFFF)
                    ^ (uint32_t)(my_node_id.hi >> 32);

    /* Build combined table: self first, then our neighbors */
    adaptx_neighbor_t combined[ADAPTX_MAX_NEIGHBORS + 1];
    memset(combined, 0, sizeof(combined));
    combined[0].holo_id   = my_holo_id;
    combined[0].rtt_ema   = 0;
    combined[0].load      = 0;
    combined[0].curvature = 0;
    combined[0].flags     = adaptx_dc_cap_flags(my_device_class);
    combined[0].subnet_id = 0;
    combined[0].last_seen = 0;
    combined[0].node_id_lo = my_node_id.lo;
    uint8_t combined_addrs[ADAPTX_MAX_NEIGHBORS + 1][ADAPTX_ADDR_SIZE];
    uint8_t combined_addr_lens[ADAPTX_MAX_NEIGHBORS + 1];
    memset(combined_addrs, 0, sizeof(combined_addrs));
    memset(combined_addr_lens, 0, sizeof(combined_addr_lens));

    uint8_t combined_count = 1;
    /* Only advertise referrals with a usable endpoint. Address-less entries
     * cannot be contacted and would waste the receiver's limited neighbor slots. */
    for (uint8_t ci = 0; ci < my_table->count && combined_count < ADAPTX_MAX_NEIGHBORS + 1; ci++) {
        if (ADAPTX_HOLO_EQ(my_table->entries[ci].holo_id, joiner_holo_id)) continue;
        uint8_t al = neighbor_addr_lens ? neighbor_addr_lens[ci] : 0;
        if ((al != ADAPTX_ADDR_SIZE_V4 && al != ADAPTX_ADDR_SIZE_V6) ||
            al > ADAPTX_ADDR_SIZE || !neighbor_addrs) continue;

        combined[combined_count] = my_table->entries[ci];
        memcpy(combined_addrs[combined_count], neighbor_addrs[ci], al);
        combined_addr_lens[combined_count] = al;
        combined_count++;
    }

    /* The wire encoder fits as many variable-length IPv4/IPv6 referrals as
     * the actual response buffer permits for this platform profile. */
    int32_t nb_len = adaptx_wire_write_neighbors_addrs(out_buf, out_buf_len,
                                                        src_id, combined,
                                                        (const uint8_t (*)[ADAPTX_ADDR_SIZE])combined_addrs,
                                                        combined_addr_lens,
                                                        combined_count);
    if (nb_len < 0) return -1;

    *out_len = (uint16_t)nb_len;
    return 0; /* success */
}

/* ═══════════════════════════════════════════
 * Bootstrap: compute HoloID from anchor RTTs
 *
 * Called when we have received RTT measurements
 * from K anchor nodes.
 * ═══════════════════════════════════════════ */

adaptx_holo_t adaptx_bootstrap_compute_holoid(
    const uint16_t* anchor_rtts,
    uint8_t k)
{
    return adaptx_rtt_to_holoid(anchor_rtts, k);
}

/* ═══════════════════════════════════════════
 * Bootstrap: generate ANCHOR_RSP for a peer
 *
 * If we know our anchor RTTs, send them to
 * a newly joined node so it can compute its HoloID.
 * ═══════════════════════════════════════════ */

int32_t adaptx_bootstrap_write_anchor_rsp(
    uint8_t* buf, uint16_t buf_len,
    uint32_t src_id,
    const adaptx_holo_t* anchor_ids,
    const uint16_t* anchor_rtts,
    uint8_t k)
{
    /* ANCHOR_RSP wire format uses uint64_t (truncated lo word) for compact beacons.
     * Extract lo words into a temporary array. */
    uint64_t ids64[ADAPTX_K_ANCHORS];
    if (k > ADAPTX_K_ANCHORS) k = ADAPTX_K_ANCHORS;
    for (uint8_t i = 0; i < k; i++) ids64[i] = anchor_ids[i].lo;
    return adaptx_wire_write_anchor_rsp(buf, buf_len, src_id, ids64, anchor_rtts, k);
}

/* Note: adaptx_bootstrap_step and adaptx_bootstrap_seed_keepalive
 * are defined in adapt_x_node_bootstrap.c which is #included at the
 * end of adapt_x_node.c to access static helpers and full struct. */
