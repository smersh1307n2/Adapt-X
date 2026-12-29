/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Virtual Networks (VNET)
 *
 * Overlay groups over ADAPT-X mesh. Each node can join up to MAX_VNETS.
 * Features:
 *   - Join/Leave with flood notification (TTL=2)
 *   - Member list sync via gossip (MEMBERS_REQ/RSP)
 *   - Broadcast to all members via unicast routing
 *   - Deduplication of broadcasts via (src_holo, seq) tracking
 */

#include "adapt_x.h"

/* ═══════════════════════════════════════════
 * VNET Management
 * ═══════════════════════════════════════════ */

/* Hash vnet_id → vnet_anchor_holo (rendezvous point in Hilbert space) */
static uint64_t vnet_hash(uint64_t x) {
    x ^= x >> 17;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 31;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 32;
    return x;
}

adaptx_holo_t adaptx_vnet_anchor_holo(uint32_t vnet_id) {
    adaptx_holo_t r;
    r.lo = vnet_hash((uint64_t)vnet_id);
    r.hi = vnet_hash((uint64_t)vnet_id ^ 0xDEADBEEFCAFEBABEULL);
    return r;
}

adaptx_holo_t adaptx_vnet_anchor_holo_k(uint32_t vnet_id, uint8_t k) {
    uint64_t salt = 0x9E3779B97F4A7C15ULL * (uint64_t)(k + 1);
    adaptx_holo_t r;
    r.lo = vnet_hash(((uint64_t)vnet_id << 32) ^ salt);
    r.hi = vnet_hash(((uint64_t)vnet_id << 32) ^ salt ^ 0xFF51AFD7ED558CCDULL);
    return r;
}

/* Find VNET slot by vnet_id. Returns index or -1. */
int32_t adaptx_vnet_find(const adaptx_vnet_t* vnets, uint32_t vnet_id) {
    for (uint8_t i = 0; i < ADAPTX_MAX_VNETS; i++) {
        if (vnets[i].active && vnets[i].vnet_id == vnet_id) {
            // Note: This finds the slot regardless of is_member status
            // The is_member check should be done by caller if needed
            return i;
        }
    }
    return -1;
}

/* Find VNET slot regardless of membership (tracking allowed). */
int32_t adaptx_vnet_find_any(const adaptx_vnet_t* vnets, uint32_t vnet_id) {
    for (uint8_t i = 0; i < ADAPTX_MAX_VNETS; i++) {
        if (vnets[i].active && vnets[i].vnet_id == vnet_id) {
            return i;
        }
    }
    return -1;
}

/* Reset phase-1 state: pending queue, gather throttle, replicator. */
static void vnet_tx_reset(adaptx_vnet_t* v) {
    for (uint8_t i = 0; i < ADAPTX_VNET_TX_QUEUE; i++) {
        v->tx_queue[i].active = 0;
        v->tx_queue[i].sent_count = 0;
        v->tx_queue[i].payload_len = 0;
    }
    v->tx_count = 0;
    v->last_gather_ms = 0;
    v->last_greet_ms = 0;
    v->last_tx_retry_ms = 0;
    v->replicator_valid = 0;
}

/* Track a VNET without joining (anchor mode). */
int32_t adaptx_vnet_track(adaptx_vnet_t* vnets, uint32_t vnet_id) {
    int32_t existing = adaptx_vnet_find_any(vnets, vnet_id);
    if (existing >= 0) return existing;

    for (uint8_t i = 0; i < ADAPTX_MAX_VNETS; i++) {
        if (!vnets[i].active) {
            vnets[i].active = 1;
            vnets[i].is_member = 0;
            vnets[i].vnet_id = vnet_id;
            vnets[i].member_count = 0;
            vnets[i].bcast_seq = 0;
            vnets[i].seen_count = 0;
            vnet_tx_reset(&vnets[i]);
            for (uint8_t j = 0; j < ADAPTX_MAX_VNET_MEMBERS; j++) {
                adaptx_holo_t z = {0, 0};
                vnets[i].members[j] = z;
                vnets[i].member_last_seen[j] = 0;
            }
            return i;
        }
    }
    return -1;
}

/* Join a VNET. Allocates a slot, adds self as member.
 * Returns slot index or -1 if full. */
int32_t adaptx_vnet_join(adaptx_vnet_t* vnets, uint32_t vnet_id, adaptx_holo_t my_holo) {
    /* Check if already joined as member */
    int32_t existing = adaptx_vnet_find_any(vnets, vnet_id);
    if (existing >= 0) {
        /* Upgrade tracked slot to full member if not already */
        if (!vnets[existing].is_member) {
            vnets[existing].is_member = 1;
            /* Add self as member */
            adaptx_vnet_add_member(&vnets[existing], my_holo);
        }
        return existing;
    }

    /* Find free slot */
    int32_t slot = -1;
    int32_t tracked_slot = -1; /* tracked (is_member=0) slot — reusable */
    for (uint8_t i = 0; i < ADAPTX_MAX_VNETS; i++) {
        if (!vnets[i].active) {
            slot = i;
            break;
        }
        /* Prefer the first tracked (non-member) slot — it can be reused for members. */
        if (!vnets[i].is_member) {
            if (tracked_slot < 0) tracked_slot = i;
        }
    }
    /* If no free slot, reuse a tracked-only slot (member join has priority) */
    if (slot < 0 && tracked_slot >= 0) slot = tracked_slot;
    if (slot < 0) return -1; /* truly full — all slots are active is_member=1 */

    /* Initialize */
    adaptx_vnet_t* v = &vnets[slot];
    v->vnet_id = vnet_id;
    v->active = 1;
    v->is_member = 1;
    v->member_count = 0;
    v->bcast_seq = 0;
    v->seen_count = 0;
    v->leave_until_sec = 0;
    vnet_tx_reset(v);

    /* Clear arrays */
    for (uint8_t i = 0; i < ADAPTX_MAX_VNET_MEMBERS; i++) {
        adaptx_holo_t z = {0, 0};
        v->members[i] = z;
        v->member_last_seen[i] = 0;
    }
    for (uint8_t i = 0; i < ADAPTX_VNET_SEEN_SIZE; i++) {
        adaptx_holo_t z = {0, 0};
        v->seen_src[i] = z;
        v->seen_seq[i] = 0;
    }

    /* Add self as first member */
    v->members[0] = my_holo;
    v->member_count = 1;

    return slot;
}

/* Leave a VNET. Deactivates the slot.
 * Returns 0 on success, -1 if not found. */
int32_t adaptx_vnet_leave(adaptx_vnet_t* vnets, uint32_t vnet_id, adaptx_holo_t my_holo) {
    int32_t idx = adaptx_vnet_find(vnets, vnet_id);
    if (idx < 0) return -1;

    vnets[idx].active = 1; /* keep slot for leave grace */
    vnets[idx].is_member = 0;
    vnets[idx].member_count = 0;
    vnet_tx_reset(&vnets[idx]); /* drop pending broadcasts on leave */
    /* leave_until_sec is managed by node_vnet_leave */
    return 0;
}

/* Add a member to a VNET. Returns index >= 0 on success (added or existing),
 * and sets *is_new=1 if newly added (not a duplicate). */
int32_t adaptx_vnet_add_member_tracked(adaptx_vnet_t* vnet, adaptx_holo_t member_holo, uint8_t* is_new) {
    if (!vnet->active) { if (is_new) *is_new = 0; return -1; }

    /* Check duplicate */
    for (uint8_t i = 0; i < vnet->member_count; i++) {
        if (ADAPTX_HOLO_EQ(vnet->members[i], member_holo)) {
            if (is_new) *is_new = 0;
            return i;
        }
    }

    /* Add */
    if (vnet->member_count >= ADAPTX_MAX_VNET_MEMBERS) { if (is_new) *is_new = 0; return -1; }
    vnet->members[vnet->member_count] = member_holo;
    vnet->member_last_seen[vnet->member_count] = 0;
    int32_t result = vnet->member_count++;
    if (is_new) *is_new = 1;
    return result;
}

/* Backward-compatible version — same as adaptx_vnet_add_member_tracked with is_new=NULL */
int32_t adaptx_vnet_add_member(adaptx_vnet_t* vnet, adaptx_holo_t member_holo) {
    return adaptx_vnet_add_member_tracked(vnet, member_holo, 0);
}

/* Remove a member from a VNET. Returns 0 on success, -1 if not found. */
int32_t adaptx_vnet_remove_member(adaptx_vnet_t* vnet, adaptx_holo_t member_holo) {
    if (!vnet->active) return -1;

    for (uint8_t i = 0; i < vnet->member_count; i++) {
        if (ADAPTX_HOLO_EQ(vnet->members[i], member_holo)) {
            /* Shift down */
            for (uint8_t j = i; j < vnet->member_count - 1; j++) {
                vnet->members[j] = vnet->members[j + 1];
                vnet->member_last_seen[j] = vnet->member_last_seen[j + 1];
            }
            vnet->member_count--;
            return 0;
        }
    }
    return -1;
}

/* Check if holo_id is a member of this VNET. Returns 1 or 0. */
int32_t adaptx_vnet_is_member(const adaptx_vnet_t* vnet, adaptx_holo_t member_holo) {
    if (!vnet->active) return 0;
    for (uint8_t i = 0; i < vnet->member_count; i++) {
        if (ADAPTX_HOLO_EQ(vnet->members[i], member_holo)) return 1;
    }
    return 0;
}

/* Return a bounded sample of members for gossiping.
 * Deterministic: uses seed to pick start/stride so all nodes get diverse slices. */
uint8_t adaptx_vnet_sample_members(const adaptx_vnet_t* vnet, uint64_t seed,
                                   adaptx_holo_t* out_members, uint8_t max_out) {
    if (!vnet->active || vnet->member_count == 0 || max_out == 0) return 0;
    uint8_t count = vnet->member_count < max_out ? vnet->member_count : max_out;
    uint8_t n = vnet->member_count;
    uint8_t start = (uint8_t)(seed % n);
    uint8_t stride = (uint8_t)(((seed >> 8) | 1u) % n);
    if (stride == 0) stride = 1;
    for (uint8_t i = 0; i < count; i++) {
        uint8_t idx = (uint8_t)((start + i * stride) % n);
        out_members[i] = vnet->members[idx];
    }
    return count;
}

/* Check deduplication: have we seen this (src_holo, seq) before?
 * Returns 1 if duplicate (should drop), 0 if new (should process).
 * If new, records it in the seen ring buffer.
 *
 * Fix: dedup is keyed on (src_holo, seq) pair — each source has its own
 * sequence counter. A seq is duplicate only if we've seen the SAME src_holo
 * with seq >= this one. Different src_holo values are independent. */
int32_t adaptx_vnet_check_dedup(adaptx_vnet_t* vnet, adaptx_holo_t src_holo, uint32_t seq) {
    /* Check if already seen from this specific source */
    for (uint8_t i = 0; i < vnet->seen_count; i++) {
        if (ADAPTX_HOLO_EQ(vnet->seen_src[i], src_holo)) {
            /* Same source: check if seq is old or duplicate */
            int32_t diff = (int32_t)(seq - vnet->seen_seq[i]);
            if (diff <= 0) {
                return 1; /* duplicate or old seq from same source */
            }
            /* New seq from known source — update */
            vnet->seen_seq[i] = seq;
            return 0;
        }
    }

    /* New source — add to ring buffer */
    uint8_t slot;
    if (vnet->seen_count < ADAPTX_VNET_SEEN_SIZE) {
        slot = vnet->seen_count++;
    } else {
        /* Evict oldest (slot 0), shift down */
        for (uint8_t i = 0; i < ADAPTX_VNET_SEEN_SIZE - 1; i++) {
            vnet->seen_src[i] = vnet->seen_src[i + 1];
            vnet->seen_seq[i] = vnet->seen_seq[i + 1];
        }
        slot = ADAPTX_VNET_SEEN_SIZE - 1;
    }

    vnet->seen_src[slot] = src_holo;
    vnet->seen_seq[slot] = seq;
    return 0; /* new */
}

/* ═══════════════════════════════════════════
 * Pending multicast queue (phase 1)
 *
 * Pure table mechanics — actual sending is node-level
 * (node.c flushes via direct push or DHT route).
 * ═══════════════════════════════════════════ */

/* Enqueue a broadcast wire packet for late-joiner delivery.
 * Returns 0 on fresh enqueue, -2 if oldest slot was evicted (count it!),
 * -1 on error. The sender is pre-logged as sent. */
int32_t adaptx_vnet_tx_enqueue(adaptx_vnet_t* vnet, uint32_t vnet_id,
                               adaptx_holo_t src_holo, uint32_t seq,
                               const uint8_t* wire_pkt, uint16_t wire_len,
                               uint8_t limit, uint32_t now_ms) {
    if (!vnet->active || !wire_pkt || wire_len == 0 || wire_len > ADAPTX_MAX_PACKET)
        return -1;

    int32_t slot = -1;
    for (uint8_t i = 0; i < ADAPTX_VNET_TX_QUEUE; i++) {
        if (!vnet->tx_queue[i].active) { slot = i; break; }
    }

    int32_t rc = 0;
    if (slot < 0) {
        /* Queue full — evict oldest (ZeroTier drops from full txQueue the same way) */
        uint8_t oldest = 0;
        for (uint8_t i = 1; i < ADAPTX_VNET_TX_QUEUE; i++) {
            uint32_t age_i = now_ms - vnet->tx_queue[i].created_ms;
            uint32_t age_o = now_ms - vnet->tx_queue[oldest].created_ms;
            if (age_i > age_o) oldest = i;
        }
        slot = oldest;
        rc = -2;
    } else {
        if (vnet->tx_count < ADAPTX_VNET_TX_QUEUE) vnet->tx_count++;
    }

    adaptx_vnet_tx_t* tx = &vnet->tx_queue[slot];
    tx->active = 1;
    tx->vnet_id = vnet_id;
    tx->src_holo = src_holo;
    tx->seq = seq;
    tx->created_ms = now_ms;
    tx->limit = limit;
    tx->sent_count = 0;
    for (uint16_t i = 0; i < wire_len; i++) tx->payload[i] = wire_pkt[i];
    tx->payload_len = wire_len;
    adaptx_vnet_tx_log_sent(tx, src_holo); /* never deliver back to sender */
    return rc;
}

/* 1 if holo already received this packet, 0 otherwise. */
int32_t adaptx_vnet_tx_is_sent(const adaptx_vnet_tx_t* tx, adaptx_holo_t holo) {
    if (!tx->active) return 1;
    for (uint8_t i = 0; i < tx->sent_count; i++) {
        if (ADAPTX_HOLO_EQ(tx->sent[i], holo)) return 1;
    }
    return 0;
}

/* Log holo as served. Returns 0, or -1 if the log is saturated
 * (caller must then treat the member as served to avoid dup storms). */
int32_t adaptx_vnet_tx_log_sent(adaptx_vnet_tx_t* tx, adaptx_holo_t holo) {
    if (adaptx_vnet_tx_is_sent(tx, holo)) return 0;
    if (tx->sent_count >= ADAPTX_VNET_TX_SENTLOG) return -1;
    tx->sent[tx->sent_count++] = holo;
    return 0;
}

/* Drop expired packets. Returns expired count (caller maps to stats). */
uint32_t adaptx_vnet_tx_expire(adaptx_vnet_t* vnet, uint32_t now_ms) {
    uint32_t expired = 0;
    for (uint8_t i = 0; i < ADAPTX_VNET_TX_QUEUE; i++) {
        adaptx_vnet_tx_t* tx = &vnet->tx_queue[i];
        if (tx->active &&
            (now_ms - tx->created_ms) >= ADAPTX_VNET_BCAST_TIMEOUT_MS) {
            tx->active = 0;
            tx->sent_count = 0;
            tx->payload_len = 0;
            if (vnet->tx_count > 0) vnet->tx_count--;
            expired++;
        }
    }
    return expired;
}

/* Number of live pending packets. */
uint8_t adaptx_vnet_tx_pending(const adaptx_vnet_t* vnet) {
    return vnet->tx_count;
}
