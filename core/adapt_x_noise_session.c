/* SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2027 Smersh
 */
#include "adapt_x_noise_session.h"
#include <string.h>

void adaptx_noise_session_init(adaptx_noise_session_t *s) {
    if (!s) return;
    memset(s, 0, sizeof(*s));
    s->tx_sequence = 1;
}

uint8_t *adaptx_noise_session_handshake_state_ptr(adaptx_noise_session_t *s) {
    return s ? s->candidate_handshake_state : NULL;
}

void adaptx_noise_session_clear_handshake_state(adaptx_noise_session_t *s) {
    if (!s) return;
    volatile uint8_t *p = s->candidate_handshake_state;
    for (size_t i = 0; i < sizeof(s->candidate_handshake_state); ++i) p[i] = 0;
}

int32_t adaptx_noise_session_stage_keys(adaptx_noise_session_t *s, const uint8_t tx[32], const uint8_t rx[32]) {
    if (!s || !tx || !rx) return 0;
    memcpy(s->candidate_tx_key, tx, 32);
    memcpy(s->candidate_rx_key, rx, 32);
    s->candidate_keys_valid = 1;
    return 1;
}
int32_t adaptx_noise_session_copy_tx_key(const adaptx_noise_session_t *s, uint8_t out[32]) {
    if (!s || !out || !s->active) return 0;
    memcpy(out, s->active_tx_key, 32);
    return 1;
}
int32_t adaptx_noise_session_copy_rx_key(const adaptx_noise_session_t *s, uint8_t out[32]) {
    if (!s || !out || !s->active) return 0;
    memcpy(out, s->active_rx_key, 32);
    return 1;
}
void adaptx_noise_session_commit(adaptx_noise_session_t *s) {
    if (!s) return;
    if (s->candidate_keys_valid) {
        memcpy(s->active_tx_key, s->candidate_tx_key, 32);
        memcpy(s->active_rx_key, s->candidate_rx_key, 32);
    }
    volatile uint8_t *candidate_tx = s->candidate_tx_key;
    volatile uint8_t *candidate_rx = s->candidate_rx_key;
    for (size_t i = 0; i < sizeof(s->candidate_tx_key); ++i) candidate_tx[i] = 0;
    for (size_t i = 0; i < sizeof(s->candidate_rx_key); ++i) candidate_rx[i] = 0;
    s->candidate_keys_valid = 0;
    if (s->pending_remote_boot_nonce != 0) {
        s->remote_boot_nonce = s->pending_remote_boot_nonce;
        s->pending_remote_boot_nonce = 0;
    }
    /* Called only after authenticated handshake success. This is intentionally
     * the only transition that resets replay/sequence state during rekey. */
    s->tx_sequence = 1;
    s->rx_highest = 0;
    s->rx_bitmap = 0;
    s->rx_initialized = 0;
    s->hello_sent = 0;
    s->initiator_pending = 0;
    s->handshake_retries = 0;
    s->restart_pending = 0;
    s->rekey_started = 0;
    s->responder_attempt_started = 0;
    s->last_hello_ms = 0;
    s->last_message1_ms = 0;
    s->last_rekey_ms = 0;
    s->last_responder_ms = 0;
    memset(s->cached_m1, 0, sizeof(s->cached_m1));
    memset(s->cached_m2, 0, sizeof(s->cached_m2));
    s->cached_m1_len = 0;
    s->cached_m2_len = 0;
    adaptx_noise_session_clear_handshake_state(s);
    memset(s->pending_m1, 0, sizeof(s->pending_m1));
    s->pending_m1_len = 0;
    s->active = 1;
}

void adaptx_noise_session_deactivate(adaptx_noise_session_t *s) {
    if (!s) return;
    s->active = 0;
    volatile uint8_t *key_buffers[] = { s->active_tx_key, s->active_rx_key, s->candidate_tx_key, s->candidate_rx_key };
    const size_t key_sizes[] = { sizeof(s->active_tx_key), sizeof(s->active_rx_key), sizeof(s->candidate_tx_key), sizeof(s->candidate_rx_key) };
    for (size_t k = 0; k < 4; ++k)
        for (size_t i = 0; i < key_sizes[k]; ++i) key_buffers[k][i] = 0;
    s->candidate_keys_valid = 0;
    s->pending_remote_boot_nonce = 0;
    s->tx_sequence = 1;
    s->rx_highest = 0;
    s->rx_bitmap = 0;
    s->rx_initialized = 0;
    s->hello_sent = 0;
    s->initiator_pending = 0;
    s->handshake_retries = 0;
    s->restart_pending = 0;
    s->rekey_started = 0;
    s->responder_attempt_started = 0;
    s->last_hello_ms = 0;
    s->last_message1_ms = 0;
    s->last_rekey_ms = 0;
    s->last_responder_ms = 0;
    memset(s->cached_m1, 0, sizeof(s->cached_m1));
    memset(s->cached_m2, 0, sizeof(s->cached_m2));
    s->cached_m1_len = 0;
    s->cached_m2_len = 0;
    adaptx_noise_session_clear_handshake_state(s);
    memset(s->pending_m1, 0, sizeof(s->pending_m1));
    s->pending_m1_len = 0;
}

int32_t adaptx_noise_session_set_remote_identity(adaptx_noise_session_t *s,
    uint64_t remote_node_id, const uint8_t remote_static_public[32]) {
    if (!s || remote_node_id == 0 || !remote_static_public) return 0;
    if (s->remote_node_id != 0) {
        uint8_t diff = 0;
        if (s->remote_node_id != remote_node_id) return 0;
        for (size_t i = 0; i < 32; ++i)
            diff |= (uint8_t)(s->remote_static_public[i] ^ remote_static_public[i]);
        if (diff != 0) return 0;
    }
    s->remote_node_id = remote_node_id;
    memcpy(s->remote_static_public, remote_static_public, 32);
    return 1;
}

void adaptx_noise_session_clear_remote_identity(adaptx_noise_session_t *s) {
    if (!s) return;
    s->remote_node_id = 0;
    s->remote_boot_nonce = 0;
    s->pending_remote_boot_nonce = 0;
    volatile uint8_t *p = s->remote_static_public;
    for (size_t i = 0; i < sizeof(s->remote_static_public); ++i) p[i] = 0;
}

uint64_t adaptx_noise_session_remote_node_id(const adaptx_noise_session_t *s) {
    return s ? s->remote_node_id : 0;
}
uint64_t adaptx_noise_session_remote_boot_nonce(const adaptx_noise_session_t *s) {
    return s ? s->remote_boot_nonce : 0;
}
void adaptx_noise_session_set_remote_boot_nonce(adaptx_noise_session_t *s, uint64_t nonce) {
    if (s) s->remote_boot_nonce = nonce;
}
uint64_t adaptx_noise_session_pending_remote_boot_nonce(const adaptx_noise_session_t *s) {
    return s ? s->pending_remote_boot_nonce : 0;
}
void adaptx_noise_session_set_pending_remote_boot_nonce(adaptx_noise_session_t *s, uint64_t nonce) {
    if (s) s->pending_remote_boot_nonce = nonce;
}
int32_t adaptx_noise_session_copy_remote_static_public(const adaptx_noise_session_t *s,
    uint8_t out[32]) {
    if (!s || !out || s->remote_node_id == 0) return 0;
    memcpy(out, s->remote_static_public, 32);
    return 1;
}

int32_t adaptx_noise_session_next_tx(adaptx_noise_session_t *s,
                                     uint64_t *out_sequence) {
    if (!s || !out_sequence || !s->active || s->tx_sequence == UINT64_MAX)
        return 0;
    *out_sequence = s->tx_sequence++;
    return 1;
}

int32_t adaptx_noise_session_replay_allowed(const adaptx_noise_session_t *s,
                                            uint64_t sequence) {
    if (!s || !s->active) return 0;
    if (!s->rx_initialized || sequence > s->rx_highest) return 1;
    uint64_t delta = s->rx_highest - sequence;
    if (delta >= 64) return 0;
    return (s->rx_bitmap & (UINT64_C(1) << delta)) == 0;
}

int32_t adaptx_noise_session_replay_commit(adaptx_noise_session_t *s,
                                           uint64_t sequence) {
    if (!adaptx_noise_session_replay_allowed(s, sequence)) return 0;
    if (!s->rx_initialized) {
        s->rx_initialized = 1;
        s->rx_highest = sequence;
        s->rx_bitmap = 1;
    } else if (sequence > s->rx_highest) {
        uint64_t shift = sequence - s->rx_highest;
        s->rx_bitmap = shift >= 64 ? 1 : (s->rx_bitmap << shift) | 1;
        s->rx_highest = sequence;
    } else {
        s->rx_bitmap |= UINT64_C(1) << (s->rx_highest - sequence);
    }
    return 1;
}


int32_t adaptx_noise_session_hello_due(const adaptx_noise_session_t *s,
                                       uint64_t now_ms, uint64_t interval_ms) {
    return s && (!s->hello_sent || now_ms - s->last_hello_ms >= interval_ms);
}

void adaptx_noise_session_mark_hello_sent(adaptx_noise_session_t *s,
                                          uint64_t now_ms) {
    if (!s) return;
    s->hello_sent = 1;
    s->last_hello_ms = now_ms;
}

void adaptx_noise_session_begin_initiator(adaptx_noise_session_t *s) {
    if (!s) return;
    s->initiator_pending = 1;
    s->handshake_retries = 0;
    s->last_message1_ms = 0;
}

void adaptx_noise_session_cancel_initiator(adaptx_noise_session_t *s) {
    if (!s) return;
    volatile uint8_t *candidate_tx = s->candidate_tx_key;
    volatile uint8_t *candidate_rx = s->candidate_rx_key;
    for (size_t i = 0; i < 32; ++i) { candidate_tx[i] = 0; candidate_rx[i] = 0; }
    s->candidate_keys_valid = 0;
    adaptx_noise_session_clear_handshake_state(s);
    memset(s->pending_m1, 0, sizeof(s->pending_m1));
    s->pending_m1_len = 0;
    s->initiator_pending = 0;
    s->handshake_retries = 0;
    s->last_message1_ms = 0;
}

int32_t adaptx_noise_session_set_pending_message1(adaptx_noise_session_t *s,
    const uint8_t *m1, uint16_t m1_len) {
    if (!s || !m1 || m1_len == 0 || m1_len > ADAPTX_NOISE_PENDING_M1_MAX) return 0;
    memset(s->pending_m1, 0, sizeof(s->pending_m1));
    memcpy(s->pending_m1, m1, m1_len);
    s->pending_m1_len = m1_len;
    return 1;
}

uint16_t adaptx_noise_session_copy_pending_message1(const adaptx_noise_session_t *s,
    uint8_t *out, uint16_t out_capacity) {
    if (!s || !s->initiator_pending || !out || s->pending_m1_len == 0 ||
        s->pending_m1_len > out_capacity) return 0;
    memcpy(out, s->pending_m1, s->pending_m1_len);
    return s->pending_m1_len;
}

void adaptx_noise_session_mark_message1_sent(adaptx_noise_session_t *s,
                                             uint64_t now_ms) {
    if (!s || !s->initiator_pending) return;
    if (s->handshake_retries < UINT8_MAX) s->handshake_retries++;
    s->last_message1_ms = now_ms;
}

int32_t adaptx_noise_session_note_remote_restart(adaptx_noise_session_t *s,
                                                 uint64_t now_ms,
                                                 uint64_t cooldown_ms) {
    if (!s || !s->active || s->initiator_pending) return 0;
    if (s->restart_pending && s->rekey_started &&
        now_ms - s->last_rekey_ms < cooldown_ms) return 0;
    s->restart_pending = 1;
    s->rekey_started = 1;
    s->last_rekey_ms = now_ms;
    s->responder_attempt_started = 0;
    s->last_responder_ms = 0;
    return 1;
}

int32_t adaptx_noise_session_responder_allowed(adaptx_noise_session_t *s,
                                               uint64_t now_ms,
                                               uint64_t ttl_ms,
                                               uint64_t cooldown_ms) {
    if (!s || !s->active || !s->restart_pending) return 0;
    if (s->rekey_started && now_ms - s->last_rekey_ms >= ttl_ms) {
        s->restart_pending = 0;
        s->rekey_started = 0;
        s->responder_attempt_started = 0;
        s->last_responder_ms = 0;
        s->pending_remote_boot_nonce = 0;
        return 0;
    }
    if (s->responder_attempt_started &&
        now_ms - s->last_responder_ms < cooldown_ms) return 0;
    s->last_responder_ms = now_ms;
    s->responder_attempt_started = 1;
    return 1;
}

uint32_t adaptx_noise_session_maintenance(adaptx_noise_session_t *s,
                                          uint64_t now_ms,
                                          int32_t remote_key_known) {
    if (!s) return 0;
    if (s->initiator_pending) {
        uint64_t retry_ms = (s->active && s->restart_pending &&
                             s->handshake_retries > 5u) ? 2000u : 1000u;
        if (now_ms - s->last_message1_ms < retry_ms) return 0;
        if (s->handshake_retries >= 5u && !s->active)
            return ADAPTX_NOISE_MAINT_RESET;
        if (s->active && s->restart_pending && s->handshake_retries >= 10u)
            return ADAPTX_NOISE_MAINT_CANCEL_REKEY;
        return ADAPTX_NOISE_MAINT_RETRY_M1 |
               ((s->active && s->restart_pending) ? ADAPTX_NOISE_MAINT_SEND_HELLO : 0u);
    }
    if (s->active) {
        if (s->restart_pending && s->rekey_started &&
            now_ms - s->last_rekey_ms >= 10000u)
            return ADAPTX_NOISE_MAINT_EXPIRE_RESTART;
        return 0;
    }
    if (remote_key_known && adaptx_noise_session_hello_due(s, now_ms, 1000u))
        return ADAPTX_NOISE_MAINT_SEND_HELLO;
    return 0;
}

int32_t adaptx_noise_session_is_active(const adaptx_noise_session_t *s) {
    return s && s->active;
}
int32_t adaptx_noise_session_is_initiator_pending(const adaptx_noise_session_t *s) {
    return s && s->initiator_pending;
}
int32_t adaptx_noise_session_is_restart_pending(const adaptx_noise_session_t *s) {
    return s && s->restart_pending;
}
void adaptx_noise_session_clear_restart(adaptx_noise_session_t *s) {
    if (!s) return;
    s->restart_pending = 0;
    s->rekey_started = 0;
    s->responder_attempt_started = 0;
    s->last_rekey_ms = 0;
    s->last_responder_ms = 0;
    s->pending_remote_boot_nonce = 0;
}
uint32_t adaptx_noise_session_retry_count(const adaptx_noise_session_t *s) {
    return s ? s->handshake_retries : 0u;
}

int32_t adaptx_noise_session_cache_responder_messages(adaptx_noise_session_t *s,
    const uint8_t *m1, uint16_t m1_len, const uint8_t *m2, uint16_t m2_len) {
    if (!s || !s->active || !m1 || !m2 || m1_len == 0 ||
        m1_len > ADAPTX_NOISE_CACHED_M1_MAX || m2_len == 0 ||
        m2_len > ADAPTX_NOISE_CACHED_M2_MAX) return 0;
    memset(s->cached_m1, 0, sizeof(s->cached_m1));
    memset(s->cached_m2, 0, sizeof(s->cached_m2));
    memcpy(s->cached_m1, m1, m1_len);
    memcpy(s->cached_m2, m2, m2_len);
    s->cached_m1_len = m1_len;
    s->cached_m2_len = m2_len;
    return 1;
}

uint16_t adaptx_noise_session_copy_cached_message2(const adaptx_noise_session_t *s,
    const uint8_t *m1, uint16_t m1_len, uint8_t *out, uint16_t out_capacity) {
    if (!s || !s->active || !m1 || !out || m1_len == 0 ||
        s->cached_m1_len != m1_len || s->cached_m2_len == 0 ||
        s->cached_m2_len > out_capacity) return 0;
    uint8_t difference = 0;
    for (uint16_t i = 0; i < m1_len; ++i)
        difference |= (uint8_t)(s->cached_m1[i] ^ m1[i]);
    if (difference != 0) return 0;
    memcpy(out, s->cached_m2, s->cached_m2_len);
    return s->cached_m2_len;
}

#ifndef ADAPTX_PLATFORM_ESP32
static adaptx_noise_session_t g_noise_session_slots[ADAPTX_NOISE_SESSION_SLOT_COUNT];
static uint8_t g_noise_session_slot_initialized[ADAPTX_NOISE_SESSION_SLOT_COUNT];

int adaptx_noise_session_slot_init(uint32_t slot) {
    if (slot >= ADAPTX_NOISE_SESSION_SLOT_COUNT) return 0;
    adaptx_noise_session_init(&g_noise_session_slots[slot]);
    g_noise_session_slot_initialized[slot] = 1u;
    return 1;
}
int adaptx_noise_session_slot_deactivate(uint32_t slot) {
    if (slot >= ADAPTX_NOISE_SESSION_SLOT_COUNT || !g_noise_session_slot_initialized[slot]) return 0;
    adaptx_noise_session_deactivate(&g_noise_session_slots[slot]);
    return 1;
}
int adaptx_noise_session_slot_set_remote_identity(uint32_t slot, uint64_t node_id, const uint8_t *key) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_set_remote_identity(&g_noise_session_slots[slot], node_id, key) : 0;
}
void adaptx_noise_session_slot_clear_remote_identity(uint32_t slot) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_clear_remote_identity(&g_noise_session_slots[slot]);
}
uint64_t adaptx_noise_session_slot_remote_node_id(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_remote_node_id(&g_noise_session_slots[slot]) : 0;
}
uint64_t adaptx_noise_session_slot_remote_boot_nonce(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_remote_boot_nonce(&g_noise_session_slots[slot]) : 0;
}
void adaptx_noise_session_slot_set_remote_boot_nonce(uint32_t slot, uint64_t nonce) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_set_remote_boot_nonce(&g_noise_session_slots[slot], nonce);
}
uint64_t adaptx_noise_session_slot_pending_remote_boot_nonce(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_pending_remote_boot_nonce(&g_noise_session_slots[slot]) : 0;
}
void adaptx_noise_session_slot_set_pending_remote_boot_nonce(uint32_t slot, uint64_t nonce) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_set_pending_remote_boot_nonce(&g_noise_session_slots[slot], nonce);
}
int32_t adaptx_noise_session_slot_copy_remote_static_public(uint32_t slot, uint8_t *out) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_copy_remote_static_public(&g_noise_session_slots[slot], out) : 0;
}
int adaptx_noise_session_slot_commit(uint32_t slot) {
    if (slot >= ADAPTX_NOISE_SESSION_SLOT_COUNT || !g_noise_session_slot_initialized[slot]) return 0;
    adaptx_noise_session_commit(&g_noise_session_slots[slot]);
    return 1;
}
int adaptx_noise_session_slot_stage_keys(uint32_t slot, const uint8_t *tx, const uint8_t *rx) { return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ? adaptx_noise_session_stage_keys(&g_noise_session_slots[slot], tx, rx) : 0; }
int adaptx_noise_session_slot_copy_tx_key(uint32_t slot, uint8_t *out) { return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ? adaptx_noise_session_copy_tx_key(&g_noise_session_slots[slot], out) : 0; }
int adaptx_noise_session_slot_copy_rx_key(uint32_t slot, uint8_t *out) { return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ? adaptx_noise_session_copy_rx_key(&g_noise_session_slots[slot], out) : 0; }

uint64_t adaptx_noise_session_slot_next_tx(uint32_t slot) {
    uint64_t sequence = 0;
    if (slot >= ADAPTX_NOISE_SESSION_SLOT_COUNT || !g_noise_session_slot_initialized[slot] ||
        !adaptx_noise_session_next_tx(&g_noise_session_slots[slot], &sequence)) return 0;
    return sequence;
}
int adaptx_noise_session_slot_replay_allowed(uint32_t slot, uint64_t sequence) {
    if (slot >= ADAPTX_NOISE_SESSION_SLOT_COUNT || !g_noise_session_slot_initialized[slot]) return 0;
    return adaptx_noise_session_replay_allowed(&g_noise_session_slots[slot], sequence);
}
int adaptx_noise_session_slot_replay_commit(uint32_t slot, uint64_t sequence) {
    if (slot >= ADAPTX_NOISE_SESSION_SLOT_COUNT || !g_noise_session_slot_initialized[slot]) return 0;
    return adaptx_noise_session_replay_commit(&g_noise_session_slots[slot], sequence);
}

int adaptx_noise_session_slot_hello_due(uint32_t slot, uint64_t now_ms, uint64_t interval_ms) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] &&
           adaptx_noise_session_hello_due(&g_noise_session_slots[slot], now_ms, interval_ms);
}
void adaptx_noise_session_slot_mark_hello_sent(uint32_t slot, uint64_t now_ms) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_mark_hello_sent(&g_noise_session_slots[slot], now_ms);
}
void adaptx_noise_session_slot_begin_initiator(uint32_t slot) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_begin_initiator(&g_noise_session_slots[slot]);
}
void adaptx_noise_session_slot_cancel_initiator(uint32_t slot) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_cancel_initiator(&g_noise_session_slots[slot]);
}
void adaptx_noise_session_slot_mark_message1_sent(uint32_t slot, uint64_t now_ms) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_mark_message1_sent(&g_noise_session_slots[slot], now_ms);
}
int adaptx_noise_session_slot_note_remote_restart(uint32_t slot, uint64_t now_ms, uint64_t cooldown_ms) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] &&
           adaptx_noise_session_note_remote_restart(&g_noise_session_slots[slot], now_ms, cooldown_ms);
}
int adaptx_noise_session_slot_responder_allowed(uint32_t slot, uint64_t now_ms, uint64_t ttl_ms, uint64_t cooldown_ms) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] &&
           adaptx_noise_session_responder_allowed(&g_noise_session_slots[slot], now_ms, ttl_ms, cooldown_ms);
}
uint32_t adaptx_noise_session_slot_maintenance(uint32_t slot, uint64_t now_ms, int remote_key_known) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
           adaptx_noise_session_maintenance(&g_noise_session_slots[slot], now_ms, remote_key_known) : 0u;
}
int adaptx_noise_session_slot_is_initiator_pending(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] &&
           adaptx_noise_session_is_initiator_pending(&g_noise_session_slots[slot]);
}
int adaptx_noise_session_slot_is_restart_pending(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] &&
           adaptx_noise_session_is_restart_pending(&g_noise_session_slots[slot]);
}
void adaptx_noise_session_slot_clear_restart(uint32_t slot) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_clear_restart(&g_noise_session_slots[slot]);
}
uint32_t adaptx_noise_session_slot_retry_count(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
           adaptx_noise_session_retry_count(&g_noise_session_slots[slot]) : 0u;
}
int adaptx_noise_session_slot_cache_responder_messages(uint32_t slot,
    const uint8_t *m1, uint16_t m1_len, const uint8_t *m2, uint16_t m2_len) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_cache_responder_messages(&g_noise_session_slots[slot], m1, m1_len, m2, m2_len) : 0;
}
uint16_t adaptx_noise_session_slot_copy_cached_message2(uint32_t slot,
    const uint8_t *m1, uint16_t m1_len, uint8_t *out, uint16_t out_capacity) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_copy_cached_message2(&g_noise_session_slots[slot], m1, m1_len, out, out_capacity) : 0;
}
uintptr_t adaptx_noise_session_slot_handshake_state_ptr(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        (uintptr_t)adaptx_noise_session_handshake_state_ptr(&g_noise_session_slots[slot]) : (uintptr_t)0;
}
void adaptx_noise_session_slot_clear_handshake_state(uint32_t slot) {
    if (slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot])
        adaptx_noise_session_clear_handshake_state(&g_noise_session_slots[slot]);
}
int adaptx_noise_session_slot_set_pending_message1(uint32_t slot,
    const uint8_t *m1, uint16_t m1_len) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_set_pending_message1(&g_noise_session_slots[slot], m1, m1_len) : 0;
}
uint16_t adaptx_noise_session_slot_copy_pending_message1(uint32_t slot,
    uint8_t *out, uint16_t out_capacity) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] ?
        adaptx_noise_session_copy_pending_message1(&g_noise_session_slots[slot], out, out_capacity) : 0;
}
int adaptx_noise_session_slot_is_active(uint32_t slot) {
    return slot < ADAPTX_NOISE_SESSION_SLOT_COUNT && g_noise_session_slot_initialized[slot] &&
           adaptx_noise_session_is_active(&g_noise_session_slots[slot]);
}
#endif /* !ADAPTX_PLATFORM_ESP32 */
