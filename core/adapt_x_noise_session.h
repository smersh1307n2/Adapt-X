/* SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2027 Smersh
 * Shared Noise transport session primitives. No platform dependencies.
 */
#ifndef ADAPTX_NOISE_SESSION_H
#define ADAPTX_NOISE_SESSION_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define ADAPTX_NOISE_CACHED_M1_MAX 128u
#define ADAPTX_NOISE_CACHED_M2_MAX 524u
#define ADAPTX_NOISE_HANDSHAKE_STATE_SIZE 256u
#define ADAPTX_NOISE_PENDING_M1_MAX 128u

typedef struct {
    uint64_t remote_node_id;
    uint64_t remote_boot_nonce;
    uint64_t pending_remote_boot_nonce;
    uint8_t remote_static_public[32];
    uint8_t active_tx_key[32];
    uint8_t active_rx_key[32];
    uint8_t candidate_tx_key[32];
    uint8_t candidate_rx_key[32];
    uint64_t tx_sequence;
    uint64_t rx_highest;
    uint64_t rx_bitmap;
    uint8_t active;
    uint8_t candidate_keys_valid;
    uint8_t rx_initialized;
    uint8_t hello_sent;
    uint8_t initiator_pending;
    uint8_t handshake_retries;
    uint8_t restart_pending;
    uint8_t rekey_started;
    uint8_t responder_attempt_started;
    uint64_t last_hello_ms;
    uint64_t last_message1_ms;
    uint64_t last_rekey_ms;
    uint64_t last_responder_ms;
    uint16_t cached_m1_len;
    uint16_t cached_m2_len;
    uint8_t cached_m1[ADAPTX_NOISE_CACHED_M1_MAX];
    uint8_t cached_m2[ADAPTX_NOISE_CACHED_M2_MAX];
    uint8_t candidate_handshake_state[ADAPTX_NOISE_HANDSHAKE_STATE_SIZE];
    uint16_t pending_m1_len;
    uint8_t pending_m1[ADAPTX_NOISE_PENDING_M1_MAX];
} adaptx_noise_session_t;

/* A session becomes active only after an authenticated IK handshake commits.
 * Commit is the sole operation that resets sequence/replay state for rekey. */
void adaptx_noise_session_init(adaptx_noise_session_t *session);
void adaptx_noise_session_commit(adaptx_noise_session_t *session);
int32_t adaptx_noise_session_stage_keys(adaptx_noise_session_t *session, const uint8_t tx[32], const uint8_t rx[32]);
int32_t adaptx_noise_session_copy_tx_key(const adaptx_noise_session_t *session, uint8_t out[32]);
int32_t adaptx_noise_session_copy_rx_key(const adaptx_noise_session_t *session, uint8_t out[32]);
void adaptx_noise_session_deactivate(adaptx_noise_session_t *session);
int32_t adaptx_noise_session_set_remote_identity(adaptx_noise_session_t *session,
    uint64_t remote_node_id, const uint8_t remote_static_public[32]);
void adaptx_noise_session_clear_remote_identity(adaptx_noise_session_t *session);
uint64_t adaptx_noise_session_remote_node_id(const adaptx_noise_session_t *session);
uint64_t adaptx_noise_session_remote_boot_nonce(const adaptx_noise_session_t *session);
void adaptx_noise_session_set_remote_boot_nonce(adaptx_noise_session_t *session, uint64_t nonce);
uint64_t adaptx_noise_session_pending_remote_boot_nonce(const adaptx_noise_session_t *session);
void adaptx_noise_session_set_pending_remote_boot_nonce(adaptx_noise_session_t *session, uint64_t nonce);
int32_t adaptx_noise_session_copy_remote_static_public(const adaptx_noise_session_t *session,
    uint8_t out[32]);
uint8_t *adaptx_noise_session_handshake_state_ptr(adaptx_noise_session_t *session);
void adaptx_noise_session_clear_handshake_state(adaptx_noise_session_t *session);
int32_t adaptx_noise_session_set_pending_message1(adaptx_noise_session_t *session,
    const uint8_t *message1, uint16_t message1_len);
uint16_t adaptx_noise_session_copy_pending_message1(const adaptx_noise_session_t *session,
    uint8_t *out, uint16_t out_capacity);

/* Returns 1 and reserves the next sequence, or 0 if inactive/exhausted. */
int32_t adaptx_noise_session_next_tx(adaptx_noise_session_t *session,
                                     uint64_t *out_sequence);

/* Check before AEAD verification; commit only after successful authentication.
 * A 64-packet sliding replay window is shared by all platform adapters. */
int32_t adaptx_noise_session_replay_allowed(const adaptx_noise_session_t *session,
                                            uint64_t sequence);
int32_t adaptx_noise_session_replay_commit(adaptx_noise_session_t *session,
                                           uint64_t sequence);

/* Shared monotonic timer/state machine. All times are milliseconds from a
 * platform-supplied monotonic clock; the core never reads a clock itself. */
#define ADAPTX_NOISE_ACTIVE_REKEY_COOLDOWN_MS 2000u
#define ADAPTX_NOISE_ACTIVE_REKEY_TTL_MS 10000u
#define ADAPTX_NOISE_ACTIVE_RESPONDER_COOLDOWN_MS 1000u

#define ADAPTX_NOISE_MAINT_RETRY_M1       0x01u
#define ADAPTX_NOISE_MAINT_SEND_HELLO     0x02u
#define ADAPTX_NOISE_MAINT_RESET          0x04u
#define ADAPTX_NOISE_MAINT_CANCEL_REKEY   0x08u
#define ADAPTX_NOISE_MAINT_EXPIRE_RESTART 0x10u

int32_t adaptx_noise_session_hello_due(const adaptx_noise_session_t *session,
                                       uint64_t now_ms, uint64_t interval_ms);
void adaptx_noise_session_mark_hello_sent(adaptx_noise_session_t *session,
                                          uint64_t now_ms);
void adaptx_noise_session_begin_initiator(adaptx_noise_session_t *session);
void adaptx_noise_session_cancel_initiator(adaptx_noise_session_t *session);
void adaptx_noise_session_mark_message1_sent(adaptx_noise_session_t *session,
                                             uint64_t now_ms);
int32_t adaptx_noise_session_note_remote_restart(adaptx_noise_session_t *session,
                                                 uint64_t now_ms,
                                                 uint64_t cooldown_ms);
int32_t adaptx_noise_session_responder_allowed(adaptx_noise_session_t *session,
                                               uint64_t now_ms,
                                               uint64_t ttl_ms,
                                               uint64_t cooldown_ms);
uint32_t adaptx_noise_session_maintenance(adaptx_noise_session_t *session,
                                          uint64_t now_ms,
                                          int32_t remote_key_known);
int32_t adaptx_noise_session_is_active(const adaptx_noise_session_t *session);
int32_t adaptx_noise_session_is_initiator_pending(const adaptx_noise_session_t *session);
int32_t adaptx_noise_session_is_restart_pending(const adaptx_noise_session_t *session);
void adaptx_noise_session_clear_restart(adaptx_noise_session_t *session);
uint32_t adaptx_noise_session_retry_count(const adaptx_noise_session_t *session);

/* Exact responder retransmission cache. M2 is the complete AXM2 datagram. */
int32_t adaptx_noise_session_cache_responder_messages(adaptx_noise_session_t *session,
    const uint8_t *message1, uint16_t message1_len,
    const uint8_t *message2, uint16_t message2_len);
uint16_t adaptx_noise_session_copy_cached_message2(const adaptx_noise_session_t *session,
    const uint8_t *message1, uint16_t message1_len,
    uint8_t *out, uint16_t out_capacity);

/* Fixed-slot adapter API for runtimes (e.g. WASM/.NET) that cannot retain
 * native pointers between calls. Slots are isolated per core instance. */
#ifndef ADAPTX_PLATFORM_ESP32
#define ADAPTX_NOISE_SESSION_SLOT_COUNT 8u
int adaptx_noise_session_slot_init(uint32_t slot);
int adaptx_noise_session_slot_deactivate(uint32_t slot);
int adaptx_noise_session_slot_set_remote_identity(uint32_t slot, uint64_t remote_node_id, const uint8_t *remote_static_public);
void adaptx_noise_session_slot_clear_remote_identity(uint32_t slot);
uint64_t adaptx_noise_session_slot_remote_node_id(uint32_t slot);
uint64_t adaptx_noise_session_slot_remote_boot_nonce(uint32_t slot);
void adaptx_noise_session_slot_set_remote_boot_nonce(uint32_t slot, uint64_t nonce);
uint64_t adaptx_noise_session_slot_pending_remote_boot_nonce(uint32_t slot);
void adaptx_noise_session_slot_set_pending_remote_boot_nonce(uint32_t slot, uint64_t nonce);
int32_t adaptx_noise_session_slot_copy_remote_static_public(uint32_t slot, uint8_t *out);
int adaptx_noise_session_slot_commit(uint32_t slot);
int adaptx_noise_session_slot_stage_keys(uint32_t slot, const uint8_t *tx, const uint8_t *rx);
int adaptx_noise_session_slot_copy_tx_key(uint32_t slot, uint8_t *out);
int adaptx_noise_session_slot_copy_rx_key(uint32_t slot, uint8_t *out);
uint64_t adaptx_noise_session_slot_next_tx(uint32_t slot);
int adaptx_noise_session_slot_hello_due(uint32_t slot, uint64_t now_ms, uint64_t interval_ms);
void adaptx_noise_session_slot_mark_hello_sent(uint32_t slot, uint64_t now_ms);
void adaptx_noise_session_slot_begin_initiator(uint32_t slot);
void adaptx_noise_session_slot_cancel_initiator(uint32_t slot);
void adaptx_noise_session_slot_mark_message1_sent(uint32_t slot, uint64_t now_ms);
int adaptx_noise_session_slot_note_remote_restart(uint32_t slot, uint64_t now_ms, uint64_t cooldown_ms);
int adaptx_noise_session_slot_responder_allowed(uint32_t slot, uint64_t now_ms, uint64_t ttl_ms, uint64_t cooldown_ms);
uint32_t adaptx_noise_session_slot_maintenance(uint32_t slot, uint64_t now_ms, int remote_key_known);
int adaptx_noise_session_slot_is_initiator_pending(uint32_t slot);
int adaptx_noise_session_slot_is_restart_pending(uint32_t slot);
void adaptx_noise_session_slot_clear_restart(uint32_t slot);
uint32_t adaptx_noise_session_slot_retry_count(uint32_t slot);
int adaptx_noise_session_slot_cache_responder_messages(uint32_t slot,
    const uint8_t *message1, uint16_t message1_len,
    const uint8_t *message2, uint16_t message2_len);
uint16_t adaptx_noise_session_slot_copy_cached_message2(uint32_t slot,
    const uint8_t *message1, uint16_t message1_len,
    uint8_t *out, uint16_t out_capacity);
uintptr_t adaptx_noise_session_slot_handshake_state_ptr(uint32_t slot);
void adaptx_noise_session_slot_clear_handshake_state(uint32_t slot);
int adaptx_noise_session_slot_set_pending_message1(uint32_t slot,
    const uint8_t *message1, uint16_t message1_len);
uint16_t adaptx_noise_session_slot_copy_pending_message1(uint32_t slot,
    uint8_t *out, uint16_t out_capacity);
int adaptx_noise_session_slot_is_active(uint32_t slot);
int adaptx_noise_session_slot_replay_allowed(uint32_t slot, uint64_t sequence);
int adaptx_noise_session_slot_replay_commit(uint32_t slot, uint64_t sequence);
#endif /* !ADAPTX_PLATFORM_ESP32 */

#ifdef __cplusplus
}
#endif
#endif
