#include "adapt_x_noise_session.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
int main(void) {
    adaptx_noise_session_t s;
    uint64_t seq = 0;
    adaptx_noise_session_init(&s);
    {
        adaptx_noise_session_t key_session;
        uint8_t tx1[32], rx1[32], tx2[32], rx2[32], key_out[32];
        memset(tx1, 0x11, sizeof(tx1)); memset(rx1, 0x22, sizeof(rx1));
        memset(tx2, 0x33, sizeof(tx2)); memset(rx2, 0x44, sizeof(rx2));
        adaptx_noise_session_init(&key_session);
        assert(!adaptx_noise_session_copy_tx_key(&key_session, key_out));
        assert(adaptx_noise_session_stage_keys(&key_session, tx1, rx1));
        assert(!adaptx_noise_session_copy_tx_key(&key_session, key_out));
        adaptx_noise_session_commit(&key_session);
        assert(adaptx_noise_session_copy_tx_key(&key_session, key_out));
        assert(memcmp(key_out, tx1, 32) == 0);
        assert(adaptx_noise_session_copy_rx_key(&key_session, key_out));
        assert(memcmp(key_out, rx1, 32) == 0);
        assert(adaptx_noise_session_stage_keys(&key_session, tx2, rx2));
        assert(adaptx_noise_session_copy_tx_key(&key_session, key_out));
        assert(memcmp(key_out, tx1, 32) == 0); /* old traffic keys survive until commit */
        adaptx_noise_session_commit(&key_session);
        assert(adaptx_noise_session_copy_tx_key(&key_session, key_out));
        assert(memcmp(key_out, tx2, 32) == 0);
        assert(adaptx_noise_session_stage_keys(&key_session, tx1, rx1));
        adaptx_noise_session_cancel_initiator(&key_session);
        assert(!key_session.candidate_keys_valid);
        assert(adaptx_noise_session_copy_tx_key(&key_session, key_out));
        assert(memcmp(key_out, tx2, 32) == 0); /* aborted candidate never replaces active keys */
        adaptx_noise_session_commit(&key_session); /* commit without staged keys also preserves active */
        assert(adaptx_noise_session_copy_tx_key(&key_session, key_out));
        assert(memcmp(key_out, tx2, 32) == 0);
        adaptx_noise_session_deactivate(&key_session);
        assert(!adaptx_noise_session_copy_tx_key(&key_session, key_out));
        for (size_t i = 0; i < 32; ++i) {
            assert(key_session.active_tx_key[i] == 0 && key_session.active_rx_key[i] == 0);
            assert(key_session.candidate_tx_key[i] == 0 && key_session.candidate_rx_key[i] == 0);
        }
    }
    {
        uint8_t *handshake = adaptx_noise_session_handshake_state_ptr(&s);
        assert(handshake != NULL);
        memset(handshake, 0xA5, ADAPTX_NOISE_HANDSHAKE_STATE_SIZE);
        adaptx_noise_session_begin_initiator(&s);
        adaptx_noise_session_cancel_initiator(&s);
        for (size_t i = 0; i < ADAPTX_NOISE_HANDSHAKE_STATE_SIZE; ++i)
            assert(handshake[i] == 0);
    }
    assert(!adaptx_noise_session_next_tx(&s, &seq));
    {
        const uint8_t m1[] = {0xA1, 0xB2, 0xC3, 0xD4};
        uint8_t retry[ADAPTX_NOISE_PENDING_M1_MAX] = {0};
        assert(adaptx_noise_session_set_pending_message1(&s, m1, sizeof(m1)));
        assert(adaptx_noise_session_copy_pending_message1(&s, retry, sizeof(retry)) == 0);
        adaptx_noise_session_begin_initiator(&s);
        assert(adaptx_noise_session_copy_pending_message1(&s, retry, sizeof(retry)) == sizeof(m1));
        assert(memcmp(retry, m1, sizeof(m1)) == 0);
        assert(!adaptx_noise_session_set_pending_message1(&s, m1, ADAPTX_NOISE_PENDING_M1_MAX + 1u));
        adaptx_noise_session_cancel_initiator(&s);
        assert(adaptx_noise_session_copy_pending_message1(&s, retry, sizeof(retry)) == 0);
        assert(adaptx_noise_session_set_pending_message1(&s, m1, sizeof(m1)));
        adaptx_noise_session_begin_initiator(&s);
        adaptx_noise_session_commit(&s);
        assert(adaptx_noise_session_copy_pending_message1(&s, retry, sizeof(retry)) == 0);
    }
    assert(adaptx_noise_session_next_tx(&s, &seq) && seq == 1);
    assert(adaptx_noise_session_next_tx(&s, &seq) && seq == 2);
    assert(adaptx_noise_session_replay_allowed(&s, 100));
    assert(adaptx_noise_session_replay_commit(&s, 100));
    assert(!adaptx_noise_session_replay_allowed(&s, 100));
    assert(adaptx_noise_session_replay_commit(&s, 99));
    assert(adaptx_noise_session_replay_commit(&s, 37));
    assert(!adaptx_noise_session_replay_allowed(&s, 36));
    assert(adaptx_noise_session_replay_commit(&s, 101));
    assert(!adaptx_noise_session_replay_allowed(&s, 37));
    assert(adaptx_noise_session_replay_commit(&s, 200));
    assert(!adaptx_noise_session_replay_allowed(&s, 136));
    assert(adaptx_noise_session_replay_commit(&s, 201));
    /* Rekey resets the window only on commit. */
    assert(adaptx_noise_session_replay_commit(&s, 201) == 0);
    adaptx_noise_session_commit(&s);
    {
        const uint8_t m1[] = {1, 2, 3, 4};
        const uint8_t m1_other[] = {1, 2, 3, 5};
        const uint8_t m2[] = {'A', 'X', 'M', '2', 9, 8, 7};
        uint8_t cached[16] = {0};
        assert(adaptx_noise_session_cache_responder_messages(&s, m1, sizeof(m1), m2, sizeof(m2)));
        assert(adaptx_noise_session_copy_cached_message2(&s, m1, sizeof(m1), cached, sizeof(cached)) == sizeof(m2));
        assert(memcmp(cached, m2, sizeof(m2)) == 0);
        assert(adaptx_noise_session_copy_cached_message2(&s, m1_other, sizeof(m1_other), cached, sizeof(cached)) == 0);
        assert(adaptx_noise_session_copy_cached_message2(&s, m1, sizeof(m1), cached, 2) == 0);
        adaptx_noise_session_commit(&s);
        assert(adaptx_noise_session_copy_cached_message2(&s, m1, sizeof(m1), cached, sizeof(cached)) == 0);
        assert(!adaptx_noise_session_cache_responder_messages(&s, m1, 129, m2, sizeof(m2)));
    }
    assert(adaptx_noise_session_replay_allowed(&s, 1));
    assert(adaptx_noise_session_replay_commit(&s, 1));
    assert(!adaptx_noise_session_replay_allowed(&s, 1));
    adaptx_noise_session_deactivate(&s);
    assert(!adaptx_noise_session_replay_allowed(&s, 2));
    /* The WASM/.NET adapter uses fixed slots; verify isolation and lifecycle. */
    assert(adaptx_noise_session_slot_init(0));
    assert(adaptx_noise_session_slot_init(1));
    assert(adaptx_noise_session_slot_next_tx(0) == 0);
    assert(adaptx_noise_session_slot_commit(0));
    assert(adaptx_noise_session_slot_is_active(0));
    assert(adaptx_noise_session_slot_commit(1));
    assert(adaptx_noise_session_slot_next_tx(0) == 1);
    assert(adaptx_noise_session_slot_next_tx(1) == 1);
    assert(adaptx_noise_session_slot_replay_allowed(0, 7));
    assert(adaptx_noise_session_slot_replay_commit(0, 7));
    assert(!adaptx_noise_session_slot_replay_allowed(0, 7));
    assert(adaptx_noise_session_slot_replay_allowed(1, 7));
    assert(adaptx_noise_session_slot_deactivate(0));
    assert(!adaptx_noise_session_slot_is_active(0));
    assert(adaptx_noise_session_slot_next_tx(0) == 0);
    assert(!adaptx_noise_session_slot_init(ADAPTX_NOISE_SESSION_SLOT_COUNT));

    assert(adaptx_noise_session_slot_init(2));
    assert(adaptx_noise_session_slot_maintenance(2, 1000, 1) == ADAPTX_NOISE_MAINT_SEND_HELLO);
    adaptx_noise_session_slot_mark_hello_sent(2, 1000);
    assert(adaptx_noise_session_slot_maintenance(2, 1999, 1) == 0);
    assert(adaptx_noise_session_slot_maintenance(2, 2000, 1) == ADAPTX_NOISE_MAINT_SEND_HELLO);
    adaptx_noise_session_slot_begin_initiator(2);
    adaptx_noise_session_slot_mark_message1_sent(2, 2000);
    assert(adaptx_noise_session_slot_retry_count(2) == 1);
    assert(adaptx_noise_session_slot_is_initiator_pending(2));
    adaptx_noise_session_slot_cancel_initiator(2);
    assert(!adaptx_noise_session_slot_is_initiator_pending(2));

    /* Shared timer/state-machine semantics use caller-provided monotonic time. */
    adaptx_noise_session_init(&s);
    assert(adaptx_noise_session_maintenance(&s, 1000, 1) == ADAPTX_NOISE_MAINT_SEND_HELLO);
    adaptx_noise_session_mark_hello_sent(&s, 1000);
    assert(adaptx_noise_session_maintenance(&s, 1999, 1) == 0);
    assert(adaptx_noise_session_maintenance(&s, 2000, 1) == ADAPTX_NOISE_MAINT_SEND_HELLO);
    adaptx_noise_session_init(&s);
    assert(adaptx_noise_session_hello_due(&s, 1000, 1000));
    adaptx_noise_session_mark_hello_sent(&s, 1000);
    assert(!adaptx_noise_session_hello_due(&s, 1999, 1000));
    assert(adaptx_noise_session_hello_due(&s, 2000, 1000));
    adaptx_noise_session_begin_initiator(&s);
    assert(adaptx_noise_session_is_initiator_pending(&s));
    adaptx_noise_session_mark_message1_sent(&s, 2000);
    assert(adaptx_noise_session_retry_count(&s) == 1);
    assert(adaptx_noise_session_maintenance(&s, 2999, 1) == 0);
    assert(adaptx_noise_session_maintenance(&s, 3000, 1) == ADAPTX_NOISE_MAINT_RETRY_M1);
    adaptx_noise_session_cancel_initiator(&s);
    assert(!adaptx_noise_session_is_initiator_pending(&s));
    adaptx_noise_session_commit(&s);
    assert(adaptx_noise_session_note_remote_restart(&s, 10000, 2000));
    assert(adaptx_noise_session_is_restart_pending(&s));
    assert(!adaptx_noise_session_note_remote_restart(&s, 11999, 2000));
    assert(adaptx_noise_session_responder_allowed(&s, 10000, 10000, 1000));
    assert(!adaptx_noise_session_responder_allowed(&s, 10500, 10000, 1000));
    assert(adaptx_noise_session_responder_allowed(&s, 11000, 10000, 1000));
    assert(adaptx_noise_session_maintenance(&s, 19999, 1) == 0);
    adaptx_noise_session_set_pending_remote_boot_nonce(&s, 77);
    assert(adaptx_noise_session_maintenance(&s, 20000, 1) == ADAPTX_NOISE_MAINT_EXPIRE_RESTART);
    assert(adaptx_noise_session_responder_allowed(&s, 20000, 10000, 1000) == 0);
    assert(adaptx_noise_session_pending_remote_boot_nonce(&s) == 0);
    assert(!adaptx_noise_session_is_restart_pending(&s));

    /* A pending initial handshake times out; active rekey is cancelled without
     * deactivating the established transport session. */
    adaptx_noise_session_deactivate(&s);
    adaptx_noise_session_begin_initiator(&s);
    for (uint64_t t = 1000; t <= 5000; t += 1000)
        adaptx_noise_session_mark_message1_sent(&s, t);
    assert(adaptx_noise_session_maintenance(&s, 6000, 1) == ADAPTX_NOISE_MAINT_RESET);
    adaptx_noise_session_commit(&s);
    assert(adaptx_noise_session_note_remote_restart(&s, 10000, 2000));
    adaptx_noise_session_begin_initiator(&s);
    assert(!adaptx_noise_session_note_remote_restart(&s, 10500, 2000));
    for (uint64_t t = 11000; t <= 20000; t += 1000)
        adaptx_noise_session_mark_message1_sent(&s, t);
    adaptx_noise_session_set_pending_remote_boot_nonce(&s, 88);
    assert(adaptx_noise_session_maintenance(&s, 22000, 1) == ADAPTX_NOISE_MAINT_CANCEL_REKEY);
    adaptx_noise_session_clear_restart(&s);
    assert(adaptx_noise_session_pending_remote_boot_nonce(&s) == 0);
    assert(adaptx_noise_session_is_active(&s) == 1);
    /* The common session enforces immutable NodeID -> static-key binding. */
    {
        uint8_t key_a[32], key_b[32];
        memset(key_a, 0xA1, sizeof(key_a));
        memset(key_b, 0xB2, sizeof(key_b));
        assert(adaptx_noise_session_set_remote_identity(&s, 0x1234, key_a));
        assert(adaptx_noise_session_set_remote_identity(&s, 0x1234, key_a));
        assert(!adaptx_noise_session_set_remote_identity(&s, 0x1234, key_b));
        assert(!adaptx_noise_session_set_remote_identity(&s, 0x5678, key_a));
        assert(adaptx_noise_session_remote_node_id(&s) == 0x1234);
        adaptx_noise_session_clear_remote_identity(&s);
        assert(adaptx_noise_session_remote_node_id(&s) == 0);
        assert(adaptx_noise_session_set_remote_identity(&s, 0x5678, key_b));
    }

    puts("noise session primitive/timer tests: PASS");
    return 0;
}
