/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * Shared MQTT 3.1.1 bootstrap protocol for Adapt-X (ESP32 side).
 * Uses 30 retained slots (adaptx/v1/<swarm>/boot/0..29) with Last Will (LWT)
 * empty-retained auto-cleanup on abrupt disconnect, HMAC-SHA256 integrity tag,
 * and ephemeral punch signaling (adaptx/v1/<swarm>/punch/<nodeIdHex>).
 *
 * Wire format matches src/AdaptX.Net/MqttBootstrapClient.cs byte-for-byte.
 */

#ifndef ADAPTX_MQTT_BOOTSTRAP_H
#define ADAPTX_MQTT_BOOTSTRAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ADAPTX_MQTT_SLOT_COUNT          30u
#define ADAPTX_MQTT_SLOT_STALE_SEC      600LL
#define ADAPTX_MQTT_MIN_VALID_UNIX_SEC  1700000000LL
#define ADAPTX_MQTT_NODE_ID_HEX_MAX     33u
#define ADAPTX_MQTT_PAYLOAD_MAX         128u
#define ADAPTX_MQTT_TAG_HEX_LEN         16u

typedef struct {
    bool     occupied;
    char     node_id_hex[ADAPTX_MQTT_NODE_ID_HEX_MAX];
    uint8_t  ep4[6]; /* 4-byte IPv4 + 2-byte big-endian port */
    int64_t  timestamp_sec;
    int32_t  version;
} adaptx_mqtt_slot_t;

typedef struct {
    adaptx_mqtt_slot_t slots[ADAPTX_MQTT_SLOT_COUNT];
} adaptx_mqtt_slot_table_t;

/* Pure-C protocol helpers (always compiled; host-testable with gcc). */
void adaptx_mqtt_table_init(adaptx_mqtt_slot_table_t *table);

void adaptx_mqtt_format_node_id(uint64_t node_id, char out_hex[17]);

/* Deterministic FNV-1a 32-bit hash modulo 30 (matches .NET ComputePreferredSlot). */
int adaptx_mqtt_preferred_slot(const char *node_id_hex);

/* Computes uppercase 16-char hex of first 8 bytes of HMAC-SHA256(key, core). */
bool adaptx_mqtt_compute_tag16(const char *swarm_id, const char *core,
                               char out_tag16[ADAPTX_MQTT_TAG_HEX_LEN + 1]);

/* Formats AX1|<NODE_ID_HEX>|<IPv4:PORT>|<UNIX_SEC>|<VER>|<TAG16>. */
int adaptx_mqtt_format_slot(const char *swarm_id, const char *node_id_hex,
                            const uint8_t ep4[6], int64_t unix_sec,
                            int32_t version, char *out_buf, size_t out_size);

/* Parses and verifies HMAC-SHA256 tag of an AX1| slot payload. */
bool adaptx_mqtt_parse_slot(const char *swarm_id, const char *payload,
                            size_t payload_len, adaptx_mqtt_slot_t *out_slot);

/* Formats P1|<FROM_NODE_ID_HEX>|<IPv4:PORT>. */
int adaptx_mqtt_format_punch(const char *from_id_hex, const uint8_t from_ep4[6],
                             char *out_buf, size_t out_size);

/* Parses a P1| punch payload. */
bool adaptx_mqtt_parse_punch(const char *payload, size_t payload_len,
                             char out_from_id[ADAPTX_MQTT_NODE_ID_HEX_MAX],
                             uint8_t out_ep4[6]);

/* Returns true if slot timestamp is fresh (or 0 / local clock unsynced). */
bool adaptx_mqtt_is_slot_fresh(int64_t slot_ts_sec, int64_t now_sec);

/* Picks a writable slot index (0..29), or -1 if all 30 hold fresh live peers. */
int adaptx_mqtt_pick_slot(const adaptx_mqtt_slot_table_t *table,
                          const char *my_node_id_hex,
                          int current_slot, int preferred_slot,
                          int64_t now_sec);

/* Updates table slot from an incoming boot/<slot> payload (empty clears). */
bool adaptx_mqtt_table_apply(adaptx_mqtt_slot_table_t *table, int slot_index,
                             const char *swarm_id,
                             const char *payload, size_t payload_len,
                             adaptx_mqtt_slot_t *out_parsed,
                             bool *out_cleared);

#ifdef ESP_PLATFORM
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

/* Starts the MQTT bootstrap client immediately (does NOT wait for STUN).
 * peer_queue and punch_queue receive 19-byte items: [len=6][ip4(4)][port_be(2)]. */
bool adaptx_mqtt_start(uint64_t node_id, const char *swarm_id,
                       const char *primary_uri, const char *fallback_uri,
                       QueueHandle_t peer_queue, QueueHandle_t punch_queue);

/* Sets the STUN candidate endpoint. It is first published as a provisional
 * bootstrap candidate so a cold-start swarm can discover/probe its first node.
 * Peers must verify candidates with the normal UDP PING/PONG path. */
void adaptx_mqtt_update_endpoint(const uint8_t *ep4, uint8_t ep4_len);

/* Confirms our endpoint only when a structurally valid PING comes from the
 * exact peer endpoint/node ID that this node recently asked to probe. */
void adaptx_mqtt_mark_endpoint_verified(const uint8_t *peer_ep4,
                                        uint8_t peer_ep4_len,
                                        uint64_t peer_node_id,
                                        uint32_t now_ms);

/* Periodic maintenance: retained sync delay, slot publish/refresh, broker failover. */
void adaptx_mqtt_step(uint32_t now_ms);

/* Sends an ephemeral punch signal to target node (best-effort). */
void adaptx_mqtt_notify_punch(const char *target_id_hex,
                              const uint8_t *my_ep4, uint8_t my_ep4_len);

/* Cleanly clears own slot and disconnects (LWT handles abrupt loss). */
void adaptx_mqtt_stop(void);
#endif

#endif /* ADAPTX_MQTT_BOOTSTRAP_H */
