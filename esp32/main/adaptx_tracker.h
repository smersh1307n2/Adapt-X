/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#ifndef ADAPTX_TRACKER_H
#define ADAPTX_TRACKER_H

#include <stdint.h>
#include <stdbool.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

/* Queue item: [address length][packed endpoint], 7 bytes IPv4 or 19 bytes IPv6. */
bool adaptx_tracker_start(uint64_t node_id, QueueHandle_t peer_queue,
                          const uint8_t *endpoint4, uint8_t endpoint4_len,
                          const uint8_t *endpoint6, uint8_t endpoint6_len);
void adaptx_tracker_update_endpoints(const uint8_t *endpoint4, uint8_t endpoint4_len,
                                     const uint8_t *endpoint6, uint8_t endpoint6_len);
void adaptx_tracker_set_paused(bool paused);

#endif
