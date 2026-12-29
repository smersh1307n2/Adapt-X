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

/* Queue item is the AdaptX packed IPv4 endpoint: IP[4] + port_BE[2]. */
bool adaptx_tracker_start(uint64_t node_id, QueueHandle_t peer_queue,
                          const uint8_t stun_endpoint[6]);
void adaptx_tracker_update_endpoint(const uint8_t stun_endpoint[6]);
/* v9b: pause HTTPS/TLS tracker announces while mesh routing table is healthy. */
void adaptx_tracker_set_paused(bool paused);

#endif
