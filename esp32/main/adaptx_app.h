/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */
#ifndef ADAPTX_APP_H
#define ADAPTX_APP_H

#include <stdbool.h>
#include <stdint.h>

#include "adapt_x.h"

/* Maximum application payload after the AdaptX E2E envelope overhead. */
#define ADAPTX_APP_MAX_PAYLOAD (ADAPTX_MAX_PACKET - 120u)

/*
 * Queue an application message for delivery by stable 64-bit NodeID.
 * Returns true when accepted into the local TX queue; this does not mean
 * the remote application has acknowledged delivery.
 */
bool adaptx_app_send(uint64_t destination_node_id,
                     const uint8_t *payload,
                     uint16_t payload_len);

/*
 * Application receive hook. Override this weak default in an application
 * component to consume messages. Called from the AdaptX task; keep it short
 * and non-blocking, or copy data to an application-owned queue.
 */
void adaptx_app_on_message(const uint8_t *payload,
                           uint16_t payload_len,
                           const uint8_t *from_addr,
                           uint8_t from_addr_len);

#endif
