/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * Bounded candidate staging table for Tracker peers.
 * Peers are probed with UDP PING and admitted to the core seed table
 * ONLY after returning a matching PONG. Unresponsive peers enter an
 * escalating local cooldown (2m -> 10m -> 30m) so stale Tracker entries
 * never saturate ADAPTX_MAX_SEEDS or trigger UDP storms.
 */

#ifndef ADAPTX_CANDIDATES_H
#define ADAPTX_CANDIDATES_H

#include <stdint.h>
#include <stdbool.h>

#define ADAPTX_CAND_MAX             30u
#define ADAPTX_CAND_COOLDOWN_MAX    48u
#define ADAPTX_CAND_MAX_ATTEMPTS    3u
#define ADAPTX_CAND_PROBE_GAP_MS    2000u
#define ADAPTX_CAND_FINAL_WAIT_MS   10000u
#define ADAPTX_CAND_TTL_MS          90000u
#define ADAPTX_CAND_ADDR_MAX        18u

typedef struct {
    uint8_t  addr[ADAPTX_CAND_ADDR_MAX];
    uint8_t  addr_len; /* 6 (IPv4) or 18 (IPv6) */
    uint8_t  attempts;
    uint8_t  pending_count;
    uint8_t  active;
    uint32_t last_seen_ms;
    uint32_t last_probe_ms;
    uint32_t pending_ts[ADAPTX_CAND_MAX_ATTEMPTS];
} adaptx_candidate_t;

typedef struct {
    uint8_t  addr[ADAPTX_CAND_ADDR_MAX];
    uint8_t  addr_len;
    uint8_t  failures;
    uint8_t  active;
    uint32_t retry_after_ms;
} adaptx_candidate_cooldown_t;

typedef struct {
    adaptx_candidate_t          items[ADAPTX_CAND_MAX];
    adaptx_candidate_cooldown_t cooldowns[ADAPTX_CAND_COOLDOWN_MAX];
    uint8_t                     active_count;
    uint8_t                     cooldown_count;
} adaptx_candidate_pool_t;

typedef struct {
    uint8_t  addr[ADAPTX_CAND_ADDR_MAX];
    uint8_t  addr_len;
    uint32_t timestamp;
    uint8_t  attempt;
} adaptx_candidate_probe_t;

void adaptx_candidates_init(adaptx_candidate_pool_t *pool);

/* Returns 1 if newly staged, 0 if duplicate/cooldown/full/invalid. */
int adaptx_candidates_add(adaptx_candidate_pool_t *pool,
                          const uint8_t *addr, uint8_t addr_len,
                          uint32_t now_ms);

/* Moves expired/exhausted candidates into escalating local cooldown. */
void adaptx_candidates_prune(adaptx_candidate_pool_t *pool, uint32_t now_ms);

/* Selects up to max_out due candidates for PING probing and records nonce timestamps. */
uint8_t adaptx_candidates_next_probes(adaptx_candidate_pool_t *pool,
                                      uint32_t now_ms,
                                      adaptx_candidate_probe_t *out,
                                      uint8_t max_out);

/* Confirms a staged candidate on matching PONG (address + echoed timestamp).
 * Returns 1 if confirmed and removed from staging, 0 otherwise. */
int adaptx_candidates_on_pong(adaptx_candidate_pool_t *pool,
                              const uint8_t *from_addr, uint8_t from_len,
                              uint32_t echoed_ts, uint32_t now_ms);

#endif
