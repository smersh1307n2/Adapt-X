/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adaptx_candidates.h"
#include <string.h>

#define COOLDOWN_STEP1_MS   120000u   /*  2 min */
#define COOLDOWN_STEP2_MS   600000u   /* 10 min */
#define COOLDOWN_STEP3_MS  1800000u   /* 30 min */

static bool time_reached(uint32_t now_ms, uint32_t target_ms) {
    return (int32_t)(now_ms - target_ms) >= 0;
}

static uint8_t normalize_addr(const uint8_t *in, uint8_t in_len,
                              uint8_t out[ADAPTX_CAND_ADDR_MAX]) {
    if (!in || (in_len != 6 && in_len != 18))
        return 0;
    /* Canonicalize IPv4-mapped IPv6 (::ffff:a.b.c.d:port) to 6-byte IPv4:port. */
    if (in_len == 18) {
        static const uint8_t v4map_prefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF
        };
        if (memcmp(in, v4map_prefix, 12) == 0) {
            memcpy(out, in + 12, 6);
            return 6;
        }
    }
    memcpy(out, in, in_len);
    return in_len;
}

static uint32_t cooldown_duration_ms(uint8_t failures) {
    if (failures <= 1) return COOLDOWN_STEP1_MS;
    if (failures == 2) return COOLDOWN_STEP2_MS;
    return COOLDOWN_STEP3_MS;
}

static int find_cooldown(const adaptx_candidate_pool_t *pool,
                         const uint8_t *addr, uint8_t addr_len) {
    for (uint8_t i = 0; i < ADAPTX_CAND_COOLDOWN_MAX; i++) {
        const adaptx_candidate_cooldown_t *c = &pool->cooldowns[i];
        if (c->active && c->addr_len == addr_len && memcmp(c->addr, addr, addr_len) == 0)
            return (int)i;
    }
    return -1;
}

static void record_failure_cooldown(adaptx_candidate_pool_t *pool,
                                    const uint8_t *addr, uint8_t addr_len,
                                    uint32_t now_ms) {
    int idx = find_cooldown(pool, addr, addr_len);
    if (idx >= 0) {
        adaptx_candidate_cooldown_t *c = &pool->cooldowns[idx];
        if (c->failures < 3) c->failures++;
        c->retry_after_ms = now_ms + cooldown_duration_ms(c->failures);
        return;
    }

    int slot = -1;
    uint32_t oldest_target = 0;
    for (uint8_t i = 0; i < ADAPTX_CAND_COOLDOWN_MAX; i++) {
        if (!pool->cooldowns[i].active) {
            slot = (int)i;
            break;
        }
        if (slot < 0 || (int32_t)(pool->cooldowns[i].retry_after_ms - oldest_target) < 0) {
            slot = (int)i;
            oldest_target = pool->cooldowns[i].retry_after_ms;
        }
    }
    if (slot < 0) return;

    if (!pool->cooldowns[slot].active)
        pool->cooldown_count++;
    memset(&pool->cooldowns[slot], 0, sizeof(pool->cooldowns[slot]));
    memcpy(pool->cooldowns[slot].addr, addr, addr_len);
    pool->cooldowns[slot].addr_len = addr_len;
    pool->cooldowns[slot].failures = 1;
    pool->cooldowns[slot].retry_after_ms = now_ms + cooldown_duration_ms(1);
    pool->cooldowns[slot].active = 1;
}

static void clear_cooldown(adaptx_candidate_pool_t *pool,
                           const uint8_t *addr, uint8_t addr_len) {
    int idx = find_cooldown(pool, addr, addr_len);
    if (idx >= 0) {
        memset(&pool->cooldowns[idx], 0, sizeof(pool->cooldowns[idx]));
        if (pool->cooldown_count > 0) pool->cooldown_count--;
    }
}

void adaptx_candidates_init(adaptx_candidate_pool_t *pool) {
    if (!pool) return;
    memset(pool, 0, sizeof(*pool));
}

void adaptx_candidates_prune(adaptx_candidate_pool_t *pool, uint32_t now_ms) {
    if (!pool) return;

    for (uint8_t i = 0; i < ADAPTX_CAND_MAX; i++) {
        adaptx_candidate_t *it = &pool->items[i];
        if (!it->active) continue;

        bool ttl_expired = (uint32_t)(now_ms - it->last_seen_ms) > ADAPTX_CAND_TTL_MS;
        bool probes_failed = it->attempts >= ADAPTX_CAND_MAX_ATTEMPTS &&
                             (uint32_t)(now_ms - it->last_probe_ms) > ADAPTX_CAND_FINAL_WAIT_MS;
        if (ttl_expired || probes_failed) {
            if (probes_failed)
                record_failure_cooldown(pool, it->addr, it->addr_len, now_ms);
            memset(it, 0, sizeof(*it));
            if (pool->active_count > 0) pool->active_count--;
        }
    }

    /* Retain expired cooldown entries for one extra window so repeated
     * tracker failures escalate 2m -> 10m -> 30m, then drop them cleanly. */
    for (uint8_t i = 0; i < ADAPTX_CAND_COOLDOWN_MAX; i++) {
        adaptx_candidate_cooldown_t *c = &pool->cooldowns[i];
        if (c->active && time_reached(now_ms, c->retry_after_ms)) {
            /* Retain failure tier up to one extra TTL window for escalation. */
            if (c->failures >= 3 ||
                (uint32_t)(now_ms - c->retry_after_ms) > COOLDOWN_STEP3_MS) {
                memset(c, 0, sizeof(*c));
                if (pool->cooldown_count > 0) pool->cooldown_count--;
            }
        }
    }
}

int adaptx_candidates_add(adaptx_candidate_pool_t *pool,
                          const uint8_t *addr, uint8_t addr_len,
                          uint32_t now_ms) {
    if (!pool) return 0;
    uint8_t norm[ADAPTX_CAND_ADDR_MAX];
    uint8_t norm_len = normalize_addr(addr, addr_len, norm);
    if (norm_len == 0) return 0;
    uint16_t port = (uint16_t)(((uint16_t)norm[norm_len - 2] << 8) | norm[norm_len - 1]);
    if (port == 0) return 0;

    adaptx_candidates_prune(pool, now_ms);

    int cd = find_cooldown(pool, norm, norm_len);
    if (cd >= 0 && !time_reached(now_ms, pool->cooldowns[cd].retry_after_ms))
        return 0;

    for (uint8_t i = 0; i < ADAPTX_CAND_MAX; i++) {
        adaptx_candidate_t *it = &pool->items[i];
        if (it->active && it->addr_len == norm_len && memcmp(it->addr, norm, norm_len) == 0) {
            it->last_seen_ms = now_ms;
            if (it->attempts >= ADAPTX_CAND_MAX_ATTEMPTS &&
                (uint32_t)(now_ms - it->last_probe_ms) >= 30000u) {
                it->attempts = 0;
                it->pending_count = 0;
            }
            return 0;
        }
    }

    int free_slot = -1;
    for (uint8_t i = 0; i < ADAPTX_CAND_MAX; i++) {
        if (!pool->items[i].active) {
            free_slot = (int)i;
            break;
        }
    }
    if (free_slot < 0) return 0;

    adaptx_candidate_t *dst = &pool->items[free_slot];
    memset(dst, 0, sizeof(*dst));
    memcpy(dst->addr, norm, norm_len);
    dst->addr_len = norm_len;
    dst->last_seen_ms = now_ms;
    dst->last_probe_ms = now_ms - ADAPTX_CAND_PROBE_GAP_MS; /* due immediately */
    dst->active = 1;
    pool->active_count++;
    return 1;
}

uint8_t adaptx_candidates_next_probes(adaptx_candidate_pool_t *pool,
                                      uint32_t now_ms,
                                      adaptx_candidate_probe_t *out,
                                      uint8_t max_out) {
    if (!pool || !out || max_out == 0) return 0;
    uint8_t sent = 0;

    while (sent < max_out) {
        int best = -1;
        for (uint8_t i = 0; i < ADAPTX_CAND_MAX; i++) {
            adaptx_candidate_t *it = &pool->items[i];
            if (!it->active || it->attempts >= ADAPTX_CAND_MAX_ATTEMPTS)
                continue;
            if (it->attempts > 0 &&
                (uint32_t)(now_ms - it->last_probe_ms) < ADAPTX_CAND_PROBE_GAP_MS)
                continue;
            if (best < 0 ||
                (int32_t)(it->last_probe_ms - pool->items[best].last_probe_ms) < 0) {
                best = (int)i;
            }
        }
        if (best < 0) break;

        adaptx_candidate_t *it = &pool->items[best];
        uint32_t ts = now_ms ^ ((uint32_t)(best + 1) << 16) ^ (uint32_t)it->attempts;
        if (ts == 0) ts = 1;
        it->last_probe_ms = now_ms;
        if (it->pending_count < ADAPTX_CAND_MAX_ATTEMPTS)
            it->pending_ts[it->pending_count++] = ts;
        it->attempts++;

        memset(&out[sent], 0, sizeof(out[sent]));
        memcpy(out[sent].addr, it->addr, it->addr_len);
        out[sent].addr_len = it->addr_len;
        out[sent].timestamp = ts;
        out[sent].attempt = it->attempts;
        sent++;
    }

    return sent;
}

int adaptx_candidates_on_pong(adaptx_candidate_pool_t *pool,
                              const uint8_t *from_addr, uint8_t from_len,
                              uint32_t echoed_ts, uint32_t now_ms) {
    (void)now_ms;
    if (!pool) return 0;
    uint8_t norm[ADAPTX_CAND_ADDR_MAX];
    uint8_t norm_len = normalize_addr(from_addr, from_len, norm);
    if (norm_len == 0) return 0;

    for (uint8_t i = 0; i < ADAPTX_CAND_MAX; i++) {
        adaptx_candidate_t *it = &pool->items[i];
        if (!it->active || it->addr_len != norm_len || memcmp(it->addr, norm, norm_len) != 0)
            continue;

        for (uint8_t j = 0; j < it->pending_count; j++) {
            if (it->pending_ts[j] == echoed_ts) {
                memset(it, 0, sizeof(*it));
                if (pool->active_count > 0) pool->active_count--;
                clear_cooldown(pool, norm, norm_len);
                return 1;
            }
        }
        return 0;
    }
    return 0;
}
