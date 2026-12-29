/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adapt_x.h"
#include <string.h>

/* Keep the core linkable in freestanding WASM builds (-nostdlib). */
static uint8_t ax_bytes_equal(const uint8_t* a, const uint8_t* b, uint8_t len) {
    for (uint8_t i = 0; i < len; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

void adaptx_nat_classify_init(adaptx_nat_classify_t* nc) {
    if (!nc) return;
    memset(nc, 0, sizeof(adaptx_nat_classify_t));
    nc->nat_type = ADAPTX_NAT_UNKNOWN;
}

int32_t adaptx_nat_classify_probe(adaptx_node_t* node,
                                   adaptx_nat_classify_t* nc,
                                   uint32_t now_ms) {
    if (!node || !nc) return -1;
    if (nc->probe_pending) return 0;
    if ((now_ms - nc->last_probe_ms) < ADAPTX_ZC_NAT_PROBE_INTERVAL_MS) return 0;

    nc->last_probe_ms = now_ms;
    nc->probe_pending = 1;

    /* Queue the probe through the same seed/outbox path as the ordinary
     * NAT keepalive. A packet built only in a local buffer is not sent. */
    int32_t sent = adaptx_node_send_nat_probe(node, now_ms);
    if (sent <= 0) {
        nc->probe_pending = 0;
        return sent < 0 ? -1 : 0;
    }
    return sent;
}

int32_t adaptx_nat_classify_on_ack(adaptx_nat_classify_t* nc,
                                    const uint8_t* reflexive_addr,
                                    uint8_t addr_len,
                                    const uint8_t* local_addr) {
    if (!nc || !reflexive_addr || addr_len == 0) return -1;

    nc->probe_pending = 0;
    nc->classify_count++;

    memcpy(nc->reflexive_addr, reflexive_addr,
           addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE);
    nc->addr_len = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;

    if (local_addr) {
        memcpy(nc->local_addr, local_addr,
               addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE);
    }

    uint8_t ip_match = 1;
    uint8_t port_match = 1;
    uint8_t cmp_len = addr_len < ADAPTX_ADDR_SIZE ? addr_len : ADAPTX_ADDR_SIZE;

    if (cmp_len >= 4) {
        for (uint8_t i = 0; i < 4; i++) {
            if (nc->local_addr[i] != nc->reflexive_addr[i]) {
                ip_match = 0;
                break;
            }
        }
    }
    if (cmp_len >= 6) {
        if (nc->local_addr[4] != nc->reflexive_addr[4] ||
            nc->local_addr[5] != nc->reflexive_addr[5]) {
            port_match = 0;
        }
    }

    /* NOTE: full RFC 3489/5389 classification needs probes to TWO different
     * destinations plus an inbound (unsolicited) test. With a single NAT_ACK
     * we can only tell "reflexive == local" from "reflexive != local"; a
     * port-preserving cone NAT also yields reflexive == local, so do not
     * claim NAT_NONE from one sample — require two consistent observations. */
    if (ip_match && port_match) {
        nc->nat_type = (nc->classify_count >= 2) ? ADAPTX_NAT_NONE
                                                  : ADAPTX_NAT_UNKNOWN;
    } else if (ip_match && !port_match) {
        nc->nat_type = ADAPTX_NAT_FULL_CONE;
    } else if (!ip_match) {
        if (nc->classify_count >= 2 && nc->nat_type == ADAPTX_NAT_RESTRICTED) {
            nc->nat_type = ADAPTX_NAT_SYMMETRIC;
        } else {
            nc->nat_type = ADAPTX_NAT_RESTRICTED;
        }
    }

    return (int32_t)nc->nat_type;
}

uint8_t adaptx_nat_get_type(const adaptx_nat_classify_t* nc) {
    if (!nc) return ADAPTX_NAT_UNKNOWN;
    return nc->nat_type;
}

void adaptx_zc_fast_rejoin_init(adaptx_zc_fast_rejoin_t* fr) {
    if (!fr) return;
    memset(fr, 0, sizeof(adaptx_zc_fast_rejoin_t));
}

int32_t adaptx_zc_fast_rejoin_start(adaptx_node_t* node,
                                     adaptx_zc_fast_rejoin_t* fr,
                                     uint32_t now_ms) {
    if (!node || !fr) return -1;
    if (fr->count == 0) return 0;

    fr->active = 1;
    fr->pings_sent = 0;
    fr->pongs_received = 0;
    fr->rejoin_start_ms = now_ms;

    return (int32_t)fr->count;
}

void adaptx_zc_fast_rejoin_on_pong(adaptx_zc_fast_rejoin_t* fr,
                                    adaptx_holo_t peer_holo) {
    if (!fr || !fr->active) return;
    for (uint8_t i = 0; i < fr->count; i++) {
        if (ADAPTX_HOLO_EQ(fr->neighbors[i].holo_id, peer_holo)) {
            fr->pongs_received++;
            return;
        }
    }
}

int32_t adaptx_zc_fast_rejoin_check(const adaptx_zc_fast_rejoin_t* fr,
                                     uint32_t now_ms) {
    if (!fr || !fr->active) return 0;

    if (fr->pongs_received >= ADAPTX_ZC_FAST_REJOIN_MIN_ALIVE)
        return 1;

    uint32_t elapsed = now_ms - fr->rejoin_start_ms;
    if (elapsed >= ADAPTX_ZC_FAST_REJOIN_PING_MS * 3)
        return -1;

    return 0;
}

/* === v9: Compact binary serialization for ESP32 NVS Fast Rejoin ===
 * Format: "AXFR"(4) | ver(1) | count(1) | count * [holo_hi(8) holo_lo(8) addr(6) alen(1) rtt(2)]
 * Max size for 8 peers: 6 + 8 * 25 = 206 bytes. */
#define ADAPTX_FR_ENTRY_SIZE 25

static void fr_w64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - i * 8));
}
static uint64_t fr_r64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

int32_t adaptx_zc_fast_rejoin_save(const adaptx_zc_fast_rejoin_t* fr,
                                   uint8_t* out_buf, uint16_t max_len) {
    if (!fr || !out_buf || max_len < 6) return -1;
    uint8_t count = fr->count;
    if (count > ADAPTX_ZC_SAVED_NEIGHBORS_MAX) count = ADAPTX_ZC_SAVED_NEIGHBORS_MAX;
    uint8_t has_v6 = 0;
    for (uint8_t i = 0; i < count; i++) {
        if (fr->neighbors[i].addr_len > 6) { has_v6 = 1; break; }
    }
    out_buf[0] = 'A'; out_buf[1] = 'X'; out_buf[2] = 'F'; out_buf[3] = 'R';
    if (!has_v6) {
        /* Compact v1 format (IPv4 only, 25B/entry, <=206B) for OTA compatibility */
        uint16_t needed = (uint16_t)(6 + count * ADAPTX_FR_ENTRY_SIZE);
        if (max_len < needed) return -1;
        out_buf[4] = 1;
        out_buf[5] = count;
        uint16_t off = 6;
        for (uint8_t i = 0; i < count; i++) {
            fr_w64(out_buf + off, fr->neighbors[i].holo_id.hi);
            fr_w64(out_buf + off + 8, fr->neighbors[i].holo_id.lo);
            memset(out_buf + off + 16, 0, 6);
            uint8_t al = fr->neighbors[i].addr_len;
            if (al > 6) al = 6;
            if (al > 0) memcpy(out_buf + off + 16, fr->neighbors[i].addr, al);
            out_buf[off + 22] = al;
            out_buf[off + 23] = (uint8_t)(fr->neighbors[i].rtt_ema >> 8);
            out_buf[off + 24] = (uint8_t)(fr->neighbors[i].rtt_ema & 0xFF);
            off += ADAPTX_FR_ENTRY_SIZE;
        }
        return (int32_t)off;
    }
    /* v12 AXFR v2 format (variable-length dual-stack IPv4/IPv6, <=302B) */
    out_buf[4] = 2;
    out_buf[5] = count;
    uint16_t off = 6;
    for (uint8_t i = 0; i < count; i++) {
        uint8_t al = fr->neighbors[i].addr_len;
        if (al > ADAPTX_ADDR_SIZE) al = ADAPTX_ADDR_SIZE;
        if ((uint16_t)(off + 19 + al) > max_len) return -1;
        fr_w64(out_buf + off, fr->neighbors[i].holo_id.hi);
        fr_w64(out_buf + off + 8, fr->neighbors[i].holo_id.lo);
        out_buf[off + 16] = al;
        if (al > 0) memcpy(out_buf + off + 17, fr->neighbors[i].addr, al);
        out_buf[off + 17 + al] = (uint8_t)(fr->neighbors[i].rtt_ema >> 8);
        out_buf[off + 18 + al] = (uint8_t)(fr->neighbors[i].rtt_ema & 0xFF);
        off = (uint16_t)(off + 19 + al);
    }
    return (int32_t)off;
}

int32_t adaptx_zc_fast_rejoin_load(adaptx_zc_fast_rejoin_t* fr,
                                   const uint8_t* in_buf, uint16_t len) {
    if (!fr || !in_buf || len < 6) return -1;
    if (in_buf[0] != 'A' || in_buf[1] != 'X' || in_buf[2] != 'F' || in_buf[3] != 'R') return -1;
    uint8_t ver = in_buf[4];
    uint8_t count = in_buf[5];
    if (count > ADAPTX_ZC_SAVED_NEIGHBORS_MAX) count = ADAPTX_ZC_SAVED_NEIGHBORS_MAX;
    adaptx_zc_fast_rejoin_init(fr);
    if (ver == 1) {
        if (len < (uint16_t)(6 + count * ADAPTX_FR_ENTRY_SIZE)) return -1;
        uint16_t off = 6;
        for (uint8_t i = 0; i < count; i++) {
            fr->neighbors[i].holo_id.hi = fr_r64(in_buf + off);
            fr->neighbors[i].holo_id.lo = fr_r64(in_buf + off + 8);
            memset(fr->neighbors[i].addr, 0, ADAPTX_ADDR_SIZE);
            memcpy(fr->neighbors[i].addr, in_buf + off + 16, 6);
            uint8_t al = in_buf[off + 22];
            fr->neighbors[i].addr_len = (al <= 6) ? al : 0;
            fr->neighbors[i].rtt_ema = ((uint16_t)in_buf[off + 23] << 8) | in_buf[off + 24];
            off += ADAPTX_FR_ENTRY_SIZE;
        }
        fr->count = count;
        return (int32_t)count;
    } else if (ver == 2) {
        uint16_t off = 6;
        for (uint8_t i = 0; i < count; i++) {
            if ((uint16_t)(off + 17) > len) return -1;
            fr->neighbors[i].holo_id.hi = fr_r64(in_buf + off);
            fr->neighbors[i].holo_id.lo = fr_r64(in_buf + off + 8);
            uint8_t al = in_buf[off + 16];
            if (al > ADAPTX_ADDR_SIZE || (uint16_t)(off + 19 + al) > len) return -1;
            memset(fr->neighbors[i].addr, 0, ADAPTX_ADDR_SIZE);
            if (al > 0) memcpy(fr->neighbors[i].addr, in_buf + off + 17, al);
            fr->neighbors[i].addr_len = al;
            fr->neighbors[i].rtt_ema = ((uint16_t)in_buf[off + 17 + al] << 8) | in_buf[off + 18 + al];
            off = (uint16_t)(off + 19 + al);
        }
        fr->count = count;
        return (int32_t)count;
    }
    return -1;
}

/* ═══════════════════════════════════════════════════════════
 * v10: Anti-Sybil (/24), Rate-Limit (64B) & Stateless Cookie
 * ═══════════════════════════════════════════════════════════ */
uint8_t adaptx_ip4_is_lan(const uint8_t ip4[4]) {
    if (!ip4) return 0;
    if (ip4[0] == 10 || ip4[0] == 127) return 1;
    if (ip4[0] == 192 && ip4[1] == 168) return 1;
    if (ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) return 1;
    if (ip4[0] == 169 && ip4[1] == 254) return 1;
    return 0;
}

uint8_t adaptx_ip6_is_lan(const uint8_t ip6[16]) {
    if (!ip6) return 0;
    /* Loopback ::1 */
    uint8_t z = 0;
    for (int i = 0; i < 15; i++) z |= ip6[i];
    if (z == 0 && ip6[15] == 1) return 1;
    /* Link-local fe80::/10 */
    if (ip6[0] == 0xFE && (ip6[1] & 0xC0) == 0x80) return 1;
    /* Unique Local Address (ULA) fc00::/7 */
    if ((ip6[0] & 0xFE) == 0xFC) return 1;
    return 0;
}

uint8_t adaptx_addr_is_v4_mapped(const uint8_t* addr, uint8_t addr_len) {
    if (!addr || addr_len != 18) return 0;
    for (int i = 0; i < 10; i++) {
        if (addr[i] != 0) return 0;
    }
    return (addr[10] == 0xFF && addr[11] == 0xFF) ? 1u : 0u;
}

void adaptx_addr_normalize(uint8_t* addr, uint8_t* addr_len) {
    if (!addr || !addr_len) return;
    if (adaptx_addr_is_v4_mapped(addr, *addr_len)) {
        uint8_t v4[6];
        v4[0] = addr[12]; v4[1] = addr[13];
        v4[2] = addr[14]; v4[3] = addr[15];
        v4[4] = addr[16]; v4[5] = addr[17];
        memcpy(addr, v4, 6);
        if (ADAPTX_ADDR_SIZE > 6) memset(addr + 6, 0, ADAPTX_ADDR_SIZE - 6);
        *addr_len = 6;
    }
}

uint8_t adaptx_addr_is_valid(uint8_t addr_len) {
    return (addr_len == 6 || (ADAPTX_ENABLE_IPV6 && addr_len == 18)) ? 1u : 0u;
}

uint8_t adaptx_addr_is_lan(const uint8_t* addr, uint8_t addr_len) {
    if (!addr) return 0;
    if (addr_len == 4 || addr_len == 6) return adaptx_ip4_is_lan(addr);
    if (addr_len == 18) {
        if (adaptx_addr_is_v4_mapped(addr, 18)) return adaptx_ip4_is_lan(addr + 12);
        return adaptx_ip6_is_lan(addr);
    }
    if (addr_len == 16) return adaptx_ip6_is_lan(addr);
    return 0;
}

uint8_t adaptx_addr_eq(const uint8_t* a, uint8_t al, const uint8_t* b, uint8_t bl) {
    if (!a || !b || al == 0 || bl == 0) return 0;
    uint8_t na[18], nb[18];
    uint8_t nal = (al <= 18) ? al : 18, nbl = (bl <= 18) ? bl : 18;
    memcpy(na, a, nal); memcpy(nb, b, nbl);
    if (adaptx_addr_is_v4_mapped(na, nal)) {
        memcpy(na, a + 12, 6); nal = 6;
    }
    if (adaptx_addr_is_v4_mapped(nb, nbl)) {
        memcpy(nb, b + 12, 6); nbl = 6;
    }
    if (nal != nbl) return 0;
    return ax_bytes_equal(na, nb, nal);
}

uint8_t adaptx_addr_same_subnet(const uint8_t* a, uint8_t al, const uint8_t* b, uint8_t bl) {
    if (!a || !b || al < 4 || bl < 4) return 0;
    const uint8_t* ap = a;
    const uint8_t* bp = b;
    uint8_t apl = al, bpl = bl;
    if (adaptx_addr_is_v4_mapped(a, al)) { ap = a + 12; apl = 6; }
    if (adaptx_addr_is_v4_mapped(b, bl)) { bp = b + 12; bpl = 6; }
    if ((apl == 4 || apl == 6) && (bpl == 4 || bpl == 6)) {
        return (ap[0] == bp[0] && ap[1] == bp[1] && ap[2] == bp[2]) ? 1u : 0u; /* /24 */
    }
    if ((apl == 16 || apl == 18) && (bpl == 16 || bpl == 18)) {
        return ax_bytes_equal(ap, bp, 8); /* /64 */
    }
    return 0;
}

static uint64_t rl_fnv1a_ip(const uint8_t* ip, uint8_t ip_len) {
    uint64_t h = 14695981039346656037ULL;
    for (uint8_t i = 0; i < ip_len; i++) {
        h ^= (uint64_t)ip[i];
        h *= 1099511628211ULL;
    }
    return h;
}

uint8_t adaptx_rate_limit_check_addr(adaptx_find_rl_t* rl, const uint8_t* addr,
                                     uint8_t addr_len, uint32_t now_ms) {
    if (!rl || !addr || addr_len < 4) return 1;
    const uint8_t* ip = addr;
    uint8_t ip_len;
    if (adaptx_addr_is_v4_mapped(addr, addr_len)) {
        ip = addr + 12;
        ip_len = 4;
    } else if (addr_len >= 16) {
        ip_len = 16;
    } else {
        ip_len = 4;
    }
    uint64_t h = rl_fnv1a_ip(ip, ip_len);
    uint16_t now_s = (uint16_t)(now_ms / 1000u);
    uint16_t win_s = (uint16_t)(ADAPTX_FIND_RL_WINDOW_MS / 1000u);
    int slot = -1;
    int oldest = 0;
    uint16_t max_age = 0;

    for (int i = 0; i < ADAPTX_FIND_RL_SLOTS; i++) {
        adaptx_find_rl_entry_t* e = &rl->entries[i];
        if (e->ip_len_used == ip_len && e->ip_hash == h) {
            uint16_t age = (uint16_t)(now_s - e->window_start_s);
            if (age >= win_s) {
                e->window_start_s = now_s;
                e->count = 1;
                return 1;
            }
            if (e->count >= ADAPTX_FIND_RL_MAX_REQ) return 0;
            e->count++;
            return 1;
        }
        if (!e->ip_len_used && slot < 0) slot = i;
        uint16_t age = (uint16_t)(now_s - e->window_start_s);
        if (e->ip_len_used && age >= max_age) { max_age = age; oldest = i; }
    }
    if (slot < 0) slot = oldest;
    adaptx_find_rl_entry_t* e = &rl->entries[slot];
    e->ip_hash = h;
    e->window_start_s = now_s;
    e->count = 1;
    e->ip_len_used = ip_len;
    return 1;
}

uint8_t adaptx_rate_limit_check(adaptx_find_rl_t* rl, const uint8_t ip4[4], uint32_t now_ms) {
    return adaptx_rate_limit_check_addr(rl, ip4, 4, now_ms);
}

static uint64_t ax_mix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

void adaptx_cookie_make(uint32_t secret, const uint8_t ip4[4], uint16_t port_be,
                        uint32_t time_bucket, uint8_t out_cookie[8]) {
    if (!ip4 || !out_cookie) return;
    uint64_t v = ((uint64_t)secret << 32) ^ (uint64_t)time_bucket;
    v = ax_mix64(v ^ (((uint64_t)ip4[0] << 40) | ((uint64_t)ip4[1] << 32) |
                      ((uint64_t)ip4[2] << 24) | ((uint64_t)ip4[3] << 16) | port_be));
    for (int i = 0; i < 8; i++) out_cookie[i] = (uint8_t)((v >> (i * 8)) & 0xFF);
}

uint8_t adaptx_cookie_verify(uint32_t secret, const uint8_t ip4[4], uint16_t port_be,
                             uint32_t now_bucket, const uint8_t cookie[8]) {
    if (!ip4 || !cookie) return 0;
    for (uint32_t off = 0; off < 2; off++) {
        uint8_t expected[8];
        adaptx_cookie_make(secret, ip4, port_be, now_bucket - off, expected);
        uint8_t diff = 0;
        for (int i = 0; i < 8; i++) diff |= (uint8_t)(expected[i] ^ cookie[i]);
        if (diff == 0) return 1;
    }
    return 0;
}

void adaptx_cookie_make_addr(uint32_t secret, const uint8_t* addr, uint8_t addr_len,
                             uint32_t time_bucket, uint8_t out_cookie[8]) {
    if (!addr || !out_cookie) return;
    if (adaptx_addr_is_v4_mapped(addr, addr_len)) {
        uint16_t p_be = ((uint16_t)addr[16] << 8) | addr[17];
        adaptx_cookie_make(secret, addr + 12, p_be, time_bucket, out_cookie);
        return;
    }
    if (addr_len == 6) {
        uint16_t p_be = ((uint16_t)addr[4] << 8) | addr[5];
        adaptx_cookie_make(secret, addr, p_be, time_bucket, out_cookie);
        return;
    }
    if (addr_len == 18) {
        uint64_t hi = 0, lo = 0;
        for (int i = 0; i < 8; i++) hi = (hi << 8) | addr[i];
        for (int i = 0; i < 8; i++) lo = (lo << 8) | addr[8 + i];
        uint16_t p_be = ((uint16_t)addr[16] << 8) | addr[17];
        uint64_t v = ax_mix64(((uint64_t)secret << 32) ^ (uint64_t)time_bucket ^ hi);
        v = ax_mix64(v ^ lo ^ ((uint64_t)p_be << 48));
        for (int i = 0; i < 8; i++) out_cookie[i] = (uint8_t)((v >> (i * 8)) & 0xFF);
    }
}

uint8_t adaptx_cookie_verify_addr(uint32_t secret, const uint8_t* addr, uint8_t addr_len,
                                  uint32_t now_bucket, const uint8_t cookie[8]) {
    if (!addr || !cookie || (addr_len != 6 && addr_len != 18)) return 0;
    for (uint32_t off = 0; off < 2; off++) {
        uint8_t expected[8];
        adaptx_cookie_make_addr(secret, addr, addr_len, now_bucket - off, expected);
        uint8_t diff = 0;
        for (int i = 0; i < 8; i++) diff |= (uint8_t)(expected[i] ^ cookie[i]);
        if (diff == 0) return 1;
    }
    return 0;
}
