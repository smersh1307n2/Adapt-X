/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * Shared MQTT 3.1.1 bootstrap protocol for Adapt-X (ESP32 side).
 * Wire format matches src/AdaptX.Net/MqttBootstrapClient.cs byte-for-byte.
 */

#include "adaptx_mqtt_bootstrap.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef ESP_PLATFORM
#include "esp_crt_bundle.h"
#include "esp_idf_version.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/semphr.h"
#include "mbedtls/md.h"
#include "mqtt_client.h"
#endif

static const char *const ADAPTX_MQTT_HEX_UPPER = "0123456789ABCDEF";

/* ═══════════════════════════════════════════
 * HMAC-SHA256 (mbedtls on ESP32, self-contained fallback for host tests)
 * ═══════════════════════════════════════════ */

#ifdef ESP_PLATFORM
static bool hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out_digest[32]) {
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL) return false;
    return mbedtls_md_hmac(info, key, key_len, msg, msg_len, out_digest) == 0;
}
#else
/* Minimal RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256 for host unit tests. */
static const uint32_t k_sha256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buf_len;
} tiny_sha256_ctx_t;

static void tiny_sha256_transform(tiny_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k_sha256[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void tiny_sha256_init(tiny_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buf_len = 0;
}

static void tiny_sha256_update(tiny_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->buf[ctx->buf_len++] = data[i];
        if (ctx->buf_len == 64) {
            tiny_sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512;
            ctx->buf_len = 0;
        }
    }
}

static void tiny_sha256_final(tiny_sha256_ctx_t *ctx, uint8_t out[32]) {
    ctx->bitlen += (uint64_t)ctx->buf_len * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56) {
        while (ctx->buf_len < 64) ctx->buf[ctx->buf_len++] = 0;
        tiny_sha256_transform(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    while (ctx->buf_len < 56) ctx->buf[ctx->buf_len++] = 0;
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bitlen >> (56 - i * 8));
    }
    tiny_sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

static bool hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out_digest[32]) {
    uint8_t k_pad[64];
    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64) {
        tiny_sha256_ctx_t kc;
        tiny_sha256_init(&kc);
        tiny_sha256_update(&kc, key, key_len);
        tiny_sha256_final(&kc, k_pad);
    } else if (key_len > 0) {
        memcpy(k_pad, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k_pad[i] ^ 0x36u;
        opad[i] = k_pad[i] ^ 0x5cu;
    }

    uint8_t inner[32];
    tiny_sha256_ctx_t ic;
    tiny_sha256_init(&ic);
    tiny_sha256_update(&ic, ipad, 64);
    tiny_sha256_update(&ic, msg, msg_len);
    tiny_sha256_final(&ic, inner);

    tiny_sha256_ctx_t oc;
    tiny_sha256_init(&oc);
    tiny_sha256_update(&oc, opad, 64);
    tiny_sha256_update(&oc, inner, 32);
    tiny_sha256_final(&oc, out_digest);
    return true;
}
#endif

/* ═══════════════════════════════════════════
 * Pure-C protocol helpers
 * ═══════════════════════════════════════════ */

static bool is_valid_hex_id(const char *s, size_t len) {
    if (len < 8 || len > 32) return false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'A' && c <= 'F') ||
                  (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

static void str_to_upper_copy(char *dst, size_t dst_size, const char *src, size_t src_len) {
    size_t n = src_len < (dst_size - 1) ? src_len : (dst_size - 1);
    for (size_t i = 0; i < n; i++) {
        dst[i] = (char)toupper((unsigned char)src[i]);
    }
    dst[n] = '\0';
}

static bool equals_ignore_case(const char *a, const char *b) {
    while (*a && *b) {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool parse_ipv4_port(const char *text, size_t len, uint8_t out_ep4[6]) {
    if (len < 9 || len > 21) return false;
    char buf[24];
    memcpy(buf, text, len);
    buf[len] = '\0';

    char *colon = strrchr(buf, ':');
    if (colon == NULL || colon == buf || colon[1] == '\0') return false;
    *colon = '\0';

    const char *port_str = colon + 1;
    uint32_t port = 0;
    for (const char *p = port_str; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        port = port * 10u + (uint32_t)(*p - '0');
        if (port > 65535u) return false;
    }
    if (port < 1u) return false;

    /* Reject leading zero on port unless single digit (unreachable since port >= 1). */
    if (port_str[0] == '0') return false;

    const char *ip = buf;
    for (int oct = 0; oct < 4; oct++) {
        if (*ip < '0' || *ip > '9') return false;
        const char *start = ip;
        uint32_t val = 0;
        while (*ip >= '0' && *ip <= '9') {
            val = val * 10u + (uint32_t)(*ip - '0');
            if (val > 255u) return false;
            ip++;
        }
        if ((ip - start) > 1 && start[0] == '0') return false;
        out_ep4[oct] = (uint8_t)val;
        if (oct < 3) {
            if (*ip != '.') return false;
            ip++;
        } else {
            if (*ip != '\0') return false;
        }
    }

    out_ep4[4] = (uint8_t)(port >> 8);
    out_ep4[5] = (uint8_t)(port & 0xFFu);
    return true;
}

static bool parse_u64_strict(const char *s, int64_t *out_val) {
    if (s == NULL || *s == '\0') return false;
    uint64_t acc = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        uint64_t d = (uint64_t)(*p - '0');
        if (acc > (uint64_t)(INT64_MAX - d) / 10u) return false;
        acc = acc * 10u + d;
    }
    *out_val = (int64_t)acc;
    return true;
}

void adaptx_mqtt_table_init(adaptx_mqtt_slot_table_t *table) {
    if (table == NULL) return;
    memset(table, 0, sizeof(*table));
}

void adaptx_mqtt_format_node_id(uint64_t node_id, char out_hex[17]) {
    for (int i = 0; i < 16; i++) {
        unsigned shift = (unsigned)(60 - i * 4);
        out_hex[i] = ADAPTX_MQTT_HEX_UPPER[(node_id >> shift) & 0x0Fu];
    }
    out_hex[16] = '\0';
}

int adaptx_mqtt_preferred_slot(const char *node_id_hex) {
    if (node_id_hex == NULL) return 0;
    uint32_t h = 2166136261u;
    for (const char *p = node_id_hex; *p; p++) {
        h ^= (uint8_t)toupper((unsigned char)*p);
        h *= 16777619u;
    }
    return (int)(h % ADAPTX_MQTT_SLOT_COUNT);
}

bool adaptx_mqtt_compute_tag16(const char *swarm_id, const char *core,
                               char out_tag16[ADAPTX_MQTT_TAG_HEX_LEN + 1]) {
    if (swarm_id == NULL || core == NULL || out_tag16 == NULL) return false;
    char key[128];
    int key_len = snprintf(key, sizeof(key), "ADAPTX-MQTT-V1\n%s", swarm_id);
    if (key_len <= 0 || (size_t)key_len >= sizeof(key)) return false;

    uint8_t digest[32];
    if (!hmac_sha256((const uint8_t *)key, (size_t)key_len,
                     (const uint8_t *)core, strlen(core), digest)) {
        return false;
    }
    for (int i = 0; i < 8; i++) {
        out_tag16[i * 2]     = ADAPTX_MQTT_HEX_UPPER[(digest[i] >> 4) & 0x0Fu];
        out_tag16[i * 2 + 1] = ADAPTX_MQTT_HEX_UPPER[digest[i] & 0x0Fu];
    }
    out_tag16[16] = '\0';
    return true;
}

int adaptx_mqtt_format_slot(const char *swarm_id, const char *node_id_hex,
                            const uint8_t ep4[6], int64_t unix_sec,
                            int32_t version, char *out_buf, size_t out_size) {
    if (swarm_id == NULL || node_id_hex == NULL || ep4 == NULL ||
        out_buf == NULL || out_size < 64 || unix_sec < 0 || version < 1) {
        return -1;
    }
    char id_upper[ADAPTX_MQTT_NODE_ID_HEX_MAX];
    size_t id_len = strlen(node_id_hex);
    if (!is_valid_hex_id(node_id_hex, id_len)) return -1;
    str_to_upper_copy(id_upper, sizeof(id_upper), node_id_hex, id_len);

    uint16_t port = (uint16_t)(((uint16_t)ep4[4] << 8) | ep4[5]);
    if (port < 1) return -1;

    char core[ADAPTX_MQTT_PAYLOAD_MAX];
    int core_len = snprintf(core, sizeof(core), "AX1|%s|%u.%u.%u.%u:%u|%lld|%ld",
                            id_upper, ep4[0], ep4[1], ep4[2], ep4[3],
                            (unsigned)port, (long long)unix_sec, (long)version);
    if (core_len <= 0 || (size_t)core_len >= sizeof(core)) return -1;

    char tag16[ADAPTX_MQTT_TAG_HEX_LEN + 1];
    if (!adaptx_mqtt_compute_tag16(swarm_id, core, tag16)) return -1;

    int total = snprintf(out_buf, out_size, "%s|%s", core, tag16);
    if (total <= 0 || (size_t)total >= out_size) return -1;
    return total;
}

static size_t split_pipes(char *buf, char *parts[], size_t max_parts) {
    size_t count = 0;
    char *p = buf;
    parts[count++] = p;
    while (*p != '\0') {
        if (*p == '|') {
            *p = '\0';
            if (count >= max_parts) return max_parts + 1;
            parts[count++] = p + 1;
        }
        p++;
    }
    return count;
}

bool adaptx_mqtt_parse_slot(const char *swarm_id, const char *payload,
                            size_t payload_len, adaptx_mqtt_slot_t *out_slot) {
    if (swarm_id == NULL || payload == NULL || out_slot == NULL) return false;
    if (payload_len == 0 || payload_len >= ADAPTX_MQTT_PAYLOAD_MAX) return false;

    char buf[ADAPTX_MQTT_PAYLOAD_MAX];
    memcpy(buf, payload, payload_len);
    buf[payload_len] = '\0';

    char *parts[6];
    if (split_pipes(buf, parts, 6) != 6) return false;
    if (strcmp(parts[0], "AX1") != 0) return false;

    size_t id_len = strlen(parts[1]);
    if (!is_valid_hex_id(parts[1], id_len)) return false;

    char id_upper[ADAPTX_MQTT_NODE_ID_HEX_MAX];
    str_to_upper_copy(id_upper, sizeof(id_upper), parts[1], id_len);

    uint8_t ep4[6];
    if (!parse_ipv4_port(parts[2], strlen(parts[2]), ep4)) return false;

    int64_t ts = 0;
    if (!parse_u64_strict(parts[3], &ts)) return false;

    int64_t ver = 0;
    if (!parse_u64_strict(parts[4], &ver) || ver < 1 || ver > INT32_MAX) return false;

    if (strlen(parts[5]) != ADAPTX_MQTT_TAG_HEX_LEN) return false;

    char core[ADAPTX_MQTT_PAYLOAD_MAX];
    int core_len = snprintf(core, sizeof(core), "AX1|%s|%s|%s|%s",
                            id_upper, parts[2], parts[3], parts[4]);
    if (core_len <= 0 || (size_t)core_len >= sizeof(core)) return false;

    char expected[ADAPTX_MQTT_TAG_HEX_LEN + 1];
    if (!adaptx_mqtt_compute_tag16(swarm_id, core, expected)) return false;
    if (!equals_ignore_case(parts[5], expected)) return false;

    memset(out_slot, 0, sizeof(*out_slot));
    out_slot->occupied = true;
    memcpy(out_slot->node_id_hex, id_upper, id_len + 1);
    memcpy(out_slot->ep4, ep4, 6);
    out_slot->timestamp_sec = ts;
    out_slot->version = (int32_t)ver;
    return true;
}

int adaptx_mqtt_format_punch(const char *from_id_hex, const uint8_t from_ep4[6],
                             char *out_buf, size_t out_size) {
    if (from_id_hex == NULL || from_ep4 == NULL || out_buf == NULL || out_size < 32) {
        return -1;
    }
    size_t id_len = strlen(from_id_hex);
    if (!is_valid_hex_id(from_id_hex, id_len)) return -1;

    char id_upper[ADAPTX_MQTT_NODE_ID_HEX_MAX];
    str_to_upper_copy(id_upper, sizeof(id_upper), from_id_hex, id_len);

    uint16_t port = (uint16_t)(((uint16_t)from_ep4[4] << 8) | from_ep4[5]);
    if (port < 1) return -1;

    int total = snprintf(out_buf, out_size, "P1|%s|%u.%u.%u.%u:%u",
                         id_upper, from_ep4[0], from_ep4[1], from_ep4[2], from_ep4[3],
                         (unsigned)port);
    if (total <= 0 || (size_t)total >= out_size) return -1;
    return total;
}

bool adaptx_mqtt_parse_punch(const char *payload, size_t payload_len,
                             char out_from_id[ADAPTX_MQTT_NODE_ID_HEX_MAX],
                             uint8_t out_ep4[6]) {
    if (payload == NULL || out_from_id == NULL || out_ep4 == NULL) return false;
    if (payload_len == 0 || payload_len >= ADAPTX_MQTT_PAYLOAD_MAX) return false;

    char buf[ADAPTX_MQTT_PAYLOAD_MAX];
    memcpy(buf, payload, payload_len);
    buf[payload_len] = '\0';

    char *parts[3];
    if (split_pipes(buf, parts, 3) != 3) return false;
    if (strcmp(parts[0], "P1") != 0) return false;

    size_t id_len = strlen(parts[1]);
    if (!is_valid_hex_id(parts[1], id_len)) return false;
    if (!parse_ipv4_port(parts[2], strlen(parts[2]), out_ep4)) return false;

    str_to_upper_copy(out_from_id, ADAPTX_MQTT_NODE_ID_HEX_MAX, parts[1], id_len);
    return true;
}

bool adaptx_mqtt_is_slot_fresh(int64_t slot_ts_sec, int64_t now_sec) {
    /* Timestamp 0 means the publisher lacks SNTP time; rely on broker LWT. */
    if (slot_ts_sec == 0 || now_sec < ADAPTX_MQTT_MIN_VALID_UNIX_SEC) {
        return true;
    }
    int64_t diff = now_sec >= slot_ts_sec ? (now_sec - slot_ts_sec) : (slot_ts_sec - now_sec);
    return diff <= ADAPTX_MQTT_SLOT_STALE_SEC;
}

static bool is_slot_reusable(const adaptx_mqtt_slot_t *slot,
                             const char *my_node_id_hex,
                             int64_t now_sec) {
    if (!slot->occupied) return true;
    if (my_node_id_hex != NULL && equals_ignore_case(slot->node_id_hex, my_node_id_hex)) {
        return true;
    }
    if (slot->timestamp_sec > 0 && now_sec >= ADAPTX_MQTT_MIN_VALID_UNIX_SEC &&
        (now_sec - slot->timestamp_sec) > ADAPTX_MQTT_SLOT_STALE_SEC) {
        return true;
    }
    return false;
}

int adaptx_mqtt_pick_slot(const adaptx_mqtt_slot_table_t *table,
                          const char *my_node_id_hex,
                          int current_slot, int preferred_slot,
                          int64_t now_sec) {
    if (table == NULL) return -1;
    if (current_slot >= 0 && current_slot < (int)ADAPTX_MQTT_SLOT_COUNT &&
        is_slot_reusable(&table->slots[current_slot], my_node_id_hex, now_sec)) {
        return current_slot;
    }
    if (my_node_id_hex != NULL) {
        for (int i = 0; i < (int)ADAPTX_MQTT_SLOT_COUNT; i++) {
            if (table->slots[i].occupied &&
                equals_ignore_case(table->slots[i].node_id_hex, my_node_id_hex)) {
                return i;
            }
        }
    }
    if (preferred_slot >= 0 && preferred_slot < (int)ADAPTX_MQTT_SLOT_COUNT &&
        is_slot_reusable(&table->slots[preferred_slot], my_node_id_hex, now_sec)) {
        return preferred_slot;
    }
    for (int i = 0; i < (int)ADAPTX_MQTT_SLOT_COUNT; i++) {
        if (is_slot_reusable(&table->slots[i], my_node_id_hex, now_sec)) {
            return i;
        }
    }
    return -1;
}

bool adaptx_mqtt_table_apply(adaptx_mqtt_slot_table_t *table, int slot_index,
                             const char *swarm_id,
                             const char *payload, size_t payload_len,
                             adaptx_mqtt_slot_t *out_parsed,
                             bool *out_cleared) {
    if (out_cleared) *out_cleared = false;
    if (table == NULL || slot_index < 0 || slot_index >= (int)ADAPTX_MQTT_SLOT_COUNT) {
        return false;
    }
    if (payload == NULL || payload_len == 0) {
        memset(&table->slots[slot_index], 0, sizeof(table->slots[slot_index]));
        if (out_cleared) *out_cleared = true;
        return true;
    }
    adaptx_mqtt_slot_t parsed;
    if (!adaptx_mqtt_parse_slot(swarm_id, payload, payload_len, &parsed)) {
        return false;
    }
    table->slots[slot_index] = parsed;
    if (out_parsed) *out_parsed = parsed;
    return true;
}

/* ═══════════════════════════════════════════
 * ESP-IDF runtime (esp-mqtt + TLS bundle + LWT + broker failover)
 * ═══════════════════════════════════════════ */

#ifdef ESP_PLATFORM

#define ADAPTX_MQTT_SYNC_WAIT_MS      2000u
#define ADAPTX_MQTT_REFRESH_MS        180000u
#define ADAPTX_MQTT_RECONNECT_WAIT_MS 5000u
#define ADAPTX_MQTT_FAILS_TO_SWITCH   2u

static const char *MQTT_TAG = "ADAPTX_MQTT";

typedef struct {
    bool                    started;
    bool                    connected;
    bool                    has_ep4;
    bool                    endpoint_verified;
    bool                    ep_dirty;
    uint32_t                last_probe_ms;
    uint32_t                pending_probe_ms;
    uint8_t                 pending_probe_count;
    char                    pending_probe_nodes[ADAPTX_MQTT_SLOT_COUNT][17];
    uint8_t                 pending_probe_eps[ADAPTX_MQTT_SLOT_COUNT][6];
    uint8_t                 punch_probe_count;
    uint8_t                 punch_probe_next;
    uint32_t                punch_probe_ms[8];
    char                    punch_probe_nodes[8][17];
    uint8_t                 punch_probe_eps[8][6];
    bool                    switch_broker_pending;
    uint8_t                 consecutive_failures;
    uint8_t                 broker_index;
    uint8_t                 my_ep4[6];
    int                     preferred_slot;
    int                     my_slot;
    int32_t                 my_version;
    uint32_t                connected_at_ms;
    uint32_t                last_publish_ms;
    uint32_t                switch_after_ms;
    char                    node_id_hex[17];
    char                    swarm_id[64];
    char                    base_topic[96];
    char                    boot_prefix[108];
    char                    punch_prefix[108];
    char                    primary_uri[128];
    char                    fallback_uri[128];
    char                    will_topic[128];
    char                    client_id[48];
    adaptx_mqtt_slot_table_t table;
    QueueHandle_t           peer_queue;
    QueueHandle_t           punch_queue;
    SemaphoreHandle_t       lock;
    esp_mqtt_client_handle_t client;
} adaptx_mqtt_ctx_t;

static adaptx_mqtt_ctx_t s_mqtt;

static int64_t current_unix_sec_or_zero(void) {
    time_t now = time(NULL);
    return now >= ADAPTX_MQTT_MIN_VALID_UNIX_SEC ? (int64_t)now : 0;
}

/* Remember an authenticated MQTT punch target before sending UDP PING.
 * The reciprocal PING must come from this exact node ID and endpoint. */
static void remember_punch_probe(const char *node_id_hex, const uint8_t ep4[6]) {
    if (!s_mqtt.started || s_mqtt.lock == NULL || node_id_hex == NULL ||
        ep4 == NULL || strlen(node_id_hex) != 16) return;

    uint32_t now_ms = (uint32_t)(esp_timer_get_time() / 1000ULL);
    if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
        uint8_t index = s_mqtt.punch_probe_next;
        memcpy(s_mqtt.punch_probe_nodes[index], node_id_hex, 16);
        s_mqtt.punch_probe_nodes[index][16] = '\0';
        memcpy(s_mqtt.punch_probe_eps[index], ep4, 6);
        s_mqtt.punch_probe_ms[index] = now_ms;
        s_mqtt.punch_probe_next = (uint8_t)((index + 1u) % 8u);
        if (s_mqtt.punch_probe_count < 8u) s_mqtt.punch_probe_count++;
        xSemaphoreGive(s_mqtt.lock);
    }
}

static void enqueue_ep4(QueueHandle_t q, const uint8_t ep4[6]) {
    if (q == NULL) return;
    uint8_t item[19];
    memset(item, 0, sizeof(item));
    item[0] = 6;
    memcpy(item + 1, ep4, 6);
    (void)xQueueSend(q, item, 0);
}

static void publish_punch_locked_handle(esp_mqtt_client_handle_t client,
                                        const char *target_id_hex,
                                        const uint8_t my_ep4[6]) {
    if (client == NULL || target_id_hex == NULL) return;
    if (equals_ignore_case(target_id_hex, s_mqtt.node_id_hex)) return;

    char target_upper[ADAPTX_MQTT_NODE_ID_HEX_MAX];
    size_t len = strlen(target_id_hex);
    if (!is_valid_hex_id(target_id_hex, len)) return;
    str_to_upper_copy(target_upper, sizeof(target_upper), target_id_hex, len);

    char topic[160];
    int topic_len = snprintf(topic, sizeof(topic), "%s%s", s_mqtt.punch_prefix, target_upper);
    if (topic_len <= 0 || (size_t)topic_len >= sizeof(topic)) return;

    char payload[ADAPTX_MQTT_PAYLOAD_MAX];
    int plen = adaptx_mqtt_format_punch(s_mqtt.node_id_hex, my_ep4, payload, sizeof(payload));
    if (plen <= 0) return;

    (void)esp_mqtt_client_publish(client, topic, payload, plen, 0, 0);
}

static void handle_mqtt_data(esp_mqtt_event_handle_t event) {
    if (event->current_data_offset != 0 || event->data_len != event->total_data_len) {
        return; /* Ignore fragmented payloads; all Adapt-X MQTT frames are < 128B. */
    }
    if (event->topic_len <= 0 || event->topic_len >= 160 || event->data_len >= (int)ADAPTX_MQTT_PAYLOAD_MAX) {
        return;
    }

    char topic[160];
    memcpy(topic, event->topic, (size_t)event->topic_len);
    topic[event->topic_len] = '\0';

    char data[ADAPTX_MQTT_PAYLOAD_MAX];
    if (event->data_len > 0) {
        memcpy(data, event->data, (size_t)event->data_len);
    }
    data[event->data_len] = '\0';

    size_t boot_prefix_len = strlen(s_mqtt.boot_prefix);
    if (strncmp(topic, s_mqtt.boot_prefix, boot_prefix_len) == 0) {
        int64_t slot_idx = -1;
        if (!parse_u64_strict(topic + boot_prefix_len, &slot_idx) ||
            slot_idx < 0 || slot_idx >= (int64_t)ADAPTX_MQTT_SLOT_COUNT) {
            return;
        }

        adaptx_mqtt_slot_t parsed;
        bool cleared = false;
        bool should_notify_peer = false;
        bool should_punch = false;
        uint8_t my_ep4_copy[6] = {0};
        esp_mqtt_client_handle_t client = NULL;

        if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(100)) == pdTRUE) {
            bool ok = adaptx_mqtt_table_apply(&s_mqtt.table, (int)slot_idx,
                                              s_mqtt.swarm_id, data, (size_t)event->data_len,
                                              &parsed, &cleared);
            if (ok && !cleared && !equals_ignore_case(parsed.node_id_hex, s_mqtt.node_id_hex)) {
                int64_t now_sec = current_unix_sec_or_zero();
                if (adaptx_mqtt_is_slot_fresh(parsed.timestamp_sec, now_sec)) {
                    should_notify_peer = true;
                    if (s_mqtt.has_ep4 && s_mqtt.connected && s_mqtt.client != NULL) {
                        should_punch = true;
                        memcpy(my_ep4_copy, s_mqtt.my_ep4, 6);
                        client = s_mqtt.client;
                    }
                }
            }
            xSemaphoreGive(s_mqtt.lock);
        }

        if (should_notify_peer) {
            enqueue_ep4(s_mqtt.peer_queue, parsed.ep4);
            ESP_LOGI(MQTT_TAG, "Slot %lld peer %s -> %u.%u.%u.%u:%u",
                     (long long)slot_idx, parsed.node_id_hex,
                     parsed.ep4[0], parsed.ep4[1], parsed.ep4[2], parsed.ep4[3],
                     ((unsigned)parsed.ep4[4] << 8) | parsed.ep4[5]);
        }
        if (should_punch) {
            publish_punch_locked_handle(client, parsed.node_id_hex, my_ep4_copy);
        }
        return;
    }

    size_t punch_prefix_len = strlen(s_mqtt.punch_prefix);
    if (strncmp(topic, s_mqtt.punch_prefix, punch_prefix_len) == 0 && event->data_len > 0) {
        char from_id[ADAPTX_MQTT_NODE_ID_HEX_MAX];
        uint8_t from_ep4[6];
        if (adaptx_mqtt_parse_punch(data, (size_t)event->data_len, from_id, from_ep4) &&
            !equals_ignore_case(from_id, s_mqtt.node_id_hex)) {
            remember_punch_probe(from_id, from_ep4);
            enqueue_ep4(s_mqtt.punch_queue, from_ep4);
            ESP_LOGI(MQTT_TAG, "Punch signal from %s (%u.%u.%u.%u:%u)",
                     from_id, from_ep4[0], from_ep4[1], from_ep4[2], from_ep4[3],
                     ((unsigned)from_ep4[4] << 8) | from_ep4[5]);
        }
    }
}

static void mqtt_event_handler(void *arg, esp_event_base_t base,
                               int32_t event_id, void *event_data) {
    (void)arg;
    (void)base;
    esp_mqtt_event_handle_t event = (esp_mqtt_event_handle_t)event_data;
    switch ((esp_mqtt_event_id_t)event_id) {
        case MQTT_EVENT_CONNECTED: {
            char sub_boot[128];
            char sub_punch[144];
            snprintf(sub_boot, sizeof(sub_boot), "%s+", s_mqtt.boot_prefix);
            snprintf(sub_punch, sizeof(sub_punch), "%s%s", s_mqtt.punch_prefix, s_mqtt.node_id_hex);
            int boot_sub_id = esp_mqtt_client_subscribe(event->client, sub_boot, 0);
            int punch_sub_id = esp_mqtt_client_subscribe(event->client, sub_punch, 0);
            ESP_LOGI(MQTT_TAG, "Subscribe requested boot=%s id=%d punch=%s id=%d",
                     sub_boot, boot_sub_id, sub_punch, punch_sub_id);

            if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(100)) == pdTRUE) {
                s_mqtt.connected = true;
                s_mqtt.consecutive_failures = 0;
                s_mqtt.ep_dirty = true; /* LWT cleared previous slot on disconnect. */
                s_mqtt.connected_at_ms = (uint32_t)(esp_timer_get_time() / 1000);
                s_mqtt.last_publish_ms = 0;
                xSemaphoreGive(s_mqtt.lock);
            }
            ESP_LOGI(MQTT_TAG, "Connected (broker=%s swarm=%s will_slot=%d)",
                     s_mqtt.broker_index == 0 ? s_mqtt.primary_uri : s_mqtt.fallback_uri,
                     s_mqtt.swarm_id, s_mqtt.preferred_slot);
            break;
        }
        case MQTT_EVENT_DISCONNECTED:
            if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(100)) == pdTRUE) {
                s_mqtt.connected = false;
                if (s_mqtt.fallback_uri[0] != '\0') {
                    s_mqtt.consecutive_failures++;
                    if (s_mqtt.consecutive_failures >= ADAPTX_MQTT_FAILS_TO_SWITCH) {
                        s_mqtt.consecutive_failures = 0;
                        s_mqtt.switch_broker_pending = true;
                        s_mqtt.switch_after_ms = (uint32_t)(esp_timer_get_time() / 1000) +
                                                 ADAPTX_MQTT_RECONNECT_WAIT_MS;
                    }
                }
                xSemaphoreGive(s_mqtt.lock);
            }
            ESP_LOGW(MQTT_TAG, "Disconnected from broker");
            break;
        case MQTT_EVENT_SUBSCRIBED:
            ESP_LOGI(MQTT_TAG, "SUBACK msg_id=%d", event->msg_id);
            break;
        case MQTT_EVENT_DATA:
            /* Payloads contain public endpoint metadata; do not dump retained frames. */
            ESP_LOGD(MQTT_TAG, "DATA topic=%.*s len=%d",
                     event->topic_len, event->topic ? event->topic : "",
                     event->data_len);
            handle_mqtt_data(event);
            break;
        case MQTT_EVENT_ERROR:
            ESP_LOGW(MQTT_TAG, "MQTT transport error (type=%d)",
                     event->error_handle ? (int)event->error_handle->error_type : -1);
            break;
        default:
            break;
    }
}

static bool create_and_start_client(const char *uri) {
    snprintf(s_mqtt.will_topic, sizeof(s_mqtt.will_topic), "%s%d",
             s_mqtt.boot_prefix, s_mqtt.preferred_slot);
    bool use_tls = (strncmp(uri, "mqtts://", 8) == 0 || strncmp(uri, "wss://", 6) == 0);

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
    esp_mqtt_client_config_t cfg = {
        .broker = {
            .address.uri = uri,
            .verification.crt_bundle_attach = use_tls ? esp_crt_bundle_attach : NULL,
        },
        .credentials = {
            .client_id = s_mqtt.client_id,
        },
        .session = {
            .keepalive = 45,
            .disable_clean_session = false,
            .last_will = {
                .topic = s_mqtt.will_topic,
                .msg = "",
                .msg_len = 0,
                .qos = 0,
                .retain = 1,
            },
        },
        .network = {
            .timeout_ms = 8000,
            .reconnect_timeout_ms = 5000,
        },
        .buffer = {
            .size = 1024,
            .out_size = 512,
        },
    };
#else
    esp_mqtt_client_config_t cfg = {
        .uri = uri,
        .client_id = s_mqtt.client_id,
        .keepalive = 45,
        .disable_clean_session = 0,
        .lwt_topic = s_mqtt.will_topic,
        .lwt_msg = "",
        .lwt_msg_len = 0,
        .lwt_qos = 0,
        .lwt_retain = 1,
        .crt_bundle_attach = use_tls ? esp_crt_bundle_attach : NULL,
        .network_timeout_ms = 8000,
        .reconnect_timeout_ms = 5000,
        .buffer_size = 1024,
        .out_buffer_size = 512,
    };
#endif

    esp_mqtt_client_handle_t client = esp_mqtt_client_init(&cfg);
    if (client == NULL) {
        ESP_LOGE(MQTT_TAG, "esp_mqtt_client_init failed for %s", uri);
        return false;
    }
    if (esp_mqtt_client_register_event(client, ESP_EVENT_ANY_ID, mqtt_event_handler, NULL) != ESP_OK) {
        esp_mqtt_client_destroy(client);
        return false;
    }
    if (esp_mqtt_client_start(client) != ESP_OK) {
        esp_mqtt_client_destroy(client);
        return false;
    }

    s_mqtt.client = client;
    return true;
}

bool adaptx_mqtt_start(uint64_t node_id, const char *swarm_id,
                       const char *primary_uri, const char *fallback_uri,
                       QueueHandle_t peer_queue, QueueHandle_t punch_queue) {
    if (s_mqtt.started) return true;
    if (swarm_id == NULL || swarm_id[0] == '\0' || primary_uri == NULL || primary_uri[0] == '\0') {
        return false;
    }

    memset(&s_mqtt, 0, sizeof(s_mqtt));
    s_mqtt.lock = xSemaphoreCreateMutex();
    if (s_mqtt.lock == NULL) return false;

    adaptx_mqtt_table_init(&s_mqtt.table);
    adaptx_mqtt_format_node_id(node_id, s_mqtt.node_id_hex);
    s_mqtt.preferred_slot = adaptx_mqtt_preferred_slot(s_mqtt.node_id_hex);
    s_mqtt.my_slot = -1;
    s_mqtt.peer_queue = peer_queue;
    s_mqtt.punch_queue = punch_queue;

    snprintf(s_mqtt.swarm_id, sizeof(s_mqtt.swarm_id), "%s", swarm_id);
    snprintf(s_mqtt.base_topic, sizeof(s_mqtt.base_topic), "adaptx/v1/%s", s_mqtt.swarm_id);
    snprintf(s_mqtt.boot_prefix, sizeof(s_mqtt.boot_prefix), "%s/boot/", s_mqtt.base_topic);
    snprintf(s_mqtt.punch_prefix, sizeof(s_mqtt.punch_prefix), "%s/punch/", s_mqtt.base_topic);
    snprintf(s_mqtt.primary_uri, sizeof(s_mqtt.primary_uri), "%s", primary_uri);
    if (fallback_uri != NULL && fallback_uri[0] != '\0') {
        snprintf(s_mqtt.fallback_uri, sizeof(s_mqtt.fallback_uri), "%s", fallback_uri);
    }
    snprintf(s_mqtt.client_id, sizeof(s_mqtt.client_id), "ax-%s", s_mqtt.node_id_hex);

    if (!create_and_start_client(s_mqtt.primary_uri)) {
        if (s_mqtt.fallback_uri[0] != '\0') {
            s_mqtt.broker_index = 1;
            if (!create_and_start_client(s_mqtt.fallback_uri)) {
                vSemaphoreDelete(s_mqtt.lock);
                s_mqtt.lock = NULL;
                return false;
            }
        } else {
            vSemaphoreDelete(s_mqtt.lock);
            s_mqtt.lock = NULL;
            return false;
        }
    }

    s_mqtt.started = true;
    ESP_LOGI(MQTT_TAG, "MQTT bootstrap started (node=%s slot=%d uri=%s)",
             s_mqtt.node_id_hex, s_mqtt.preferred_slot,
             s_mqtt.broker_index == 0 ? s_mqtt.primary_uri : s_mqtt.fallback_uri);
    return true;
}

void adaptx_mqtt_update_endpoint(const uint8_t *ep4, uint8_t ep4_len) {
    if (!s_mqtt.started || s_mqtt.lock == NULL) return;
    if (ep4 == NULL || ep4_len != 6) return;

    bool clear_old_slot = false;
    char old_topic[144] = {0};
    esp_mqtt_client_handle_t client = NULL;
    if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
        if (!s_mqtt.has_ep4 || memcmp(s_mqtt.my_ep4, ep4, 6) != 0) {
            if (s_mqtt.my_slot >= 0 && s_mqtt.connected && s_mqtt.client != NULL) {
                snprintf(old_topic, sizeof(old_topic), "%s%d", s_mqtt.boot_prefix, s_mqtt.my_slot);
                client = s_mqtt.client;
                clear_old_slot = true;
            }
            memcpy(s_mqtt.my_ep4, ep4, 6);
            s_mqtt.has_ep4 = true;
            s_mqtt.endpoint_verified = false;
            s_mqtt.ep_dirty = true; /* Provisional publication enables cold-start discovery. */
            s_mqtt.last_probe_ms = 0;
            s_mqtt.pending_probe_ms = 0;
            s_mqtt.pending_probe_count = 0;
            s_mqtt.last_publish_ms = 0;
            s_mqtt.my_slot = -1;
        }
        xSemaphoreGive(s_mqtt.lock);
    }
    if (clear_old_slot && client != NULL) {
        (void)esp_mqtt_client_publish(client, old_topic, "", 0, 0, 1);
        ESP_LOGW(MQTT_TAG, "Cleared previous slot while new endpoint is being verified");
    }
}

void adaptx_mqtt_mark_endpoint_verified(const uint8_t *peer_ep4,
                                        uint8_t peer_ep4_len,
                                        uint64_t peer_node_id,
                                        uint32_t now_ms) {
    if (!s_mqtt.started || s_mqtt.lock == NULL ||
        peer_ep4 == NULL || peer_ep4_len != 6 || peer_node_id == 0) return;

    char peer_id_hex[17];
    snprintf(peer_id_hex, sizeof(peer_id_hex), "%016llX",
             (unsigned long long)peer_node_id);
    bool newly_verified = false;
    if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
        bool matches_requested_peer = false;
        bool table_probe_is_recent = s_mqtt.pending_probe_count > 0 &&
            (uint32_t)(now_ms - s_mqtt.pending_probe_ms) <= 30000u;
        if (table_probe_is_recent) {
            for (uint8_t i = 0; i < s_mqtt.pending_probe_count; i++) {
                if (equals_ignore_case(s_mqtt.pending_probe_nodes[i], peer_id_hex) &&
                    memcmp(s_mqtt.pending_probe_eps[i], peer_ep4, 6) == 0) {
                    matches_requested_peer = true;
                    break;
                }
            }
        }
        for (uint8_t i = 0; !matches_requested_peer &&
             i < s_mqtt.punch_probe_count; i++) {
            if ((uint32_t)(now_ms - s_mqtt.punch_probe_ms[i]) <= 30000u &&
                equals_ignore_case(s_mqtt.punch_probe_nodes[i], peer_id_hex) &&
                memcmp(s_mqtt.punch_probe_eps[i], peer_ep4, 6) == 0) {
                matches_requested_peer = true;
            }
        }
        if (s_mqtt.has_ep4 && !s_mqtt.endpoint_verified &&
            matches_requested_peer) {
            s_mqtt.endpoint_verified = true;
            s_mqtt.ep_dirty = true;
            s_mqtt.pending_probe_count = 0;
            s_mqtt.pending_probe_ms = 0;
            s_mqtt.punch_probe_count = 0;
            s_mqtt.punch_probe_next = 0;
            newly_verified = true;
        }
        xSemaphoreGive(s_mqtt.lock);
    }
    if (newly_verified) {
        ESP_LOGI(MQTT_TAG, "External UDP endpoint verified by requested peer %s",
                 peer_id_hex);
    }
}

void adaptx_mqtt_step(uint32_t now_ms) {
    if (!s_mqtt.started || s_mqtt.lock == NULL) return;

    /* 1. Handle broker failover outside mqtt_event_handler. */
    bool do_switch = false;
    uint8_t next_idx = 0;
    esp_mqtt_client_handle_t old_client = NULL;

    if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
        if (s_mqtt.switch_broker_pending && (int32_t)(now_ms - s_mqtt.switch_after_ms) >= 0) {
            s_mqtt.switch_broker_pending = false;
            s_mqtt.connected = false;
            old_client = s_mqtt.client;
            s_mqtt.client = NULL;
            next_idx = (uint8_t)(s_mqtt.broker_index ^ 1u);
            s_mqtt.broker_index = next_idx;
            do_switch = true;
        }
        xSemaphoreGive(s_mqtt.lock);
    }

    if (do_switch) {
        if (old_client != NULL) {
            (void)esp_mqtt_client_stop(old_client);
            (void)esp_mqtt_client_destroy(old_client);
        }
        const char *uri = next_idx == 0 ? s_mqtt.primary_uri : s_mqtt.fallback_uri;
        ESP_LOGW(MQTT_TAG, "Switching MQTT broker to %s", uri);
        if (!create_and_start_client(uri)) {
            if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
                s_mqtt.switch_broker_pending = true;
                s_mqtt.switch_after_ms = now_ms + ADAPTX_MQTT_RECONNECT_WAIT_MS;
                xSemaphoreGive(s_mqtt.lock);
            }
        }
        return;
    }

    /* 2. Before registration, ask already-known peers to probe our STUN
     * endpoint through their existing punch mailboxes. An inbound PING is the
     * proof that the advertised UDP mapping is reachable from another network. */
    char probe_targets[ADAPTX_MQTT_SLOT_COUNT][ADAPTX_MQTT_NODE_ID_HEX_MAX];
    uint8_t probe_count = 0;
    uint8_t probe_ep4[6] = {0};
    esp_mqtt_client_handle_t probe_client = NULL;
    if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
        bool probe_due = s_mqtt.connected && s_mqtt.has_ep4 &&
                         !s_mqtt.endpoint_verified && s_mqtt.client != NULL &&
                         (s_mqtt.last_probe_ms == 0 ||
                          (uint32_t)(now_ms - s_mqtt.last_probe_ms) >= 10000u);
        if (probe_due) {
            memcpy(probe_ep4, s_mqtt.my_ep4, sizeof(probe_ep4));
            probe_client = s_mqtt.client;
            int64_t now_sec = current_unix_sec_or_zero();
            for (int i = 0; i < (int)ADAPTX_MQTT_SLOT_COUNT; i++) {
                const adaptx_mqtt_slot_t *slot = &s_mqtt.table.slots[i];
                if (!slot->occupied ||
                    equals_ignore_case(slot->node_id_hex, s_mqtt.node_id_hex) ||
                    !adaptx_mqtt_is_slot_fresh(slot->timestamp_sec, now_sec)) {
                    continue;
                }
                snprintf(probe_targets[probe_count], sizeof(probe_targets[probe_count]),
                         "%s", slot->node_id_hex);
                probe_count++;
            }
            s_mqtt.last_probe_ms = now_ms;
            s_mqtt.pending_probe_count = probe_count;
            s_mqtt.pending_probe_ms = probe_count > 0 ? now_ms : 0;
            for (uint8_t i = 0; i < probe_count; i++) {
                memcpy(s_mqtt.pending_probe_nodes[i], probe_targets[i], 16);
                s_mqtt.pending_probe_nodes[i][16] = '\0';
                for (int j = 0; j < (int)ADAPTX_MQTT_SLOT_COUNT; j++) {
                    const adaptx_mqtt_slot_t *slot = &s_mqtt.table.slots[j];
                    if (slot->occupied &&
                        equals_ignore_case(slot->node_id_hex, probe_targets[i])) {
                        memcpy(s_mqtt.pending_probe_eps[i], slot->ep4, 6);
                        break;
                    }
                }
            }
        }
        xSemaphoreGive(s_mqtt.lock);
    }
    for (uint8_t i = 0; i < probe_count && probe_client != NULL; i++) {
        publish_punch_locked_handle(probe_client, probe_targets[i], probe_ep4);
        ESP_LOGI(MQTT_TAG, "External endpoint probe requested from peer %s", probe_targets[i]);
    }
    if (probe_count == 0 && probe_client != NULL) {
        ESP_LOGW(MQTT_TAG, "No live MQTT peers available to verify external endpoint yet");
    }

    /* 3. Publish provisionally to break the cold-start discovery deadlock.
     * A matching response to our own probe upgrades it to verified. */
    bool do_publish = false;
    int prev_slot = -1;
    int slot_to_use = -1;
    char topic[144];
    char old_topic[144];
    char payload[ADAPTX_MQTT_PAYLOAD_MAX];
    int payload_len = 0;
    esp_mqtt_client_handle_t client = NULL;

    if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
        bool ready = s_mqtt.connected && s_mqtt.has_ep4 &&
                     s_mqtt.client != NULL &&
                     (now_ms - s_mqtt.connected_at_ms >= ADAPTX_MQTT_SYNC_WAIT_MS);
        bool refresh_due = s_mqtt.last_publish_ms == 0 ||
                           (now_ms - s_mqtt.last_publish_ms >= ADAPTX_MQTT_REFRESH_MS);
        if (ready && (s_mqtt.ep_dirty || refresh_due)) {
            int64_t now_sec = current_unix_sec_or_zero();
            slot_to_use = adaptx_mqtt_pick_slot(&s_mqtt.table, s_mqtt.node_id_hex,
                                                s_mqtt.my_slot, s_mqtt.preferred_slot,
                                                now_sec);
            if (slot_to_use >= 0) {
                prev_slot = s_mqtt.my_slot;
                s_mqtt.my_slot = slot_to_use;
                if (s_mqtt.ep_dirty || s_mqtt.my_version <= 0) {
                    s_mqtt.my_version++;
                    if (s_mqtt.my_version <= 0) s_mqtt.my_version = 1;
                }
                payload_len = adaptx_mqtt_format_slot(s_mqtt.swarm_id, s_mqtt.node_id_hex,
                                                      s_mqtt.my_ep4, now_sec, s_mqtt.my_version,
                                                      payload, sizeof(payload));
                if (payload_len > 0) {
                    snprintf(topic, sizeof(topic), "%s%d", s_mqtt.boot_prefix, slot_to_use);
                    if (prev_slot >= 0 && prev_slot != slot_to_use) {
                        snprintf(old_topic, sizeof(old_topic), "%s%d", s_mqtt.boot_prefix, prev_slot);
                    }
                    s_mqtt.ep_dirty = false;
                    s_mqtt.last_publish_ms = now_ms;
                    client = s_mqtt.client;
                    do_publish = true;
                }
            }
        }
        xSemaphoreGive(s_mqtt.lock);
    }

    if (do_publish && client != NULL) {
        if (prev_slot >= 0 && prev_slot != slot_to_use) {
            (void)esp_mqtt_client_publish(client, old_topic, "", 0, 0, 1);
        }
        (void)esp_mqtt_client_publish(client, topic, payload, payload_len, 0, 1);
        ESP_LOGI(MQTT_TAG, "Published %s MQTT endpoint slot=%d",
                 s_mqtt.endpoint_verified ? "verified" : "provisional", slot_to_use);
    }
}

void adaptx_mqtt_notify_punch(const char *target_id_hex,
                              const uint8_t *my_ep4, uint8_t my_ep4_len) {
    if (!s_mqtt.started || s_mqtt.lock == NULL || my_ep4 == NULL || my_ep4_len != 6) return;
    esp_mqtt_client_handle_t client = NULL;
    if (xSemaphoreTake(s_mqtt.lock, pdMS_TO_TICKS(50)) == pdTRUE) {
        if (s_mqtt.connected) client = s_mqtt.client;
        xSemaphoreGive(s_mqtt.lock);
    }
    if (client != NULL) {
        publish_punch_locked_handle(client, target_id_hex, my_ep4);
    }
}

void adaptx_mqtt_stop(void) {
    if (!s_mqtt.started) return;
    esp_mqtt_client_handle_t client = s_mqtt.client;
    int slot = s_mqtt.my_slot;
    char topic[144];
    if (client != NULL && slot >= 0 && s_mqtt.connected) {
        snprintf(topic, sizeof(topic), "%s%d", s_mqtt.boot_prefix, slot);
        (void)esp_mqtt_client_publish(client, topic, "", 0, 0, 1);
    }
    if (client != NULL) {
        (void)esp_mqtt_client_stop(client);
        (void)esp_mqtt_client_destroy(client);
        s_mqtt.client = NULL;
    }
    if (s_mqtt.lock != NULL) {
        vSemaphoreDelete(s_mqtt.lock);
        s_mqtt.lock = NULL;
    }
    s_mqtt.started = false;
    s_mqtt.connected = false;
}

#endif /* ESP_PLATFORM */
