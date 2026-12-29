/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adaptx_tracker.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"

#if CONFIG_ADAPTX_TRACKER_ENABLE

#define TRACKER_SWARM_COUNT       4
#define TRACKER_HTTP_BODY_MAX     1536
#define TRACKER_URL_MAX           1200
#define TRACKER_QUERY_MAX         900
#define TRACKER_MAX_PEERS         16
#define TRACKER_DEFAULT_INTERVAL  1800
#define TRACKER_RETRY_INTERVAL    60

static const char *TAG = "adaptx_tracker";

static const uint8_t s_permutations[24][4] = {
    {0,1,2,3}, {0,1,3,2}, {0,2,1,3}, {0,2,3,1}, {0,3,1,2}, {0,3,2,1},
    {1,0,2,3}, {1,0,3,2}, {1,2,0,3}, {1,2,3,0}, {1,3,0,2}, {1,3,2,0},
    {2,0,1,3}, {2,0,3,1}, {2,1,0,3}, {2,1,3,0}, {2,3,0,1}, {2,3,1,0},
    {3,0,1,2}, {3,0,2,1}, {3,1,0,2}, {3,1,2,0}, {3,2,0,1}, {3,2,1,0}
};

typedef struct {
    uint8_t body[TRACKER_HTTP_BODY_MAX];
    size_t length;
    bool overflow;
} tracker_http_response_t;

static QueueHandle_t s_peer_queue;
static uint64_t s_node_id;
static uint8_t s_ipv4_endpoint[6];
static uint8_t s_ipv6_endpoint[18];
static bool s_ipv4_ready;
static bool s_ipv6_ready;
static portMUX_TYPE s_tracker_mux = portMUX_INITIALIZER_UNLOCKED;
static bool s_task_started;
static bool s_paused;

static esp_err_t tracker_http_event(esp_http_client_event_t *event)
{
    tracker_http_response_t *response = (tracker_http_response_t *)event->user_data;
    if (!response || event->event_id != HTTP_EVENT_ON_DATA ||
        !event->data || event->data_len <= 0)
        return ESP_OK;

    size_t available = sizeof(response->body) - response->length;
    size_t copy_len = (size_t)event->data_len;
    if (copy_len > available) {
        copy_len = available;
        response->overflow = true;
    }
    if (copy_len > 0) {
        memcpy(response->body + response->length, event->data, copy_len);
        response->length += copy_len;
    }
    if (copy_len != (size_t)event->data_len)
        response->overflow = true;
    return ESP_OK;
}

static bool append_raw(char *out, size_t cap, size_t *used,
                       const char *text, size_t len)
{
    if (*used + len + 1 > cap) return false;
    memcpy(out + *used, text, len);
    *used += len;
    out[*used] = '\0';
    return true;
}

static bool append_text(char *out, size_t cap, size_t *used,
                        const char *key, const char *value)
{
    char item[160];
    int n = snprintf(item, sizeof(item), "%s%s=%s",
                     *used ? "&" : "", key, value);
    return n > 0 && (size_t)n < sizeof(item) &&
           append_raw(out, cap, used, item, (size_t)n);
}

static bool append_bytes(char *out, size_t cap, size_t *used,
                         const char *key, const uint8_t *value, size_t len)
{
    char prefix[48];
    int n = snprintf(prefix, sizeof(prefix), "%s%s=",
                     *used ? "&" : "", key);
    if (n <= 0 || (size_t)n >= sizeof(prefix) ||
        !append_raw(out, cap, used, prefix, (size_t)n))
        return false;

    for (size_t i = 0; i < len; i++) {
        char encoded[4];
        int written = snprintf(encoded, sizeof(encoded), "%%%02X", value[i]);
        if (written != 3 || !append_raw(out, cap, used, encoded, 3))
            return false;
    }
    return true;
}

static bool benc_read_bytes(const uint8_t *data, size_t len, size_t *offset,
                            const uint8_t **value, size_t *value_len)
{
    if (*offset >= len || data[*offset] < '0' || data[*offset] > '9')
        return false;

    size_t n = 0;
    while (*offset < len && data[*offset] >= '0' && data[*offset] <= '9') {
        n = n * 10 + (size_t)(data[*offset] - '0');
        (*offset)++;
        if (n > TRACKER_HTTP_BODY_MAX) return false;
    }
    if (*offset >= len || data[*offset] != ':') return false;
    (*offset)++;
    if (n > len - *offset) return false;

    *value = data + *offset;
    *value_len = n;
    *offset += n;
    return true;
}

static bool benc_read_integer(const uint8_t *data, size_t len, size_t *offset,
                               int *value)
{
    if (*offset >= len || data[(*offset)++] != 'i') return false;
    bool negative = false;
    if (*offset < len && data[*offset] == '-') {
        negative = true;
        (*offset)++;
    }
    if (*offset >= len || data[*offset] < '0' || data[*offset] > '9')
        return false;

    int n = 0;
    while (*offset < len && data[*offset] >= '0' && data[*offset] <= '9') {
        n = n * 10 + (int)(data[*offset] - '0');
        (*offset)++;
    }
    if (*offset >= len || data[(*offset)++] != 'e') return false;
    *value = negative ? -n : n;
    return true;
}

static bool benc_skip_value(const uint8_t *data, size_t len,
                             size_t *offset, unsigned depth)
{
    if (depth > 12 || *offset >= len) return false;
    if (data[*offset] == 'i') {
        int ignored;
        return benc_read_integer(data, len, offset, &ignored);
    }
    if (data[*offset] == 'l' || data[*offset] == 'd') {
        uint8_t type = data[(*offset)++];
        while (*offset < len && data[*offset] != 'e') {
            if (type == 'd') {
                const uint8_t *key;
                size_t key_len;
                if (!benc_read_bytes(data, len, offset, &key, &key_len))
                    return false;
            }
            if (!benc_skip_value(data, len, offset, depth + 1))
                return false;
        }
        if (*offset >= len) return false;
        (*offset)++;
        return true;
    }

    const uint8_t *ignored;
    size_t ignored_len;
    return benc_read_bytes(data, len, offset, &ignored, &ignored_len);
}

static bool is_public_ipv4(const uint8_t *ip)
{
    if (ip[0] == 0 || ip[0] == 10 || ip[0] == 127 ||
        ip[0] >= 224 || (ip[0] == 169 && ip[1] == 254) ||
        (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
        (ip[0] == 192 && ip[1] == 168) ||
        (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127))
        return false;
    return true;
}

static bool is_public_ipv6(const uint8_t *ip)
{
    static const uint8_t zero[16] = {0};
    if (memcmp(ip, zero, 16) == 0) return false;
    if (ip[0] == 0xFF || (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80)) return false;
    if ((ip[0] & 0xFE) == 0xFC) return false; /* ULA is not globally routable. */
    if (memcmp(ip, zero, 10) == 0 && ip[10] == 0xFF && ip[11] == 0xFF) return false;
    return true;
}

static int tracker_parse_response(const tracker_http_response_t *response,
                                  const uint8_t *own_endpoint, uint8_t own_endpoint_len)
{
    const uint8_t *data = response->body;
    size_t len = response->length;
    if (response->overflow || len < 2 || data[0] != 'd')
        return -1;

    size_t offset = 1;
    int interval = TRACKER_DEFAULT_INTERVAL;
    while (offset < len && data[offset] != 'e') {
        const uint8_t *key;
        size_t key_len;
        if (!benc_read_bytes(data, len, &offset, &key, &key_len))
            return -1;

        if ((key_len == 5 && memcmp(key, "peers", 5) == 0) ||
            (key_len == 6 && memcmp(key, "peers6", 6) == 0)) {
            bool ipv6 = key_len == 6;
            size_t stride = ipv6 ? 18 : 6;
            const uint8_t *compact;
            size_t compact_len;
            if (!benc_read_bytes(data, len, &offset, &compact, &compact_len) ||
                (compact_len % stride) != 0)
                return -1;

            for (size_t i = 0; i < compact_len; i += stride) {
                const uint8_t *peer = compact + i;
                uint16_t port = ((uint16_t)peer[stride - 2] << 8) | peer[stride - 1];
                if (port == 0 || (ipv6 ? !is_public_ipv6(peer) : !is_public_ipv4(peer)) ||
                    (own_endpoint_len == stride && memcmp(peer, own_endpoint, stride) == 0))
                    continue;
                if (s_peer_queue) {
                    uint8_t item[19] = {0};
                    item[0] = (uint8_t)stride;
                    memcpy(item + 1, peer, stride);
                    (void)xQueueSend(s_peer_queue, item, 0);
                }
            }
        } else if (key_len == 8 && memcmp(key, "interval", 8) == 0) {
            if (!benc_read_integer(data, len, &offset, &interval))
                return -1;
        } else if (key_len == 14 && memcmp(key, "failure reason", 14) == 0) {
            const uint8_t *reason;
            size_t reason_len;
            if (!benc_read_bytes(data, len, &offset, &reason, &reason_len))
                return -1;
            ESP_LOGW(TAG, "Tracker rejected announce (%.*s)",
                     (int)reason_len, (const char *)reason);
            return -1;
        } else {
            if (!benc_skip_value(data, len, &offset, 0))
                return -1;
        }
    }
    if (interval < 60) interval = 60;
    if (interval > 86400) interval = 86400;
    return interval;
}

static int tracker_announce_one(const uint8_t *endpoint, uint8_t endpoint_len,
                                const uint8_t info_hash[20],
                                const uint8_t peer_id[20], bool started)
{
    char query[TRACKER_QUERY_MAX] = {0};
    size_t used = 0;
    char port_text[8], ip_text[16];
    bool ipv6 = endpoint_len == 18;
    if (endpoint_len != 6 && !ipv6) return -1;
    size_t port_offset = endpoint_len - 2;
    snprintf(port_text, sizeof(port_text), "%u",
             (unsigned)(((uint16_t)endpoint[port_offset] << 8) | endpoint[port_offset + 1]));
    if (!ipv6)
        snprintf(ip_text, sizeof(ip_text), "%u.%u.%u.%u",
                 endpoint[0], endpoint[1], endpoint[2], endpoint[3]);

    if (!append_bytes(query, sizeof(query), &used, "info_hash", info_hash, 20) ||
        !append_bytes(query, sizeof(query), &used, "peer_id", peer_id, 20) ||
        !append_text(query, sizeof(query), &used, "port", port_text) ||
        !append_text(query, sizeof(query), &used, "uploaded", "0") ||
        !append_text(query, sizeof(query), &used, "downloaded", "0") ||
        !append_text(query, sizeof(query), &used, "left", "1") ||
        !append_text(query, sizeof(query), &used, "compact", "1") ||
        !append_text(query, sizeof(query), &used, "numwant", "50") ||
        (!ipv6 && !append_text(query, sizeof(query), &used, "ip", ip_text)) ||
        (started && !append_text(query, sizeof(query), &used, "event", "started"))) {
        ESP_LOGW(TAG, "Tracker query buffer too small");
        return -1;
    }

    char url[TRACKER_URL_MAX];
    int url_len = snprintf(url, sizeof(url), "%s?%s",
                           CONFIG_ADAPTX_TRACKER_URL, query);
    if (url_len <= 0 || (size_t)url_len >= sizeof(url))
        return -1;

    tracker_http_response_t response = {0};
    esp_http_client_config_t config = {
        .url = url,
        .timeout_ms = 8000,
        .event_handler = tracker_http_event,
        .user_data = &response,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .addr_type = ipv6 ? HTTP_ADDR_TYPE_INET6 : HTTP_ADDR_TYPE_INET
    };

    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) return -1;
    (void)esp_http_client_set_header(client, "User-Agent", "AdaptX/1.0");
    esp_err_t err = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);
    esp_http_client_cleanup(client);

    if (err != ESP_OK || status != 200) {
        ESP_LOGW(TAG, "Tracker HTTP failed: err=%s status=%d",
                 esp_err_to_name(err), status);
        return -1;
    }

    return tracker_parse_response(&response, endpoint, endpoint_len);
}

static void tracker_build_identity(uint64_t node_id,
                                   uint8_t info_hashes[TRACKER_SWARM_COUNT][20],
                                   uint8_t peer_id[20],
                                   uint8_t *permutation_index)
{
    char node_text[17];
    uint8_t digest[32];
    snprintf(node_text, sizeof(node_text), "%016llX",
             (unsigned long long)node_id);

    (void)mbedtls_sha1((const unsigned char *)node_text, 16, digest);
    memcpy(peer_id, "-AX0001-", 8);
    memcpy(peer_id + 8, digest, 12);

    (void)mbedtls_sha256((const unsigned char *)node_text, 16, digest, 0);
    uint32_t value = (uint32_t)digest[0] |
                     ((uint32_t)digest[1] << 8) |
                     ((uint32_t)digest[2] << 16) |
                     ((uint32_t)digest[3] << 24);
    *permutation_index = (uint8_t)(value % 24);

    for (int i = 0; i < TRACKER_SWARM_COUNT; i++) {
        char material[128];
        int n = snprintf(material, sizeof(material),
                         "ADAPTX-TRACKER-V1\n%s\nswarm-%d",
                         CONFIG_ADAPTX_TRACKER_SWARM_ID, i);
        if (n > 0 && (size_t)n < sizeof(material))
            (void)mbedtls_sha1((const unsigned char *)material,
                                   (size_t)n, info_hashes[i]);
    }
}

static void tracker_task(void *arg)
{
    (void)arg;
    uint8_t info_hashes[TRACKER_SWARM_COUNT][20];
    uint8_t peer_id[20];
    uint8_t permutation_index = 0;
    tracker_build_identity(s_node_id, info_hashes, peer_id, &permutation_index);

    uint8_t last4[6] = {0}, last6[18] = {0};
    bool had4 = false, had6 = false, attempted = false;
    uint64_t next_refresh_ms = 0;

    for (;;) {
        uint8_t endpoint4[6], endpoint6[18];
        bool ready4, ready6, paused;
        portENTER_CRITICAL(&s_tracker_mux);
        ready4 = s_ipv4_ready; ready6 = s_ipv6_ready; paused = s_paused;
        memcpy(endpoint4, s_ipv4_endpoint, sizeof(endpoint4));
        memcpy(endpoint6, s_ipv6_endpoint, sizeof(endpoint6));
        portEXIT_CRITICAL(&s_tracker_mux);
        if (paused) { vTaskDelay(pdMS_TO_TICKS(2000)); continue; }

        uint64_t now_ms = (uint64_t)(esp_timer_get_time() / 1000);
        bool changed4 = ready4 && (!attempted || !had4 || memcmp(endpoint4, last4, 6) != 0);
        bool changed6 = ready6 && (!attempted || !had6 || memcmp(endpoint6, last6, 18) != 0);
        if ((ready4 || ready6) && (changed4 || changed6 || now_ms >= next_refresh_ms)) {
            int refresh = TRACKER_RETRY_INTERVAL;
            bool any_success = false;
            bool started4 = !had4 || changed4;
            bool started6 = !had6 || changed6;
            for (int pos = 0; pos < TRACKER_SWARM_COUNT; pos++) {
                uint8_t swarm = s_permutations[permutation_index][pos];
                if (ready4) {
                    int interval = tracker_announce_one(endpoint4, 6, info_hashes[swarm], peer_id, started4);
                    if (interval > 0) { any_success = true; if (interval > refresh) refresh = interval; }
                }
                if (ready6) {
                    int interval = tracker_announce_one(endpoint6, 18, info_hashes[swarm], peer_id, started6);
                    if (interval > 0) { any_success = true; if (interval > refresh) refresh = interval; }
                }
                vTaskDelay(pdMS_TO_TICKS(250));
            }
            if (ready4) { memcpy(last4, endpoint4, 6); had4 = true; }
            if (ready6) { memcpy(last6, endpoint6, 18); had6 = true; }
            attempted = true;
            if (any_success) {
                ESP_LOGI(TAG, "Tracker announce complete: IPv4=%s IPv6=%s refresh=%ds",
                         ready4 ? "yes" : "no", ready6 ? "yes" : "no", refresh);
            } else {
                refresh = TRACKER_RETRY_INTERVAL;
                ESP_LOGW(TAG, "All tracker announces failed; retry in %ds", refresh);
            }
            next_refresh_ms = (uint64_t)(esp_timer_get_time() / 1000) + (uint64_t)refresh * 1000;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

bool adaptx_tracker_start(uint64_t node_id, QueueHandle_t peer_queue,
                          const uint8_t *endpoint4, uint8_t endpoint4_len,
                          const uint8_t *endpoint6, uint8_t endpoint6_len)
{
    if (!peer_queue || (endpoint4_len != 0 && (!endpoint4 || endpoint4_len != 6)) ||
        (endpoint6_len != 0 && (!endpoint6 || endpoint6_len != 18)) ||
        (endpoint4_len == 0 && endpoint6_len == 0)) return false;
    portENTER_CRITICAL(&s_tracker_mux);
    if (s_task_started) {
        s_ipv4_ready = endpoint4_len == 6; s_ipv6_ready = endpoint6_len == 18;
        if (s_ipv4_ready) memcpy(s_ipv4_endpoint, endpoint4, 6);
        if (s_ipv6_ready) memcpy(s_ipv6_endpoint, endpoint6, 18);
        portEXIT_CRITICAL(&s_tracker_mux);
        return true;
    }
    s_node_id = node_id; s_peer_queue = peer_queue;
    s_ipv4_ready = endpoint4_len == 6; s_ipv6_ready = endpoint6_len == 18;
    if (s_ipv4_ready) memcpy(s_ipv4_endpoint, endpoint4, 6);
    if (s_ipv6_ready) memcpy(s_ipv6_endpoint, endpoint6, 18);
    s_task_started = true;
    portEXIT_CRITICAL(&s_tracker_mux);
    BaseType_t result = xTaskCreate(tracker_task, "adaptx_tracker", 8192, NULL, 3, NULL);
    if (result != pdPASS) {
        portENTER_CRITICAL(&s_tracker_mux); s_task_started = false; portEXIT_CRITICAL(&s_tracker_mux);
        ESP_LOGE(TAG, "Failed to create tracker task"); return false;
    }
    return true;
}

void adaptx_tracker_update_endpoints(const uint8_t *endpoint4, uint8_t endpoint4_len,
                                     const uint8_t *endpoint6, uint8_t endpoint6_len)
{
    portENTER_CRITICAL(&s_tracker_mux);
    s_ipv4_ready = endpoint4 && endpoint4_len == 6;
    s_ipv6_ready = endpoint6 && endpoint6_len == 18;
    if (s_ipv4_ready) memcpy(s_ipv4_endpoint, endpoint4, 6);
    if (s_ipv6_ready) memcpy(s_ipv6_endpoint, endpoint6, 18);
    portEXIT_CRITICAL(&s_tracker_mux);
}

void adaptx_tracker_set_paused(bool paused)
{
    portENTER_CRITICAL(&s_tracker_mux);
    s_paused = paused;
    portEXIT_CRITICAL(&s_tracker_mux);
}

void adaptx_tracker_update_endpoint(const uint8_t stun_endpoint[6])
{
    if (!stun_endpoint) return;
    portENTER_CRITICAL(&s_tracker_mux);
    if (!s_endpoint_ready || memcmp(s_stun_endpoint, stun_endpoint, 6) != 0)
        memcpy(s_stun_endpoint, stun_endpoint, 6);
    s_endpoint_ready = true;
    portEXIT_CRITICAL(&s_tracker_mux);
}

#else

bool adaptx_tracker_start(uint64_t node_id, QueueHandle_t peer_queue,
                          const uint8_t *endpoint4, uint8_t endpoint4_len,
                          const uint8_t *endpoint6, uint8_t endpoint6_len)
{
    (void)node_id; (void)peer_queue; (void)endpoint4; (void)endpoint4_len;
    (void)endpoint6; (void)endpoint6_len; return false;
}
void adaptx_tracker_update_endpoints(const uint8_t *endpoint4, uint8_t endpoint4_len,
                                     const uint8_t *endpoint6, uint8_t endpoint6_len)
{
    (void)endpoint4; (void)endpoint4_len; (void)endpoint6; (void)endpoint6_len;
}

void adaptx_tracker_set_paused(bool paused)
{
    (void)paused;
}

void adaptx_tracker_update_endpoint(const uint8_t stun_endpoint[6])
{
    (void)stun_endpoint;
}

#endif
