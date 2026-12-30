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
#include <netdb.h>

#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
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
#define TRACKER_RETRY_INITIAL     5
#define TRACKER_RETRY_MAX        60
#define TRACKER_RETRY_INTERVAL    60
#define TRACKER_PEER_POLL_MIN_MS      60000u
#define TRACKER_PEER_POLL_MAX_MS     900000u

static const char *TAG = "adaptx_tracker";

static void tracker_log_resources(const char *stage)
{
    const uint32_t caps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
    UBaseType_t stack_words = uxTaskGetStackHighWaterMark(NULL);
    ESP_LOGI(TAG,
             "Resources %s: internal_free=%u internal_min=%u internal_largest=%u stack_hwm=%u words (%u bytes)",
             stage,
             (unsigned)heap_caps_get_free_size(caps),
             (unsigned)heap_caps_get_minimum_free_size(caps),
             (unsigned)heap_caps_get_largest_free_block(caps),
             (unsigned)stack_words,
             (unsigned)(stack_words * sizeof(StackType_t)));
}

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
    switch (event->event_id) {
    case HTTP_EVENT_ERROR:
        ESP_LOGW(TAG, "HTTP event: ERROR");
        break;
    case HTTP_EVENT_ON_CONNECTED:
        ESP_LOGI(TAG, "HTTP event: CONNECTED (TCP/TLS established)");
        break;
    case HTTP_EVENT_HEADERS_SENT:
        ESP_LOGI(TAG, "HTTP event: HEADERS_SENT");
        break;
    case HTTP_EVENT_ON_HEADER:
        if (event->header_key && event->header_value)
            ESP_LOGI(TAG, "HTTP response header: %s: %s", event->header_key, event->header_value);
        break;
    case HTTP_EVENT_ON_FINISH:
        ESP_LOGI(TAG, "HTTP event: FINISH");
        break;
    case HTTP_EVENT_DISCONNECTED:
        ESP_LOGI(TAG, "HTTP event: DISCONNECTED");
        break;
    default:
        break;
    }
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
                                  const uint8_t *own_endpoint, uint8_t own_endpoint_len,
                                  bool collect_peers)
{
    const uint8_t *data = response->body;
    size_t len = response->length;
    if (response->overflow || len < 2 || data[0] != 'd')
        return -1;

    size_t offset = 1;
    int interval = TRACKER_DEFAULT_INTERVAL;
    int min_interval = 0;
    uint16_t peers4 = 0, peers6 = 0;
    uint16_t queued = 0, queue_full = 0, no_queue = 0;
    uint16_t invalid_port = 0, non_public = 0, self_peer = 0;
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
                if (ipv6) peers6++; else peers4++;
                if (port == 0) { invalid_port++; continue; }
                if (ipv6 ? !is_public_ipv6(peer) : !is_public_ipv4(peer)) {
                    non_public++;
                    continue;
                }
                if (own_endpoint_len == stride && memcmp(peer, own_endpoint, stride) == 0) {
                    self_peer++;
                    continue;
                }
                if (!collect_peers) continue;
                if (!s_peer_queue) { no_queue++; continue; }

                uint8_t item[19] = {0};
                item[0] = (uint8_t)stride;
                memcpy(item + 1, peer, stride);
                if (xQueueSend(s_peer_queue, item, 0) == pdTRUE)
                    queued++;
                else
                    queue_full++;
            }
        } else if (key_len == 8 && memcmp(key, "interval", 8) == 0) {
            if (!benc_read_integer(data, len, &offset, &interval))
                return -1;
        } else if (key_len == 12 && memcmp(key, "min interval", 12) == 0) {
            if (!benc_read_integer(data, len, &offset, &min_interval))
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
    if (min_interval >= 60 && min_interval < interval)
        interval = min_interval;
    if (collect_peers) {
        UBaseType_t waiting = s_peer_queue ? uxQueueMessagesWaiting(s_peer_queue) : 0;
        UBaseType_t spaces = s_peer_queue ? uxQueueSpacesAvailable(s_peer_queue) : 0;
        ESP_LOGI(TAG,
                 "Tracker peers: IPv4=%u IPv6=%u queued=%u queue_full=%u no_queue=%u invalid_port=%u non_public=%u self=%u queue=%u/%u",
                 (unsigned)peers4, (unsigned)peers6, (unsigned)queued,
                 (unsigned)queue_full, (unsigned)no_queue,
                 (unsigned)invalid_port, (unsigned)non_public, (unsigned)self_peer,
                 (unsigned)waiting, (unsigned)(waiting + spaces));
    }
    return interval;
}

static int tracker_announce_one(const uint8_t *endpoint, uint8_t endpoint_len,
                                const uint8_t info_hash[20],
                                const uint8_t peer_id[20], const char *event)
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
        (event && !append_text(query, sizeof(query), &used, "event", event))) {
        ESP_LOGW(TAG, "Tracker query buffer too small");
        return -1;
    }

    char url[TRACKER_URL_MAX];
    int url_len = snprintf(url, sizeof(url), "%s?%s",
                           CONFIG_ADAPTX_TRACKER_URL, query);
    if (url_len <= 0 || (size_t)url_len >= sizeof(url))
        return -1;

    struct addrinfo hints = {0}, *resolved = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int dns_err = getaddrinfo("tracker.aburaya.live", "443", &hints, &resolved);
    if (dns_err == 0) {
        for (struct addrinfo *ai = resolved; ai; ai = ai->ai_next) {
            char address[INET6_ADDRSTRLEN] = {0};
            const void *src = NULL;
            if (ai->ai_family == AF_INET)
                src = &((struct sockaddr_in *)ai->ai_addr)->sin_addr;
            else if (ai->ai_family == AF_INET6)
                src = &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
            if (src && inet_ntop(ai->ai_family, src, address, sizeof(address)))
                ESP_LOGI(TAG, "Tracker DNS family=%d address=%s", ai->ai_family, address);
        }
        freeaddrinfo(resolved);
    } else {
        ESP_LOGW(TAG, "Tracker DNS lookup failed: %d", dns_err);
    }

    tracker_http_response_t response = {0};
    esp_http_client_config_t config = {
        .url = url,
        .timeout_ms = 8000,
        .event_handler = tracker_http_event,
        .user_data = &response,
        .crt_bundle_attach = esp_crt_bundle_attach,
        /* Tracker HTTP routing is independent of the advertised peer endpoint. */
    };

    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) return -1;
    (void)esp_http_client_set_header(client, "User-Agent", "AdaptX/1.0");
    esp_err_t err = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);
    int socket_errno = esp_http_client_get_errno(client);
    esp_http_client_cleanup(client);

    if (err != ESP_OK || status != 200) {
        ESP_LOGW(TAG, "Tracker HTTP failed: err=%s status=%d socket_errno=%d",
                 esp_err_to_name(err), status, socket_errno);
        return -1;
    }

    return tracker_parse_response(&response, endpoint, endpoint_len,
                                  !event || strcmp(event, "stopped") != 0);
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

static uint8_t tracker_announce_endpoint_set(
    const uint8_t *endpoint, uint8_t endpoint_len,
    uint8_t info_hashes[TRACKER_SWARM_COUNT][20],
    const uint8_t peer_id[20], uint8_t permutation_index,
    const char *event, int *refresh, uint8_t requested_mask)
{
    uint8_t succeeded_mask = 0;
    for (int pos = 0; pos < TRACKER_SWARM_COUNT; pos++) {
        uint8_t swarm = s_permutations[permutation_index][pos];
        uint8_t bit = (uint8_t)(1U << swarm);
        if ((requested_mask & bit) == 0) continue;

        int interval = tracker_announce_one(
            endpoint, endpoint_len, info_hashes[swarm], peer_id, event);
        ESP_LOGI(TAG, "announce swarm-%u family=IPv%u event=%s result=%s interval=%d",
                 (unsigned)swarm, endpoint_len == 18 ? 6U : 4U,
                 event ? event : "update", interval > 0 ? "ok" : "failed", interval);
        if (interval > 0) {
            succeeded_mask |= bit;
            if (interval > *refresh) *refresh = interval;
        }
        vTaskDelay(pdMS_TO_TICKS(250));
    }
    return succeeded_mask;
}

#define TRACKER_ALL_SWARMS_MASK ((uint8_t)((1U << TRACKER_SWARM_COUNT) - 1U))

static void tracker_task(void *arg)
{
    (void)arg;
    uint8_t info_hashes[TRACKER_SWARM_COUNT][20];
    uint8_t peer_id[20];
    uint8_t permutation_index = 0;
    tracker_build_identity(s_node_id, info_hashes, peer_id, &permutation_index);

    uint8_t last4[6] = {0}, last6[18] = {0};
    bool had4 = false, had6 = false;
    /* One bit per info_hash: retain failed registrations/stops for retry. */
    uint8_t registered4 = 0, registered6 = 0;
    uint64_t next_refresh_ms = 0;
    uint64_t next_peer_poll_ms = 0;
    uint32_t retry_delay_s = TRACKER_RETRY_INITIAL;
    uint8_t poll_swarm_idx = 0;
    uint8_t poll_backoff_step = 0;

    for (;;) {
        uint8_t endpoint4[6], endpoint6[18];
        bool ready4, ready6, paused;
        portENTER_CRITICAL(&s_tracker_mux);
        ready4 = s_ipv4_ready; ready6 = s_ipv6_ready; paused = s_paused;
        memcpy(endpoint4, s_ipv4_endpoint, sizeof(endpoint4));
        memcpy(endpoint6, s_ipv6_endpoint, sizeof(endpoint6));
        portEXIT_CRITICAL(&s_tracker_mux);

        bool changed4 = ready4 && (!had4 || memcmp(endpoint4, last4, 6) != 0);
        bool changed6 = ready6 && (!had6 || memcmp(endpoint6, last6, 18) != 0);
        bool removed4 = registered4 != 0 && had4 &&
                        (!ready4 || memcmp(endpoint4, last4, 6) != 0);
        bool removed6 = registered6 != 0 && had6 &&
                        (!ready6 || memcmp(endpoint6, last6, 18) != 0);
        bool blocked4 = false, blocked6 = false;

        /* Stop old endpoint records before announcing a changed endpoint.
         * Retry only failed swarm stops; never lose their registration state. */
        if (removed4) {
            int ignored_refresh = TRACKER_RETRY_INTERVAL;
            uint8_t stopped = tracker_announce_endpoint_set(
                last4, 6, info_hashes, peer_id, permutation_index,
                "stopped", &ignored_refresh, registered4);
            registered4 &= (uint8_t)~stopped;
            blocked4 = registered4 != 0;
            if (!blocked4) had4 = false;
            else ESP_LOGW(TAG, "IPv4 old endpoint stop incomplete; retrying remaining swarm mask=0x%02x",
                          (unsigned)registered4);
        }
        if (removed6) {
            int ignored_refresh = TRACKER_RETRY_INTERVAL;
            uint8_t stopped = tracker_announce_endpoint_set(
                last6, 18, info_hashes, peer_id, permutation_index,
                "stopped", &ignored_refresh, registered6);
            registered6 &= (uint8_t)~stopped;
            blocked6 = registered6 != 0;
            if (!blocked6) had6 = false;
            else ESP_LOGW(TAG, "IPv6 old endpoint stop incomplete; retrying remaining swarm mask=0x%02x",
                          (unsigned)registered6);
        }

        if (!ready4 && registered4 == 0) had4 = false;
        if (!ready6 && registered6 == 0) had6 = false;

        /* Endpoint removals are lifecycle cleanup and run while discovery is paused. */
        if (paused) { vTaskDelay(pdMS_TO_TICKS(2000)); continue; }

        uint64_t now_ms = (uint64_t)(esp_timer_get_time() / 1000);
        if ((ready4 || ready6) &&
            (changed4 || changed6 || now_ms >= next_refresh_ms)) {
            int refresh = TRACKER_RETRY_INTERVAL;
            int64_t announce_started_us = esp_timer_get_time();
            tracker_log_resources("before announce");

            bool registration_incomplete = blocked4 || blocked6;
            if (ready4 && !blocked4) {
                uint8_t request_mask4 = registered4 == TRACKER_ALL_SWARMS_MASK
                    ? TRACKER_ALL_SWARMS_MASK
                    : (uint8_t)(TRACKER_ALL_SWARMS_MASK & (uint8_t)~registered4);
                uint8_t announced = tracker_announce_endpoint_set(
                    endpoint4, 6, info_hashes, peer_id, permutation_index,
                    (changed4 || registered4 != TRACKER_ALL_SWARMS_MASK) ? "started" : NULL, &refresh, request_mask4);
                registered4 |= announced;
                memcpy(last4, endpoint4, 6);
                had4 = true;
                if (registered4 != TRACKER_ALL_SWARMS_MASK)
                    registration_incomplete = true;
            }
            if (ready6 && !blocked6) {
                uint8_t request_mask6 = registered6 == TRACKER_ALL_SWARMS_MASK
                    ? TRACKER_ALL_SWARMS_MASK
                    : (uint8_t)(TRACKER_ALL_SWARMS_MASK & (uint8_t)~registered6);
                uint8_t announced = tracker_announce_endpoint_set(
                    endpoint6, 18, info_hashes, peer_id, permutation_index,
                    (changed6 || registered6 != TRACKER_ALL_SWARMS_MASK) ? "started" : NULL, &refresh, request_mask6);
                registered6 |= announced;
                memcpy(last6, endpoint6, 18);
                had6 = true;
                if (registered6 != TRACKER_ALL_SWARMS_MASK)
                    registration_incomplete = true;
            }

            if (registration_incomplete) {
                refresh = (int)retry_delay_s;
                if (retry_delay_s < TRACKER_RETRY_MAX) {
                    retry_delay_s *= 2;
                    if (retry_delay_s > TRACKER_RETRY_MAX)
                        retry_delay_s = TRACKER_RETRY_MAX;
                }
            } else {
                retry_delay_s = TRACKER_RETRY_INITIAL;
            }
            ESP_LOGI(TAG, "Tracker announce state: IPv4 mask=0x%02x IPv6 mask=0x%02x refresh=%ds elapsed=%lldms",
                     (unsigned)registered4, (unsigned)registered6, refresh,
                     (long long)((esp_timer_get_time() - announce_started_us) / 1000));
            tracker_log_resources("after announce");
            next_refresh_ms = (uint64_t)(esp_timer_get_time() / 1000) +
                              (uint64_t)refresh * 1000;
            /* Initial/endpoint-change announce already collected peers. Escalate
             * subsequent peer polls gently toward the tracker interval so we find
             * new peers promptly without hammering a public tracker every 60s. */
            poll_backoff_step = 0;
            next_peer_poll_ms = (uint64_t)(esp_timer_get_time() / 1000) +
                                TRACKER_PEER_POLL_MIN_MS;
        } else if (!paused && (ready4 || ready6) && now_ms >= next_peer_poll_ms) {
            uint8_t swarm = (uint8_t)(poll_swarm_idx % TRACKER_SWARM_COUNT);
            poll_swarm_idx = (uint8_t)((swarm + 1u) % TRACKER_SWARM_COUNT);
            int poll4 = -1, poll6 = -1;
            if (ready4)
                poll4 = tracker_announce_one(endpoint4, 6, info_hashes[swarm], peer_id, NULL);
            if (ready6)
                poll6 = tracker_announce_one(endpoint6, 18, info_hashes[swarm], peer_id, NULL);
            bool poll_ok = (poll4 > 0) || (poll6 > 0);
            uint32_t next_delay_ms = 30000u;
            if (poll_ok) {
                int best = poll4 > poll6 ? poll4 : poll6;
                uint32_t server_ms = (uint32_t)best * 1000u;
                if (server_ms > TRACKER_PEER_POLL_MAX_MS)
                    server_ms = TRACKER_PEER_POLL_MAX_MS;
                static const uint32_t kSteps[4] = { 60000u, 120000u, 300000u, TRACKER_PEER_POLL_MAX_MS };
                next_delay_ms = kSteps[poll_backoff_step < 4 ? poll_backoff_step : 3];
                if (next_delay_ms > server_ms) next_delay_ms = server_ms;
                if (poll_backoff_step < 3) poll_backoff_step++;
            }
            ESP_LOGI(TAG,
                     "Tracker peer refresh swarm-%u: IPv4=%s IPv6=%s next=%us",
                     (unsigned)swarm,
                     poll4 > 0 ? "ok" : (ready4 ? "failed" : "off"),
                     poll6 > 0 ? "ok" : (ready6 ? "failed" : "off"),
                     (unsigned)(next_delay_ms / 1000u));
            next_peer_poll_ms = now_ms + next_delay_ms;
        } else if (!ready4 && !ready6 && registered4 == 0 && registered6 == 0) {
            had4 = false;
            had6 = false;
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
    BaseType_t result = xTaskCreate(tracker_task, "adaptx_tracker", 16384, NULL, 3, NULL);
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


#endif
