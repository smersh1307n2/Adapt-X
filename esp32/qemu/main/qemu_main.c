/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * AdaptX QEMU integration test.
 *
 * The primary test uses the real OpenETH NIC, DHCP, DNS and TLS connection
 * to the deployed AdaptX Beacon. No in-memory transport is used for the
 * Beacon test. The deterministic in-memory core test remains a separate
 * smoke test and is not reported as network validation.
 */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"

#include "esp_log.h"
#include "esp_system.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_eth.h"
#include "esp_eth_phy.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "esp_sntp.h"
#include "mbedtls/base64.h"

#include "adapt_x.h"

static const char *TAG = "ADAPTX_QEMU";
#define BEACON_BASE_URL "https://adaptx.bsite.net"
#define HTTP_BODY_CAP 2048
#define ETH_GOT_IP_BIT BIT0
#define ETH_WAIT_MS 45000
#define SNTP_WAIT_MS 45000

static EventGroupHandle_t s_eth_events;
static esp_eth_handle_t s_eth_handle;
static esp_netif_t *s_eth_netif;

typedef struct {
    char body[HTTP_BODY_CAP];
    size_t length;
    bool overflow;
} http_response_t;

/* ── Existing core/wire smoke tests (not a network test) ─────────────── */

static const uint8_t ADDR_A[ADAPTX_ADDR_SIZE] = {10, 0, 0, 1, 0x23, 0x28};
static const uint8_t ADDR_B[ADAPTX_ADDR_SIZE] = {10, 0, 0, 2, 0x23, 0x29};

static uint32_t pump(adaptx_node_t *src, adaptx_node_t *dst,
                     const uint8_t *src_addr, uint32_t now_ms) {
    adaptx_outgoing_t out;
    uint32_t delivered = 0;
    while (adaptx_poll_outgoing(src, &out)) {
        if (out.data_len == 0 || out.data_len > ADAPTX_MAX_PACKET ||
            out.addr_len != ADAPTX_ADDR_SIZE) {
            ESP_LOGE(TAG, "Invalid outgoing frame: len=%u addr_len=%u",
                     (unsigned)out.data_len, (unsigned)out.addr_len);
            continue;
        }
        adaptx_on_receive(dst, out.data, out.data_len, src_addr,
                          ADAPTX_ADDR_SIZE, now_ms);
        delivered++;
    }
    return delivered;
}

static bool test_lan_beacon_wire(void) {
    uint8_t wire[32] = {0};
    const uint8_t ip[4] = {192, 168, 7, 42};
    const uint8_t expected_id[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    uint8_t decoded_ip[4] = {0}, decoded_id[8] = {0}, decoded_port[2] = {0};
    const uint64_t node_id = 0x0123456789ABCDEFULL;
    const uint16_t port = 9000;

    int32_t written = adaptx_wire_write_lan_beacon(wire, sizeof(wire), node_id, ip, port);
    if (written != 15) return false;
    if (adaptx_wire_read_lan_beacon(wire, (uint16_t)written,
                                    decoded_ip, decoded_id, decoded_port) != 0) return false;
    if (memcmp(ip, decoded_ip, sizeof(ip)) != 0) return false;
    if (memcmp(expected_id, decoded_id, sizeof(expected_id)) != 0) return false;
    if (decoded_port[0] != (uint8_t)(port >> 8) ||
        decoded_port[1] != (uint8_t)port) return false;
    if (adaptx_wire_read_lan_beacon(wire, 14, decoded_ip, decoded_id, decoded_port) >= 0)
        return false;
    wire[0] ^= 0x01;
    if (adaptx_wire_read_lan_beacon(wire, (uint16_t)written,
                                    decoded_ip, decoded_id, decoded_port) >= 0)
        return false;
    return true;
}

/* ── ESP32-profile neighbor-table regression tests ───────────────────── */

static bool bloom_equal(adaptx_bloom_t a, adaptx_bloom_t b) {
#if ADAPTX_BLOOM_BITS == 256
    return a.w0 == b.w0 && a.w1 == b.w1 && a.w2 == b.w2 && a.w3 == b.w3;
#else
    return a.lo == b.lo && a.hi == b.hi;
#endif
}

static bool test_esp32_neighbor_churn(void) {
    /* Track the current ESP32 scale profile: 48 neighbors, 12 control-outbox
       slots, and a 128-bit Bloom filter. Keep this guard aligned with config. */
    if (ADAPTX_MAX_NEIGHBORS != 48 || ADAPTX_CTRL_OUTBOX_SIZE != 12 ||
        ADAPTX_BLOOM_BITS != 128) {
        ESP_LOGE(TAG, "FAIL: wrong ESP32 profile: neighbors=%u ctrl=%u bloom=%u",
                 (unsigned)ADAPTX_MAX_NEIGHBORS,
                 (unsigned)ADAPTX_CTRL_OUTBOX_SIZE,
                 (unsigned)ADAPTX_BLOOM_BITS);
        return false;
    }

    /* Keep the large ESP32-profile fixture out of the 8 KiB main-task stack.
       The neighbor table alone is >1.5 KiB at 48 entries; ids add another
       768 bytes. Static storage is safe here because this test is serial and
       adaptx_nb_init() resets the complete table before every run. */
    static adaptx_neighbor_table_t table;
    static adaptx_holo_t ids[ADAPTX_MAX_NEIGHBORS];
    adaptx_nb_init(&table, 0);
    for (uint8_t i = 0; i < ADAPTX_MAX_NEIGHBORS; ++i) {
        ids[i].lo = 0x100000000ULL + (uint64_t)i * 0x10001ULL;
        ids[i].hi = 0xABCDEF0000000000ULL + i;
        if (adaptx_nb_add(&table, ids[i], (uint64_t)i + 1, 0, 0, 0, 0, 0) < 0)
            return false;
        adaptx_nb_touch(&table, i, 100);
    }
    if (adaptx_nb_count(&table) != ADAPTX_MAX_NEIGHBORS) return false;

    /* Remove a middle entry, verify compaction and rebuild Bloom from survivors. */
    const uint8_t removed_idx = ADAPTX_MAX_NEIGHBORS / 2;
    adaptx_nb_remove(&table, removed_idx);
    if (adaptx_nb_count(&table) != ADAPTX_MAX_NEIGHBORS - 1) return false;
    adaptx_nb_rebuild_bloom(&table);
    adaptx_bloom_t expected = {0};
    for (uint8_t i = 0; i < table.count; ++i) {
        uint8_t original = (i < removed_idx) ? i : (uint8_t)(i + 1);
        if (table.entries[i].holo_id.lo != ids[original].lo ||
            table.entries[i].holo_id.hi != ids[original].hi) return false;
        expected = adaptx_bloom_add(expected, ids[original]);
    }
    if (!bloom_equal(table.my_bloom, expected)) return false;

    /* Re-discover the removed peer, then force a full-table eviction. */
    if (adaptx_nb_add(&table, ids[removed_idx], removed_idx + 1, 0, 0, 0, 0, 0) < 0)
        return false;
    adaptx_holo_t newcomer = {
        .lo = 0xFEDCBA9876543210ULL,
        .hi = 0x0123456789ABCDEFULL
    };
    if (adaptx_nb_add(&table, newcomer, 0xFEED, 0, 0, 0, 0, 0) < 0)
        return false;
    if (adaptx_nb_count(&table) != ADAPTX_MAX_NEIGHBORS) return false;
    adaptx_nb_rebuild_bloom(&table);
    expected = (adaptx_bloom_t){0};
    for (uint8_t i = 0; i < table.count; ++i)
        expected = adaptx_bloom_add(expected, table.entries[i].holo_id);
    if (!bloom_equal(table.my_bloom, expected)) return false;

    /* All entries were last seen at 100; expire them and require an empty Bloom. */
    if (adaptx_nb_expire(&table, 200, 50) != ADAPTX_MAX_NEIGHBORS) return false;
    adaptx_nb_rebuild_bloom(&table);
    if (adaptx_nb_count(&table) != 0 || !ADAPTX_BLOOM_EMPTY(table.my_bloom))
        return false;

    ESP_LOGI(TAG, "PASS: ESP32 neighbor churn (middle removal, re-add, full eviction, expiry, Bloom)");
    ESP_LOGI(TAG, "STACK after neighbor churn: free=%u bytes",
             (unsigned)uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t));
    return true;
}

static bool run_core_smoke_test(void) {
    ESP_LOGI(TAG, "BEGIN: in-memory core smoke test (not Beacon networking)");
    if (!test_esp32_neighbor_churn()) {
        ESP_LOGE(TAG, "FAIL: ESP32 neighbor churn tests");
        return false;
    }
    ESP_LOGI(TAG, "STACK before core create: free=%u bytes",
             (unsigned)uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t));
    const uint32_t heap_before = esp_get_free_heap_size();
    ESP_LOGI(TAG, "CORE stage: create node A");
    adaptx_node_t *a = adaptx_create_parts(0xA001u, 0, ADAPTX_DEV_MCU_STD);
    ESP_LOGI(TAG, "CORE stage: create node A returned %p", (void *)a);
    ESP_LOGI(TAG, "CORE stage: create node B");
    adaptx_node_t *b = adaptx_create_parts(0xB001u, 0, ADAPTX_DEV_MCU_STD);
    ESP_LOGI(TAG, "CORE stage: create node B returned %p", (void *)b);
    if (!a || !b) {
        ESP_LOGE(TAG, "FAIL: core node allocation (a=%p b=%p)", (void *)a, (void *)b);
        if (a) adaptx_destroy(a);
        if (b) adaptx_destroy(b);
        return false;
    }

    ESP_LOGI(TAG, "CORE stage: add seeds");
    adaptx_add_seed(a, ADDR_B, ADAPTX_ADDR_SIZE);
    adaptx_add_seed(b, ADDR_A, ADAPTX_ADDR_SIZE);
    ESP_LOGI(TAG, "CORE stage: seeds added; stack free=%u bytes",
             (unsigned)uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t));
    uint32_t frames = 0;
    ESP_LOGI(TAG, "CORE stage: start tick loop");
    for (uint32_t step = 0; step < 6000u; ++step) {
        uint32_t now_ms = step * 10u;
        adaptx_tick(a, now_ms);
        adaptx_tick(b, now_ms);
        frames += pump(a, b, ADDR_A, now_ms);
        frames += pump(b, a, ADDR_B, now_ms);
        if ((step % 100u) == 0u) vTaskDelay(pdMS_TO_TICKS(1));
    }

    ESP_LOGI(TAG, "CORE stage: tick loop complete");
    adaptx_stats_t sa, sb;
    adaptx_get_stats(a, &sa);
    adaptx_get_stats(b, &sb);
    ESP_LOGI(TAG, "core smoke: frames=%lu A(state=%u nb=%u tx=%lu rx=%lu) "
                  "B(state=%u nb=%u tx=%lu rx=%lu)",
             (unsigned long)frames, (unsigned)sa.state, (unsigned)sa.neighbor_count,
             (unsigned long)sa.packets_sent, (unsigned long)sa.packets_received,
             (unsigned)sb.state, (unsigned)sb.neighbor_count,
             (unsigned long)sb.packets_sent, (unsigned long)sb.packets_received);

    bool ok = frames > 0 && sa.packets_received > 0 && sb.packets_received > 0 &&
              sa.neighbor_count > 0 && sb.neighbor_count > 0 &&
              sa.state == ADAPTX_STATE_ONLINE && sb.state == ADAPTX_STATE_ONLINE;
    adaptx_destroy(a);
    adaptx_destroy(b);
    uint32_t heap_after = esp_get_free_heap_size();
    ESP_LOGI(TAG, "core heap: before=%lu after=%lu delta=%ld",
             (unsigned long)heap_before, (unsigned long)heap_after,
             (long)heap_before - (long)heap_after);
    if (heap_after < heap_before) ok = false;
    if (!test_lan_beacon_wire()) ok = false;
    if (ok) ESP_LOGI(TAG, "PASS: core/wire smoke tests");
    else ESP_LOGE(TAG, "FAIL: core/wire smoke tests");
    return ok;
}

/* ── OpenETH network setup ───────────────────────────────────────────── */

static void eth_event_handler(void *arg, esp_event_base_t event_base,
                              int32_t event_id, void *event_data) {
    if (event_id == ETHERNET_EVENT_CONNECTED) {
        ESP_LOGI(TAG, "OpenETH link connected");
    } else if (event_id == ETHERNET_EVENT_DISCONNECTED) {
        ESP_LOGW(TAG, "OpenETH link disconnected");
    } else if (event_id == ETHERNET_EVENT_START) {
        ESP_LOGI(TAG, "OpenETH driver started");
    } else if (event_id == ETHERNET_EVENT_STOP) {
        ESP_LOGW(TAG, "OpenETH driver stopped");
    }
}

static void got_ip_handler(void *arg, esp_event_base_t event_base,
                           int32_t event_id, void *event_data) {
    ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
    ESP_LOGI(TAG, "OpenETH DHCP IP=" IPSTR " MASK=" IPSTR " GW=" IPSTR,
             IP2STR(&event->ip_info.ip),
             IP2STR(&event->ip_info.netmask),
             IP2STR(&event->ip_info.gw));
    xEventGroupSetBits(s_eth_events, ETH_GOT_IP_BIT);
}

static bool init_openeth(void) {
    s_eth_events = xEventGroupCreate();
    if (!s_eth_events) {
        ESP_LOGE(TAG, "Failed to create Ethernet event group");
        return false;
    }

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    esp_eth_mac_t *mac = esp_eth_mac_new_openeth(&mac_config);
    if (!mac) {
        ESP_LOGE(TAG, "esp_eth_mac_new_openeth failed; CONFIG_ETH_USE_OPENETH missing?");
        return false;
    }

    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.reset_gpio_num = -1;
    phy_config.post_hw_reset_delay_ms = ESP_ETH_NO_POST_HW_RESET_DELAY;
    esp_eth_phy_t *phy = esp_eth_phy_new_dp83848(&phy_config);
    if (!phy) {
        ESP_LOGE(TAG, "esp_eth_phy_new_dp83848 failed");
        mac->del(mac);
        return false;
    }

    esp_eth_config_t eth_config = ETH_DEFAULT_CONFIG(mac, phy);
    ESP_ERROR_CHECK(esp_eth_driver_install(&eth_config, &s_eth_handle));

    esp_netif_config_t netif_config = ESP_NETIF_DEFAULT_ETH();
    s_eth_netif = esp_netif_new(&netif_config);
    if (!s_eth_netif) {
        ESP_LOGE(TAG, "esp_netif_new failed");
        return false;
    }

    esp_eth_netif_glue_handle_t glue = esp_eth_new_netif_glue(s_eth_handle);
    if (!glue) {
        ESP_LOGE(TAG, "esp_eth_new_netif_glue failed");
        return false;
    }
    ESP_ERROR_CHECK(esp_netif_attach(s_eth_netif, glue));
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID,
                                                &eth_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP,
                                                &got_ip_handler, NULL));
    ESP_ERROR_CHECK(esp_eth_start(s_eth_handle));

    EventBits_t bits = xEventGroupWaitBits(s_eth_events, ETH_GOT_IP_BIT,
                                           pdFALSE, pdTRUE,
                                           pdMS_TO_TICKS(ETH_WAIT_MS));
    if ((bits & ETH_GOT_IP_BIT) == 0) {
        ESP_LOGE(TAG, "FAIL: no DHCP address from QEMU user-mode network");
        return false;
    }
    return true;
}

/* ── Real HTTPS Beacon API client ────────────────────────────────────── */

static esp_err_t http_event_handler(esp_http_client_event_t *event) {
    http_response_t *response = (http_response_t *)event->user_data;
    if (response && event->event_id == HTTP_EVENT_ON_DATA &&
        event->data && event->data_len > 0) {
        size_t available = sizeof(response->body) - response->length - 1;
        size_t copy_len = (size_t)event->data_len;
        if (copy_len > available) {
            copy_len = available;
            response->overflow = true;
        }
        if (copy_len > 0) {
            memcpy(response->body + response->length, event->data, copy_len);
            response->length += copy_len;
            response->body[response->length] = '\0';
        }
    }
    return ESP_OK;
}

static bool beacon_request_capture(const char *path, esp_http_client_method_t method,
                                   const char *post_body, const char *expected_text,
                                   char *body_out, size_t body_out_cap) {
    char url[256];
    if (snprintf(url, sizeof(url), "%s%s", BEACON_BASE_URL, path) >= (int)sizeof(url)) {
        ESP_LOGE(TAG, "Beacon URL too long: %s", path);
        return false;
    }

    http_response_t response = {0};
    esp_http_client_config_t config = {
        .url = url,
        .method = method,
        .event_handler = http_event_handler,
        .user_data = &response,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 20000,
        .buffer_size = 1024,
    };

    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) {
        ESP_LOGE(TAG, "HTTP client init failed for %s", path);
        return false;
    }

    if (post_body) {
        esp_http_client_set_header(client, "Content-Type", "application/json");
        esp_http_client_set_post_field(client, post_body, (int)strlen(post_body));
    }

    esp_err_t err = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);
    esp_http_client_cleanup(client);

    ESP_LOGI(TAG, "HTTPS %s %s -> err=%s status=%d body=%s%s",
             method == HTTP_METHOD_POST ? "POST" : "GET", path,
             esp_err_to_name(err), status, response.body,
             response.overflow ? " [TRUNCATED]" : "");

    if (body_out && body_out_cap > 0) {
        snprintf(body_out, body_out_cap, "%s", response.body);
    }
    if (err != ESP_OK || status != 200 || response.overflow) return false;
    if (expected_text && !strstr(response.body, expected_text)) return false;
    return true;
}

static bool beacon_request(const char *path, esp_http_client_method_t method,
                           const char *post_body, const char *expected_text) {
    return beacon_request_capture(path, method, post_body, expected_text, NULL, 0);
}

static bool beacon_relay_ping_roundtrip(const char *node_id_text, uint64_t node_id) {
    uint8_t ping[64] = {0};
    uint32_t timestamp = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
    int32_t ping_len = adaptx_wire_write_ping(ping, sizeof(ping),
                                               (uint32_t)node_id, timestamp, node_id);
    if (ping_len <= 0) {
        ESP_LOGE(TAG, "Failed to encode AdaptX PING");
        return false;
    }

    unsigned char encoded[128] = {0};
    size_t encoded_len = 0;
    int b64_rc = mbedtls_base64_encode(encoded, sizeof(encoded), &encoded_len,
                                       ping, (size_t)ping_len);
    if (b64_rc != 0 || encoded_len >= sizeof(encoded)) {
        ESP_LOGE(TAG, "Failed to base64-encode AdaptX PING: %d", b64_rc);
        return false;
    }
    encoded[encoded_len] = '\0';

    char send_json[320];
    snprintf(send_json, sizeof(send_json),
             "{\"from\":\"%s\",\"to\":\"beacon\",\"data\":\"%s\"}",
             node_id_text, encoded);
    if (!beacon_request("/api/send", HTTP_METHOD_POST, send_json, "\"status\":\"ok\""))
        return false;

    char poll_path[96];
    snprintf(poll_path, sizeof(poll_path), "/api/poll?nodeId=%s", node_id_text);
    char poll_body[HTTP_BODY_CAP] = {0};
    char *data_value = NULL;

    /* The Beacon core processes InjectPacket asynchronously. Poll until its
       PONG is queued, rather than assuming a fixed scheduler delay. */
    for (int attempt = 0; attempt < 12; ++attempt) {
        memset(poll_body, 0, sizeof(poll_body));
        if (!beacon_request_capture(poll_path, HTTP_METHOD_GET, NULL,
                                    "\"packets\"", poll_body, sizeof(poll_body))) {
            return false;
        }
        char *marker = strstr(poll_body, "\"data\":\"");
        if (marker) {
            data_value = marker + strlen("\"data\":\"");
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(250));
    }
    if (!data_value) {
        ESP_LOGE(TAG, "Beacon relay did not return a PONG packet");
        return false;
    }

    char *data_end = strchr(data_value, '"');
    if (!data_end || data_end == data_value) {
        ESP_LOGE(TAG, "Malformed Beacon poll packet data");
        return false;
    }
    size_t encoded_response_len = (size_t)(data_end - data_value);
    uint8_t decoded[128] = {0};
    size_t decoded_len = 0;
    int decode_rc = mbedtls_base64_decode(decoded, sizeof(decoded), &decoded_len,
                                          (const unsigned char *)data_value,
                                          encoded_response_len);
    if (decode_rc != 0) {
        ESP_LOGE(TAG, "Failed to decode Beacon PONG: %d", decode_rc);
        return false;
    }

    adaptx_packet_header_t header;
    uint32_t response_timestamp = 0;
    uint64_t response_node_id = 0;
    adaptx_holo_t response_holo = {0};
    uint8_t response_load = 0;
    if (adaptx_wire_read_header(decoded, (uint16_t)decoded_len, &header) < 0 ||
        header.type != ADAPTX_MSG_PONG ||
        adaptx_wire_read_pong(decoded, (uint16_t)decoded_len,
                              &response_timestamp, &response_node_id,
                              &response_holo, &response_load) < 0) {
        ESP_LOGE(TAG, "Beacon relay response is not a valid AdaptX PONG");
        return false;
    }
    if (response_timestamp != timestamp ||
        response_node_id != 0x4200000000000000ULL) {
        ESP_LOGE(TAG, "Unexpected PONG identity/timestamp: id=%016llX ts=%lu expected=%lu",
                 (unsigned long long)response_node_id,
                 (unsigned long)response_timestamp, (unsigned long)timestamp);
        return false;
    }

    ESP_LOGI(TAG, "PASS: HTTPS relay AdaptX PING/PONG | client=%s server=%016llX "
                  "timestamp=%lu load=%u",
             node_id_text, (unsigned long long)response_node_id,
             (unsigned long)response_timestamp, (unsigned)response_load);
    return true;
}

static bool sync_clock_for_tls(void) {
    time_t now = 0;
    time(&now);
    if (now > 1760000000) {
        ESP_LOGI(TAG, "System clock already valid: %lld", (long long)now);
        return true;
    }

    ESP_LOGI(TAG, "Synchronizing clock with pool.ntp.org for certificate validation");
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    esp_sntp_init();

    for (int i = 0; i < SNTP_WAIT_MS / 1000; ++i) {
        time(&now);
        if (now > 1760000000) {
            ESP_LOGI(TAG, "SNTP synchronized: %lld", (long long)now);
            return true;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    ESP_LOGE(TAG, "FAIL: SNTP did not synchronize; TLS certificate dates cannot be verified");
    return false;
}

static bool run_real_beacon_https_test(void) {
    ESP_LOGI(TAG, "BEGIN: real HTTPS Beacon test at %s", BEACON_BASE_URL);

    if (!init_openeth()) return false;
    if (!sync_clock_for_tls()) return false;

    /* Read-only probes first: deployed API, seed document and peer registry. */
    if (!beacon_request("/api/stats", HTTP_METHOD_GET, NULL, "\"node_id\"")) return false;
    if (!beacon_request("/seeds.json", HTTP_METHOD_GET, NULL, ":")) return false;
    if (!beacon_request("/api/peers?limit=5", HTTP_METHOD_GET, NULL, "\"peers\"")) return false;

    /* Exercise the actual deployed registration and heartbeat endpoints.
       The address is intentionally null: QEMU user-mode NAT does not provide
       an inbound-reachable UDP endpoint. This test verifies HTTPS control-plane
       registration, not direct P2P reachability. The temporary peer expires
       automatically after the Beacon's 300-second peer TTL. */
    uint64_t node_id = ((uint64_t)esp_random() << 32) | esp_random();
    char node_id_text[17];
    snprintf(node_id_text, sizeof(node_id_text), "%016llX", (unsigned long long)node_id);

    char register_json[256];
    snprintf(register_json, sizeof(register_json),
             "{\"nodeId\":\"%s\",\"address\":null,\"deviceClass\":4,"
             "\"hasRelay\":true,\"srflxAddress\":null}", node_id_text);
    if (!beacon_request("/api/register", HTTP_METHOD_POST, register_json, "\"status\":\"registered\""))
        return false;

    char heartbeat_json[160];
    snprintf(heartbeat_json, sizeof(heartbeat_json),
             "{\"nodeId\":\"%s\",\"address\":null}", node_id_text);
    if (!beacon_request("/api/heartbeat", HTTP_METHOD_POST, heartbeat_json, "\"status\":\"ok\""))
        return false;

    if (!beacon_relay_ping_roundtrip(node_id_text, node_id))
        return false;

    ESP_LOGI(TAG, "PASS: real HTTPS Beacon registration + heartbeat + relay | nodeId=%s", node_id_text);
    ESP_LOGI(TAG, "ADAPTX_BEACON_HTTPS_TEST_PASSED");
    return true;
}

void app_main(void) {
    ESP_LOGI(TAG, "AdaptX QEMU: OpenETH + DHCP + DNS + verified HTTPS Beacon");
    ESP_LOGI(TAG, "No Wi-Fi radio is emulated; OpenETH provides the guest Ethernet path.");

    if (!run_core_smoke_test()) {
        ESP_LOGE(TAG, "ADAPTX_QEMU_TESTS_FAILED: core smoke");
        return;
    }

#if !defined(ADAPTX_QEMU_OFFLINE_ONLY)
    if (!run_real_beacon_https_test()) {
        ESP_LOGE(TAG, "ADAPTX_QEMU_TESTS_FAILED: real HTTPS Beacon");
        return;
    }
#else
    ESP_LOGI(TAG, "SKIP: live Beacon test disabled for deterministic offline CI");
#endif

    ESP_LOGI(TAG, "ADAPTX_QEMU_TESTS_PASSED");
}
