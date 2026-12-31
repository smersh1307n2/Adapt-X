/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X ESP32 Node
 *
 * Platform layer: WiFi STA + UDP socket → ADAPT-X core
 *
 * The core is pure C with no I/O. This file provides:
 *   - WiFi connection (STA mode)
 *   - UDP socket (non-blocking recv/send)
 *   - Main loop: recv → on_receive → tick → poll_outgoing → sendto
 *   - Serial console for stats
 *
 * Configuration via menuconfig:
 *   CONFIG_ADAPTX_WIFI_SSID, CONFIG_ADAPTX_WIFI_PASS
 *   CONFIG_ADAPTX_UDP_PORT, CONFIG_ADAPTX_SEED_IP, CONFIG_ADAPTX_SEED_PORT
 */

#include <stdio.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"

#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_netif.h"
#include "esp_mac.h"
#include "nvs_flash.h"
#include "nvs.h"

#include "adapt_x.h"
#include "adaptx_app.h"

/* v9 NVS Fast Rejoin persistence (saves top 8 relay/gateway peers across reboot) */
#define ADAPTX_NVS_NS       "adaptx"
#define ADAPTX_NVS_KEY_FR   "rejoin_v1"
#define ADAPTX_NVS_SAVE_MS  60000

static void nvs_load_rejoin(adaptx_node_t* node, uint32_t now_ms) {
    nvs_handle_t h;
    if (nvs_open(ADAPTX_NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    uint8_t blob[256];
    size_t len = sizeof(blob);
    if (nvs_get_blob(h, ADAPTX_NVS_KEY_FR, blob, &len) == ESP_OK && len > 6) {
        int32_t n = adaptx_node_restore_rejoin(node, blob, (uint16_t)len, now_ms);
        if (n > 0) {
            ESP_LOGI("ADAPTX", "Fast Rejoin: loaded %ld saved peers from NVS", (long)n);
        }
    }
    nvs_close(h);
}

static void nvs_save_rejoin(const adaptx_node_t* node) {
    uint8_t blob[256];
    int32_t len = adaptx_node_snapshot_rejoin(node, blob, sizeof(blob));
    if (len <= 6) return;
    nvs_handle_t h;
    if (nvs_open(ADAPTX_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_blob(h, ADAPTX_NVS_KEY_FR, blob, (size_t)len) == ESP_OK) {
        (void)nvs_commit(h);
    }
    nvs_close(h);
}

static const char *TAG = "ADAPTX";
#include "adaptx_candidates.h"
#include "adaptx_mqtt_bootstrap.h"
#include "freertos/queue.h"

/* ═══════════════════════════════════════════
 * Configuration defaults (override via Kconfig)
 * ═══════════════════════════════════════════ */

/* Optional local-only Wi-Fi profile. Copy wifi_credentials.example.h to
 * wifi_credentials.h and fill in the credentials; the latter is git-ignored.
 * Kconfig remains the fallback for builds without a local credentials file. */
#if defined(__has_include)
#  if __has_include("wifi_credentials.h")
#    include "wifi_credentials.h"
#  endif
#endif

#ifndef CONFIG_ADAPTX_WIFI_SSID
#define CONFIG_ADAPTX_WIFI_SSID ""
#endif

#ifndef CONFIG_ADAPTX_WIFI_PASS
#define CONFIG_ADAPTX_WIFI_PASS ""
#endif

#ifdef ADAPTX_WIFI_SSID
#define ADAPTX_WIFI_SSID_VALUE ADAPTX_WIFI_SSID
#else
#define ADAPTX_WIFI_SSID_VALUE CONFIG_ADAPTX_WIFI_SSID
#endif

#ifdef ADAPTX_WIFI_PASS
#define ADAPTX_WIFI_PASS_VALUE ADAPTX_WIFI_PASS
#else
#define ADAPTX_WIFI_PASS_VALUE CONFIG_ADAPTX_WIFI_PASS
#endif

#ifndef CONFIG_ADAPTX_UDP_PORT
#define CONFIG_ADAPTX_UDP_PORT 9000
#endif

#ifndef CONFIG_ADAPTX_SEED_IP
#define CONFIG_ADAPTX_SEED_IP ""  /* Empty = this node IS the seed */
#endif

#ifndef CONFIG_ADAPTX_SEED_PORT
#define CONFIG_ADAPTX_SEED_PORT 9000
#endif

#ifndef CONFIG_ADAPTX_STUN_SERVER_IP
#define CONFIG_ADAPTX_STUN_SERVER_IP "162.159.207.0"
#endif
#ifndef CONFIG_ADAPTX_STUN_SERVER_PORT
#define CONFIG_ADAPTX_STUN_SERVER_PORT 3478
#endif
#ifndef CONFIG_ADAPTX_TRACKER_ENABLE
#define CONFIG_ADAPTX_TRACKER_ENABLE 0
#endif
#ifndef CONFIG_ADAPTX_MQTT_ENABLE
#define CONFIG_ADAPTX_MQTT_ENABLE 0
#endif
#ifndef CONFIG_ADAPTX_MQTT_URI
#define CONFIG_ADAPTX_MQTT_URI "mqtts://broker.emqx.io:8883"
#endif
#ifndef CONFIG_ADAPTX_MQTT_FALLBACK_URI
#define CONFIG_ADAPTX_MQTT_FALLBACK_URI "mqtts://broker.hivemq.com:8883"
#endif
#ifndef CONFIG_ADAPTX_MQTT_SWARM_ID
#define CONFIG_ADAPTX_MQTT_SWARM_ID "adaptx-public-v1"
#endif

#ifndef CONFIG_ADAPTX_LAN_DISCOVERY
#define CONFIG_ADAPTX_LAN_DISCOVERY 0
#endif
#ifndef CONFIG_ADAPTX_LAN_MULTICAST_ADDRESS
#define CONFIG_ADAPTX_LAN_MULTICAST_ADDRESS "239.255.0.1"
#endif
#ifndef CONFIG_ADAPTX_LAN_MULTICAST_PORT
#define CONFIG_ADAPTX_LAN_MULTICAST_PORT 48000
#endif
#ifndef CONFIG_ADAPTX_LAN_BEACON_INTERVAL_MS
#define CONFIG_ADAPTX_LAN_BEACON_INTERVAL_MS 2000
#endif


typedef struct {
    uint64_t destination_node_id;
    uint16_t payload_len;
    uint8_t payload[ADAPTX_APP_MAX_PAYLOAD];
} adaptx_app_tx_item_t;

#define ADAPTX_APP_TX_QUEUE_DEPTH 8u

static QueueHandle_t s_app_tx_queue = NULL;

bool adaptx_app_send(uint64_t destination_node_id,
                     const uint8_t *payload,
                     uint16_t payload_len) {
    if (s_app_tx_queue == NULL || destination_node_id == 0 ||
        payload == NULL || payload_len == 0 ||
        payload_len > ADAPTX_APP_MAX_PAYLOAD) {
        return false;
    }
    adaptx_app_tx_item_t item = {0};
    item.destination_node_id = destination_node_id;
    item.payload_len = payload_len;
    memcpy(item.payload, payload, payload_len);
    return xQueueSend(s_app_tx_queue, &item, 0) == pdTRUE;
}

__attribute__((weak))
void adaptx_app_on_message(const uint8_t *payload,
                           uint16_t payload_len,
                           const uint8_t *from_addr,
                           uint8_t from_addr_len) {
    if (payload == NULL) return;
    if (from_addr != NULL && from_addr_len == 6) {
        ESP_LOGI(TAG, "APP RX from %u.%u.%u.%u:%u bytes=%u payload=%.*s",
                 from_addr[0], from_addr[1], from_addr[2], from_addr[3],
                 ((unsigned)from_addr[4] << 8) | from_addr[5],
                 (unsigned)payload_len, (int)payload_len, (const char *)payload);
    } else {
        ESP_LOGI(TAG, "APP RX from addr_len=%u bytes=%u payload=%.*s",
                 (unsigned)from_addr_len, (unsigned)payload_len,
                 (int)payload_len, (const char *)payload);
    }
}


static bool is_public_ipv4_endpoint(const uint8_t ep4[6]) {
    if (ep4 == NULL) return false;
    uint8_t a = ep4[0], b = ep4[1];
    if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
    if (a == 100 && b >= 64 && b <= 127) return false; /* CGNAT */
    if (a == 169 && b == 254) return false;
    if (a == 172 && b >= 16 && b <= 31) return false;
    if (a == 192 && b == 168) return false;
    return true;
}

/* Runtime footprint telemetry: heap and ADAPT-X task stack. */
static void log_memory_snapshot(const char *phase) {
    const uint32_t heap_free = esp_get_free_heap_size();
    const uint32_t heap_min = esp_get_minimum_free_heap_size();
    const uint32_t heap_largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    const uint32_t internal_free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    const uint32_t stack_hwm = (uint32_t)uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t);

    ESP_LOGI(TAG,
             "MEM[%s] heap_free=%lu heap_min=%lu heap_largest=%lu internal_free=%lu adaptx_stack_hwm=%lu",
             phase,
             (unsigned long)heap_free,
             (unsigned long)heap_min,
             (unsigned long)heap_largest,
             (unsigned long)internal_free,
             (unsigned long)stack_hwm);
}


/* ═══════════════════════════════════════════
 * WiFi
 * ═══════════════════════════════════════════ */

static EventGroupHandle_t s_wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

static int s_retry_num = 0;
static esp_netif_t *s_sta_netif = NULL;
#if CONFIG_ADAPTX_LAN_DISCOVERY
static uint32_t s_sta_ip_addr = 0; /* network byte order */
#endif
#define MAX_RETRY 10

static void event_handler(void* arg, esp_event_base_t event_base,
                           int32_t event_id, void* event_data) {
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_CONNECTED) {
        /* Start IPv6 SLAAC: lwIP needs the station link-local address before
         * it can send Router Solicitations on networks with IPv6 uplink. */
        if (s_sta_netif != NULL) {
            esp_err_t ip6_err = esp_netif_create_ip6_linklocal(s_sta_netif);
            if (ip6_err != ESP_OK) {
                ESP_LOGW(TAG, "IPv6 link-local setup failed: %s", esp_err_to_name(ip6_err));
            }
        }
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        if (s_retry_num < MAX_RETRY) {
            esp_wifi_connect();
            s_retry_num++;
            ESP_LOGI(TAG, "Retrying WiFi connection (%d/%d)...", s_retry_num, MAX_RETRY);
        } else {
            xEventGroupSetBits(s_wifi_event_group, WIFI_FAIL_BIT);
        }
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t* event = (ip_event_got_ip_t*)event_data;
        ESP_LOGI(TAG, "Got IP: " IPSTR, IP2STR(&event->ip_info.ip));
#if CONFIG_ADAPTX_LAN_DISCOVERY
        s_sta_ip_addr = event->ip_info.ip.addr;
#endif
        s_retry_num = 0;
        xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static esp_err_t wifi_init_sta(void) {
    size_t ssid_len = strlen(ADAPTX_WIFI_SSID_VALUE);
    size_t pass_len = strlen(ADAPTX_WIFI_PASS_VALUE);
    if (ssid_len == 0 || ssid_len > 32 || pass_len > 63 ||
        (pass_len > 0 && pass_len < 8)) {
        ESP_LOGE(TAG, "Invalid Wi-Fi config: set local wifi_credentials.h or menuconfig values");
        return ESP_ERR_INVALID_ARG;
    }

    s_wifi_event_group = xEventGroupCreate();
    if (s_wifi_event_group == NULL) return ESP_ERR_NO_MEM;

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_sta_netif = esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    esp_event_handler_instance_t inst_any_id;
    esp_event_handler_instance_t inst_got_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                    &event_handler, NULL, &inst_any_id));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                    &event_handler, NULL, &inst_got_ip));

    wifi_config_t wifi_config = {0};
    memcpy(wifi_config.sta.ssid, ADAPTX_WIFI_SSID_VALUE, ssid_len);
    memcpy(wifi_config.sta.password, ADAPTX_WIFI_PASS_VALUE, pass_len);
    wifi_config.sta.threshold.authmode = pass_len > 0 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    wifi_config.sta.pmf_cfg.capable = true;
    wifi_config.sta.pmf_cfg.required = false;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    /* Keep station credentials in RAM: stale NVS Wi-Fi settings must not
     * silently override the selected compile-time profile. */
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    /* Disable modem sleep for predictable connectivity during P2P tests. */
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

    ESP_LOGI(TAG, "Connecting to WiFi '%s'...", ADAPTX_WIFI_SSID_VALUE);

    EventBits_t bits = xEventGroupWaitBits(s_wifi_event_group,
                        WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
                        pdFALSE, pdFALSE, portMAX_DELAY);

    if (bits & WIFI_CONNECTED_BIT) {
        ESP_LOGI(TAG, "WiFi connected");
        return ESP_OK;
    } else {
        ESP_LOGE(TAG, "WiFi connection failed");
        return ESP_FAIL;
    }
}

/* ═══════════════════════════════════════════
 * Generate unique node_id from MAC address
 * ═══════════════════════════════════════════ */

static uint64_t get_node_id(void) {
    uint8_t mac[6];
    if (esp_read_mac(mac, ESP_MAC_WIFI_STA) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to read station MAC address");
        return 0;
    }
    /* Spread MAC bytes across 64 bits for good HoloID diversity */
    uint64_t id = 0;
    for (int i = 0; i < 6; i++) {
        id |= ((uint64_t)mac[i]) << (i * 8 + 8);
    }
    id |= 0x01; /* Ensure non-zero */
    return id;
}

/* ═══════════════════════════════════════════
 * v12 Dual-stack address helpers: sockaddr_storage ↔ 6B/18B packed addr
 *   IPv4: [IP4(4)] [Port_BE(2)]  = 6 bytes
 *   IPv6: [IP6(16)] [Port_BE(2)] = 18 bytes (::ffff:a.b.c.d normalized to 6B)
 * ═══════════════════════════════════════════ */

static uint8_t sockaddr_to_packed(const struct sockaddr_storage* ss, uint8_t* out) {
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in* sa = (const struct sockaddr_in*)ss;
        memcpy(out, &sa->sin_addr.s_addr, 4);
        uint16_t port = ntohs(sa->sin_port);
        out[4] = (uint8_t)(port >> 8);
        out[5] = (uint8_t)(port & 0xFF);
        return 6;
    }
#if LWIP_IPV6 || defined(ADAPTX_ENABLE_IPV6)
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6* sa6 = (const struct sockaddr_in6*)ss;
        const uint8_t* ip6 = (const uint8_t*)&sa6->sin6_addr;
        uint16_t port = ntohs(sa6->sin6_port);
        /* Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) -> canonical 6B IPv4 */
        if (IN6_IS_ADDR_V4MAPPED(&sa6->sin6_addr)) {
            memcpy(out, ip6 + 12, 4);
            out[4] = (uint8_t)(port >> 8);
            out[5] = (uint8_t)(port & 0xFF);
            return 6;
        }
        memcpy(out, ip6, 16);
        out[16] = (uint8_t)(port >> 8);
        out[17] = (uint8_t)(port & 0xFF);
        return 18;
    }
#endif
    return 0;
}

static socklen_t packed_to_sockaddr(const uint8_t* packed, uint8_t packed_len,
                                    bool sock_is_v6, struct sockaddr_storage* ss) {
    memset(ss, 0, sizeof(*ss));
#if LWIP_IPV6 || defined(ADAPTX_ENABLE_IPV6)
    if (packed_len == 18 && sock_is_v6) {
        struct sockaddr_in6* sa6 = (struct sockaddr_in6*)ss;
        sa6->sin6_family = AF_INET6;
        memcpy(&sa6->sin6_addr, packed, 16);
        uint16_t port = ((uint16_t)packed[16] << 8) | packed[17];
        sa6->sin6_port = htons(port);
        return sizeof(*sa6);
    }
    if (packed_len == 6 && sock_is_v6) {
        struct sockaddr_in6* sa6 = (struct sockaddr_in6*)ss;
        sa6->sin6_family = AF_INET6;
        uint8_t* ip6 = (uint8_t*)&sa6->sin6_addr;
        ip6[10] = 0xFF; ip6[11] = 0xFF;
        memcpy(ip6 + 12, packed, 4);
        uint16_t port = ((uint16_t)packed[4] << 8) | packed[5];
        sa6->sin6_port = htons(port);
        return sizeof(*sa6);
    }
#endif
    if (packed_len == 6) {
        struct sockaddr_in* sa = (struct sockaddr_in*)ss;
        sa->sin_family = AF_INET;
        memcpy(&sa->sin_addr.s_addr, packed, 4);
        uint16_t port = ((uint16_t)packed[4] << 8) | packed[5];
        sa->sin_port = htons(port);
        return sizeof(*sa);
    }
    return 0;
}


/* Noise IK direct-neighbor transport. Bootstrap only discovers endpoints; it
 * never carries or derives Noise keys. Packets are encrypted hop-by-hop so
 * intermediate AdaptX routers can forward ROUTE packets normally. */
#define ADAPTX_NOISE_PEER_SLOTS 8u
#define ADAPTX_NOISE_HELLO_SIZE 52u
#define ADAPTX_NOISE_FRAME_HEADER 20u
#define ADAPTX_NOISE_FRAME_OVERHEAD 36u
#define ADAPTX_NOISE_M1_MAX 128u
#define ADAPTX_NOISE_ACTIVE_REKEY_MAX_RETRIES 10u
#define ADAPTX_NOISE_ACTIVE_REKEY_COOLDOWN_MS 2000u
#define ADAPTX_NOISE_ACTIVE_REKEY_TTL_MS 10000u
#define ADAPTX_NOISE_ACTIVE_RESPONDER_COOLDOWN_MS 1000u

typedef struct {
    uint8_t used, hello_sent, initiator_pending, active;
    uint8_t addr[ADAPTX_ADDR_SIZE], addr_len;
    uint64_t node_id, remote_boot_nonce, pending_remote_boot_nonce;
    uint32_t hello_last_ms, last_seen_ms, last_m1_ms;
    uint32_t last_rekey_ms, last_responder_ms;
    uint8_t rekey_started, responder_attempt_started;
    uint8_t handshake_retries, pending_m1_len;
    uint8_t pending_m1[ADAPTX_NOISE_M1_MAX];
    uint8_t pending_data_count;
    uint16_t pending_data_len[2];
    uint32_t pending_data_ms[2];
    uint8_t pending_data[2][ADAPTX_MAX_PACKET];
    uint8_t last_m1[ADAPTX_NOISE_M1_MAX];
    uint8_t last_m1_len;
    uint16_t last_m2_len;
    uint8_t last_m2[12 + ADAPTX_MAX_PACKET];
    uint8_t remote_static[32];
    adaptx_noise_ik_state_t handshake;
    uint8_t tx_key[32], rx_key[32];
    uint64_t tx_sequence, rx_highest, rx_bitmap;
    uint8_t rx_initialized;
} adaptx_noise_peer_t;

static adaptx_noise_peer_t s_noise_peers[ADAPTX_NOISE_PEER_SLOTS];
static uint8_t s_noise_static_private[32];
static uint8_t s_noise_static_public[32];
static uint64_t s_noise_boot_nonce;

/* TOFU pins: a NodeID is permanently bound to its first observed Noise key.
 * This prevents later HELLO key substitution while keeping first contact zero-config. */
#define ADAPTX_NOISE_TRUST_SLOTS 32u
typedef struct {
    uint64_t node_id;
    uint8_t public_key[32];
} adaptx_noise_trust_entry_t;
static adaptx_noise_trust_entry_t s_noise_trust[ADAPTX_NOISE_TRUST_SLOTS];

static bool noise_bytes_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    if (!a || !b) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static bool noise_trust_load(void) {
    nvs_handle_t h;
    esp_err_t err = nvs_open("adaptx_id", NVS_READWRITE, &h);
    if (err != ESP_OK) return false;
    size_t len = 0;
    err = nvs_get_blob(h, "peerpins", NULL, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        memset(s_noise_trust, 0, sizeof(s_noise_trust));
        nvs_close(h);
        return true;
    }
    if (err != ESP_OK || len != sizeof(s_noise_trust)) {
        nvs_close(h);
        return false;
    }
    len = sizeof(s_noise_trust);
    err = nvs_get_blob(h, "peerpins", s_noise_trust, &len);
    nvs_close(h);
    if (err != ESP_OK || len != sizeof(s_noise_trust)) return false;
    for (unsigned i = 0; i < ADAPTX_NOISE_TRUST_SLOTS; ++i) {
        if (s_noise_trust[i].node_id == 0) {
            uint8_t any = 0;
            for (unsigned j = 0; j < sizeof(s_noise_trust[i].public_key); ++j)
                any |= s_noise_trust[i].public_key[j];
            if (any) return false;
        }
        for (unsigned j = i + 1; j < ADAPTX_NOISE_TRUST_SLOTS; ++j)
            if (s_noise_trust[i].node_id != 0 &&
                s_noise_trust[i].node_id == s_noise_trust[j].node_id) return false;
    }
    return true;
}

static bool noise_trust_check_and_pin(uint64_t node_id, const uint8_t public_key[32], bool pin) {
    if (!node_id || !public_key) return false;
    int free_slot = -1;
    for (unsigned i = 0; i < ADAPTX_NOISE_TRUST_SLOTS; ++i) {
        adaptx_noise_trust_entry_t *entry = &s_noise_trust[i];
        if (entry->node_id == node_id) {
            uint8_t diff = 0;
            for (unsigned j = 0; j < 32; ++j) diff |= entry->public_key[j] ^ public_key[j];
            return diff == 0;
        }
        if (!entry->node_id && free_slot < 0) free_slot = (int)i;
    }
    if (free_slot < 0) return false;
    if (!pin) return true; /* Unauthenticated HELLO must not consume a persistent TOFU slot. */
    adaptx_noise_trust_entry_t *entry = &s_noise_trust[free_slot];
    entry->node_id = node_id;
    memcpy(entry->public_key, public_key, 32);
    nvs_handle_t h;
    esp_err_t err = nvs_open("adaptx_id", NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_blob(h, "peerpins", s_noise_trust, sizeof(s_noise_trust));
        if (err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
    }
    if (err != ESP_OK) {
        memset(entry, 0, sizeof(*entry));
        return false;
    }
    ESP_LOGI(TAG, "Noise TOFU pinned peer=%016llx", (unsigned long long)node_id);
    return true;
}

static uint64_t noise_read_u64le(const uint8_t *p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8u * i);
    return v;
}
static void noise_write_u64le(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8u * i));
}
static bool noise_magic(const uint8_t *p, int n, const char *m) {
    return p && n >= 4 && p[0] == (uint8_t)m[0] && p[1] == (uint8_t)m[1] &&
           p[2] == (uint8_t)m[2] && p[3] == (uint8_t)m[3];
}
static adaptx_noise_peer_t *noise_peer_get(const uint8_t *addr, uint8_t addr_len) {
    if (!addr || (addr_len != 6 && addr_len != 18)) return NULL;
    uint32_t now_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
    adaptx_noise_peer_t *free_slot = NULL;
    adaptx_noise_peer_t *oldest_idle = NULL;
    uint32_t oldest_age = 0;
    for (unsigned i = 0; i < ADAPTX_NOISE_PEER_SLOTS; ++i) {
        adaptx_noise_peer_t *p = &s_noise_peers[i];
        if (!p->used) { if (!free_slot) free_slot = p; continue; }
        if (p->addr_len == addr_len && memcmp(p->addr, addr, addr_len) == 0) {
            p->last_seen_ms = now_ms;
            return p;
        }
        /* Never evict an established session or an in-flight handshake. */
        if (!p->active && !p->initiator_pending && p->pending_data_count == 0) {
            uint32_t age = now_ms - p->last_seen_ms;
            if (!oldest_idle || age > oldest_age) { oldest_idle = p; oldest_age = age; }
        }
    }
    if (!free_slot) free_slot = oldest_idle;
    if (!free_slot) return NULL; /* all slots are active or handshaking */
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->addr_len = addr_len;
    free_slot->last_seen_ms = now_ms;
    memcpy(free_slot->addr, addr, addr_len);
    free_slot->tx_sequence = 1;
    return free_slot;
}
static void noise_peer_reset_session(adaptx_noise_peer_t *p) {
    if (!p) return;
    memset(&p->handshake, 0, sizeof(p->handshake));
    memset(p->tx_key, 0, sizeof(p->tx_key));
    memset(p->rx_key, 0, sizeof(p->rx_key));
    p->active = 0;
    p->initiator_pending = 0;
    p->hello_sent = 0;
    p->hello_last_ms = 0;
    p->tx_sequence = 1;
    p->rx_highest = 0;
    p->rx_bitmap = 0;
    p->rx_initialized = 0;
    memset(p->pending_m1, 0, sizeof(p->pending_m1));
    p->pending_m1_len = 0;
    memset(p->last_m1, 0, sizeof(p->last_m1));
    p->last_m1_len = 0;
    memset(p->last_m2, 0, sizeof(p->last_m2));
    p->last_m2_len = 0;
    p->handshake_retries = 0;
    p->last_m1_ms = 0;
    p->pending_remote_boot_nonce = 0;
    p->last_rekey_ms = 0;
    p->last_responder_ms = 0;
    p->rekey_started = 0;
    p->responder_attempt_started = 0;
}
static void noise_cancel_initiator(adaptx_noise_peer_t *p) {
    if (!p) return;
    memset(&p->handshake, 0, sizeof(p->handshake));
    memset(p->pending_m1, 0, sizeof(p->pending_m1));
    p->pending_m1_len = 0;
    p->initiator_pending = 0;
    p->handshake_retries = 0;
    p->last_m1_ms = 0;
}

static adaptx_noise_peer_t *noise_peer_find(const uint8_t *addr, uint8_t addr_len) {
    if (!addr) return NULL;
    uint32_t now_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
    for (unsigned i = 0; i < ADAPTX_NOISE_PEER_SLOTS; ++i) {
        adaptx_noise_peer_t *p = &s_noise_peers[i];
        if (p->used && p->addr_len == addr_len && memcmp(p->addr, addr, addr_len) == 0) {
            p->last_seen_ms = now_ms;
            return p;
        }
    }
    return NULL;
}
static void noise_send_hello(int sock, bool sock_is_v6, uint64_t node_id,
                             const uint8_t *addr, uint8_t addr_len) {
    adaptx_noise_peer_t *p = noise_peer_get(addr, addr_len);
    if (!p || !s_noise_boot_nonce ||
        (p->active && p->pending_remote_boot_nonce == 0)) return;
    uint32_t now_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
    if (p->hello_sent && (uint32_t)(now_ms - p->hello_last_ms) < 1000u) return;
    struct sockaddr_storage dst;
    socklen_t dst_len = packed_to_sockaddr(addr, addr_len, sock_is_v6, &dst);
    if (!dst_len) return;
    uint8_t frame[ADAPTX_NOISE_HELLO_SIZE] = {'A','X','H','1'};
    noise_write_u64le(frame + 4, node_id);
    noise_write_u64le(frame + 12, s_noise_boot_nonce);
    memcpy(frame + 20, s_noise_static_public, 32);
    if (sendto(sock, frame, sizeof(frame), 0, (struct sockaddr *)&dst, dst_len) == (int)sizeof(frame)) {
        p->hello_sent = 1;
        p->hello_last_ms = now_ms;
    }
}
static void noise_start_initiator(int sock, const struct sockaddr_storage *from,
                                  socklen_t from_len, uint64_t node_id,
                                  const adaptx_platform_t *platform,
                                  adaptx_noise_peer_t *peer) {
    if (!peer || !peer->node_id ||
        (peer->active && peer->pending_remote_boot_nonce == 0) ||
        peer->initiator_pending || node_id > peer->node_id ||
        !platform || !platform->random_bytes) {
        return;
    }
    uint8_t ephemeral[32], m1[ADAPTX_MAX_PACKET];
    int32_t rng_rc = platform->random_bytes(ephemeral, sizeof(ephemeral), platform->ctx);
    if (rng_rc != 32) { ESP_LOGW(TAG, "Noise IK RNG failed rc=%ld", (long)rng_rc); return; }
    memset(&peer->handshake, 0, sizeof(peer->handshake));
    int32_t n = adaptx_noise_ik_initiator_start(&peer->handshake,
        s_noise_static_private, s_noise_static_public, peer->remote_static,
        ephemeral, NULL, 0, m1, sizeof(m1));
    memset(ephemeral, 0, sizeof(ephemeral));
    if (n < 96 || n > (int32_t)sizeof(m1)) {
        ESP_LOGW(TAG, "Noise IK M1 build failed rc=%ld", (long)n);
        return;
    }
    uint8_t frame[12 + ADAPTX_MAX_PACKET] = {'A','X','M','1'};
    noise_write_u64le(frame + 4, node_id);
    memcpy(frame + 12, m1, (size_t)n);
    int sent = sendto(sock, frame, (size_t)(12 + n), 0,
                      (const struct sockaddr *)from, from_len);
    if (sent == (int)(12 + n) && n <= (int32_t)sizeof(peer->pending_m1)) {
        memcpy(peer->pending_m1, m1, (size_t)n);
        peer->pending_m1_len = (uint8_t)n;
        peer->initiator_pending = 1;
        peer->handshake_retries = 1;
        peer->last_m1_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
    } else ESP_LOGW(TAG, "Noise IK M1 send failed/short errno=%d sent=%d", errno, sent);
}
static int noise_handle_control(int sock, bool sock_is_v6, uint64_t node_id,
                                const adaptx_platform_t *platform,
                                const uint8_t *packet, int packet_len,
                                const struct sockaddr_storage *from, socklen_t from_len,
                                const uint8_t *packed_from, uint8_t packed_len) {
    (void)sock_is_v6;
    if (noise_magic(packet, packet_len, "AXH1")) {
        if (packet_len != (int)ADAPTX_NOISE_HELLO_SIZE) return 1;
        uint64_t remote_id = noise_read_u64le(packet + 4);
        uint64_t remote_boot_nonce = noise_read_u64le(packet + 12);
        if (!remote_id || remote_id == node_id || !remote_boot_nonce) return 1;
        if (!noise_trust_check_and_pin(remote_id, packet + 20, false)) {
            ESP_LOGW(TAG, "Noise HELLO rejected: pinned key mismatch/full peer pin store peer=%016llx",
                     (unsigned long long)remote_id);
            return 1;
        }
        adaptx_noise_peer_t *p = noise_peer_get(packed_from, packed_len);
        if (!p) return 1;
        if (p->node_id && (p->node_id != remote_id ||
            !noise_bytes_equal(p->remote_static, packet + 20, 32))) {
            /* HELLO is unauthenticated and cannot replace/reset an established identity. */
            ESP_LOGW(TAG, "Noise HELLO identity changed for existing endpoint; ignored");
            return 1;
        }
        bool remote_restarted = p->remote_boot_nonce != 0 &&
            remote_boot_nonce != p->remote_boot_nonce &&
            remote_boot_nonce != p->pending_remote_boot_nonce;
        if (remote_restarted) {
            if (p->active) {
                uint32_t now_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
                /* Unauthenticated HELLO must not abort an in-flight rekey or
                 * trigger unbounded X25519 work on rotating boot nonces. */
                if (p->initiator_pending) return 1;
                if (p->rekey_started &&
                    (uint32_t)(now_ms - p->last_rekey_ms) < ADAPTX_NOISE_ACTIVE_REKEY_COOLDOWN_MS)
                    return 1;
                p->pending_remote_boot_nonce = remote_boot_nonce;
                p->last_rekey_ms = now_ms;
                p->rekey_started = 1;
                noise_cancel_initiator(p);
            } else {
                noise_peer_reset_session(p);
                p->remote_boot_nonce = remote_boot_nonce;
                memcpy(p->remote_static, packet + 20, 32);
            }
        }
        p->node_id = remote_id;
        if (!p->active) {
            p->remote_boot_nonce = remote_boot_nonce;
            memcpy(p->remote_static, packet + 20, 32);
        }
        /* Always answer a peer HELLO. Our first HELLO may have been lost or
         * may have gone through a different NAT-mapped endpoint. */
        if (!p->hello_sent || (uint32_t)((uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS) - p->hello_last_ms) >= 1000u) {
            uint8_t hello[ADAPTX_NOISE_HELLO_SIZE] = {'A','X','H','1'};
            noise_write_u64le(hello + 4, node_id);
            noise_write_u64le(hello + 12, s_noise_boot_nonce);
            memcpy(hello + 20, s_noise_static_public, 32);
            int hello_sent = sendto(sock, hello, sizeof(hello), 0,
                                    (const struct sockaddr *)from, from_len);
            if (hello_sent == (int)sizeof(hello)) {
                p->hello_sent = 1;
                p->hello_last_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
            }
        }
        noise_start_initiator(sock, from, from_len, node_id, platform, p);
        return 1;
    }
    if (noise_magic(packet, packet_len, "AXM1")) {
        if (packet_len < 12 + 96 || packet_len > 12 + ADAPTX_MAX_PACKET) return 1;
        uint64_t remote_id = noise_read_u64le(packet + 4);
        adaptx_noise_peer_t *p = noise_peer_find(packed_from, packed_len);
        if (!p || p->node_id != remote_id) return 1;
        if (p->active) {
            uint16_t received_m1_len = (uint16_t)(packet_len - 12);
            if (p->last_m1_len == received_m1_len &&
                received_m1_len > 0 &&
                memcmp(p->last_m1, packet + 12, received_m1_len) == 0 &&
                p->last_m2_len > 0) {
                (void)sendto(sock, p->last_m2, p->last_m2_len, 0,
                             (const struct sockaddr *)from, from_len);
                return 1; /* Exact duplicate: resend cached M2. */
            }
            /* Fresh M1 on an active session requires a non-expired boot-nonce
             * change in HELLO, and responder DH work is rate-limited. */
            if (p->pending_remote_boot_nonce == 0) return 1;
            uint32_t now_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
            if (p->rekey_started &&
                (uint32_t)(now_ms - p->last_rekey_ms) >= ADAPTX_NOISE_ACTIVE_REKEY_TTL_MS) {
                p->pending_remote_boot_nonce = 0;
                p->rekey_started = 0;
                p->responder_attempt_started = 0;
                return 1;
            }
            if (p->responder_attempt_started &&
                (uint32_t)(now_ms - p->last_responder_ms) < ADAPTX_NOISE_ACTIVE_RESPONDER_COOLDOWN_MS)
                return 1;
            p->last_responder_ms = now_ms;
            p->responder_attempt_started = 1;
        }
        if (!platform || !platform->random_bytes) return 1;
        uint8_t ephemeral[32], m2[ADAPTX_MAX_PACKET], peer_static[32];
        uint8_t peer_payload[ADAPTX_MAX_PACKET], tx[32], rx[32], hash[32];
        uint16_t peer_payload_len = 0;
        if (platform->random_bytes(ephemeral, sizeof(ephemeral), platform->ctx) != 32) return 1;
        adaptx_noise_ik_state_t state;
        memset(&state, 0, sizeof(state));
        int32_t n = adaptx_noise_ik_responder_respond(&state,
            s_noise_static_private, s_noise_static_public, ephemeral,
            packet + 12, (uint16_t)(packet_len - 12), NULL, 0,
            m2, sizeof(m2), peer_static, peer_payload, sizeof(peer_payload),
            &peer_payload_len, tx, rx, hash);
        memset(ephemeral, 0, sizeof(ephemeral));
        bool static_match = n >= 48 && noise_bytes_equal(peer_static, p->remote_static, 32);
        if (!static_match || !noise_trust_check_and_pin(remote_id, peer_static, true)) {
            ESP_LOGW(TAG, "Noise IK responder failed/trust rejected rc=%ld static_match=%u",
                     (long)n, static_match);
            memset(&state, 0, sizeof(state));
            memset(tx, 0, sizeof(tx)); memset(rx, 0, sizeof(rx));
            memset(hash, 0, sizeof(hash));
            return 1;
        }
        memset(p->tx_key, 0, sizeof(p->tx_key));
        memset(p->rx_key, 0, sizeof(p->rx_key));
        memcpy(p->tx_key, tx, 32); memcpy(p->rx_key, rx, 32);
        p->active = 1; p->initiator_pending = 0; p->pending_m1_len = 0;
        memset(p->pending_m1, 0, sizeof(p->pending_m1));
        p->handshake_retries = 0; p->tx_sequence = 1;
        p->rx_initialized = 0; p->rx_highest = 0; p->rx_bitmap = 0;
        if (p->pending_remote_boot_nonce) {
            p->remote_boot_nonce = p->pending_remote_boot_nonce;
            p->pending_remote_boot_nonce = 0;
        }
        p->last_rekey_ms = 0; p->last_responder_ms = 0;
        p->rekey_started = 0; p->responder_attempt_started = 0;
        memset(p->last_m1, 0, sizeof(p->last_m1));
        memset(p->last_m2, 0, sizeof(p->last_m2));
        p->last_m1_len = 0; p->last_m2_len = 0;
        ESP_LOGI(TAG, "Noise IK established responder peer=%016llx", (unsigned long long)p->node_id);
        uint8_t frame[12 + ADAPTX_MAX_PACKET] = {'A','X','M','2'};
        noise_write_u64le(frame + 4, node_id);
        memcpy(frame + 12, m2, (size_t)n);
        uint16_t received_m1_len = (uint16_t)(packet_len - 12);
        if (received_m1_len <= sizeof(p->last_m1)) {
            memcpy(p->last_m1, packet + 12, received_m1_len);
            p->last_m1_len = (uint8_t)received_m1_len;
            memcpy(p->last_m2, frame, (size_t)(12 + n));
            p->last_m2_len = (uint16_t)(12 + n);
        }
        (void)sendto(sock, frame, (size_t)(12 + n), 0,
                     (const struct sockaddr *)from, from_len);
        memset(tx, 0, sizeof(tx)); memset(rx, 0, sizeof(rx));
        memset(hash, 0, sizeof(hash)); memset(&state, 0, sizeof(state));
        return 1;
    }
    if (noise_magic(packet, packet_len, "AXM2")) {
        if (packet_len < 12 + 48 || packet_len > 12 + ADAPTX_MAX_PACKET) return 1;
        uint64_t remote_id = noise_read_u64le(packet + 4);
        adaptx_noise_peer_t *p = noise_peer_find(packed_from, packed_len);
        if (!p || p->node_id != remote_id || !p->initiator_pending) return 1;
        uint8_t peer_payload[ADAPTX_MAX_PACKET], tx[32], rx[32], hash[32];
        uint16_t peer_payload_len = 0;
        int32_t n = adaptx_noise_ik_initiator_finish(&p->handshake,
            packet + 12, (uint16_t)(packet_len - 12),
            peer_payload, sizeof(peer_payload), &peer_payload_len, tx, rx, hash);
        if (n >= 0) {
            if (noise_trust_check_and_pin(remote_id, p->remote_static, true)) {
                memset(p->tx_key, 0, sizeof(p->tx_key));
                memset(p->rx_key, 0, sizeof(p->rx_key));
                memcpy(p->tx_key, tx, 32); memcpy(p->rx_key, rx, 32);
                p->active = 1; p->initiator_pending = 0; p->pending_m1_len = 0;
                memset(p->pending_m1, 0, sizeof(p->pending_m1));
                p->handshake_retries = 0; p->tx_sequence = 1;
                p->rx_initialized = 0; p->rx_highest = 0; p->rx_bitmap = 0;
                if (p->pending_remote_boot_nonce) {
                    p->remote_boot_nonce = p->pending_remote_boot_nonce;
                    p->pending_remote_boot_nonce = 0;
                }
                p->last_rekey_ms = 0; p->last_responder_ms = 0;
                p->rekey_started = 0; p->responder_attempt_started = 0;
                memset(p->last_m1, 0, sizeof(p->last_m1));
                memset(p->last_m2, 0, sizeof(p->last_m2));
                p->last_m1_len = 0; p->last_m2_len = 0;
                ESP_LOGI(TAG, "Noise IK established initiator peer=%016llx", (unsigned long long)p->node_id);
                memset(&p->handshake, 0, sizeof(p->handshake));
            } else {
                ESP_LOGW(TAG, "Noise IK initiator trust pin rejected peer=%016llx", (unsigned long long)p->node_id);
                noise_cancel_initiator(p);
            }
        } else {
            ESP_LOGW(TAG, "Noise IK initiator finish failed rc=%ld", (long)n);
            /* Keep the same handshake state/M1 for a safe retry. */
        }
        memset(tx, 0, sizeof(tx)); memset(rx, 0, sizeof(rx)); memset(hash, 0, sizeof(hash));
        return 1;
    }
    return 0;
}
static void noise_handshake_step(int sock, bool sock_is_v6, uint64_t node_id) {
    uint32_t now_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
    for (unsigned i = 0; i < ADAPTX_NOISE_PEER_SLOTS; ++i) {
        adaptx_noise_peer_t *p = &s_noise_peers[i];
        if (!p->used) continue;
        if (p->initiator_pending && p->pending_m1_len > 0) {
            bool is_active_rekey = p->active && p->pending_remote_boot_nonce != 0;
            uint32_t retry_interval_ms = (is_active_rekey && p->handshake_retries > 5u) ? 2000u : 1000u;
            if ((uint32_t)(now_ms - p->last_m1_ms) < retry_interval_ms) continue;
            if (p->handshake_retries >= 5u && !p->active) {
                ESP_LOGW(TAG, "Noise IK handshake timeout peer=%016llx", (unsigned long long)p->node_id);
                noise_peer_reset_session(p);
                p->hello_sent = 0;
                continue;
            }
            if (is_active_rekey && p->handshake_retries >= ADAPTX_NOISE_ACTIVE_REKEY_MAX_RETRIES) {
                /* Stop retrying an unconfirmed rekey while preserving the live
                 * session; a truly restarted peer can retrigger on its next HELLO. */
                noise_cancel_initiator(p);
                p->pending_remote_boot_nonce = 0;
                p->rekey_started = 0;
                continue;
            }
            if (is_active_rekey)
                noise_send_hello(sock, sock_is_v6, node_id, p->addr, p->addr_len);
            struct sockaddr_storage dst;
            socklen_t dst_len = packed_to_sockaddr(p->addr, p->addr_len, sock_is_v6, &dst);
            if (dst_len) {
                uint8_t frame[12 + ADAPTX_NOISE_M1_MAX] = {'A','X','M','1'};
                noise_write_u64le(frame + 4, node_id);
                memcpy(frame + 12, p->pending_m1, p->pending_m1_len);
                int sent = sendto(sock, frame, 12u + p->pending_m1_len, 0,
                                  (struct sockaddr *)&dst, dst_len);
                if (sent == (int)(12u + p->pending_m1_len)) {
                    p->handshake_retries++;
                    p->last_m1_ms = now_ms;
                }
            }
            continue;
        }
        if (p->active) {
            if (p->pending_remote_boot_nonce && p->rekey_started &&
                (uint32_t)(now_ms - p->last_rekey_ms) >= ADAPTX_NOISE_ACTIVE_REKEY_TTL_MS) {
                p->pending_remote_boot_nonce = 0;
                p->rekey_started = 0;
                p->responder_attempt_started = 0;
            }
            continue;
        }
        noise_send_hello(sock, sock_is_v6, node_id, p->addr, p->addr_len);
    }
}

static bool noise_replay_allowed(const adaptx_noise_peer_t *p, uint64_t seq) {
    if (!p->rx_initialized || seq > p->rx_highest) return true;
    uint64_t delta = p->rx_highest - seq;
    return delta < 64 && (p->rx_bitmap & (UINT64_C(1) << delta)) == 0;
}
static void noise_replay_commit(adaptx_noise_peer_t *p, uint64_t seq) {
    if (!p->rx_initialized) {
        p->rx_initialized = 1; p->rx_highest = seq; p->rx_bitmap = 1; return;
    }
    if (seq > p->rx_highest) {
        uint64_t shift = seq - p->rx_highest;
        p->rx_bitmap = shift >= 64 ? 1u : (p->rx_bitmap << shift) | 1u;
        p->rx_highest = seq;
    } else p->rx_bitmap |= UINT64_C(1) << (p->rx_highest - seq);
}
static int noise_encrypt_packet(const adaptx_platform_t *platform,
                                uint64_t node_id, const uint8_t *addr, uint8_t addr_len,
                                const uint8_t *plain, uint16_t plain_len,
                                uint8_t *out, uint16_t out_max) {
    adaptx_noise_peer_t *p = noise_peer_find(addr, addr_len);
    if (!p || !p->active || !platform || !platform->crypto_encrypt ||
        p->tx_sequence == UINT64_MAX || (uint32_t)plain_len + ADAPTX_NOISE_FRAME_OVERHEAD > out_max)
        return 0;
    uint64_t seq = p->tx_sequence++;
    out[0]='A'; out[1]='X'; out[2]='D'; out[3]='1';
    noise_write_u64le(out + 4, node_id);
    noise_write_u64le(out + 12, seq);
    uint8_t nonce[12];
    nonce[0]=(uint8_t)(node_id >> 24); nonce[1]=(uint8_t)(node_id >> 16);
    nonce[2]=(uint8_t)(node_id >> 8); nonce[3]=(uint8_t)node_id;
    noise_write_u64le(nonce + 4, seq);
    memcpy(out + ADAPTX_NOISE_FRAME_HEADER, plain, plain_len);
    int32_t n = platform->crypto_encrypt(p->tx_key, nonce, out, ADAPTX_NOISE_FRAME_HEADER,
        out + ADAPTX_NOISE_FRAME_HEADER, plain_len,
        (uint16_t)(out_max - ADAPTX_NOISE_FRAME_HEADER), platform->ctx);
    memset(nonce, 0, sizeof(nonce));
    return n == (int32_t)(plain_len + 16u) ? (int)(ADAPTX_NOISE_FRAME_HEADER + n) : -1;
}
static int noise_decrypt_packet(const adaptx_platform_t *platform,
                                const uint8_t *addr, uint8_t addr_len,
                                uint8_t *frame, int frame_len) {
    if (!noise_magic(frame, frame_len, "AXD1")) return 0;
    if (frame_len < (int)ADAPTX_NOISE_FRAME_OVERHEAD) return -1;
    uint64_t sender_id = noise_read_u64le(frame + 4);
    uint64_t seq = noise_read_u64le(frame + 12);
    adaptx_noise_peer_t *p = noise_peer_find(addr, addr_len);
    if (!p || !p->active || p->node_id != sender_id || !platform || !platform->crypto_decrypt ||
        !noise_replay_allowed(p, seq)) return -1;
    uint16_t cipher_len = (uint16_t)(frame_len - ADAPTX_NOISE_FRAME_OVERHEAD);
    uint8_t aad[ADAPTX_NOISE_FRAME_HEADER], nonce[12];
    memcpy(aad, frame, sizeof(aad));
    nonce[0]=(uint8_t)(sender_id >> 24); nonce[1]=(uint8_t)(sender_id >> 16);
    nonce[2]=(uint8_t)(sender_id >> 8); nonce[3]=(uint8_t)sender_id;
    noise_write_u64le(nonce + 4, seq);
    memmove(frame, frame + ADAPTX_NOISE_FRAME_HEADER, cipher_len);
    memcpy(frame + cipher_len, frame + ADAPTX_NOISE_FRAME_HEADER + cipher_len, 16);
    int32_t n = platform->crypto_decrypt(p->rx_key, nonce, aad, sizeof(aad),
        frame, (uint16_t)(cipher_len + 16u), platform->ctx);
    memset(nonce, 0, sizeof(nonce));
    if (n != cipher_len) return -1;
    noise_replay_commit(p, seq);
    return n;
}
static void noise_queue_pending(adaptx_noise_peer_t *p, const uint8_t *data,
                                uint16_t data_len, uint32_t now_ms) {
    if (!p || p->active || !data || data_len == 0 || data_len > ADAPTX_MAX_PACKET) return;
    while (p->pending_data_count > 0 &&
           (uint32_t)(now_ms - p->pending_data_ms[0]) > 5000u) {
        if (p->pending_data_count > 1) {
            memmove(&p->pending_data[0], &p->pending_data[1], sizeof(p->pending_data[0]));
            p->pending_data_len[0] = p->pending_data_len[1];
            p->pending_data_ms[0] = p->pending_data_ms[1];
        }
        p->pending_data_count--;
    }
    if (p->pending_data_count >= 2u) return;
    unsigned slot = p->pending_data_count++;
    memcpy(p->pending_data[slot], data, data_len);
    p->pending_data_len[slot] = data_len;
    p->pending_data_ms[slot] = now_ms;
}

static void noise_flush_pending(int sock, bool sock_is_v6, uint64_t node_id,
                                const adaptx_platform_t *platform,
                                adaptx_noise_peer_t *p, uint32_t now_ms) {
    if (!p || !p->active || p->pending_data_count == 0) return;
    struct sockaddr_storage dst;
    socklen_t dst_len = packed_to_sockaddr(p->addr, p->addr_len, sock_is_v6, &dst);
    if (!dst_len) return;
    while (p->pending_data_count > 0) {
        if ((uint32_t)(now_ms - p->pending_data_ms[0]) > 5000u) {
            p->pending_data_count--;
        } else {
            uint8_t frame[ADAPTX_MAX_PACKET + ADAPTX_NOISE_FRAME_OVERHEAD];
            int encrypted_len = noise_encrypt_packet(platform, node_id,
                p->addr, p->addr_len, p->pending_data[0], p->pending_data_len[0],
                frame, sizeof(frame));
            if (encrypted_len <= 0) return;
            int sent = sendto(sock, frame, (size_t)encrypted_len, 0,
                              (struct sockaddr *)&dst, dst_len);
            if (sent != encrypted_len) return;
            p->pending_data_count--;
        }
        if (p->pending_data_count > 0) {
            memmove(&p->pending_data[0], &p->pending_data[1], sizeof(p->pending_data[0]));
            p->pending_data_len[0] = p->pending_data_len[1];
            p->pending_data_ms[0] = p->pending_data_ms[1];
            memset(&p->pending_data[1], 0, sizeof(p->pending_data[1]));
            p->pending_data_len[1] = 0;
            p->pending_data_ms[1] = 0;
        } else {
            memset(&p->pending_data[0], 0, sizeof(p->pending_data[0]));
            p->pending_data_len[0] = 0;
            p->pending_data_ms[0] = 0;
        }
    }
}

static void noise_flush_all_pending(int sock, bool sock_is_v6, uint64_t node_id,
                                    const adaptx_platform_t *platform, uint32_t now_ms) {
    for (unsigned i = 0; i < ADAPTX_NOISE_PEER_SLOTS; ++i)
        noise_flush_pending(sock, sock_is_v6, node_id, platform, &s_noise_peers[i], now_ms);
}

static bool parse_ip_literal(const char* ip_str, uint16_t port, uint8_t* out, uint8_t* out_len) {
    struct in_addr a4;
    if (inet_pton(AF_INET, ip_str, &a4) == 1) {
        memcpy(out, &a4, 4);
        out[4] = (uint8_t)(port >> 8);
        out[5] = (uint8_t)(port & 0xFF);
        *out_len = 6;
        return true;
    }
#if LWIP_IPV6 || defined(ADAPTX_ENABLE_IPV6)
    struct in6_addr a6;
    if (inet_pton(AF_INET6, ip_str, &a6) == 1) {
        memcpy(out, &a6, 16);
        out[16] = (uint8_t)(port >> 8);
        out[17] = (uint8_t)(port & 0xFF);
        *out_len = 18;
        return true;
    }
#endif
    return false;
}

static bool is_bootstrap_pong_packet(const uint8_t* data, uint16_t len) {
    return data && len == (ADAPTX_HEADER_SIZE + 29u) && data[0] == ADAPTX_MSG_PONG;
}

static bool is_stun_packet(const uint8_t* data, int len) {
    if (data == NULL || len < 20) return false;
    if ((data[0] & 0xC0) != 0) return false;
    return data[4] == 0x21 && data[5] == 0x12 &&
           data[6] == 0xA4 && data[7] == 0x42;
}

/* Deduplicate multicast/seed entries across IPv4 (6B) and IPv6 (18B). */
/* Returns 1 when added, 0 for duplicate, -1 when rejected/full. */
static int add_seed_once(adaptx_node_t* node, const uint8_t* packed, uint8_t packed_len,
                         uint8_t known[ADAPTX_MAX_SEEDS][ADAPTX_ADDR_SIZE],
                         uint8_t known_lens[ADAPTX_MAX_SEEDS], uint8_t* known_count) {
    if (!node || !packed || !known_count ||
        (packed_len != 6 && packed_len != 18) || packed_len > ADAPTX_ADDR_SIZE)
        return -1;
    for (uint8_t i = 0; i < *known_count; i++) {
        if (known_lens[i] == packed_len && memcmp(known[i], packed, packed_len) == 0)
            return 0;
    }
    if (*known_count >= ADAPTX_MAX_SEEDS) return -1;
    uint8_t slot = *known_count;
    memset(known[slot], 0, ADAPTX_ADDR_SIZE);
    memcpy(known[slot], packed, packed_len);
    known_lens[slot] = packed_len;
    int32_t added = adaptx_add_seed(node, packed, packed_len);
    if (added <= 0) {
        memset(known[slot], 0, ADAPTX_ADDR_SIZE);
        known_lens[slot] = 0;
        return -1;
    }
    (*known_count)++;
    return 1;
}

#if CONFIG_ADAPTX_LAN_DISCOVERY
#define ADAPTX_MSG_LAN_BEACON 0x50
#define ADAPTX_LAN_BEACON_SIZE 15

static uint64_t read_u64_be(const uint8_t* p) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) value = (value << 8) | p[i];
    return value;
}

static int create_lan_multicast_socket(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return -1;
    int reuse = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_port = htons(CONFIG_ADAPTX_LAN_MULTICAST_PORT);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr*)&local, sizeof(local)) < 0) {
        close(fd);
        return -1;
    }
    struct ip_mreq membership = {0};
    if (inet_aton(CONFIG_ADAPTX_LAN_MULTICAST_ADDRESS, &membership.imr_multiaddr) == 0) {
        close(fd);
        return -1;
    }
    membership.imr_interface.s_addr = s_sta_ip_addr;
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &membership, sizeof(membership)) < 0) {
        close(fd);
        return -1;
    }
    uint8_t loop = 1, ttl = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    struct in_addr interface_addr = {.s_addr = s_sta_ip_addr};
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &interface_addr, sizeof(interface_addr));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif

/* ═══════════════════════════════════════════
 * Main ADAPT-X task
 * ═══════════════════════════════════════════ */

static void adaptx_task(void* pvParameters) {
    /* Create node */
    uint64_t node_id = get_node_id();
    if (node_id == 0) {
        ESP_LOGE(TAG, "Cannot create node without a valid MAC-derived NodeID");
        vTaskDelete(NULL);
        return;
    }
    log_memory_snapshot("before-core");
    const uint32_t heap_before_core = esp_get_free_heap_size();
    adaptx_node_t* node = adaptx_create_parts(node_id, 0, ADAPTX_DEV_MCU_STD);
    if (node == NULL) {
        ESP_LOGE(TAG, "ADAPT-X core node allocation failed");
        vTaskDelete(NULL);
        return;
    }

    /* Register ESP32 mbedTLS ChaCha20-Poly1305 callbacks. */
    adaptx_platform_t platform = adaptx_esp32_platform();
    adaptx_node_set_platform(node, &platform);
    if (!platform.identity_load || platform.identity_load(s_noise_static_private, platform.ctx) != 32 ||
        adaptx_x25519_public(s_noise_static_public, s_noise_static_private) != 0) {
        ESP_LOGE(TAG, "Noise IK static identity initialization failed");
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "Noise IK static identity ready");
    if (!noise_trust_load()) {
        ESP_LOGE(TAG, "Noise IK peer trust store is corrupt/unavailable; refusing network startup");
        vTaskDelete(NULL);
        return;
    }
    uint8_t noise_boot_bytes[8] = {0};
    if (!platform.random_bytes || platform.random_bytes(noise_boot_bytes, sizeof(noise_boot_bytes), platform.ctx) != 8) {
        ESP_LOGE(TAG, "Noise IK boot nonce generation failed");
        vTaskDelete(NULL);
        return;
    }
    s_noise_boot_nonce = noise_read_u64le(noise_boot_bytes);
    memset(noise_boot_bytes, 0, sizeof(noise_boot_bytes));
    if (!s_noise_boot_nonce) s_noise_boot_nonce = 1;
    const uint32_t heap_after_core = esp_get_free_heap_size();
    ESP_LOGI(TAG, "MEM[core-init] heap_delta=%ld bytes (node object is static BSS; see ELF symbol report)",
             (long)heap_before_core - (long)heap_after_core);
    log_memory_snapshot("after-core");

    ESP_LOGI(TAG, "Node created: id=0x%016llx", (unsigned long long)node_id);

    uint8_t known_seed_addrs[ADAPTX_MAX_SEEDS][ADAPTX_ADDR_SIZE] = {{0}};
    uint8_t known_seed_lens[ADAPTX_MAX_SEEDS] = {0};
    uint8_t known_seed_count = 0;

    /* Add seed if configured (IPv4 or IPv6 literal) */
    const char* seed_ip = CONFIG_ADAPTX_SEED_IP;
    if (seed_ip[0] != '\0') {
        uint8_t packed[ADAPTX_ADDR_SIZE];
        uint8_t packed_len = 0;
        if (!parse_ip_literal(seed_ip, CONFIG_ADAPTX_SEED_PORT, packed, &packed_len)) {
            ESP_LOGE(TAG, "Invalid seed IP address: %s", seed_ip);
            vTaskDelete(NULL);
            return;
        }
        add_seed_once(node, packed, packed_len, known_seed_addrs, known_seed_lens, &known_seed_count);
        ESP_LOGI(TAG, "Seed (%s): %s:%d", packed_len == 18 ? "IPv6" : "IPv4", seed_ip, CONFIG_ADAPTX_SEED_PORT);
    } else {
        ESP_LOGI(TAG, "No seed configured — this node IS the seed");
    }

    /* Create dual-stack UDP socket (AF_INET6 + IPV6_V6ONLY=0), fallback to AF_INET */
    bool sock_is_v6 = false;
    int sock = -1;
#if LWIP_IPV6 || defined(ADAPTX_ENABLE_IPV6)
    sock = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (sock >= 0) {
        int v6only = 0;
        (void)setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        struct sockaddr_in6 bind6 = {0};
        bind6.sin6_family = AF_INET6;
        bind6.sin6_addr = in6addr_any;
        bind6.sin6_port = htons(CONFIG_ADAPTX_UDP_PORT);
        if (bind(sock, (struct sockaddr*)&bind6, sizeof(bind6)) == 0) {
            sock_is_v6 = true;
        } else {
            close(sock);
            sock = -1;
        }
    }
#endif
    if (sock < 0) {
        sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock < 0) {
            ESP_LOGE(TAG, "Failed to create socket: %d", errno);
            vTaskDelete(NULL);
            return;
        }
        struct sockaddr_in bind_addr = {
            .sin_family = AF_INET,
            .sin_addr.s_addr = INADDR_ANY,
            .sin_port = htons(CONFIG_ADAPTX_UDP_PORT),
        };
        if (bind(sock, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) < 0) {
            ESP_LOGE(TAG, "Failed to bind socket: %d", errno);
            close(sock);
            vTaskDelete(NULL);
            return;
        }
    }

    /* Set non-blocking */
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        ESP_LOGE(TAG, "Failed to set UDP socket non-blocking: %d", errno);
        close(sock);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "UDP socket bound to port %d", CONFIG_ADAPTX_UDP_PORT);

    /* Restore verified peers before STUN/MQTT bootstrap. */
    uint32_t last_nvs_save_ms = (uint32_t)(esp_timer_get_time() / 1000);
    nvs_load_rejoin(node, last_nvs_save_ms);

    /* STUN uses this exact AdaptX UDP socket. MQTT publication is gated on
     * an external peer proving that the mapped endpoint is reachable. */
    uint8_t packed_stun[ADAPTX_ADDR_SIZE];
    uint8_t packed_stun_len = 0;
    uint8_t configured_stun[6] = {0};
    bool stun_ipv4_configured = false;
    uint8_t stun_server_index = 0;
    uint32_t last_stun_server_switch_ms = (uint32_t)(esp_timer_get_time() / 1000);
    static const uint8_t stun_fallback_servers[][6] = {
        {141, 147, 40, 125, 0x0D, 0x96}, /* previously working desktop STUN:3478 */
        {74, 125, 250, 129, 0x4B, 0x66}, /* Google STUN:19302 */
        {3, 22, 142, 132, 0x0D, 0x96},   /* Stuntman public STUN:3478 */
        {46, 225, 95, 169, 0x01, 0xBB},  /* Nextcloud STUN:443 */
        {34, 195, 177, 19, 0x0D, 0x96},  /* SIP.US STUN:3478 */
        {95, 216, 78, 222, 0x0D, 0x96},  /* Kanojo STUN:3478 */
        {34, 193, 110, 91, 0x0D, 0x96},  /* Dunya Telekom STUN:3478 */
        {173, 255, 213, 166, 0x0D, 0x96},/* Meowsbox STUN:3478 */
        {74, 82, 42, 42, 0x0D, 0x96}     /* Blackberry STUN:3478 */
    };
    if (!parse_ip_literal(CONFIG_ADAPTX_STUN_SERVER_IP, CONFIG_ADAPTX_STUN_SERVER_PORT, packed_stun, &packed_stun_len)) {
        ESP_LOGE(TAG, "Invalid STUN address: %s", CONFIG_ADAPTX_STUN_SERVER_IP);
    } else {
        if (packed_stun_len == 6) {
            memcpy(configured_stun, packed_stun, sizeof(configured_stun));
            stun_ipv4_configured = true;
        }
        int32_t stun_result = adaptx_ice_set_stun_server(node, packed_stun, packed_stun_len);
        (void)adaptx_ice_enable(node, 1);
        if (stun_result > 0)
            ESP_LOGI(TAG, "STUN enabled: %s:%d (same UDP socket as P2P)",
                     CONFIG_ADAPTX_STUN_SERVER_IP, CONFIG_ADAPTX_STUN_SERVER_PORT);
        else
            ESP_LOGW(TAG, "Failed to configure STUN: %ld", (long)stun_result);
    }

#if CONFIG_ADAPTX_MQTT_ENABLE
    static adaptx_candidate_pool_t s_bootstrap_candidates;
    adaptx_candidates_init(&s_bootstrap_candidates);
    QueueHandle_t bootstrap_peer_queue = xQueueCreate(ADAPTX_CAND_MAX, 19);
    uint32_t last_cand_probe_ms = 0;
    if (bootstrap_peer_queue == NULL)
        ESP_LOGW(TAG, "Bootstrap peer queue allocation failed");
#endif
#if CONFIG_ADAPTX_MQTT_ENABLE
    QueueHandle_t mqtt_punch_queue = xQueueCreate(16, 19);
    bool mqtt_started = false;
    uint32_t last_mqtt_step_ms = 0;
    /* Start MQTT immediately — do NOT wait for STUN so we can read slots and
     * receive simultaneous NAT punch signals right away. */
    if (bootstrap_peer_queue != NULL) {
        mqtt_started = adaptx_mqtt_start(
            node_id, CONFIG_ADAPTX_MQTT_SWARM_ID,
            CONFIG_ADAPTX_MQTT_URI, CONFIG_ADAPTX_MQTT_FALLBACK_URI,
            bootstrap_peer_queue, mqtt_punch_queue);
        if (mqtt_started) {
            ESP_LOGI(TAG, "MQTT bootstrap enabled (primary=%s)", CONFIG_ADAPTX_MQTT_URI);
        } else {
            ESP_LOGW(TAG, "MQTT bootstrap failed to start; continuing without WAN bootstrap");
        }
    }
#endif

#if CONFIG_ADAPTX_LAN_DISCOVERY
    int lan_sock = create_lan_multicast_socket();
    if (lan_sock >= 0) {
        ESP_LOGI(TAG, "LAN discovery enabled: %s:%d", CONFIG_ADAPTX_LAN_MULTICAST_ADDRESS,
                 CONFIG_ADAPTX_LAN_MULTICAST_PORT);
    } else {
        ESP_LOGW(TAG, "LAN multicast discovery unavailable; static seed still works");
    }
    uint32_t last_lan_beacon_ms = 0;
    struct sockaddr_in lan_multicast_addr = {0};
    lan_multicast_addr.sin_family = AF_INET;
    lan_multicast_addr.sin_port = htons(CONFIG_ADAPTX_LAN_MULTICAST_PORT);
    if (inet_aton(CONFIG_ADAPTX_LAN_MULTICAST_ADDRESS, &lan_multicast_addr.sin_addr) == 0) {
        ESP_LOGE(TAG, "Invalid LAN multicast address: %s", CONFIG_ADAPTX_LAN_MULTICAST_ADDRESS);
        if (lan_sock >= 0) close(lan_sock);
        lan_sock = -1;
    }
#endif

    /* Buffers (v12: match ADAPTX_MAX_PACKET=512B MTU) */
    uint8_t rx_buf[ADAPTX_MAX_PACKET + ADAPTX_NOISE_FRAME_OVERHEAD];
    adaptx_outgoing_t out_pkt;
    adaptx_stats_t stats;
    uint32_t last_stats_ms = 0;

    /* ── Main loop ── */
    ESP_LOGI(TAG, "Starting main loop...");

    while (1) {
        uint32_t now_ms = (uint32_t)(esp_timer_get_time() / 1000);
        noise_handshake_step(sock, sock_is_v6, node_id);
        noise_flush_all_pending(sock, sock_is_v6, node_id, &platform, now_ms);

        /* Rotate across independent STUN services until an external mapping is
         * actually received. This keeps the node in its original Wi-Fi network
         * and never substitutes a private LAN address for the public endpoint. */
        if (stun_ipv4_configured &&
            (uint32_t)(now_ms - last_stun_server_switch_ms) >= 12000u) {
            uint8_t current_srflx[6];
            if (adaptx_ice_get_srflx(node, current_srflx, sizeof(current_srflx)) != 6) {
                const uint8_t *next_server;
                stun_server_index = (uint8_t)((stun_server_index + 1u) % 10u);
                if (stun_server_index == 0) next_server = configured_stun;
                else next_server = stun_fallback_servers[stun_server_index - 1u];
                if (adaptx_ice_set_stun_server(node, next_server, 6) > 0) {
                    last_stun_server_switch_ms = now_ms;
                    ESP_LOGW(TAG, "STUN no response; trying %u.%u.%u.%u:%u (server %u/10)",
                             next_server[0], next_server[1], next_server[2], next_server[3],
                             ((unsigned)next_server[4] << 8) | next_server[5],
                             (unsigned)(stun_server_index + 1u));
                }
            }
        }

        /* 1. Receive incoming UDP packets (dual-stack IPv4/IPv6) */
        struct sockaddr_storage from_addr;
        socklen_t from_len = sizeof(from_addr);
        int rx_len = recvfrom(sock, rx_buf, sizeof(rx_buf), 0,
                               (struct sockaddr*)&from_addr, &from_len);

        bool bootstrap_candidate_pong = false;
        if (rx_len > 0) {
            uint8_t noise_from[ADAPTX_ADDR_SIZE];
            uint8_t noise_from_len = sockaddr_to_packed(&from_addr, noise_from);
            if (noise_from_len > 0) {
                if (noise_handle_control(sock, sock_is_v6, node_id, &platform,
                                         rx_buf, rx_len, &from_addr, from_len,
                                         noise_from, noise_from_len)) {
                    rx_len = 0;
                } else if (noise_magic(rx_buf, rx_len, "AXD1")) {
                    int plain_len = noise_decrypt_packet(&platform, noise_from,
                                                          noise_from_len, rx_buf, rx_len);
                    if (plain_len < 0) rx_len = 0;
                    else rx_len = plain_len;
                } else if (!is_stun_packet(rx_buf, rx_len)) {
                    adaptx_noise_peer_t *noise_peer =
                        noise_peer_find(noise_from, noise_from_len);
                    bool noise_active = noise_peer && noise_peer->active;
                    bool bootstrap_ping = false;
                    if (rx_buf[0] == ADAPTX_MSG_PING) {
                        uint32_t ping_ts = 0;
                        uint64_t ping_node_id = 0;
                        bootstrap_ping = adaptx_wire_read_ping(
                            rx_buf, (uint16_t)rx_len, &ping_ts, &ping_node_id) > 0;
                    }
#if CONFIG_ADAPTX_MQTT_ENABLE
                    if (rx_buf[0] == ADAPTX_MSG_PONG && rx_len >= 49) {
                        uint32_t echoed_ts = ((uint32_t)rx_buf[20] << 24) |
                                             ((uint32_t)rx_buf[21] << 16) |
                                             ((uint32_t)rx_buf[22] << 8) |
                                             (uint32_t)rx_buf[23];
                        if (adaptx_candidates_on_pong(&s_bootstrap_candidates,
                                                      noise_from, noise_from_len,
                                                      echoed_ts, now_ms)) {
                            bootstrap_candidate_pong = true;
                            int promoted = adaptx_upsert_seed(node, noise_from, noise_from_len);
                            if (promoted > 0)
                                ESP_LOGI(TAG, "Bootstrap candidate VERIFIED via PONG (len=%u)",
                                         (unsigned)noise_from_len);
                        }
                    }
#endif
                    if (bootstrap_ping || bootstrap_candidate_pong) {
                        /* Discovery PING/PONG remain permitted as narrow bootstrap
                         * controls even for a pinned active peer. Application data
                         * still requires Noise; only start IK when no session exists. */
                        if (!noise_active)
                            noise_send_hello(sock, sock_is_v6, node_id, noise_from, noise_from_len);
                    } else {
                        if (!noise_active)
                            noise_send_hello(sock, sock_is_v6, node_id, noise_from, noise_from_len);
                        rx_len = 0;
                    }
                }
            }
        }

        if (rx_len >= 20 && is_stun_packet(rx_buf, rx_len)) {
            uint8_t previous[ADAPTX_ADDR_SIZE] = {0};
            int32_t previous_len = adaptx_ice_get_srflx(node, previous, sizeof(previous));
            int32_t stun_ok = adaptx_ice_on_packet(node, rx_buf, (uint16_t)rx_len, now_ms);
            if (stun_ok > 0) {
                uint8_t mapped[ADAPTX_ADDR_SIZE];
                int32_t mlen = adaptx_ice_get_srflx(node, mapped, sizeof(mapped));
                bool changed = previous_len != mlen ||
                    (mlen > 0 && memcmp(previous, mapped, (size_t)mlen) != 0);
                if (mlen == 6) {
                    ESP_LOGI(TAG, "STUN mapped IPv4: %u.%u.%u.%u:%u%s",
                             mapped[0], mapped[1], mapped[2], mapped[3],
                             ((unsigned)mapped[4] << 8) | mapped[5],
                             changed ? " (NEW/CHANGED mapping)" : " (refreshed)");
                } else if (mlen == 18) {
                    ESP_LOGI(TAG, "STUN mapped IPv6 endpoint (port %u)%s",
                             ((unsigned)mapped[16] << 8) | mapped[17],
                             changed ? " (NEW/CHANGED mapping)" : " (refreshed)");
                }
            }
        } else if (rx_len >= 12) {
            uint8_t packed_from[ADAPTX_ADDR_SIZE];
            uint8_t packed_from_len = sockaddr_to_packed(&from_addr, packed_from);
            if (packed_from_len > 0) {
#if CONFIG_ADAPTX_MQTT_ENABLE
                if (!bootstrap_candidate_pong && rx_len >= 49 &&
                    rx_buf[0] == ADAPTX_MSG_PONG) {
                    uint32_t echoed_ts = ((uint32_t)rx_buf[20] << 24) |
                                         ((uint32_t)rx_buf[21] << 16) |
                                         ((uint32_t)rx_buf[22] << 8) |
                                         (uint32_t)rx_buf[23];
                    if (adaptx_candidates_on_pong(&s_bootstrap_candidates,
                                                  packed_from, packed_from_len,
                                                  echoed_ts, now_ms)) {
                        int promoted = adaptx_upsert_seed(node, packed_from, packed_from_len);
                        if (promoted > 0)
                            ESP_LOGI(TAG, "Bootstrap candidate VERIFIED via PONG (len=%u)",
                                     (unsigned)packed_from_len);
                    }
                }
#endif
                adaptx_on_receive(node, rx_buf, (uint16_t)rx_len,
                                   packed_from, packed_from_len, now_ms);
#if CONFIG_ADAPTX_MQTT_ENABLE
                if (rx_len >= (ADAPTX_HEADER_SIZE + 12) &&
                    rx_buf[0] == ADAPTX_MSG_PING &&
                    packed_from_len == 6 && is_public_ipv4_endpoint(packed_from)) {
                    uint8_t own_ep4[6] = {0};
                    int32_t own_ep4_len = adaptx_ice_get_srflx(node, own_ep4, sizeof(own_ep4));
                    bool same_public_ip = own_ep4_len == 6 &&
                                          memcmp(own_ep4, packed_from, 4) == 0;
                    adaptx_packet_header_t ping_header;
                    uint32_t ping_timestamp = 0;
                    uint64_t ping_node_id = 0;
                    int32_t header_len = adaptx_wire_read_header(
                        rx_buf, (uint16_t)rx_len, &ping_header);
                    int32_t ping_len = adaptx_wire_read_ping(
                        rx_buf, (uint16_t)rx_len, &ping_timestamp, &ping_node_id);
                    /* PING carries only the low 64 bits of NodeID; src_id is
                     * truncated from the full 128-bit identity and cannot be
                     * reconstructed from this payload. Validate the wire
                     * structure here; exact NodeID+endpoint binding is checked
                     * against the authenticated MQTT probe history below. */
                    bool valid_ping = header_len == ADAPTX_HEADER_SIZE &&
                        ping_header.type == ADAPTX_MSG_PING &&
                        ping_len == (ADAPTX_HEADER_SIZE + 12) &&
                        ping_len <= rx_len && ping_node_id != 0;
                    if (own_ep4_len != 6) {
                        ESP_LOGW(TAG, "Ignoring public PING until STUN mapping is known");
                    } else if (same_public_ip) {
                        ESP_LOGW(TAG, "Ignoring self-hairpin PING from our own public IP %u.%u.%u.%u",
                                 packed_from[0], packed_from[1], packed_from[2], packed_from[3]);
                    } else if (valid_ping) {
                        adaptx_mqtt_mark_endpoint_verified(
                            packed_from, packed_from_len, ping_node_id, now_ms);
                    } else {
                        ESP_LOGD(TAG, "Ignoring malformed external PING (rx=%d parsed=%d header=%d type=%u node=%016llX)",
                                 (int)rx_len, (int)ping_len, (int)header_len,
                                 (unsigned)ping_header.type,
                                 (unsigned long long)ping_node_id);
                    }
                }
#endif
            }
        }

#if CONFIG_ADAPTX_MQTT_ENABLE
        if (mqtt_started) {
            uint8_t mqtt_ep4[6];
            uint8_t mqtt_ep4_len = (uint8_t)adaptx_ice_get_srflx(node, mqtt_ep4, sizeof(mqtt_ep4));
            if (mqtt_ep4_len == 6) {
                adaptx_mqtt_update_endpoint(mqtt_ep4, mqtt_ep4_len);
            }
            if (now_ms - last_mqtt_step_ms >= 500u) {
                last_mqtt_step_ms = now_ms;
                adaptx_mqtt_step(now_ms);
            }
            if (mqtt_punch_queue != NULL) {
                uint8_t punch_item[19];
                while (xQueueReceive(mqtt_punch_queue, punch_item, 0) == pdTRUE) {
                    if (punch_item[0] != 6) continue;
                    uint8_t *p_ep = punch_item + 1;
                    (void)adaptx_candidates_add(&s_bootstrap_candidates, p_ep, 6, now_ms);
                    uint8_t ping_buf[64];
                    uint32_t src_id = (uint32_t)(node_id & 0xFFFFFFFFu) ^
                                      (uint32_t)(node_id >> 32);
                    int32_t ping_len = adaptx_wire_write_ping(
                        ping_buf, sizeof(ping_buf), src_id, now_ms, node_id);
                    if (ping_len > 0) {
                        struct sockaddr_storage dest_addr;
                        socklen_t dest_len = packed_to_sockaddr(p_ep, 6, sock_is_v6, &dest_addr);
                        if (dest_len > 0) {
                            (void)sendto(sock, ping_buf, (size_t)ping_len, 0,
                                         (struct sockaddr*)&dest_addr, dest_len);
                        }
                    }
                    ESP_LOGI(TAG, "MQTT punch PING TX -> %u.%u.%u.%u:%u",
                             p_ep[0], p_ep[1], p_ep[2], p_ep[3],
                             ((unsigned)p_ep[4] << 8) | p_ep[5]);
                }
            }
        }
#endif

#if CONFIG_ADAPTX_MQTT_ENABLE
        if (bootstrap_peer_queue != NULL) {



            uint8_t bootstrap_item[19];
            uint16_t bootstrap_dequeued = 0, bootstrap_added = 0;
            uint16_t bootstrap_duplicates = 0, bootstrap_rejected = 0;
            while (xQueueReceive(bootstrap_peer_queue, bootstrap_item, 0) == pdTRUE) {
                bootstrap_dequeued++;
                uint8_t peer_len = bootstrap_item[0];
                if (peer_len != 6 && peer_len != 18) {
                    bootstrap_rejected++;
                    ESP_LOGW(TAG, "MQTT bootstrap queue item has invalid address length=%u", (unsigned)peer_len);
                    continue;
                }
                uint8_t *bootstrap_peer = bootstrap_item + 1;
                int staged = adaptx_candidates_add(&s_bootstrap_candidates,
                                                   bootstrap_peer, peer_len, now_ms);
                if (staged == 1) {
                    bootstrap_added++;
                    if (peer_len == 6)
                        ESP_LOGI(TAG, "MQTT bootstrap candidate staged for PING probe: %u.%u.%u.%u:%u staged=%u",
                                 bootstrap_peer[0], bootstrap_peer[1], bootstrap_peer[2], bootstrap_peer[3],
                                 ((unsigned)bootstrap_peer[4] << 8) | bootstrap_peer[5],
                                 (unsigned)s_bootstrap_candidates.active_count);
                    else
                        ESP_LOGI(TAG, "MQTT IPv6 candidate staged for PING probe: port=%u staged=%u",
                                 ((unsigned)bootstrap_peer[16] << 8) | bootstrap_peer[17],
                                 (unsigned)s_bootstrap_candidates.active_count);
                } else {
                    bootstrap_duplicates++;
                }
            }
            if (bootstrap_dequeued > 0) {
                ESP_LOGI(TAG,
                         "MQTT bootstrap queue drained: items=%u staged=%u skipped=%u rejected=%u active=%u cooldown=%u",
                         (unsigned)bootstrap_dequeued, (unsigned)bootstrap_added,
                         (unsigned)bootstrap_duplicates, (unsigned)bootstrap_rejected,
                         (unsigned)s_bootstrap_candidates.active_count,
                         (unsigned)s_bootstrap_candidates.cooldown_count);
            }

            if (now_ms - last_cand_probe_ms >= 500u) {
                last_cand_probe_ms = now_ms;
                adaptx_candidates_prune(&s_bootstrap_candidates, now_ms);
                adaptx_candidate_probe_t probes[3];
                uint8_t probe_count = adaptx_candidates_next_probes(
                    &s_bootstrap_candidates, now_ms, probes, 3);
                if (probe_count > 0)
                    ESP_LOGI(TAG, "Bootstrap UDP probe batch: count=%u", (unsigned)probe_count);
                for (uint8_t pi = 0; pi < probe_count; pi++) {
                    uint8_t ping_buf[64];
                    uint32_t src_id = (uint32_t)(node_id & 0xFFFFFFFFu) ^
                                      (uint32_t)(node_id >> 32);
                    int32_t ping_len = adaptx_wire_write_ping(
                        ping_buf, sizeof(ping_buf), src_id,
                        probes[pi].timestamp, node_id);
                    if (ping_len > 0) {
                        struct sockaddr_storage dest_addr;
                        socklen_t dest_len = packed_to_sockaddr(
                            probes[pi].addr, probes[pi].addr_len, sock_is_v6, &dest_addr);
                        if (dest_len > 0) {
                            int probe_sent = sendto(sock, ping_buf, (size_t)ping_len, 0,
                                                    (struct sockaddr*)&dest_addr, dest_len);
                            if (probes[pi].addr_len == 6) {
                                ESP_LOGI(TAG, "Bootstrap UDP PING -> %u.%u.%u.%u:%u result=%d errno=%d",
                                         probes[pi].addr[0], probes[pi].addr[1],
                                         probes[pi].addr[2], probes[pi].addr[3],
                                         ((unsigned)probes[pi].addr[4] << 8) | probes[pi].addr[5],
                                         probe_sent, probe_sent < 0 ? errno : 0);
                            } else {
                                ESP_LOGI(TAG, "Bootstrap UDP PING IPv6 result=%d errno=%d",
                                         probe_sent, probe_sent < 0 ? errno : 0);
                            }
                        }
                    }
                }
            }
        }
#endif

#if CONFIG_ADAPTX_LAN_DISCOVERY
        if (lan_sock >= 0) {
            uint8_t beacon_rx[32];
            struct sockaddr_in beacon_from;
            socklen_t beacon_from_len = sizeof(beacon_from);
            int beacon_len;
            while ((beacon_len = recvfrom(lan_sock, beacon_rx, sizeof(beacon_rx), 0,
                                          (struct sockaddr*)&beacon_from, &beacon_from_len)) >= 0) {
                if (beacon_len < ADAPTX_LAN_BEACON_SIZE || beacon_rx[0] != ADAPTX_MSG_LAN_BEACON)
                    continue;
                uint64_t peer_node_id = read_u64_be(beacon_rx + 5);
                uint16_t peer_port = ((uint16_t)beacon_rx[13] << 8) | beacon_rx[14];
                if (peer_node_id == node_id || peer_port < 1024) continue;
                uint8_t peer_addr[6];
                memcpy(peer_addr, beacon_rx + 1, 4);
                peer_addr[4] = (uint8_t)(peer_port >> 8);
                peer_addr[5] = (uint8_t)peer_port;
                uint8_t local_addr[6];
                memcpy(local_addr, &s_sta_ip_addr, 4);
                local_addr[4] = (uint8_t)(CONFIG_ADAPTX_UDP_PORT >> 8);
                local_addr[5] = (uint8_t)CONFIG_ADAPTX_UDP_PORT;
                if (memcmp(peer_addr, local_addr, 6) == 0) continue;
                uint8_t before = known_seed_count;
                add_seed_once(node, peer_addr, 6, known_seed_addrs, known_seed_lens, &known_seed_count);
                if (known_seed_count != before) {
                    ESP_LOGI(TAG, "LAN peer discovered: %u.%u.%u.%u:%u",
                             peer_addr[0], peer_addr[1], peer_addr[2], peer_addr[3], peer_port);
                }
            }
            if (beacon_len < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
                ESP_LOGW(TAG, "LAN beacon receive failed: %d", errno);

            if (s_sta_ip_addr != 0 &&
                (last_lan_beacon_ms == 0 || now_ms - last_lan_beacon_ms >= CONFIG_ADAPTX_LAN_BEACON_INTERVAL_MS)) {
                uint8_t ip4[4], beacon[ADAPTX_LAN_BEACON_SIZE];
                memcpy(ip4, &s_sta_ip_addr, 4);
                int out_len = adaptx_wire_write_lan_beacon(beacon, sizeof(beacon), node_id,
                                                            ip4, CONFIG_ADAPTX_UDP_PORT);
                if (out_len > 0) {
                    int sent = sendto(lan_sock, beacon, out_len, 0,
                                      (struct sockaddr*)&lan_multicast_addr, sizeof(lan_multicast_addr));
                    if (sent == out_len) last_lan_beacon_ms = now_ms;
                    else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
                        ESP_LOGW(TAG, "LAN beacon send failed: %d", errno);
                }
            }
        }
#endif

        /* 2. MQTT-discovered candidates enter the normal JOIN path.
         * Fast Rejoin may restore cached peers, but new peers still need
         * bidirectional PONG verification before JOIN. */
        (void)adaptx_bootstrap_step(node, now_ms);
        adaptx_tick(node, now_ms);


        /* Application TX requests are queued by adaptx_app_send() and
         * executed here so the core remains single-owner/thread-safe. */
        adaptx_app_tx_item_t app_tx;
        while (s_app_tx_queue != NULL &&
               xQueueReceive(s_app_tx_queue, &app_tx, 0) == pdTRUE) {
            uint8_t app_packet[ADAPTX_MAX_PACKET];
            int32_t app_packet_len = adaptx_wire_write_app(
                app_packet, sizeof(app_packet),
                adaptx_holo_truncate32(adaptx_get_holo_id(node)),
                app_tx.payload, app_tx.payload_len);
            int32_t queued = app_packet_len > 0
                ? adaptx_send_by_node_id(node, app_tx.destination_node_id, 0,
                                         app_packet, (uint16_t)app_packet_len, now_ms)
                : 0;
            ESP_LOGI(TAG, "APP TX to NodeID=0x%016llx bytes=%u result=%ld",
                     (unsigned long long)app_tx.destination_node_id,
                     (unsigned)app_tx.payload_len, (long)queued);
            memset(&app_tx, 0, sizeof(app_tx));
        }

        /* Deliver decrypted application payloads to the registered hook.
         * The hook runs in the AdaptX task and must not block. */
        adaptx_delivered_t delivered;
        while (adaptx_poll_delivered(node, &delivered)) {
            adaptx_app_on_message(delivered.data, delivered.data_len,
                                  delivered.from_addr, delivered.from_addr_len);
        }

        /* Keep the STUN UDP mapping alive on the same socket. The common
         * ICE state machine queues refreshes and retries lost responses. */
        int32_t stun_keepalive = adaptx_ice_keepalive(node, now_ms);
        if (stun_keepalive > 0)
            ESP_LOGI(TAG, "STUN Binding Request queued on AdaptX UDP socket");

        /* 3. Poll outgoing → send via UDP (dual-stack IPv4/IPv6) */
        static uint32_t join_tx_diag_count = 0;
        while (adaptx_poll_outgoing(node, &out_pkt)) {
            struct sockaddr_storage dest_addr;
            socklen_t dest_len = packed_to_sockaddr(out_pkt.addr, out_pkt.addr_len, sock_is_v6, &dest_addr);
            if (dest_len == 0) continue;

            uint8_t noise_frame[ADAPTX_MAX_PACKET + ADAPTX_NOISE_FRAME_OVERHEAD];
            const uint8_t *wire_data = out_pkt.data;
            uint16_t wire_len = out_pkt.data_len;
            if (!is_stun_packet(out_pkt.data, out_pkt.data_len)) {
                noise_send_hello(sock, sock_is_v6, node_id, out_pkt.addr, out_pkt.addr_len);
                int encrypted_len = noise_encrypt_packet(&platform, node_id,
                    out_pkt.addr, out_pkt.addr_len, out_pkt.data, out_pkt.data_len,
                    noise_frame, sizeof(noise_frame));
                if (encrypted_len <= 0) {
                    if (!is_bootstrap_pong_packet(out_pkt.data, out_pkt.data_len)) {
                        adaptx_noise_peer_t *pending_peer = noise_peer_get(out_pkt.addr, out_pkt.addr_len);
                        if (pending_peer && !pending_peer->active)
                            noise_queue_pending(pending_peer, out_pkt.data, out_pkt.data_len, now_ms);
                        continue; /* queued for Noise IK; never transmit peer data in plaintext */
                    }
                } else {
                    wire_data = noise_frame;
                    wire_len = (uint16_t)encrypted_len;
                }
            }
            int sent = sendto(sock, wire_data, wire_len, 0,
                              (struct sockaddr*)&dest_addr, dest_len);
            if (is_stun_packet(out_pkt.data, out_pkt.data_len) && out_pkt.addr_len == 6) {
                ESP_LOGI(TAG, "STUN UDP TX -> %u.%u.%u.%u:%u result=%d errno=%d",
                         out_pkt.addr[0], out_pkt.addr[1], out_pkt.addr[2], out_pkt.addr[3],
                         ((unsigned)out_pkt.addr[4] << 8) | out_pkt.addr[5],
                         sent, sent < 0 ? errno : 0);
            }
            if (out_pkt.data_len > 0 && out_pkt.data[0] == ADAPTX_MSG_JOIN &&
                join_tx_diag_count < 48) {
                join_tx_diag_count++;
                if (out_pkt.addr_len == 6) {
                    ESP_LOGI(TAG, "UDP JOIN TX #%u -> %u.%u.%u.%u:%u result=%d errno=%d",
                             (unsigned)join_tx_diag_count,
                             out_pkt.addr[0], out_pkt.addr[1], out_pkt.addr[2], out_pkt.addr[3],
                             ((unsigned)out_pkt.addr[4] << 8) | out_pkt.addr[5],
                             sent, sent < 0 ? errno : 0);
                } else {
                    ESP_LOGI(TAG, "UDP JOIN TX #%u addr_len=%u result=%d errno=%d",
                             (unsigned)join_tx_diag_count, (unsigned)out_pkt.addr_len,
                             sent, sent < 0 ? errno : 0);
                }
            }
            if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                ESP_LOGW(TAG, "UDP send failed: %d", errno);
            }
        }

        /* 4. Print stats every 5 seconds */
        if (now_ms - last_stats_ms >= 5000) {
            last_stats_ms = now_ms;
            adaptx_get_stats(node, &stats);

            const char* state_str = "???";
            switch (stats.state) {
                case 0: state_str = "INIT";     break;
                case 1: state_str = "JOINING";  break;
                case 2: state_str = "DISCOVER"; break;
                case 3: state_str = "COMPUTE";  break;
                case 4: state_str = "BUILDING"; break;
                case 5: state_str = "ONLINE";   break;
                case 6: state_str = "DEGRADED"; break;
            }

            log_memory_snapshot("runtime");
            UBaseType_t stack_free = uxTaskGetStackHighWaterMark(NULL);
            ESP_LOGI(TAG, "[%lus] state=%s nb=%d sent=%lu recv=%lu fwd=%lu route=%lu/%lu stack_free=%uB",
                     (unsigned long)(stats.uptime_sec),
                     state_str,
                     stats.neighbor_count,
                     (unsigned long)stats.packets_sent,
                     (unsigned long)stats.packets_received,
                     (unsigned long)stats.packets_forwarded,
                     (unsigned long)stats.routes_success,
                     (unsigned long)(stats.routes_success + stats.routes_failed),
                     (unsigned)stack_free);
        }

        /* v9: Periodically persist top direct/relay peers for <200ms Fast Rejoin */
        if (now_ms - last_nvs_save_ms >= ADAPTX_NVS_SAVE_MS) {
            adaptx_get_stats(node, &stats);
            if (stats.neighbor_count >= 2) {
                last_nvs_save_ms = now_ms;
                nvs_save_rejoin(node);
            }
        }

        /* MQTT is only a bootstrap entry point; peer traffic remains direct UDP. */
        adaptx_get_stats(node, &stats);


        /* Non-blocking UDP socket: avoid the ESP-IDF VFS select semaphore path. */
        TickType_t idle_ticks = pdMS_TO_TICKS(
            (stats.state == ADAPTX_STATE_ONLINE && stats.neighbor_count >= 2) ? 150 : 25);
        if (idle_ticks == 0) idle_ticks = 1;
        vTaskDelay(idle_ticks);
    }
}

/* UART console used for interactive application-message testing.
 * Messages still travel through the normal AdaptX APP/ROUTE path over UDP;
 * the console is only an input surface and is not a network transport. */
static void adaptx_console_task(void *pvParameters) {
    (void)pvParameters;
    char line[ADAPTX_APP_MAX_PAYLOAD + 48];
    ESP_LOGI(TAG, "User message console ready: msg <node_id_hex> <text> | help");

    for (;;) {
        if (fgets(line, sizeof(line), stdin) == NULL) {
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        size_t line_len = strlen(line);
        bool complete_line = line_len > 0 &&
            (line[line_len - 1] == '\n' || line[line_len - 1] == '\r');
        if (!complete_line && !feof(stdin)) {
            int ch;
            while ((ch = getchar()) != '\n' && ch != EOF) { }
            ESP_LOGW(TAG, "User message rejected: input line is too long");
            clearerr(stdin);
            continue;
        }
        while (line_len > 0 &&
               (line[line_len - 1] == '\n' || line[line_len - 1] == '\r'))
            line[--line_len] = '\0';

        char *cursor = line;
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        if (strcmp(cursor, "help") == 0 || strcmp(cursor, "?") == 0) {
            ESP_LOGI(TAG, "Usage: msg <16-hex-digit NodeID> <UTF-8 text>");
            continue;
        }
        if (strncmp(cursor, "msg ", 4) != 0 &&
            strncmp(cursor, "msg\t", 4) != 0) {
            if (*cursor != '\0')
                ESP_LOGW(TAG, "Unknown console command; type help");
            continue;
        }

        cursor += 3;
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        errno = 0;
        char *id_end = NULL;
        unsigned long long target = strtoull(cursor, &id_end, 16);
        if (errno == ERANGE || id_end == cursor || target == 0 ||
            (*id_end != ' ' && *id_end != '\t')) {
            ESP_LOGW(TAG, "Usage: msg <16-hex-digit NodeID> <UTF-8 text>");
            continue;
        }

        cursor = id_end;
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        size_t payload_len = strlen(cursor);
        if (payload_len == 0) {
            ESP_LOGW(TAG, "Message text is empty");
            continue;
        }
        if (payload_len > ADAPTX_APP_MAX_PAYLOAD) {
            ESP_LOGW(TAG, "Message too large: %u bytes (max %u)",
                     (unsigned)payload_len, (unsigned)ADAPTX_APP_MAX_PAYLOAD);
            continue;
        }

        if (adaptx_app_send((uint64_t)target, (const uint8_t *)cursor,
                            (uint16_t)payload_len)) {
            ESP_LOGI(TAG, "APP TX queued to NodeID=0x%016llX bytes=%u",
                     target, (unsigned)payload_len);
        } else {
            ESP_LOGW(TAG, "APP TX queue full or unavailable");
        }
    }
}

/* ═══════════════════════════════════════════
 * Entry point
 * ═══════════════════════════════════════════ */

void app_main(void) {
    s_app_tx_queue = xQueueCreate(ADAPTX_APP_TX_QUEUE_DEPTH,
                                  sizeof(adaptx_app_tx_item_t));
    if (s_app_tx_queue == NULL) {
        ESP_LOGE(TAG, "Cannot create application TX queue");
        return;
    }
    ESP_LOGI(TAG, "╔════════════════════════════════════╗");
    ESP_LOGI(TAG, "║  ADAPT-X Node for ESP32            ║");
    ESP_LOGI(TAG, "╚════════════════════════════════════╝");

    /* Initialize NVS — required for WiFi */
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    /* Connect to WiFi */
    if (wifi_init_sta() != ESP_OK) {
        ESP_LOGE(TAG, "WiFi failed — halting");
        return;
    }

    /* Allow Wi-Fi Modem Sleep while the non-blocking UDP task polls with vTaskDelay. */
    (void)esp_wifi_set_ps(WIFI_PS_MIN_MODEM);

    /* UART console is only an application input; message transport remains direct UDP. */
    BaseType_t console_result = xTaskCreate(adaptx_console_task, "adaptx_console",
                                             4096, NULL, 3, NULL);
    if (console_result != pdPASS)
        ESP_LOGW(TAG, "User message console unavailable (heap=%u)",
                 (unsigned)esp_get_free_heap_size());

    /* Main networking task owns RX buffers and bootstrap peer state: reserve 16KB. */
    BaseType_t task_result = xTaskCreate(adaptx_task, "adaptx", 16384, NULL, 5, NULL);
    if (task_result != pdPASS) {
        ESP_LOGE(TAG, "Failed to create ADAPT-X task (heap=%u)", (unsigned)esp_get_free_heap_size());
    }
}
