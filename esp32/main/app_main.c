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
#include "adaptx_tracker.h"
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
#define CONFIG_ADAPTX_STUN_SERVER_IP "162.159.207.1"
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
#define CONFIG_ADAPTX_MQTT_URI "mqtts://broker.hivemq.com:8883"
#endif
#ifndef CONFIG_ADAPTX_MQTT_FALLBACK_URI
#define CONFIG_ADAPTX_MQTT_FALLBACK_URI "mqtts://broker.emqx.io:8883"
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


static const char *TAG = "ADAPTX";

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

    /* v9: Attempt NVS Fast Rejoin before STUN/HTTPS tracker bootstrap */
    uint32_t last_nvs_save_ms = (uint32_t)(esp_timer_get_time() / 1000);
    nvs_load_rejoin(node, last_nvs_save_ms);

    /* STUN is sent and received on this exact AdaptX UDP socket. The mapped
     * endpoint below is the only endpoint ever published to the tracker. */
    uint8_t packed_stun[ADAPTX_ADDR_SIZE];
    uint8_t packed_stun_len = 0;
    if (!parse_ip_literal(CONFIG_ADAPTX_STUN_SERVER_IP, CONFIG_ADAPTX_STUN_SERVER_PORT, packed_stun, &packed_stun_len)) {
        ESP_LOGE(TAG, "Invalid STUN address: %s", CONFIG_ADAPTX_STUN_SERVER_IP);
    } else {
        int32_t stun_result = adaptx_ice_set_stun_server(node, packed_stun, packed_stun_len);
        (void)adaptx_ice_enable(node, 1);
        if (stun_result > 0)
            ESP_LOGI(TAG, "STUN enabled: %s:%d (same UDP socket as P2P)",
                     CONFIG_ADAPTX_STUN_SERVER_IP, CONFIG_ADAPTX_STUN_SERVER_PORT);
        else
            ESP_LOGW(TAG, "Failed to configure STUN: %ld", (long)stun_result);
    }

#if CONFIG_ADAPTX_TRACKER_ENABLE || CONFIG_ADAPTX_MQTT_ENABLE
    static adaptx_candidate_pool_t s_tracker_candidates;
    adaptx_candidates_init(&s_tracker_candidates);
    QueueHandle_t tracker_peer_queue = xQueueCreate(ADAPTX_CAND_MAX, 19);
    uint32_t last_cand_probe_ms = 0;
    if (tracker_peer_queue == NULL)
        ESP_LOGW(TAG, "Bootstrap peer queue allocation failed");
#endif
#if CONFIG_ADAPTX_TRACKER_ENABLE
    bool tracker_started = false;
    bool tracker_start_attempted = false;
#endif
#if CONFIG_ADAPTX_MQTT_ENABLE
    QueueHandle_t mqtt_punch_queue = xQueueCreate(16, 19);
    bool mqtt_started = false;
    uint32_t last_mqtt_step_ms = 0;
    /* Start MQTT immediately — do NOT wait for STUN so we can read slots and
     * receive simultaneous NAT punch signals right away. */
    if (tracker_peer_queue != NULL) {
        mqtt_started = adaptx_mqtt_start(
            node_id, CONFIG_ADAPTX_MQTT_SWARM_ID,
            CONFIG_ADAPTX_MQTT_URI, CONFIG_ADAPTX_MQTT_FALLBACK_URI,
            tracker_peer_queue, mqtt_punch_queue);
        if (mqtt_started) {
            ESP_LOGI(TAG, "MQTT bootstrap enabled (primary=%s)", CONFIG_ADAPTX_MQTT_URI);
        } else {
            ESP_LOGW(TAG, "MQTT bootstrap failed to start; falling back to tracker/LAN");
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
    uint8_t rx_buf[ADAPTX_MAX_PACKET];
    adaptx_outgoing_t out_pkt;
    adaptx_stats_t stats;
    uint32_t last_stats_ms = 0;

    /* ── Main loop ── */
    ESP_LOGI(TAG, "Starting main loop...");

    while (1) {
        uint32_t now_ms = (uint32_t)(esp_timer_get_time() / 1000);

        /* 1. Receive incoming UDP packets (dual-stack IPv4/IPv6) */
        struct sockaddr_storage from_addr;
        socklen_t from_len = sizeof(from_addr);
        int rx_len = recvfrom(sock, rx_buf, sizeof(rx_buf), 0,
                               (struct sockaddr*)&from_addr, &from_len);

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
#if CONFIG_ADAPTX_TRACKER_ENABLE || CONFIG_ADAPTX_MQTT_ENABLE
                if (rx_len >= 49 && rx_buf[0] == ADAPTX_MSG_PONG) {
                    uint32_t echoed_ts = ((uint32_t)rx_buf[20] << 24) |
                                         ((uint32_t)rx_buf[21] << 16) |
                                         ((uint32_t)rx_buf[22] << 8) |
                                         (uint32_t)rx_buf[23];
                    if (adaptx_candidates_on_pong(&s_tracker_candidates,
                                                  packed_from, packed_from_len,
                                                  echoed_ts, now_ms)) {
                        int promoted = adaptx_upsert_seed(node, packed_from, packed_from_len);
                        if (promoted > 0) {
                            ESP_LOGI(TAG, "Tracker candidate VERIFIED via PONG (len=%u)",
                                     (unsigned)packed_from_len);
                        }
                    }
                }
#endif
                adaptx_on_receive(node, rx_buf, (uint16_t)rx_len,
                                   packed_from, packed_from_len, now_ms);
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
                    (void)adaptx_candidates_add(&s_tracker_candidates, p_ep, 6, now_ms);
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

#if CONFIG_ADAPTX_TRACKER_ENABLE || CONFIG_ADAPTX_MQTT_ENABLE
        if (tracker_peer_queue != NULL) {
#if CONFIG_ADAPTX_TRACKER_ENABLE
            uint8_t endpoint4[6], endpoint6[18];
            uint8_t endpoint4_len = (uint8_t)adaptx_ice_get_srflx(node, endpoint4, sizeof(endpoint4));
            if (endpoint4_len != 6) endpoint4_len = 0;
            uint8_t endpoint6_len = 0;
#if LWIP_IPV6 || defined(ADAPTX_ENABLE_IPV6)
            esp_ip6_addr_t global6;
            if (s_sta_netif && esp_netif_get_ip6_global(s_sta_netif, &global6) == ESP_OK &&
                (((const uint8_t *)global6.addr)[0] & 0xE0) == 0x20) {
                memcpy(endpoint6, global6.addr, 16);
                endpoint6[16] = (uint8_t)(CONFIG_ADAPTX_UDP_PORT >> 8);
                endpoint6[17] = (uint8_t)CONFIG_ADAPTX_UDP_PORT;
                endpoint6_len = 18;
            }
#endif
            if (!tracker_start_attempted) {
                if (endpoint4_len || endpoint6_len) {
                    tracker_start_attempted = true;
                    tracker_started = adaptx_tracker_start(node_id, tracker_peer_queue,
                        endpoint4_len ? endpoint4 : NULL, endpoint4_len,
                        endpoint6_len ? endpoint6 : NULL, endpoint6_len);
                    if (tracker_started)
                        ESP_LOGI(TAG, "Tracker bootstrap started (IPv4=%s IPv6=%s)",
                                 endpoint4_len ? "yes" : "no", endpoint6_len ? "yes" : "no");
                }
            } else if (tracker_started) {
                /* Also publish endpoint loss; the Tracker task must unregister
                 * the previous STUN endpoint instead of keeping a stale peer. */
                adaptx_tracker_update_endpoints(endpoint4_len ? endpoint4 : NULL, endpoint4_len,
                    endpoint6_len ? endpoint6 : NULL, endpoint6_len);
            }
#endif

            uint8_t tracker_item[19];
            uint16_t tracker_dequeued = 0, tracker_added = 0;
            uint16_t tracker_duplicates = 0, tracker_rejected = 0;
            while (xQueueReceive(tracker_peer_queue, tracker_item, 0) == pdTRUE) {
                tracker_dequeued++;
                uint8_t peer_len = tracker_item[0];
                if (peer_len != 6 && peer_len != 18) {
                    tracker_rejected++;
                    ESP_LOGW(TAG, "Tracker queue item has invalid address length=%u", (unsigned)peer_len);
                    continue;
                }
                uint8_t *tracker_peer = tracker_item + 1;
                int staged = adaptx_candidates_add(&s_tracker_candidates,
                                                   tracker_peer, peer_len, now_ms);
                if (staged == 1) {
                    tracker_added++;
                    if (peer_len == 6)
                        ESP_LOGI(TAG, "Tracker candidate staged for PING probe: %u.%u.%u.%u:%u staged=%u",
                                 tracker_peer[0], tracker_peer[1], tracker_peer[2], tracker_peer[3],
                                 ((unsigned)tracker_peer[4] << 8) | tracker_peer[5],
                                 (unsigned)s_tracker_candidates.active_count);
                    else
                        ESP_LOGI(TAG, "Tracker IPv6 candidate staged for PING probe: port=%u staged=%u",
                                 ((unsigned)tracker_peer[16] << 8) | tracker_peer[17],
                                 (unsigned)s_tracker_candidates.active_count);
                } else {
                    tracker_duplicates++;
                }
            }
            if (tracker_dequeued > 0) {
                ESP_LOGI(TAG,
                         "Tracker queue drained: items=%u staged=%u skipped=%u rejected=%u active=%u cooldown=%u",
                         (unsigned)tracker_dequeued, (unsigned)tracker_added,
                         (unsigned)tracker_duplicates, (unsigned)tracker_rejected,
                         (unsigned)s_tracker_candidates.active_count,
                         (unsigned)s_tracker_candidates.cooldown_count);
            }

            if (now_ms - last_cand_probe_ms >= 500u) {
                last_cand_probe_ms = now_ms;
                adaptx_candidates_prune(&s_tracker_candidates, now_ms);
                adaptx_candidate_probe_t probes[3];
                uint8_t probe_count = adaptx_candidates_next_probes(
                    &s_tracker_candidates, now_ms, probes, 3);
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
                            (void)sendto(sock, ping_buf, (size_t)ping_len, 0,
                                         (struct sockaddr*)&dest_addr, dest_len);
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

        /* 2. Tracker candidates must enter the real JOIN bootstrap path.
         * Fast Rejoin can leave the node ONLINE with cached neighbors; without
         * this call newly announced Tracker peers only receive NAT probes and
         * never receive JOIN from the ESP32 node. */
        (void)adaptx_bootstrap_step(node, now_ms);
        adaptx_tick(node, now_ms);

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

            int sent = sendto(sock, out_pkt.data, out_pkt.data_len, 0,
                              (struct sockaddr*)&dest_addr, dest_len);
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

        /* Tracker is only a bootstrap entry point. Pause it only once at least
         * one neighbor has confirmed bidirectional PONG reachability. */
        adaptx_get_stats(node, &stats);
#if CONFIG_ADAPTX_TRACKER_ENABLE
        if (tracker_started) {
            adaptx_tracker_set_paused(adaptx_count_verified_neighbors(node) > 0);
        }
#endif

        /* Non-blocking UDP socket: avoid the ESP-IDF VFS select semaphore path. */
        TickType_t idle_ticks = pdMS_TO_TICKS(
            (stats.state == ADAPTX_STATE_ONLINE && stats.neighbor_count >= 2) ? 150 : 25);
        if (idle_ticks == 0) idle_ticks = 1;
        vTaskDelay(idle_ticks);
    }
}

/* ═══════════════════════════════════════════
 * Entry point
 * ═══════════════════════════════════════════ */

void app_main(void) {
    /* Temporary Tracker connection diagnostics. */
    esp_log_level_set("esp-tls", ESP_LOG_DEBUG);
    esp_log_level_set("esp-tls-mbedtls", ESP_LOG_DEBUG);
    esp_log_level_set("HTTP_CLIENT", ESP_LOG_DEBUG);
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

    /* Main networking task owns RX buffers and tracker peer state: reserve 16KB. */
    BaseType_t task_result = xTaskCreate(adaptx_task, "adaptx", 16384, NULL, 5, NULL);
    if (task_result != pdPASS) {
        ESP_LOGE(TAG, "Failed to create ADAPT-X task (heap=%u)", (unsigned)esp_get_free_heap_size());
    }
}
