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
#include "freertos/queue.h"

/* ═══════════════════════════════════════════
 * Configuration defaults (override via Kconfig)
 * ═══════════════════════════════════════════ */

#ifndef CONFIG_ADAPTX_WIFI_SSID
#define CONFIG_ADAPTX_WIFI_SSID ""
#endif

#ifndef CONFIG_ADAPTX_WIFI_PASS
#define CONFIG_ADAPTX_WIFI_PASS ""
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

/* ═══════════════════════════════════════════
 * WiFi
 * ═══════════════════════════════════════════ */

static EventGroupHandle_t s_wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

static int s_retry_num = 0;
#if CONFIG_ADAPTX_LAN_DISCOVERY
static uint32_t s_sta_ip_addr = 0; /* network byte order */
#endif
#define MAX_RETRY 10

static void event_handler(void* arg, esp_event_base_t event_base,
                           int32_t event_id, void* event_data) {
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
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
    size_t ssid_len = strlen(CONFIG_ADAPTX_WIFI_SSID);
    size_t pass_len = strlen(CONFIG_ADAPTX_WIFI_PASS);
    if (ssid_len == 0 || ssid_len > 32 || pass_len > 63 ||
        (pass_len > 0 && pass_len < 8)) {
        ESP_LOGE(TAG, "Invalid Wi-Fi config: set SSID and a valid password in menuconfig");
        return ESP_ERR_INVALID_ARG;
    }

    s_wifi_event_group = xEventGroupCreate();
    if (s_wifi_event_group == NULL) return ESP_ERR_NO_MEM;

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    esp_event_handler_instance_t inst_any_id;
    esp_event_handler_instance_t inst_got_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                    &event_handler, NULL, &inst_any_id));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                    &event_handler, NULL, &inst_got_ip));

    wifi_config_t wifi_config = {0};
    memcpy(wifi_config.sta.ssid, CONFIG_ADAPTX_WIFI_SSID, ssid_len);
    memcpy(wifi_config.sta.password, CONFIG_ADAPTX_WIFI_PASS, pass_len);
    wifi_config.sta.threshold.authmode = pass_len > 0 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "Connecting to WiFi '%s'...", CONFIG_ADAPTX_WIFI_SSID);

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
 * Address helpers: sockaddr ↔ 6-byte packed addr
 *   [IP4(4)] [Port_BE(2)] = 6 bytes
 * ═══════════════════════════════════════════ */

static void sockaddr_to_packed(const struct sockaddr_in* sa, uint8_t* out) {
    uint32_t ip = sa->sin_addr.s_addr; /* already network byte order */
    memcpy(out, &ip, 4);
    uint16_t port = ntohs(sa->sin_port);
    out[4] = (uint8_t)(port >> 8);
    out[5] = (uint8_t)(port & 0xFF);
}

static void packed_to_sockaddr(const uint8_t* packed, struct sockaddr_in* sa) {
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    memcpy(&sa->sin_addr.s_addr, packed, 4);
    uint16_t port = ((uint16_t)packed[4] << 8) | packed[5];
    sa->sin_port = htons(port);
}

static bool is_stun_packet(const uint8_t* data, int len) {
    if (data == NULL || len < 20) return false;
    if ((data[0] & 0xC0) != 0) return false;
    return data[4] == 0x21 && data[5] == 0x12 &&
           data[6] == 0xA4 && data[7] == 0x42;
}

/* Deduplicate multicast beacons: adaptx_add_seed() only appends. */
static void add_seed_once(adaptx_node_t* node, const uint8_t* packed,
                          uint8_t known[ADAPTX_MAX_SEEDS][6], uint8_t* known_count) {
    for (uint8_t i = 0; i < *known_count; i++) {
        if (memcmp(known[i], packed, 6) == 0) return;
    }
    if (*known_count >= ADAPTX_MAX_SEEDS) return;
    memcpy(known[*known_count], packed, 6);
    (*known_count)++;
    adaptx_add_seed(node, packed, 6);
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
    adaptx_node_t* node = adaptx_create_parts(node_id, 0, ADAPTX_DEV_MCU_STD);
    if (node == NULL) {
        ESP_LOGE(TAG, "ADAPT-X core node allocation failed");
        vTaskDelete(NULL);
        return;
    }

    /* Register ESP32 mbedTLS ChaCha20-Poly1305 callbacks. */
    adaptx_platform_t platform = adaptx_esp32_platform();
    adaptx_node_set_platform(node, &platform);

    ESP_LOGI(TAG, "Node created: id=0x%016llx", (unsigned long long)node_id);

    uint8_t known_seed_addrs[ADAPTX_MAX_SEEDS][6] = {{0}};
    uint8_t known_seed_count = 0;

    /* Add seed if configured */
    const char* seed_ip = CONFIG_ADAPTX_SEED_IP;
    if (seed_ip[0] != '\0') {
        struct sockaddr_in seed_addr;
        memset(&seed_addr, 0, sizeof(seed_addr));
        seed_addr.sin_family = AF_INET;
        seed_addr.sin_port = htons(CONFIG_ADAPTX_SEED_PORT);
        if (inet_aton(seed_ip, &seed_addr.sin_addr) == 0) {
            ESP_LOGE(TAG, "Invalid seed IPv4 address: %s", seed_ip);
            vTaskDelete(NULL);
            return;
        }

        uint8_t packed[6];
        sockaddr_to_packed(&seed_addr, packed);
        add_seed_once(node, packed, known_seed_addrs, &known_seed_count);
        ESP_LOGI(TAG, "Seed: %s:%d", seed_ip, CONFIG_ADAPTX_SEED_PORT);
    } else {
        ESP_LOGI(TAG, "No seed configured — this node IS the seed");
    }

    /* Create UDP socket */
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(TAG, "Failed to create socket: %d", errno);
        vTaskDelete(NULL);
        return;
    }

    /* Bind to port */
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
    struct sockaddr_in stun_addr = {0};
    stun_addr.sin_family = AF_INET;
    stun_addr.sin_port = htons(CONFIG_ADAPTX_STUN_SERVER_PORT);
    if (inet_aton(CONFIG_ADAPTX_STUN_SERVER_IP, &stun_addr.sin_addr) == 0) {
        ESP_LOGE(TAG, "Invalid STUN IPv4 address: %s", CONFIG_ADAPTX_STUN_SERVER_IP);
    } else {
        uint8_t packed_stun[6];
        sockaddr_to_packed(&stun_addr, packed_stun);
        int32_t stun_result = adaptx_ice_set_stun_server(node, packed_stun, 6);
        (void)adaptx_ice_enable(node, 1);
        if (stun_result > 0)
            ESP_LOGI(TAG, "STUN enabled: %s:%d (same UDP socket as P2P)",
                     CONFIG_ADAPTX_STUN_SERVER_IP, CONFIG_ADAPTX_STUN_SERVER_PORT);
        else
            ESP_LOGW(TAG, "Failed to configure STUN: %ld", (long)stun_result);
    }

#if CONFIG_ADAPTX_TRACKER_ENABLE
    QueueHandle_t tracker_peer_queue = xQueueCreate(ADAPTX_MAX_SEEDS, 6);
    bool tracker_started = false;
    bool tracker_start_attempted = false;
    if (tracker_peer_queue == NULL)
        ESP_LOGW(TAG, "Tracker peer queue allocation failed; tracker bootstrap disabled");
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

    /* Buffers */
    uint8_t rx_buf[256];
    adaptx_outgoing_t out_pkt;
    adaptx_stats_t stats;
    uint32_t last_stats_ms = 0;

    /* ── Main loop ── */
    ESP_LOGI(TAG, "Starting main loop...");

    while (1) {
        uint32_t now_ms = (uint32_t)(esp_timer_get_time() / 1000);

        /* 1. Receive incoming UDP packets */
        struct sockaddr_in from_addr;
        socklen_t from_len = sizeof(from_addr);
        int rx_len = recvfrom(sock, rx_buf, sizeof(rx_buf), 0,
                               (struct sockaddr*)&from_addr, &from_len);

        if (rx_len >= 20 && is_stun_packet(rx_buf, rx_len)) {
            int32_t stun_ok = adaptx_ice_on_packet(node, rx_buf, (uint16_t)rx_len, now_ms);
            if (stun_ok > 0) {
                uint8_t mapped[6];
                if (adaptx_ice_get_srflx(node, mapped, sizeof(mapped)) == 6) {
                    ESP_LOGI(TAG, "STUN mapped endpoint: %u.%u.%u.%u:%u",
                             mapped[0], mapped[1], mapped[2], mapped[3],
                             ((unsigned)mapped[4] << 8) | mapped[5]);
                }
            }
        } else if (rx_len >= 12) {
            uint8_t packed_from[6];
            sockaddr_to_packed(&from_addr, packed_from);
            adaptx_on_receive(node, rx_buf, (uint16_t)rx_len,
                               packed_from, 6, now_ms);
        }

#if CONFIG_ADAPTX_TRACKER_ENABLE
        if (tracker_peer_queue != NULL) {
            uint8_t mapped[6];
            if (adaptx_ice_get_srflx(node, mapped, sizeof(mapped)) == 6) {
                if (!tracker_start_attempted) {
                    tracker_start_attempted = true;
                    tracker_started = adaptx_tracker_start(node_id, tracker_peer_queue, mapped);
                    if (tracker_started)
                        ESP_LOGI(TAG, "Tracker bootstrap started with STUN endpoint");
                } else if (tracker_started) {
                    adaptx_tracker_update_endpoint(mapped);
                }
            }

            uint8_t tracker_peer[6];
            while (xQueueReceive(tracker_peer_queue, tracker_peer, 0) == pdTRUE) {
                uint8_t before = known_seed_count;
                add_seed_once(node, tracker_peer, known_seed_addrs, &known_seed_count);
                if (known_seed_count != before) {
                    ESP_LOGI(TAG, "Tracker peer: %u.%u.%u.%u:%u",
                             tracker_peer[0], tracker_peer[1],
                             tracker_peer[2], tracker_peer[3],
                             ((unsigned)tracker_peer[4] << 8) | tracker_peer[5]);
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
                add_seed_once(node, peer_addr, known_seed_addrs, &known_seed_count);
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

        /* 2. Tick */
        adaptx_tick(node, now_ms);

        /* Keep the STUN UDP mapping alive on the same socket. The core's
         * normal tick handles initial gathering; this explicit call handles
         * re-binding after ICE reaches CONNECTED. */
        uint8_t stun_request[32];
        int32_t stun_request_len = adaptx_ice_prepare_request(
            node, now_ms, stun_request, sizeof(stun_request));
        if (stun_request_len > 0) {
            int sent = sendto(sock, stun_request, (size_t)stun_request_len, 0,
                              (struct sockaddr*)&stun_addr, sizeof(stun_addr));
            if (sent != stun_request_len && errno != EAGAIN && errno != EWOULDBLOCK)
                ESP_LOGW(TAG, "STUN keepalive send failed: %d", errno);
        }

        /* 3. Poll outgoing → send via UDP */
        while (adaptx_poll_outgoing(node, &out_pkt)) {
            struct sockaddr_in dest_addr;
            packed_to_sockaddr(out_pkt.addr, &dest_addr);

            int sent = sendto(sock, out_pkt.data, out_pkt.data_len, 0,
                              (struct sockaddr*)&dest_addr, sizeof(dest_addr));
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

            ESP_LOGI(TAG, "[%lus] state=%s nb=%d sent=%lu recv=%lu fwd=%lu route=%lu/%lu",
                     (unsigned long)(stats.uptime_sec),
                     state_str,
                     stats.neighbor_count,
                     (unsigned long)stats.packets_sent,
                     (unsigned long)stats.packets_received,
                     (unsigned long)stats.packets_forwarded,
                     (unsigned long)stats.routes_success,
                     (unsigned long)(stats.routes_success + stats.routes_failed));
        }

        /* v9: Periodically persist top direct/relay peers for <200ms Fast Rejoin */
        if (now_ms - last_nvs_save_ms >= ADAPTX_NVS_SAVE_MS) {
            adaptx_get_stats(node, &stats);
            if (stats.neighbor_count >= 2) {
                last_nvs_save_ms = now_ms;
                nvs_save_rejoin(node);
            }
            /* v9b: skip ~45KB TLS tracker announces when already well-connected */
            if (tracker_started) {
                adaptx_tracker_set_paused(stats.neighbor_count >= 4);
            }
        }

        /* v9: Event-driven select() instead of 10ms busy loop — enables Wi-Fi Modem Sleep */
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        int max_fd = sock;
#if CONFIG_ADAPTX_LAN_DISCOVERY
        if (lan_sock >= 0) {
            FD_SET(lan_sock, &rfds);
            if (lan_sock > max_fd) max_fd = lan_sock;
        }
#endif
        adaptx_get_stats(node, &stats);
        struct timeval tv = {
            .tv_sec = 0,
            .tv_usec = (stats.state == ADAPTX_STATE_ONLINE && stats.neighbor_count >= 2) ? 150000 : 25000
        };
        (void)select(max_fd + 1, &rfds, NULL, NULL, &tv);
    }
}

/* ═══════════════════════════════════════════
 * Entry point
 * ═══════════════════════════════════════════ */

void app_main(void) {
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

    /* v9: Allow Wi-Fi Modem Sleep between select() wakeups to cut ESP32 idle power */
    (void)esp_wifi_set_ps(WIFI_PS_MIN_MODEM);

    /* Start ADAPT-X task (8KB stack) */
    BaseType_t task_result = xTaskCreate(adaptx_task, "adaptx", 8192, NULL, 5, NULL);
    if (task_result != pdPASS) {
        ESP_LOGE(TAG, "Failed to create ADAPT-X task (heap=%u)", (unsigned)esp_get_free_heap_size());
    }
}
