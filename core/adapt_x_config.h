/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * adapt_x_config.h — Platform-specific compile-time configuration for ADAPT-X.
 *
 * Supported platforms:
 *   ADAPTX_PLATFORM_ESP32  — ESP32 (FreeRTOS, limited RAM ~200 KB free)
 *   default                — PC / WASM (unlimited RAM)
 *
 * To build for ESP32, add -DADAPTX_PLATFORM_ESP32 to compiler flags.
 */

#ifndef ADAPT_X_CONFIG_H
#define ADAPT_X_CONFIG_H

/* Keep legacy build flag and component profile selection in sync. */
#if defined(ADAPTX_PLATFORM_ESP32) && !defined(ADAPTX_PROFILE_ESP32)
  #define ADAPTX_PROFILE_ESP32 1
#endif

/* =========================================================
 * Canonical platform profiles. All queue/table sizes are defined here;
 * adapt_x.h consumes these values and does not redefine profile capacities.
 * ========================================================= */
#if defined(ADAPTX_PLATFORM_ESP32) || defined(ADAPTX_PROFILE_ESP32)

  /* v9 Scale Profile for ESP32:
   * - MAX_PACKET=512 matches Desktop and avoids silent MTU drops across mixed nodes
   * - MAX_NEIGHBORS=48 provides headroom for the full CLZ prefix range
   * - DATA_OUTBOX=6 and CTRL_OUTBOX=12 keep payload and control queues bounded
   * - MAX_HOT_PEERS=10 caps active NAT/Wi-Fi keepalives; rest stay warm in cache */
  #define ADAPTX_MAX_PACKET             512
  #define ADAPTX_MAX_NEIGHBORS           48
  #define ADAPTX_MAX_HOT_PEERS           10
  #define ADAPTX_CHORD_BITS              128
  #define ADAPTX_NODE_MAP_SIZE           32
  #define ADAPTX_WIRE_BUF_SIZE           3072
  #define ADAPTX_MISC_OFFSET             1800
  #define ADAPTX_OUTBOX_SIZE             8
  #define ADAPTX_INBOX_SIZE              4
  #define ADAPTX_CTRL_OUTBOX_SIZE        12
  #define ADAPTX_DATA_OUTBOX_SIZE        6
  #define ADAPTX_MAX_VNETS               1
  #define ADAPTX_MAX_VNET_MEMBERS        8
  #define ADAPTX_VNET_SEEN_SIZE          4
  #define ADAPTX_VNET_TX_QUEUE           1
  #define ADAPTX_VNET_TX_SENTLOG         8
  #define ADAPTX_VNET_RELAY_LIMIT        8
  #define ADAPTX_MAX_SEEDS               16
  #define ADAPTX_MAX_TTL                 64
  #define ADAPTX_BLOOM_BITS              128
  #define ADAPTX_HOLOID_JITTER_MS        200
  #define ADAPTX_KEEPALIVE_INTERVAL_MS   30000

#elif defined(ADAPTX_PROFILE_MCU_STD)

  #define ADAPTX_MAX_PACKET             512
  #define ADAPTX_MAX_NEIGHBORS           32
  #define ADAPTX_MAX_HOT_PEERS           12
  #define ADAPTX_CHORD_BITS              128
  #define ADAPTX_NODE_MAP_SIZE           32
  #define ADAPTX_WIRE_BUF_SIZE           3072
  #define ADAPTX_MISC_OFFSET             1200
  #define ADAPTX_OUTBOX_SIZE             8
  #define ADAPTX_INBOX_SIZE              8
  #define ADAPTX_CTRL_OUTBOX_SIZE        16
  #define ADAPTX_DATA_OUTBOX_SIZE        8
  #define ADAPTX_MAX_VNETS               2
  #define ADAPTX_MAX_VNET_MEMBERS        16
  #define ADAPTX_VNET_SEEN_SIZE          6
  #define ADAPTX_VNET_TX_QUEUE           2
  #define ADAPTX_VNET_TX_SENTLOG         8
  #define ADAPTX_VNET_RELAY_LIMIT        8
  #define ADAPTX_MAX_SEEDS               30
  #define ADAPTX_MAX_TTL                 64
  #define ADAPTX_BLOOM_BITS              128
  #define ADAPTX_HOLOID_JITTER_MS        100
  #define ADAPTX_KEEPALIVE_INTERVAL_MS   30000

#else /* ADAPTX_PROFILE_DESKTOP (default) */

  #define ADAPTX_MAX_PACKET             512
  #define ADAPTX_MAX_NEIGHBORS           64
  #define ADAPTX_MAX_HOT_PEERS           24
  #define ADAPTX_CHORD_BITS              128
  #define ADAPTX_NODE_MAP_SIZE           64
  #define ADAPTX_WIRE_BUF_SIZE           4096
  #define ADAPTX_MISC_OFFSET             1800
  #define ADAPTX_OUTBOX_SIZE             32
  #define ADAPTX_INBOX_SIZE              32
  #define ADAPTX_CTRL_OUTBOX_SIZE        32
  #define ADAPTX_DATA_OUTBOX_SIZE        32
  #define ADAPTX_MAX_VNETS               4
  #define ADAPTX_MAX_VNET_MEMBERS        32
  #define ADAPTX_VNET_SEEN_SIZE          8
  #define ADAPTX_VNET_TX_QUEUE           4
  #define ADAPTX_VNET_TX_SENTLOG         16
  #define ADAPTX_VNET_RELAY_LIMIT        16
  #define ADAPTX_MAX_SEEDS               30
  #define ADAPTX_MAX_TTL                 128
  #define ADAPTX_BLOOM_BITS              256
  #define ADAPTX_HOLOID_JITTER_MS        100
  #define ADAPTX_KEEPALIVE_INTERVAL_MS   25000

#endif

/* =========================================================
 * Common constants (same on all platforms)
 * ========================================================= */
/* v12: Dual-stack IPv4/IPv6 support (enabled by default; -DADAPTX_ENABLE_IPV6=0 for IPv4-only) */
#ifndef ADAPTX_ENABLE_IPV6
#define ADAPTX_ENABLE_IPV6            1
#endif
#define ADAPTX_ADDR_SIZE_V4           6    /* IPv4(4) + Port_BE(2) */
#define ADAPTX_ADDR_SIZE_V6           18   /* IPv6(16) + Port_BE(2) */
#if ADAPTX_ENABLE_IPV6
#define ADAPTX_ADDR_SIZE              18
#else
#define ADAPTX_ADDR_SIZE              6
#endif
#define ADAPTX_K_ANCHORS              3
#define ADAPTX_HEADER_SIZE            20
#define ADAPTX_NEIGHBOR_WIRE_SIZE_CFG 32
#define ADAPTX_NEIGHBOR_WIRE_EXT_SIZE 38  /* legacy 32B neighbor + 6B IPv4:port */
#define ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE 33 /* 32B metadata + 1B address length; address bytes follow */
#define ADAPTX_CLOSE_SLOTS              12 /* v9c: guaranteed closest-to-self neighborhood */
/* v10/v12: Zero-heap anti-Sybil (/24 IPv4, /64 IPv6) & anti-amplification guards */
#define ADAPTX_MAX_PER_SUBNET24         2    /* max public IPv4 peers from same /24 (LAN exempt) */
#define ADAPTX_MAX_PER_SUBNET64         2    /* max public IPv6 peers from same /64 (LAN/ULA/LL exempt) */
#define ADAPTX_FIND_RL_SLOTS            8    /* v12: 8x16B = 128B dual-stack rate limiter */
#define ADAPTX_FIND_RL_WINDOW_MS        2000 /* sliding 2-second window */
#define ADAPTX_FIND_RL_MAX_REQ          4    /* max FIND_NODE_RSP per IP per window */
#define ADAPTX_ROUTE_DEDUP_SLOTS        8    /* v10b: 8x8B = 64B dedup ring for safe retx */
#define ADAPTX_NEIGHBOR_WIRE_COMPACT_SIZE 24 /* v9c: 16B holo + 6B IPv4:port + 1B flags + 1B rtt_q */
#define ADAPTX_HOLOID_DRIFT_MS        60000
#define ADAPTX_HOLOID_DRIFT_PCT       15
#define ADAPTX_REFERRAL_GRACE_SEC     30
#define ADAPTX_RELAY_ANCHOR_SLOTS     2
#define ADAPTX_FIND_NODE_MAX_LEGACY   ((ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 16 - 1) / ADAPTX_NEIGHBOR_WIRE_SIZE_CFG)
#define ADAPTX_FIND_NODE_MAX_EXT      ((ADAPTX_MAX_PACKET - ADAPTX_HEADER_SIZE - 16 - 1) / ADAPTX_NEIGHBOR_WIRE_EXT_SIZE)
#define ADAPTX_FIND_NODE_MAX_COMPACT  ((ADAPTX_MAX_PACKET - 21) / ADAPTX_NEIGHBOR_WIRE_COMPACT_SIZE)
#define ADAPTX_CRYPTO_KEY_SIZE        32
#define ADAPTX_CRYPTO_NONCE_SIZE      12
#define ADAPTX_PUNCH_MAX_PEERS        4
#define ADAPTX_PUNCH_RETRIES          8
#define ADAPTX_PUNCH_INTERVAL_MS      200
#define ADAPTX_RELAY_MAX_PEERS        4
#define ADAPTX_RELAY_TTL_SEC          120
#define ADAPTX_VNET_SYNC_MS           10000
#define ADAPTX_VNET_SAMPLE_MAX        16
#define ADAPTX_VNET_SHARDS            8
#define ADAPTX_VNET_BCAST_BATCH       8
#define ADAPTX_VNET_MEMBER_TIMEOUT_SEC 120
#define ADAPTX_VNET_ANCHORS           3
/* Pending multicast + gather (phase 1, ZeroTier Multicaster pattern) */
#define ADAPTX_VNET_BCAST_TIMEOUT_MS  5000  /* pending broadcast lifetime */
#define ADAPTX_VNET_BCAST_TTL         8     /* initial TTL: bounds member-relay depth */
#define ADAPTX_VNET_GATHER_DELAY_MS   2000  /* min interval between explicit gathers per VNET */
#define ADAPTX_VNET_GATHER_WANT_MAX   8     /* max members requested per gather */
#define ADAPTX_HUB_AVOIDANCE_PENALTY  20
#define ADAPTX_HUB_LOAD_THRESHOLD     80

/* =========================================================
 * Wire buffer layout offsets — derived from ADAPTX_MAX_PACKET
 *
 * ESP32 (MAX_PACKET=256):
 *   outgoing slot : addr[6] + data[256] + len[2] + addr_len[1] = 265  → 0..264
 *   delivered slot: addr[6] + data[256] + len[2]               = 264  → 270..533
 *   rx data buf   : 256 bytes                                          → 540..795
 *   rx from addr  : 6 bytes                                            → 796..801
 *   STUN temp     : 80 bytes                                           → 810..889
 *   MISC_OFFSET   = 900
 *
 * PC (MAX_PACKET=512):
 *   outgoing slot : 6+512+2+1 = 521  → 0..520
 *   delivered slot: 6+512+2   = 520  → 600..1119
 *   rx data buf   : 512 bytes         → 1200..1711
 *   rx from addr  : 6 bytes           → 1712..1717
 *   STUN temp     : 80 bytes          → 1720..1799
 *   MISC_OFFSET   = 1800
 *
 * Misc area layout (from MISC_OFFSET):
 *   +0   : 32B  crypto key
 *   +32  : 6B   srflx addr
 *   +40  : 6B   seed addr (temp)
 *   +48  : 6B   punch addr (temp)
 *   +56  : 64B  LAN beacon buf
 *   +120 : 4B   IP buf (beacon)
 *   +128 : 6B   initial seed addr
 *   +136 : end of misc → start of node_map resolve buf
 *   +136 : ADAPTX_NODE_MAP_SIZE * 28B  node_map entries
 *   +136 + NODE_MAP_SIZE*28 : RESOLVE wire buf (64B)
 *
 * ESP32 total used: 900 + 136 + 16*28 + 64 = 900+136+448+64 = 1548 < 2048 ✅
 * PC    total used: 1800 + 136 + 64*28 + 64 = 1800+136+1792+64 = 3792 < 4096 ✅
 * ========================================================= */
#define ADAPTX_MISC_CRYPTO_KEY_OFF    0
#define ADAPTX_MISC_SRFLX_OFF         32
#define ADAPTX_MISC_SEED_TEMP_OFF     40
#define ADAPTX_MISC_PUNCH_TEMP_OFF    48
#define ADAPTX_MISC_BEACON_OFF        56
#define ADAPTX_MISC_IP_OFF            120
#define ADAPTX_MISC_SEED_INIT_OFF     128
#define ADAPTX_MISC_NODE_MAP_OFF      136
#define ADAPTX_MISC_RESOLVE_BUF_OFF   (ADAPTX_MISC_NODE_MAP_OFF + ADAPTX_NODE_MAP_SIZE * 28)

/* =========================================================
 * NodeID resolve cache — entry size = 28 bytes
 *   node_id  : 8B (lo only; hi=0 for 64-bit NodeID devices)
 *   holo_id  : 16B
 *   age_sec  : 2B
 *   flags    : 1B  (VALID=1, PENDING=2, STALE=4)
 *   _pad     : 1B
 * ========================================================= */
#define ADAPTX_NODE_MAP_FLAG_VALID    0x01
#define ADAPTX_NODE_MAP_FLAG_PENDING  0x02
#define ADAPTX_NODE_MAP_FLAG_STALE    0x04
#define ADAPTX_NODE_MAP_TTL_SEC       300   /* 5 minutes */

/* RESOLVE wire message types (new in v8.1) */
#define ADAPTX_MSG_RESOLVE_REQ        0x24  /* "Who has NodeID=X?" */
#define ADAPTX_MSG_RESOLVE_RSP        0x25  /* "I am NodeID=X, HoloID=Y" */
#define ADAPTX_MSG_HOLO_UPDATE        0x26  /* "My HoloID changed to Y" */

/* =========================================================
 * Zero-Config Bootstrap — discovery timeouts & defaults
 *
 * Cascade: LAN_BEACON → MULTICAST → DNS_SRV → HTTPS_RELAY → HARDCODED
 * Each level has its own timeout. If a level finds peers, cascade stops.
 * If all levels fail, retry from LAN_BEACON with exponential backoff.
 * ========================================================= */

#define ADAPTX_ZC_LAN_BEACON_TIMEOUT_MS    2000
#define ADAPTX_ZC_MULTICAST_TIMEOUT_MS     3000
#define ADAPTX_ZC_DNS_SRV_TIMEOUT_MS       5000
#define ADAPTX_ZC_HTTPS_RELAY_TIMEOUT_MS   10000
#define ADAPTX_ZC_BACKOFF_MIN_MS           1000
#define ADAPTX_ZC_BACKOFF_MAX_MS           60000

#define ADAPTX_ZC_FAST_REJOIN_PING_MS      200
#define ADAPTX_ZC_FAST_REJOIN_MIN_ALIVE    2

#define ADAPTX_ZC_NAT_PROBE_INTERVAL_MS    30000
#define ADAPTX_ZC_ANCHOR_CHECK_INTERVAL_MS 60000
#define ADAPTX_ZC_NVS_SAVE_DEBOUNCE_MS     5000

#define ADAPTX_ZC_MULTICAST_IP_0           239
#define ADAPTX_ZC_MULTICAST_IP_1           255
#define ADAPTX_ZC_MULTICAST_IP_2           0
#define ADAPTX_ZC_MULTICAST_IP_3           1
#define ADAPTX_ZC_MULTICAST_PORT           48000

#define ADAPTX_ZC_LAN_BEACON_INTERVAL_MS   5000

#define ADAPTX_ZC_ROLE_AUTO                1

#define ADAPTX_ROLE_LEAF                   0
#define ADAPTX_ROLE_ROUTER                 1
#define ADAPTX_ROLE_BOOTSTRAP              2
#define ADAPTX_ROLE_RELAY                  3

#define ADAPTX_TRANSPORT_UDP               0
#define ADAPTX_TRANSPORT_HTTP_RELAY        1
#define ADAPTX_TRANSPORT_WEBSOCKET         2
#define ADAPTX_TRANSPORT_BLE               3
#define ADAPTX_TRANSPORT_COUNT             4

#define ADAPTX_DISCOVERY_LAN_BEACON        0
#define ADAPTX_DISCOVERY_MULTICAST         1
#define ADAPTX_DISCOVERY_DNS_SRV           2
#define ADAPTX_DISCOVERY_HTTPS_RELAY       3
#define ADAPTX_DISCOVERY_HARDCODED         4
#define ADAPTX_DISCOVERY_COUNT             5

#define ADAPTX_NAT_NONE                    0
#define ADAPTX_NAT_FULL_CONE               1
#define ADAPTX_NAT_RESTRICTED              2
#define ADAPTX_NAT_SYMMETRIC               3
#define ADAPTX_NAT_UNKNOWN                 4

#define ADAPTX_ZC_CASCADE_IDLE             0
#define ADAPTX_ZC_CASCADE_LAN_BEACON       1
#define ADAPTX_ZC_CASCADE_MULTICAST        2
#define ADAPTX_ZC_CASCADE_DNS_SRV          3
#define ADAPTX_ZC_CASCADE_HTTPS_RELAY      4
#define ADAPTX_ZC_CASCADE_HARDCODED        5
#define ADAPTX_ZC_CASCADE_RETRY            6

#define ADAPTX_ZC_DEFAULT_SEED_DOMAIN      "adaptx.runasp.net"
#define ADAPTX_ZC_DEFAULT_SEED_PORT        9000
#define ADAPTX_ZC_DNS_SRV_PREFIX           "_adaptx._tcp."

#endif /* ADAPT_X_CONFIG_H */
