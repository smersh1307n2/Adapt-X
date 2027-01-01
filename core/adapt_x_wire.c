/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Core — Wire Format
 * Serialize/deserialize UDP packets. Big-endian (network byte order).
 * No malloc — works with caller-provided buffers.
 * Updated for 128-bit NodeID/HoloID/Bloom.
 */

#include "adapt_x.h"
#include <string.h>

/* ═══════════════════════════════════════════
 * Scratch buffer for host-side struct-passing (sret).
 * WasmCore.cs uses adaptx_get_scratch_buf() to obtain a valid WASM heap
 * pointer for passing 128-bit struct parameters by reference.
 * 8 slots × 32 bytes = 256 bytes.
 * ═══════════════════════════════════════════ */
static uint8_t g_scratch_buf[256];

ADAPTX_EXPORT("adaptx_get_scratch_buf")
uint8_t* adaptx_get_scratch_buf(void) { return g_scratch_buf; }

/* Profile-dependent layout constants exposed to host (WasmCore.cs).
 * These change between Desktop (MISC_OFFSET=1800) and ESP32 (MISC_OFFSET=900).
 * Host must call these at startup instead of using hardcoded values. */
ADAPTX_EXPORT("adaptx_get_misc_offset")
int32_t adaptx_get_misc_offset(void) { return ADAPTX_MISC_OFFSET; }

ADAPTX_EXPORT("adaptx_get_wire_buf_size")
int32_t adaptx_get_wire_buf_size(void) { return ADAPTX_WIRE_BUF_SIZE; }

ADAPTX_EXPORT("adaptx_get_max_packet")
int32_t adaptx_get_max_packet(void) { return ADAPTX_MAX_PACKET; }

ADAPTX_EXPORT("adaptx_get_addr_size")
int32_t adaptx_get_addr_size(void) { return ADAPTX_ADDR_SIZE; }

ADAPTX_EXPORT("adaptx_get_stun_req_offset")
int32_t adaptx_get_stun_req_offset(void) {
    /* STUN temp buf: MISC_OFFSET - 80 */
    return ADAPTX_MISC_OFFSET - 80;
}

ADAPTX_EXPORT("adaptx_get_outbox_size")
int32_t adaptx_get_outbox_size(void) { return ADAPTX_DATA_OUTBOX_SIZE + ADAPTX_CTRL_OUTBOX_SIZE; }

ADAPTX_EXPORT("adaptx_get_data_outbox_size")
int32_t adaptx_get_data_outbox_size(void) { return ADAPTX_DATA_OUTBOX_SIZE; }


/* ═══════════════════════════════════════════
 * Endian helpers (portable, no htons dependency)
 * ═══════════════════════════════════════════ */

static inline void write_u16(uint8_t* buf, uint16_t val) {
    buf[0] = (uint8_t)(val >> 8);
    buf[1] = (uint8_t)(val);
}

static inline void write_u32(uint8_t* buf, uint32_t val) {
    buf[0] = (uint8_t)(val >> 24);
    buf[1] = (uint8_t)(val >> 16);
    buf[2] = (uint8_t)(val >> 8);
    buf[3] = (uint8_t)(val);
}

static inline void write_u64(uint8_t* buf, uint64_t val) {
    buf[0] = (uint8_t)(val >> 56);
    buf[1] = (uint8_t)(val >> 48);
    buf[2] = (uint8_t)(val >> 40);
    buf[3] = (uint8_t)(val >> 32);
    buf[4] = (uint8_t)(val >> 24);
    buf[5] = (uint8_t)(val >> 16);
    buf[6] = (uint8_t)(val >> 8);
    buf[7] = (uint8_t)(val);
}

static inline uint16_t read_u16(const uint8_t* buf) {
    return ((uint16_t)buf[0] << 8) | buf[1];
}

static inline uint32_t read_u32(const uint8_t* buf) {
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8)  | buf[3];
}

static inline uint64_t read_u64(const uint8_t* buf) {
    return ((uint64_t)buf[0] << 56) | ((uint64_t)buf[1] << 48) |
           ((uint64_t)buf[2] << 40) | ((uint64_t)buf[3] << 32) |
           ((uint64_t)buf[4] << 24) | ((uint64_t)buf[5] << 16) |
           ((uint64_t)buf[6] << 8)  | buf[7];
}

/* Write/read 128-bit value (hi first, then lo — big-endian) */
static inline void write_u128(uint8_t* buf, adaptx_holo_t val) {
    write_u64(buf,     val.hi);
    write_u64(buf + 8, val.lo);
}

static inline adaptx_holo_t read_u128(const uint8_t* buf) {
    adaptx_holo_t v;
    v.hi = read_u64(buf);
    v.lo = read_u64(buf + 8);
    return v;
}

/* ═══════════════════════════════════════════
 * Packet Header (20 bytes)
 *
 * ┌──────┬──────┬──────┬──────┬──────────┬──────────┐
 * │ Type │Flags │ TTL  │ Hops │  Src ID  │  Dst ID  │
 * │  1B  │  1B  │  1B  │  1B  │   8B     │   8B     │
 * └──────┴──────┴──────┴──────┴──────────┴──────────┘
 * src_id/dst_id are truncated NodeID (lower 64 bits) for routing.
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_header(uint8_t* buf, uint16_t buf_len,
                                  uint8_t type, uint8_t flags,
                                  uint8_t ttl, uint8_t hop_count,
                                  uint64_t src_id, uint64_t dst_id) {
    if (buf_len < ADAPTX_HEADER_SIZE) return -1;

    buf[0] = type;
    buf[1] = flags;
    buf[2] = ttl;
    buf[3] = hop_count;
    write_u64(buf + 4, src_id);
    write_u64(buf + 12, dst_id);

    return ADAPTX_HEADER_SIZE;
}

int32_t adaptx_wire_read_header(const uint8_t* buf, uint16_t buf_len,
                                 adaptx_packet_header_t* hdr) {
    if (buf_len < ADAPTX_HEADER_SIZE) return -1;

    hdr->type      = buf[0];
    hdr->flags     = buf[1];
    hdr->ttl       = buf[2];
    hdr->hop_count = buf[3];
    hdr->src_id    = read_u64(buf + 4);
    hdr->dst_id    = read_u64(buf + 12);

    return ADAPTX_HEADER_SIZE;
}

/* ═══════════════════════════════════════════
 * PING (header + 4B timestamp + 8B node_id_lo)
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_ping(uint8_t* buf, uint16_t buf_len,
                                uint32_t src_id, uint32_t timestamp,
                                uint64_t node_id_lo) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_PING, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 4)) return -1;

    write_u32(buf + off, timestamp);
    write_u64(buf + off + 4, node_id_lo);
    return off + 12;
}

int32_t adaptx_wire_read_ping(const uint8_t* buf, uint16_t buf_len,
                               uint32_t* timestamp, uint64_t* node_id_lo) {
    if (buf_len < ADAPTX_HEADER_SIZE + 12) return -1;
    *timestamp = read_u32(buf + ADAPTX_HEADER_SIZE);
    *node_id_lo = read_u64(buf + ADAPTX_HEADER_SIZE + 4);
    return ADAPTX_HEADER_SIZE + 12;
}

/* ═══════════════════════════════════════════
 * PONG (header + 4B timestamp + 16B holo_id + 1B load)
 * ═══════════════════════════════════════════ */

#define ADAPTX_PONG_PAYLOAD_SIZE 29  /* 4+8+16+1 */

int32_t adaptx_wire_write_pong(uint8_t* buf, uint16_t buf_len,
                                uint32_t src_id,
                                uint32_t timestamp, uint64_t node_id_lo,
                                adaptx_holo_t holo_id,
                                uint8_t load) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_PONG, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + ADAPTX_PONG_PAYLOAD_SIZE)) return -1;

    write_u32(buf + off, timestamp);
    write_u64(buf + off + 4, node_id_lo);
    write_u128(buf + off + 12, holo_id);
    buf[off + 28] = load;
    return off + ADAPTX_PONG_PAYLOAD_SIZE;
}

int32_t adaptx_wire_read_pong(const uint8_t* buf, uint16_t buf_len,
                               uint32_t* timestamp, uint64_t* node_id_lo,
                               adaptx_holo_t* holo_id,
                               uint8_t* load) {
    if (buf_len < ADAPTX_HEADER_SIZE + ADAPTX_PONG_PAYLOAD_SIZE) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *timestamp  = read_u32(buf + off);
    *node_id_lo  = read_u64(buf + off + 4);
    *holo_id     = read_u128(buf + off + 12);
    *load        = buf[off + 28];
    return off + ADAPTX_PONG_PAYLOAD_SIZE;
}

/* ═══════════════════════════════════════════
 * JOIN (header + 16B node_id + 16B holo_id + 1B device_class)
 * ═══════════════════════════════════════════ */

#define ADAPTX_JOIN_PAYLOAD_SIZE 33  /* 16+16+1 */

int32_t adaptx_wire_write_join(uint8_t* buf, uint16_t buf_len,
                                uint32_t src_id,
                                adaptx_id_t node_id, adaptx_holo_t holo_id,
                                uint8_t device_class) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_JOIN, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + ADAPTX_JOIN_PAYLOAD_SIZE)) return -1;

    /* Write node_id (adaptx_id_t: hi, lo) */
    write_u64(buf + off,      node_id.hi);
    write_u64(buf + off + 8,  node_id.lo);
    /* Write holo_id (adaptx_holo_t: hi, lo) */
    write_u64(buf + off + 16, holo_id.hi);
    write_u64(buf + off + 24, holo_id.lo);
    buf[off + 32] = device_class;
    return off + ADAPTX_JOIN_PAYLOAD_SIZE;
}

int32_t adaptx_wire_read_join(const uint8_t* buf, uint16_t buf_len,
                               adaptx_id_t* node_id, adaptx_holo_t* holo_id,
                               uint8_t* device_class) {
    if (buf_len < ADAPTX_HEADER_SIZE + ADAPTX_JOIN_PAYLOAD_SIZE) return -1;
    int off = ADAPTX_HEADER_SIZE;
    /* Read node_id (adaptx_id_t: hi, lo) */
    node_id->hi   = read_u64(buf + off);
    node_id->lo   = read_u64(buf + off + 8);
    /* Read holo_id (adaptx_holo_t: hi, lo) */
    holo_id->hi   = read_u64(buf + off + 16);
    holo_id->lo   = read_u64(buf + off + 24);
    *device_class = buf[off + 32];
    return off + ADAPTX_JOIN_PAYLOAD_SIZE;
}

/* ═══════════════════════════════════════════
 * NEIGHBORS (header + 1B count + N × 24B entries)
 * Entry: 16B holo_id + 2B rtt + 2B last_seen + 1B load + 1B curv + 1B flags + 1B subnet
 * ═══════════════════════════════════════════ */

#define ADAPTX_NEIGHBOR_WIRE_SIZE       32  /* metadata-only legacy entry */

int32_t adaptx_wire_write_neighbors(uint8_t* buf, uint16_t buf_len,
                                     uint32_t src_id,
                                     const adaptx_neighbor_t* entries,
                                     uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_NEIGHBORS, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;

    uint16_t needed = (uint16_t)(off + 1 + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_SIZE);
    if (buf_len < needed) return -1;

    buf[off] = count;
    off++;

    for (uint8_t i = 0; i < count; i++) {
        write_u128(buf + off,      entries[i].holo_id);
        write_u16(buf + off + 16,  entries[i].rtt_ema);
        write_u16(buf + off + 18,  entries[i].last_seen);
        buf[off + 20] = entries[i].load;
        buf[off + 21] = (uint8_t)entries[i].curvature;
        buf[off + 22] = entries[i].flags;
        buf[off + 23] = entries[i].subnet_id;
        write_u64(buf + off + 24,  entries[i].node_id_lo);
        off += ADAPTX_NEIGHBOR_WIRE_SIZE;
    }

    return off;
}

int32_t adaptx_wire_read_neighbors(const uint8_t* buf, uint16_t buf_len,
                                    adaptx_neighbor_t* entries,
                                    uint8_t max_count,
                                    uint8_t* out_count) {
    if (buf_len < ADAPTX_HEADER_SIZE + 1) return -1;

    int off = ADAPTX_HEADER_SIZE;
    uint8_t count = buf[off];
    off++;

    if (count > max_count) count = max_count;
    if (buf_len < (uint16_t)(off + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_SIZE)) return -1;

    for (uint8_t i = 0; i < count; i++) {
        entries[i].holo_id    = read_u128(buf + off);
        entries[i].rtt_ema    = read_u16(buf + off + 16);
        entries[i].last_seen  = read_u16(buf + off + 18);
        entries[i].load       = buf[off + 20];
        entries[i].curvature  = (int8_t)buf[off + 21];
        entries[i].flags      = buf[off + 22];
        entries[i].subnet_id  = buf[off + 23];
        entries[i].node_id_lo = read_u64(buf + off + 24);
        off += ADAPTX_NEIGHBOR_WIRE_SIZE;
    }

    *out_count = count;
    return off;
}

/* Address-bearing NEIGHBORS variant.
 * Each entry is legacy 32-byte metadata followed by addr_len and an 18-byte
 * endpoint slot. WITH_ADDRS is message-scoped; FIND_NODE_RSP uses the same
 * flag for its own independent address-bearing format.
 */
int32_t adaptx_wire_write_neighbors_addrs(uint8_t* buf, uint16_t buf_len,
                                           uint32_t src_id,
                                           const adaptx_neighbor_t* entries,
                                           const uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                           const uint8_t* addr_lens,
                                           uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_NEIGHBORS, ADAPTX_PKT_FLAG_WITH_ADDRS,
                    ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 1) || (count > 0 && !entries)) return -1;

    uint16_t available = (uint16_t)(buf_len - (uint16_t)off - 1);
    uint16_t used = 0;
    uint8_t fit_count = 0;

    /* Fit variable-length endpoint records. IPv4 uses 39B, IPv6 uses 51B;
     * the packet limit, not the neighbor-table limit, decides the final count. */
    for (uint8_t i = 0; i < count; i++) {
        uint8_t al = (addrs && addr_lens) ? addr_lens[i] : 0;
        if ((al != ADAPTX_ADDR_SIZE_V4 && al != ADAPTX_ADDR_SIZE_V6) ||
            al > ADAPTX_ADDR_SIZE) al = 0;
        uint16_t record_size = (uint16_t)(ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + al);
        if (record_size > (uint16_t)(available - used)) break;
        used = (uint16_t)(used + record_size);
        fit_count++;
    }

    buf[off++] = fit_count;
    for (uint8_t i = 0; i < fit_count; i++) {
        write_u128(buf + off,      entries[i].holo_id);
        write_u16(buf + off + 16,  entries[i].rtt_ema);
        write_u16(buf + off + 18,  entries[i].last_seen);
        buf[off + 20] = entries[i].load;
        buf[off + 21] = (uint8_t)entries[i].curvature;
        buf[off + 22] = entries[i].flags;
        buf[off + 23] = entries[i].subnet_id;
        write_u64(buf + off + 24,  entries[i].node_id_lo);

        uint8_t al = (addrs && addr_lens) ? addr_lens[i] : 0;
        if ((al != ADAPTX_ADDR_SIZE_V4 && al != ADAPTX_ADDR_SIZE_V6) ||
            al > ADAPTX_ADDR_SIZE) al = 0;
        buf[off + 32] = al;
        if (al > 0) memcpy(buf + off + 33, addrs[i], al);
        off += (int32_t)(ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + al);
    }
    return off;
}

int32_t adaptx_wire_read_neighbors_addrs(const uint8_t* buf, uint16_t buf_len,
                                          adaptx_neighbor_t* entries,
                                          uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                          uint8_t* addr_lens,
                                          uint8_t max_count,
                                          uint8_t* out_count) {
    if (!buf || !entries || !out_count || buf_len < ADAPTX_HEADER_SIZE + 1) return -1;

    if (!(buf[1] & ADAPTX_PKT_FLAG_WITH_ADDRS)) {
        int32_t result = adaptx_wire_read_neighbors(buf, buf_len, entries, max_count, out_count);
        if (result < 0) return result;
        if (addrs && addr_lens) {
            for (uint8_t i = 0; i < *out_count; i++) {
                memset(addrs[i], 0, ADAPTX_ADDR_SIZE);
                addr_lens[i] = 0;
            }
        }
        return result;
    }

    uint8_t wire_count = buf[ADAPTX_HEADER_SIZE];
    uint8_t count = wire_count > max_count ? max_count : wire_count;
    int32_t off = ADAPTX_HEADER_SIZE + 1;

    /* Parse every wire record even when the caller's output table is smaller,
     * so truncated tails and invalid address lengths are never accepted. */
    for (uint8_t i = 0; i < wire_count; i++) {
        if ((uint32_t)off + ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE > buf_len) return -1;
        uint8_t al = buf[off + 32];
        if (al != 0 && al != ADAPTX_ADDR_SIZE_V4 && al != ADAPTX_ADDR_SIZE_V6) return -1;
        uint16_t record_size = (uint16_t)(ADAPTX_NEIGHBOR_WIRE_ADDR_BASE_SIZE + al);
        if ((uint32_t)off + record_size > buf_len) return -1;

        if (i < count) {
            entries[i].holo_id    = read_u128(buf + off);
            entries[i].rtt_ema    = read_u16(buf + off + 16);
            entries[i].last_seen  = read_u16(buf + off + 18);
            entries[i].load       = buf[off + 20];
            entries[i].curvature  = (int8_t)buf[off + 21];
            entries[i].flags      = buf[off + 22];
            entries[i].subnet_id  = buf[off + 23];
            entries[i].node_id_lo = read_u64(buf + off + 24);

            if (addrs && addr_lens) {
                memset(addrs[i], 0, ADAPTX_ADDR_SIZE);
                addr_lens[i] = 0;
                if (al > 0 && al <= ADAPTX_ADDR_SIZE) {
                    memcpy(addrs[i], buf + off + 33, al);
                    uint8_t any = 0;
                    for (uint8_t k = 0; k < al; k++) any |= addrs[i][k];
                    if (any) addr_lens[i] = al;
                }
            }
        }
        off += record_size;
    }

    *out_count = count;
    return off;
}

/* ═══════════════════════════════════════════
 * ROUTE (header + 16B final_dst_holo + payload)
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_route(uint8_t* buf, uint16_t buf_len,
                                 uint64_t src_id, uint64_t dst_id,
                                 uint8_t ttl, uint8_t hop_count,
                                 adaptx_holo_t final_dst_holo,
                                 const uint8_t* payload, uint16_t payload_len) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_ROUTE, 0, ttl, hop_count, src_id, dst_id);
    if (off < 0 || buf_len < (uint16_t)(off + 16 + payload_len)) return -1;

    write_u128(buf + off, final_dst_holo);
    off += 16;

    for (uint16_t i = 0; i < payload_len; i++) {
        buf[off + i] = payload[i];
    }
    return off + payload_len;
}

int32_t adaptx_wire_read_route(const uint8_t* buf, uint16_t buf_len,
                                adaptx_holo_t* final_dst_holo,
                                const uint8_t** payload, uint16_t* payload_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 16) return -1;

    int off = ADAPTX_HEADER_SIZE;
    *final_dst_holo = read_u128(buf + off);
    off += 16;

    *payload = buf + off;
    *payload_len = buf_len - (uint16_t)off;
    return off;
}

/* ═══════════════════════════════════════════
 * ROUTE_ACK (header + 16B dst_holo) — acknowledges delivery
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_route_ack_ex(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_id, uint64_t dst_id,
                                       adaptx_holo_t dst_holo,
                                       uint32_t msg_id) {
    uint8_t flags = (msg_id != 0u) ? ADAPTX_PKT_FLAG_MSG_ID : 0u;
    uint16_t extra = (msg_id != 0u) ? 20u : 16u;
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_ROUTE_ACK, flags, ADAPTX_MAX_TTL, 0, src_id, dst_id);
    if (off < 0 || buf_len < (uint16_t)(off + extra)) return -1;

    write_u128(buf + off, dst_holo);
    off += 16;
    if (msg_id != 0u) {
        buf[off + 0] = (uint8_t)(msg_id & 0xFFu);
        buf[off + 1] = (uint8_t)((msg_id >> 8) & 0xFFu);
        buf[off + 2] = (uint8_t)((msg_id >> 16) & 0xFFu);
        buf[off + 3] = (uint8_t)((msg_id >> 24) & 0xFFu);
        off += 4;
    }
    return off;
}

int32_t adaptx_wire_write_route_ack(uint8_t* buf, uint16_t buf_len,
                                     uint64_t src_id, uint64_t dst_id,
                                     adaptx_holo_t dst_holo) {
    return adaptx_wire_write_route_ack_ex(buf, buf_len, src_id, dst_id, dst_holo, 0u);
}

int32_t adaptx_wire_read_route_ack_dst(const uint8_t* buf, uint16_t buf_len,
                                       adaptx_holo_t* dst_holo) {
    if (buf_len < ADAPTX_HEADER_SIZE + 16) return -1;
    if (buf[0] != ADAPTX_MSG_ROUTE_ACK) return -1;

    int off = ADAPTX_HEADER_SIZE;
    *dst_holo = read_u128(buf + off);
    return off;
}

int32_t adaptx_wire_read_route_ack_msg_id(const uint8_t* buf, uint16_t buf_len,
                                          uint32_t* out_msg_id) {
    if (!buf || buf_len < ADAPTX_HEADER_SIZE + 16 || buf[0] != ADAPTX_MSG_ROUTE_ACK) return -1;
    if (!(buf[1] & ADAPTX_PKT_FLAG_MSG_ID)) {
        if (out_msg_id) *out_msg_id = 0u;
        return 0;
    }
    if (buf_len < ADAPTX_HEADER_SIZE + 20) return -1;
    int off = ADAPTX_HEADER_SIZE + 16;
    if (out_msg_id) {
        *out_msg_id = (uint32_t)buf[off + 0]
                    | ((uint32_t)buf[off + 1] << 8)
                    | ((uint32_t)buf[off + 2] << 16)
                    | ((uint32_t)buf[off + 3] << 24);
    }
    return 4;
}

/* ═══════════════════════════════════════════
 * ANCHOR_RSP (header + K × (8B anchor_id + 2B rtt))
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_anchor_rsp(uint8_t* buf, uint16_t buf_len,
                                      uint64_t src_id,
                                      const uint64_t* anchor_ids,
                                      const uint16_t* anchor_rtts,
                                      uint8_t k) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_ANCHOR_RSP, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;

    uint16_t needed = (uint16_t)(off + 1 + k * 10);
    if (buf_len < needed) return -1;

    buf[off] = k;
    off++;

    for (uint8_t i = 0; i < k; i++) {
        write_u64(buf + off, anchor_ids[i]);
        write_u16(buf + off + 8, anchor_rtts[i]);
        off += 10;
    }

    return off;
}

int32_t adaptx_wire_read_anchor_rsp(const uint8_t* buf, uint16_t buf_len,
                                     uint64_t* anchor_ids,
                                     uint16_t* anchor_rtts,
                                     uint8_t max_k,
                                     uint8_t* out_k) {
    if (buf_len < ADAPTX_HEADER_SIZE + 1) return -1;

    int off = ADAPTX_HEADER_SIZE;
    uint8_t k = buf[off];
    off++;

    if (k > max_k) k = max_k;
    if (buf_len < (uint16_t)(off + k * 10)) return -1;

    for (uint8_t i = 0; i < k; i++) {
        anchor_ids[i]  = read_u64(buf + off);
        anchor_rtts[i] = read_u16(buf + off + 8);
        off += 10;
    }

    *out_k = k;
    return off;
}

/* ═══════════════════════════════════════════
 * FIND_NODE_REQ (header + 8B target_holo_id)
 * Kademlia-style: "give me your K closest neighbors to target"
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_find_node_req(uint8_t* buf, uint16_t buf_len,
                                         uint32_t src_id,
                                         adaptx_holo_t target_holo_id) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_FIND_NODE_REQ, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 16)) return -1;

    write_u128(buf + off, target_holo_id);
    return off + 16;
}

int32_t adaptx_wire_write_find_node_req_vnet(uint8_t* buf, uint16_t buf_len,
                                              uint32_t src_id,
                                              adaptx_holo_t target_holo_id,
                                              uint32_t vnet_id,
                                              adaptx_holo_t sender_holo) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_FIND_NODE_REQ, ADAPTX_PKT_FLAG_VNET | ADAPTX_FLAG_VNET_MEMBER,
                    ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 16 + 4 + 16)) return -1;

    write_u128(buf + off, target_holo_id); off += 16;
    write_u32(buf + off, vnet_id);         off += 4;
    write_u128(buf + off, sender_holo);    off += 16;
    return off;
}

int32_t adaptx_wire_read_find_node_req(const uint8_t* buf, uint16_t buf_len,
                                        adaptx_holo_t* target_holo_id) {
    if (buf_len < ADAPTX_HEADER_SIZE + 16) return -1;
    *target_holo_id = read_u128(buf + ADAPTX_HEADER_SIZE);
    return ADAPTX_HEADER_SIZE + 16;
}

int32_t adaptx_wire_read_find_node_req_vnet(const uint8_t* buf, uint16_t buf_len,
                                             adaptx_holo_t* target_holo_id,
                                             uint32_t* vnet_id,
                                             adaptx_holo_t* sender_holo) {
    if (buf_len < ADAPTX_HEADER_SIZE + 16 + 4 + 16) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *target_holo_id = read_u128(buf + off); off += 16;
    *vnet_id = read_u32(buf + off);         off += 4;
    *sender_holo = read_u128(buf + off);    off += 16;
    return off;
}

/* ═══════════════════════════════════════════
 * FIND_NODE_RSP (header + 8B target_holo_id + 1B count + N × 16B entries)
 * Returns K closest neighbors sorted by LCP to target.
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_find_node_rsp(uint8_t* buf, uint16_t buf_len,
                                         uint32_t src_id,
                                         adaptx_holo_t target_holo_id,
                                         const adaptx_neighbor_t* entries,
                                         uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_FIND_NODE_RSP, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;

    uint16_t needed = (uint16_t)(off + 16 + 1 + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_SIZE);
    if (buf_len < needed) return -1;

    write_u128(buf + off, target_holo_id); off += 16;
    buf[off] = count; off++;

    for (uint8_t i = 0; i < count; i++) {
        write_u128(buf + off,     entries[i].holo_id);
        write_u16(buf + off + 16, entries[i].rtt_ema);
        write_u16(buf + off + 18, entries[i].last_seen);
        buf[off + 20] = entries[i].load;
        buf[off + 21] = (uint8_t)entries[i].curvature;
        buf[off + 22] = entries[i].flags;
        buf[off + 23] = entries[i].subnet_id;
        write_u64(buf + off + 24, entries[i].node_id_lo);
        off += ADAPTX_NEIGHBOR_WIRE_SIZE;
    }
    return off;
}

/* VNET-aware FIND_NODE response: includes vnet_id after target_holo_id */
int32_t adaptx_wire_write_find_node_rsp_vnet(uint8_t* buf, uint16_t buf_len,
                                              uint32_t src_id,
                                              adaptx_holo_t target_holo_id,
                                              uint32_t vnet_id,
                                              const adaptx_neighbor_t* entries,
                                              uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_FIND_NODE_RSP, ADAPTX_PKT_FLAG_VNET,
                    ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;

    uint16_t needed = (uint16_t)(off + 16 + 4 + 1 + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_SIZE);
    if (buf_len < needed) return -1;

    write_u128(buf + off, target_holo_id); off += 16;
    write_u32(buf + off, vnet_id);         off += 4;
    buf[off] = count; off++;

    for (uint8_t i = 0; i < count; i++) {
        write_u128(buf + off,     entries[i].holo_id);
        write_u16(buf + off + 16, entries[i].rtt_ema);
        write_u16(buf + off + 18, entries[i].last_seen);
        buf[off + 20] = entries[i].load;
        buf[off + 21] = (uint8_t)entries[i].curvature;
        buf[off + 22] = entries[i].flags;
        buf[off + 23] = entries[i].subnet_id;
        write_u64(buf + off + 24, entries[i].node_id_lo);
        off += ADAPTX_NEIGHBOR_WIRE_SIZE;
    }
    return off;
}

int32_t adaptx_wire_read_find_node_rsp(const uint8_t* buf, uint16_t buf_len,
                                        adaptx_holo_t* target_holo_id,
                                        adaptx_neighbor_t* entries,
                                        uint8_t max_count,
                                        uint8_t* out_count) {
    if (buf_len < ADAPTX_HEADER_SIZE + 16 + 1) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *target_holo_id = read_u128(buf + off); off += 16;
    uint8_t count = buf[off]; off++;
    if (count > max_count) count = max_count;
    if (buf_len < (uint16_t)(off + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_SIZE)) return -1;

    for (uint8_t i = 0; i < count; i++) {
        entries[i].holo_id   = read_u128(buf + off);
        entries[i].rtt_ema   = read_u16(buf + off + 16);
        entries[i].last_seen = read_u16(buf + off + 18);
        entries[i].load      = buf[off + 20];
        entries[i].curvature = (int8_t)buf[off + 21];
        entries[i].flags     = buf[off + 22];
        entries[i].subnet_id = buf[off + 23];
        entries[i].node_id_lo = read_u64(buf + off + 24);
        off += ADAPTX_NEIGHBOR_WIRE_SIZE;
    }
    *out_count = count;
    return off;
}

int32_t adaptx_wire_read_find_node_rsp_vnet(const uint8_t* buf, uint16_t buf_len,
                                             adaptx_holo_t* target_holo_id,
                                             uint32_t* vnet_id,
                                             adaptx_neighbor_t* entries,
                                             uint8_t max_count,
                                             uint8_t* out_count) {
    if (buf_len < ADAPTX_HEADER_SIZE + 16 + 4 + 1) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *target_holo_id = read_u128(buf + off); off += 16;
    *vnet_id = read_u32(buf + off);         off += 4;
    uint8_t count = buf[off];               off++;
    if (count > max_count) count = max_count;
    if (buf_len < (uint16_t)(off + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_SIZE)) return -1;

    for (uint8_t i = 0; i < count; i++) {
        entries[i].holo_id   = read_u128(buf + off);
        entries[i].rtt_ema   = read_u16(buf + off + 16);
        entries[i].last_seen = read_u16(buf + off + 18);
        entries[i].load      = buf[off + 20];
        entries[i].curvature = (int8_t)buf[off + 21];
        entries[i].flags     = buf[off + 22];
        entries[i].subnet_id = buf[off + 23];
        entries[i].node_id_lo = read_u64(buf + off + 24);
        off += ADAPTX_NEIGHBOR_WIRE_SIZE;
    }
    *out_count = count;
    return off;
}

/* ═══════════════════════════════════════════
 * RELAY_REQ (header + 16B target_holo + payload)
 * "Please relay this to target on my behalf"
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_relay_req(uint8_t* buf, uint16_t buf_len,
                                     uint32_t src_id,
                                     adaptx_holo_t target_holo_id,
                                     const uint8_t* payload, uint16_t payload_len) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_RELAY_REQ, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;

    uint16_t needed = (uint16_t)(off + 16 + 2 + payload_len);
    if (buf_len < needed) return -1;

    write_u128(buf + off, target_holo_id);
    off += 16;

    write_u16(buf + off, payload_len);
    off += 2;

    for (uint16_t i = 0; i < payload_len; i++) {
        buf[off + i] = payload[i];
    }
    off += payload_len;

    return off;
}

int32_t adaptx_wire_read_relay_req(const uint8_t* buf, uint16_t buf_len,
                                    adaptx_holo_t* target_holo_id,
                                    const uint8_t** payload, uint16_t* payload_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 18) return -1;

    int off = ADAPTX_HEADER_SIZE;
    *target_holo_id = read_u128(buf + off);
    off += 16;

    *payload_len = read_u16(buf + off);
    off += 2;

    if (buf_len < (uint16_t)(off + *payload_len)) return -1;

    *payload = buf + off;
    return off + *payload_len;
}

/* NAT_PROBE / NAT_ACK */
int32_t adaptx_wire_write_nat_probe(uint8_t* buf, uint16_t buf_len, uint32_t src_id) {
    int off = adaptx_wire_write_header(buf, buf_len,
        ADAPTX_MSG_NAT_PROBE, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    return off;
}

int32_t adaptx_wire_write_nat_ack(uint8_t* buf, uint16_t buf_len,
                                  uint32_t src_id, const uint8_t* addr, uint8_t addr_len) {
    int off = adaptx_wire_write_header(buf, buf_len,
        ADAPTX_MSG_NAT_ACK, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;
    if (buf_len < (uint16_t)(off + 1 + addr_len)) return -1;
    buf[off++] = addr_len;
    memcpy(buf + off, addr, addr_len);
    return off + addr_len;
}

int32_t adaptx_wire_read_nat_ack(const uint8_t* buf, uint16_t buf_len,
                                 const uint8_t** addr, uint8_t* addr_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 1) return -1;
    int off = ADAPTX_HEADER_SIZE;
    uint8_t al = buf[off++];
    if (al > ADAPTX_ADDR_SIZE) al = ADAPTX_ADDR_SIZE;
    if (buf_len < (uint16_t)(off + al)) return -1;
    *addr = buf + off;
    *addr_len = al;
    return off + al;
}

/* RELAY_OFFER / RELAY_PUNCH (header + 1B addr_len + addr) */
int32_t adaptx_wire_write_relay_offer(uint8_t* buf, uint16_t buf_len,
                                      uint32_t src_id,
                                      const uint8_t* peer_addr, uint8_t peer_len) {
    int off = adaptx_wire_write_header(buf, buf_len,
        ADAPTX_MSG_RELAY_OFFER, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 1 + peer_len)) return -1;
    buf[off++] = peer_len;
    memcpy(buf + off, peer_addr, peer_len);
    return off + peer_len;
}

int32_t adaptx_wire_read_relay_offer(const uint8_t* buf, uint16_t buf_len,
                                     const uint8_t** peer_addr, uint8_t* peer_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 1) return -1;
    int off = ADAPTX_HEADER_SIZE;
    uint8_t al = buf[off++];
    if (al > ADAPTX_ADDR_SIZE) al = ADAPTX_ADDR_SIZE;
    if (buf_len < (uint16_t)(off + al)) return -1;
    *peer_addr = buf + off;
    *peer_len = al;
    return off + al;
}

int32_t adaptx_wire_write_relay_punch(uint8_t* buf, uint16_t buf_len,
                                      uint32_t src_id,
                                      const uint8_t* peer_addr, uint8_t peer_len) {
    int off = adaptx_wire_write_header(buf, buf_len,
        ADAPTX_MSG_RELAY_PUNCH, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 1 + peer_len)) return -1;
    buf[off++] = peer_len;
    memcpy(buf + off, peer_addr, peer_len);
    return off + peer_len;
}

int32_t adaptx_wire_read_relay_punch(const uint8_t* buf, uint16_t buf_len,
                                     const uint8_t** peer_addr, uint8_t* peer_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 1) return -1;
    int off = ADAPTX_HEADER_SIZE;
    uint8_t al = buf[off++];
    if (al > ADAPTX_ADDR_SIZE) al = ADAPTX_ADDR_SIZE;
    if (buf_len < (uint16_t)(off + al)) return -1;
    *peer_addr = buf + off;
    *peer_len = al;
    return off + al;
}

/* ═══════════════════════════════════════════
 * VNET_JOIN / VNET_LEAVE (header + 4B vnet_id + 16B node_holo)
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_vnet_join(uint8_t* buf, uint16_t buf_len,
                                     uint32_t src_id, uint32_t vnet_id,
                                     adaptx_holo_t node_holo) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_JOIN, 0, 2, 0, src_id, 0); /* TTL=2 for flood */
    if (off < 0 || buf_len < (uint16_t)(off + 20)) return -1;
    write_u32(buf + off, vnet_id);      off += 4;
    write_u128(buf + off, node_holo);   off += 16;
    return off;
}

int32_t adaptx_wire_read_vnet_join(const uint8_t* buf, uint16_t buf_len,
                                    uint32_t* vnet_id, adaptx_holo_t* node_holo) {
    if (buf_len < ADAPTX_HEADER_SIZE + 20) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *vnet_id   = read_u32(buf + off);   off += 4;
    *node_holo = read_u128(buf + off);  off += 16;
    return off;
}

int32_t adaptx_wire_write_vnet_leave(uint8_t* buf, uint16_t buf_len,
                                      uint32_t src_id, uint32_t vnet_id,
                                      adaptx_holo_t node_holo) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_LEAVE, 0, 2, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 20)) return -1;
    write_u32(buf + off, vnet_id);      off += 4;
    write_u128(buf + off, node_holo);   off += 16;
    return off;
}

int32_t adaptx_wire_read_vnet_leave(const uint8_t* buf, uint16_t buf_len,
                                     uint32_t* vnet_id, adaptx_holo_t* node_holo) {
    if (buf_len < ADAPTX_HEADER_SIZE + 20) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *vnet_id   = read_u32(buf + off);   off += 4;
    *node_holo = read_u128(buf + off);  off += 16;
    return off;
}

/* ═══════════════════════════════════════════
 * VNET_MEMBERS_REQ (header + 4B vnet_id + 16B requester_holo)
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_vnet_members_req(uint8_t* buf, uint16_t buf_len,
                                            uint32_t src_id, uint32_t vnet_id,
                                            adaptx_holo_t requester_holo) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_MEMBERS_REQ, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 20)) return -1;
    write_u32(buf + off, vnet_id);          off += 4;
    write_u128(buf + off, requester_holo);  off += 16;
    return off;
}

int32_t adaptx_wire_read_vnet_members_req(const uint8_t* buf, uint16_t buf_len,
                                           uint32_t* vnet_id,
                                           adaptx_holo_t* requester_holo) {
    if (buf_len < ADAPTX_HEADER_SIZE + 20) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *vnet_id        = read_u32(buf + off);   off += 4;
    *requester_holo = read_u128(buf + off);  off += 16;
    return off;
}

/* ═══════════════════════════════════════════
 * VNET_MEMBERS_RSP (header + 4B vnet_id + 1B count + N × 16B holo_id)
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_vnet_members_rsp(uint8_t* buf, uint16_t buf_len,
                                            uint32_t src_id, uint32_t vnet_id,
                                            const adaptx_holo_t* members, uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_MEMBERS_RSP, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;
    /* Limit to what fits: (buf_len - off - 5) / 16 */
    uint8_t max_entries = (uint8_t)((buf_len - (uint16_t)off - 5) / 16);
    if (count > max_entries) count = max_entries;

    uint16_t needed = (uint16_t)(off + 4 + 1 + (uint16_t)count * 16);
    if (buf_len < needed) return -1;

    write_u32(buf + off, vnet_id); off += 4;
    buf[off] = count;              off++;

    for (uint8_t i = 0; i < count; i++) {
        write_u128(buf + off, members[i]);
        off += 16;
    }
    return off;
}

int32_t adaptx_wire_read_vnet_members_rsp(const uint8_t* buf, uint16_t buf_len,
                                           uint32_t* vnet_id,
                                           adaptx_holo_t* members, uint8_t max_count,
                                           uint8_t* out_count) {
    if (buf_len < ADAPTX_HEADER_SIZE + 5) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *vnet_id = read_u32(buf + off); off += 4;
    uint8_t count = buf[off];       off++;
    if (count > max_count) count = max_count;
    if (buf_len < (uint16_t)(off + (uint16_t)count * 16)) return -1;

    for (uint8_t i = 0; i < count; i++) {
        members[i] = read_u128(buf + off);
        off += 16;
    }
    *out_count = count;
    return off;
}

/* VNET_STORE (same layout as MEMBERS_RSP) */
int32_t adaptx_wire_write_vnet_store(uint8_t* buf, uint16_t buf_len,
                                     uint32_t src_id, uint32_t vnet_id,
                                     const adaptx_holo_t* members, uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_STORE, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;
    uint8_t max_entries = (uint8_t)((buf_len - (uint16_t)off - 5) / 16);
    if (count > max_entries) count = max_entries;

    uint16_t needed = (uint16_t)(off + 4 + 1 + (uint16_t)count * 16);
    if (buf_len < needed) return -1;

    write_u32(buf + off, vnet_id); off += 4;
    buf[off] = count;              off++;

    for (uint8_t i = 0; i < count; i++) {
        write_u128(buf + off, members[i]);
        off += 16;
    }
    return off;
}

int32_t adaptx_wire_read_vnet_store(const uint8_t* buf, uint16_t buf_len,
                                    uint32_t* vnet_id,
                                    adaptx_holo_t* members, uint8_t max_count,
                                    uint8_t* out_count) {
    return adaptx_wire_read_vnet_members_rsp(buf, buf_len, vnet_id, members, max_count, out_count);
}

/* ═══════════════════════════════════════════
 * VNET_GATHER_REQ (header + 4B vnet_id + 16B requester_holo + 1B want_count)
 * Explicit member discovery (phase 1). Unlike MEMBERS_REQ the responder
 * may be a tracker (active, not necessarily is_member).
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_vnet_gather_req(uint8_t* buf, uint16_t buf_len,
                                          uint32_t src_id, uint32_t vnet_id,
                                          adaptx_holo_t requester_holo,
                                          uint8_t want_count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_GATHER_REQ, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 21)) return -1;
    write_u32(buf + off, vnet_id);          off += 4;
    write_u128(buf + off, requester_holo);  off += 16;
    buf[off] = want_count;                  off += 1;
    return off;
}

int32_t adaptx_wire_read_vnet_gather_req(const uint8_t* buf, uint16_t buf_len,
                                         uint32_t* vnet_id,
                                         adaptx_holo_t* requester_holo,
                                         uint8_t* want_count) {
    if (buf_len < ADAPTX_HEADER_SIZE + 21) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *vnet_id        = read_u32(buf + off);   off += 4;
    *requester_holo = read_u128(buf + off);  off += 16;
    *want_count     = buf[off];              off += 1;
    return off;
}

/* ═══════════════════════════════════════════
 * VNET_GATHER_RSP (header + 4B vnet_id + 1B count + N × 16B holo_id)
 * Random member subset reply (phase 1). Layout mirrors MEMBERS_RSP.
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_vnet_gather_rsp(uint8_t* buf, uint16_t buf_len,
                                          uint32_t src_id, uint32_t vnet_id,
                                          const adaptx_holo_t* members, uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_GATHER_RSP, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;
    uint8_t max_entries = (uint8_t)((buf_len - (uint16_t)off - 5) / 16);
    if (count > max_entries) count = max_entries;

    uint16_t needed = (uint16_t)(off + 4 + 1 + (uint16_t)count * 16);
    if (buf_len < needed) return -1;

    write_u32(buf + off, vnet_id); off += 4;
    buf[off] = count;              off++;

    for (uint8_t i = 0; i < count; i++) {
        write_u128(buf + off, members[i]);
        off += 16;
    }
    return off;
}

int32_t adaptx_wire_read_vnet_gather_rsp(const uint8_t* buf, uint16_t buf_len,
                                         uint32_t* vnet_id,
                                         adaptx_holo_t* members, uint8_t max_count,
                                         uint8_t* out_count) {
    return adaptx_wire_read_vnet_members_rsp(buf, buf_len, vnet_id, members, max_count, out_count);
}

/* ═══════════════════════════════════════════
 * VNET_BROADCAST (header + 4B vnet_id + 16B src_holo + 4B seq + 2B payload_len + payload)
 *
 * Phase 1 fix: the packet now carries a real header (like every other VNET
 * message). Previously headerless, it never passed on_receive dispatch
 * (data[0] = vnet_id byte) and delivery was 0%. TTL bounds member relay depth.
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_vnet_broadcast(uint8_t* buf, uint16_t buf_len,
                                          uint32_t src_id, uint8_t ttl,
                                          uint32_t vnet_id,
                                          adaptx_holo_t src_holo,
                                          uint32_t bcast_seq,
                                          const uint8_t* payload, uint16_t payload_len) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_VNET_BROADCAST, 0, ttl, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 4 + 16 + 4 + 2 + payload_len)) return -1;

    write_u32(buf + off, vnet_id);      off += 4;
    write_u128(buf + off, src_holo);    off += 16;
    write_u32(buf + off, bcast_seq);    off += 4;
    write_u16(buf + off, payload_len);  off += 2;

    for (uint16_t i = 0; i < payload_len; i++) {
        buf[off + i] = payload[i];
    }
    off += payload_len;
    return off;
}

/* Reads the body AFTER the header: pass data+ADAPTX_HEADER_SIZE. */
int32_t adaptx_wire_read_vnet_broadcast(const uint8_t* data, uint16_t len,
                                         uint32_t* out_vnet_id,
                                         adaptx_holo_t* out_src_holo,
                                         uint32_t* out_bcast_seq,
                                         const uint8_t** out_payload,
                                         uint16_t* out_payload_len) {
    if (!data || len < (uint16_t)(4 + 16 + 4 + 2)) return -1;
    int32_t off = 0;

    *out_vnet_id     = read_u32(data + off);    off += 4;
    *out_src_holo    = read_u128(data + off);   off += 16;
    *out_bcast_seq   = read_u32(data + off);    off += 4;
    *out_payload_len = read_u16(data + off);    off += 2;

    if (len < (uint16_t)(off + *out_payload_len)) return -1;
    *out_payload = data + off;
    return off + *out_payload_len;
}

/* ═══════════════════════════════════════════
 * LAN Beacon (zeroconf multicast)
 *
 * Packet format (14 bytes):
 * ┌──────┬──────────────────┬───────────┐
 * │ Type │    node_id (8B)  │ port (2B) │
 * │  1B  │                  │  BE       │
 * └──────┴──────────────────┴───────────┘
 * Type = ADAPTX_MSG_LAN_BEACON (0x50)
 *
 * Sent via UDP multicast (239.255.0.1:48000 by default).
 * Platform sends/receives — core builds/parses.
 * ═══════════════════════════════════════════ */

#define ADAPTX_LAN_BEACON_SIZE 15

int32_t adaptx_wire_write_lan_beacon(uint8_t* buf, uint16_t buf_len,
                                     uint64_t node_id, const uint8_t* ip4, uint16_t listen_port) {
    if (buf_len < ADAPTX_LAN_BEACON_SIZE) return -1;
    buf[0] = ADAPTX_MSG_LAN_BEACON;
    memcpy(buf + 1, ip4, 4);          /* sender LAN ip */
    write_u64(buf + 5, node_id);
    write_u16(buf + 13, listen_port);
    return ADAPTX_LAN_BEACON_SIZE;
}

int32_t adaptx_wire_read_lan_beacon(const uint8_t* buf, uint16_t len,
                                    uint8_t* out_ip4_buf, uint8_t* out_node_id_buf, uint8_t* out_port_buf) {
    if (len < ADAPTX_LAN_BEACON_SIZE) return -1;
    if (buf[0] != ADAPTX_MSG_LAN_BEACON) return -1;
    memcpy(out_ip4_buf, buf + 1, 4);
    uint64_t nid = read_u64(buf + 5);
    out_node_id_buf[0] = (uint8_t)(nid >> 56);
    out_node_id_buf[1] = (uint8_t)(nid >> 48);
    out_node_id_buf[2] = (uint8_t)(nid >> 40);
    out_node_id_buf[3] = (uint8_t)(nid >> 32);
    out_node_id_buf[4] = (uint8_t)(nid >> 24);
    out_node_id_buf[5] = (uint8_t)(nid >> 16);
    out_node_id_buf[6] = (uint8_t)(nid >>  8);
    out_node_id_buf[7] = (uint8_t)(nid);
    uint16_t port = read_u16(buf + 13);
    out_port_buf[0] = (uint8_t)(port >> 8);
    out_port_buf[1] = (uint8_t)(port);
    return 0;
}

/* ═══════════════════════════════════════════
 * App payload wrapper (header + payload)
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_app(uint8_t* buf, uint16_t buf_len,
                              uint32_t src_id, const uint8_t* payload, uint16_t payload_len) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_APP, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;
    if (buf_len < (uint16_t)(off + 2 + payload_len)) return -1;
    write_u16(buf + off, payload_len); off += 2;
    memcpy(buf + off, payload, payload_len);
    return off + payload_len;
}

int32_t adaptx_wire_read_app(const uint8_t* buf, uint16_t buf_len,
                             const uint8_t** out_payload, uint16_t* out_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 2) return -1;
    adaptx_packet_header_t hdr;
    if (adaptx_wire_read_header(buf, buf_len, &hdr) < 0) return -1;
    if (hdr.type != ADAPTX_MSG_APP) return -1;
    uint16_t plen = read_u16(buf + ADAPTX_HEADER_SIZE);
    if (buf_len < (uint16_t)(ADAPTX_HEADER_SIZE + 2 + plen)) return -1;
    *out_payload = buf + ADAPTX_HEADER_SIZE + 2;
    *out_len = plen;
    return 0;
}
/* ═══════════════════════════════════════════
 * RESOLVE_REQ (header + 8B target_node_id)
 * "Who has NodeID=X? Reply with your HoloID."
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_resolve_req(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_node_id,
                                       uint64_t target_node_id) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_RESOLVE_REQ, 0, ADAPTX_MAX_TTL, 0, src_node_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 8)) return -1;
    write_u64(buf + off, target_node_id);
    return off + 8;
}

int32_t adaptx_wire_read_resolve_req(const uint8_t* buf, uint16_t buf_len,
                                      uint64_t* target_node_id) {
    if (buf_len < ADAPTX_HEADER_SIZE + 8) return -1;
    *target_node_id = read_u64(buf + ADAPTX_HEADER_SIZE);
    return ADAPTX_HEADER_SIZE + 8;
}

/* ═══════════════════════════════════════════
 * RESOLVE_RSP (header + 8B node_id + 16B holo_id)
 * "I am NodeID=X, my current HoloID=Y"
 * Same format used for HOLO_UPDATE broadcast.
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_resolve_rsp(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_node_id,
                                       adaptx_holo_t src_holo_id) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_RESOLVE_RSP, 0, ADAPTX_MAX_TTL, 0, src_node_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 8 + 16)) return -1;
    write_u64(buf + off, src_node_id);  off += 8;
    write_u128(buf + off, src_holo_id); off += 16;
    return off;
}

int32_t adaptx_wire_read_resolve_rsp(const uint8_t* buf, uint16_t buf_len,
                                      uint64_t* out_node_id,
                                      adaptx_holo_t* out_holo_id) {
    if (buf_len < ADAPTX_HEADER_SIZE + 8 + 16) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *out_node_id  = read_u64(buf + off);   off += 8;
    *out_holo_id  = read_u128(buf + off);
    return 1;
}

/* ═══════════════════════════════════════════
 * HOLO_UPDATE (header + 8B node_id + 16B new_holo_id)
 * "My HoloID has changed — update your cache."
 * Broadcast to all direct neighbors on HoloID change.
 * ═══════════════════════════════════════════ */

int32_t adaptx_wire_write_holo_update(uint8_t* buf, uint16_t buf_len,
                                       uint64_t src_node_id,
                                       adaptx_holo_t new_holo_id) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_HOLO_UPDATE, 0, 2, 0, src_node_id, 0); /* TTL=2: neighbors only */
    if (off < 0 || buf_len < (uint16_t)(off + 8 + 16)) return -1;
    write_u64(buf + off, src_node_id);   off += 8;
    write_u128(buf + off, new_holo_id);  off += 16;
    return off;
}

/* ═══════════════════════════════════════════
 * WASM test helpers — expose buffer in linear memory
 * ═══════════════════════════════════════════ */

/* Simulation scratch buffer (WASM host I/O):
 * Sized for ADAPTX_MAX_PACKET=512 and 2 slots (outgoing + delivered) plus RX buffers.
 * Layout is managed by AdaptX.Net; keep size >= 2048 to avoid overlap.
 */
static uint8_t g_wire_buf[ADAPTX_WIRE_BUF_SIZE];  /* platform-dependent: ESP32=2048, PC=4096 */

uint8_t* adaptx_wire_get_buf(void) {
    return g_wire_buf;
}

int32_t adaptx_wire_get_buf_size(void) {
    return (int32_t)sizeof(g_wire_buf);
}

/* ═══════════════════════════════════════════
 * v9: FIND_NODE_RSP with embedded 6B peer endpoints (38B/entry)
 * Header flag ADAPTX_PKT_FLAG_WITH_ADDRS signals extended entries.
 * ═══════════════════════════════════════════ */
int32_t adaptx_wire_write_find_node_rsp_addrs(uint8_t* buf, uint16_t buf_len,
                                              uint32_t src_id,
                                              adaptx_holo_t target_holo_id,
                                              const adaptx_neighbor_t* entries,
                                              const uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                              const uint8_t* addr_lens,
                                              uint8_t count) {
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_FIND_NODE_RSP, ADAPTX_PKT_FLAG_WITH_ADDRS,
                    ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0) return -1;

    uint16_t max_fit = 0;
    if (buf_len > (uint16_t)(off + 17)) {
        max_fit = (uint16_t)((buf_len - (off + 17)) / ADAPTX_NEIGHBOR_WIRE_EXT_SIZE);
    }
    if (count > max_fit) count = (uint8_t)max_fit;

    write_u128(buf + off, target_holo_id); off += 16;
    buf[off++] = count;

    for (uint8_t i = 0; i < count; i++) {
        write_u128(buf + off,     entries[i].holo_id);
        write_u16(buf + off + 16, entries[i].rtt_ema);
        write_u16(buf + off + 18, entries[i].last_seen);
        buf[off + 20] = entries[i].load;
        buf[off + 21] = (uint8_t)entries[i].curvature;
        buf[off + 22] = entries[i].flags;
        buf[off + 23] = entries[i].subnet_id;
        write_u64(buf + off + 24, entries[i].node_id_lo);
        if (addrs && addr_lens && addr_lens[i] == ADAPTX_ADDR_SIZE_V4) {
            memcpy(buf + off + 32, addrs[i], ADAPTX_ADDR_SIZE_V4);
        } else {
            memset(buf + off + 32, 0, ADAPTX_ADDR_SIZE_V4);
        }
        off += ADAPTX_NEIGHBOR_WIRE_EXT_SIZE;
    }
    return off;
}

int32_t adaptx_wire_read_find_node_rsp_addrs(const uint8_t* buf, uint16_t buf_len,
                                             adaptx_holo_t* target_holo_id,
                                             adaptx_neighbor_t* entries,
                                             uint8_t addrs[][ADAPTX_ADDR_SIZE],
                                             uint8_t* addr_lens,
                                             uint8_t max_count,
                                             uint8_t* out_count) {
    if (buf_len < ADAPTX_HEADER_SIZE + 16 + 1) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *target_holo_id = read_u128(buf + off); off += 16;
    uint8_t count = buf[off++];
    if (count > max_count) count = max_count;
    if (buf_len < (uint16_t)(off + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_EXT_SIZE)) return -1;

    for (uint8_t i = 0; i < count; i++) {
        entries[i].holo_id    = read_u128(buf + off);
        entries[i].rtt_ema    = read_u16(buf + off + 16);
        entries[i].last_seen  = read_u16(buf + off + 18);
        entries[i].load       = buf[off + 20];
        entries[i].curvature  = (int8_t)buf[off + 21];
        entries[i].flags      = buf[off + 22];
        entries[i].subnet_id  = buf[off + 23];
        entries[i].node_id_lo = read_u64(buf + off + 24);
        if (addrs && addr_lens) {
            memset(addrs[i], 0, ADAPTX_ADDR_SIZE);
            memcpy(addrs[i], buf + off + 32, ADAPTX_ADDR_SIZE_V4);
            uint8_t nonzero = 0;
            for (uint8_t b = 0; b < ADAPTX_ADDR_SIZE_V4; b++) nonzero |= addrs[i][b];
            addr_lens[i] = nonzero ? ADAPTX_ADDR_SIZE_V4 : 0;
        }
        off += ADAPTX_NEIGHBOR_WIRE_EXT_SIZE;
    }
    *out_count = count;
    return off;
}

/* ═══════════════════════════════════════════
 * v9: Coordinated Hole Punch Signaling
 * PUNCH_INTRODUCE (0x4C): header(20) + target_holo(16) + req_holo(16) + alen(1) + addr(6) = 59B
 * PUNCH_TRIGGER   (0x4D): header(20) + peer_holo(16)   + alen(1) + addr(6)                 = 43B
 * ═══════════════════════════════════════════ */
int32_t adaptx_wire_write_punch_introduce(uint8_t* buf, uint16_t buf_len,
                                          uint32_t src_id,
                                          adaptx_holo_t target_holo,
                                          adaptx_holo_t requester_holo,
                                          const uint8_t* requester_srflx,
                                          uint8_t addr_len) {
    if (addr_len > ADAPTX_ADDR_SIZE) addr_len = ADAPTX_ADDR_SIZE;
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_PUNCH_INTRODUCE, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 33 + addr_len)) return -1;
    write_u128(buf + off, target_holo);    off += 16;
    write_u128(buf + off, requester_holo); off += 16;
    buf[off++] = addr_len;
    if (addr_len > 0 && requester_srflx) memcpy(buf + off, requester_srflx, addr_len);
    return off + addr_len;
}

int32_t adaptx_wire_read_punch_introduce(const uint8_t* buf, uint16_t buf_len,
                                         adaptx_holo_t* target_holo,
                                         adaptx_holo_t* requester_holo,
                                         uint8_t* requester_srflx,
                                         uint8_t* addr_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 33) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *target_holo    = read_u128(buf + off); off += 16;
    *requester_holo = read_u128(buf + off); off += 16;
    uint8_t al = buf[off++];
    if (al > ADAPTX_ADDR_SIZE || buf_len < (uint16_t)(off + al)) return -1;
    if (al > 0 && requester_srflx) memcpy(requester_srflx, buf + off, al);
    *addr_len = al;
    return off + al;
}

int32_t adaptx_wire_write_punch_trigger(uint8_t* buf, uint16_t buf_len,
                                        uint32_t src_id,
                                        adaptx_holo_t peer_holo,
                                        const uint8_t* peer_srflx,
                                        uint8_t addr_len) {
    if (addr_len > ADAPTX_ADDR_SIZE) addr_len = ADAPTX_ADDR_SIZE;
    int32_t off = adaptx_wire_write_header(buf, buf_len,
                    ADAPTX_MSG_PUNCH_TRIGGER, 0, ADAPTX_MAX_TTL, 0, src_id, 0);
    if (off < 0 || buf_len < (uint16_t)(off + 17 + addr_len)) return -1;
    write_u128(buf + off, peer_holo); off += 16;
    buf[off++] = addr_len;
    if (addr_len > 0 && peer_srflx) memcpy(buf + off, peer_srflx, addr_len);
    return off + addr_len;
}

int32_t adaptx_wire_read_punch_trigger(const uint8_t* buf, uint16_t buf_len,
                                       adaptx_holo_t* peer_holo,
                                       uint8_t* peer_srflx,
                                       uint8_t* addr_len) {
    if (buf_len < ADAPTX_HEADER_SIZE + 17) return -1;
    int off = ADAPTX_HEADER_SIZE;
    *peer_holo = read_u128(buf + off); off += 16;
    uint8_t al = buf[off++];
    if (al > ADAPTX_ADDR_SIZE || buf_len < (uint16_t)(off + al)) return -1;
    if (al > 0 && peer_srflx) memcpy(peer_srflx, buf + off, al);
    *addr_len = al;
    return off + al;
}

/* ═══════════════════════════════════════════════════════════
 * v9c: Compact 24B FIND_NODE_RSP (holo[16]+ip4[4]+port[2]+flags[1]+rtt_q[1])
 * Fits 20 peers inside 501B @ 512B MTU (+67% density vs 38B ext format).
 * ═══════════════════════════════════════════════════════════ */
int32_t adaptx_wire_write_find_node_rsp_compact(uint8_t* buf, uint16_t buf_len,
                                                uint64_t sender_id_lo,
                                                const adaptx_compact_peer_t* peers,
                                                uint8_t count) {
    if (!buf || (!peers && count > 0)) return -1;
    uint16_t hdr_len = 20;
    uint16_t need = (uint16_t)(hdr_len + 1 + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_COMPACT_SIZE);
    if (need > buf_len || need > ADAPTX_MAX_PACKET) return -1;

    int32_t h_off = adaptx_wire_write_header(buf, buf_len, ADAPTX_MSG_FIND_NODE_RSP,
                                             ADAPTX_PKT_FLAG_COMPACT, ADAPTX_MAX_TTL, 0,
                                             (uint32_t)(sender_id_lo & 0xFFFFFFFFu), 0);
    if (h_off < 0) return -1;
    hdr_len = (uint16_t)h_off;
    buf[hdr_len] = count;
    uint16_t off = (uint16_t)(hdr_len + 1);
    for (uint8_t i = 0; i < count; i++) {
        for (int b = 7; b >= 0; b--) buf[off++] = (uint8_t)((peers[i].holo_id.hi >> (b * 8)) & 0xFF);
        for (int b = 7; b >= 0; b--) buf[off++] = (uint8_t)((peers[i].holo_id.lo >> (b * 8)) & 0xFF);
        for (int b = 0; b < 6; b++)  buf[off++] = peers[i].addr[b];
        buf[off++] = peers[i].flags;
        buf[off++] = peers[i].rtt_q;
    }
    return (int32_t)off;
}

int32_t adaptx_wire_read_find_node_rsp_compact(const uint8_t* buf, uint16_t buf_len,
                                               uint64_t* out_sender_id_lo,
                                               adaptx_compact_peer_t* out_peers,
                                               uint8_t max_peers) {
    if (!buf || buf_len < 21 || !out_peers) return -1;
    adaptx_packet_header_t hdr;
    int32_t hlen = adaptx_wire_read_header(buf, buf_len, &hdr);
    if (hlen < 0 || hdr.type != ADAPTX_MSG_FIND_NODE_RSP) return -1;
    if (!(hdr.flags & ADAPTX_PKT_FLAG_COMPACT)) return -1;
    if (out_sender_id_lo) *out_sender_id_lo = (uint64_t)hdr.src_id;
    uint8_t count = buf[20];
    if ((uint16_t)21 + (uint16_t)count * ADAPTX_NEIGHBOR_WIRE_COMPACT_SIZE > buf_len) return -1;
    uint8_t read_n = count < max_peers ? count : max_peers;
    uint16_t off = 21;
    for (uint8_t i = 0; i < read_n; i++) {
        uint64_t hi = 0, lo = 0;
        for (int b = 0; b < 8; b++) hi = (hi << 8) | buf[off++];
        for (int b = 0; b < 8; b++) lo = (lo << 8) | buf[off++];
        out_peers[i].holo_id.hi = hi;
        out_peers[i].holo_id.lo = lo;
        for (int b = 0; b < 6; b++) out_peers[i].addr[b] = buf[off++];
        out_peers[i].flags = buf[off++];
        out_peers[i].rtt_q = buf[off++];
    }
    return (int32_t)read_n;
}

/* ═══════════════════════════════════════════════════════════
 * v12: Dual-stack Compact FIND_NODE_RSP (ADAPTX_PKT_FLAG_COMPACT_V6)
 * Entry: holo(16) + alen(1: 6 or 18) + addr(alen) + flags(1) + rtt_q(1)
 * Fits up to 13 IPv6 peers or 19 IPv4 peers inside 512B MTU.
 * ═══════════════════════════════════════════════════════════ */
int32_t adaptx_wire_write_find_node_rsp_compact_ds(uint8_t* buf, uint16_t buf_len,
                                                   uint64_t sender_id_lo,
                                                   const adaptx_compact_peer_ds_t* peers,
                                                   uint8_t count) {
    if (!buf || (!peers && count > 0) || buf_len < 21) return -1;
    int32_t h_off = adaptx_wire_write_header(buf, buf_len, ADAPTX_MSG_FIND_NODE_RSP,
                                             ADAPTX_PKT_FLAG_COMPACT_V6, ADAPTX_MAX_TTL, 0,
                                             (uint32_t)(sender_id_lo & 0xFFFFFFFFu), 0);
    if (h_off < 0) return -1;
    uint16_t max_lim = (buf_len < ADAPTX_MAX_PACKET) ? buf_len : ADAPTX_MAX_PACKET;
    uint16_t off = (uint16_t)(h_off + 1);
    uint8_t written = 0;
    for (uint8_t i = 0; i < count; i++) {
        uint8_t al = peers[i].addr_len;
        if (al != 6 && al != 18) continue;
        uint16_t need = (uint16_t)(16 + 1 + al + 2);
        if ((uint16_t)(off + need) > max_lim) break;
        for (int b = 7; b >= 0; b--) buf[off++] = (uint8_t)((peers[i].holo_id.hi >> (b * 8)) & 0xFF);
        for (int b = 7; b >= 0; b--) buf[off++] = (uint8_t)((peers[i].holo_id.lo >> (b * 8)) & 0xFF);
        buf[off++] = al;
        memcpy(buf + off, peers[i].addr, al);
        off = (uint16_t)(off + al);
        buf[off++] = peers[i].flags;
        buf[off++] = peers[i].rtt_q;
        written++;
    }
    buf[h_off] = written;
    return (int32_t)off;
}

int32_t adaptx_wire_read_find_node_rsp_compact_ds(const uint8_t* buf, uint16_t buf_len,
                                                  uint64_t* out_sender_id_lo,
                                                  adaptx_compact_peer_ds_t* out_peers,
                                                  uint8_t max_peers) {
    if (!buf || buf_len < 21 || !out_peers) return -1;
    adaptx_packet_header_t hdr;
    int32_t hlen = adaptx_wire_read_header(buf, buf_len, &hdr);
    if (hlen < 0 || hdr.type != ADAPTX_MSG_FIND_NODE_RSP) return -1;
    if (!(hdr.flags & ADAPTX_PKT_FLAG_COMPACT_V6)) return -1;
    if (out_sender_id_lo) *out_sender_id_lo = (uint64_t)hdr.src_id;
    uint8_t count = buf[20];
    uint16_t off = 21;
    uint8_t read_n = 0;
    for (uint8_t i = 0; i < count; i++) {
        if ((uint16_t)(off + 17) > buf_len) return -1;
        uint64_t hi = 0, lo = 0;
        for (int b = 0; b < 8; b++) hi = (hi << 8) | buf[off++];
        for (int b = 0; b < 8; b++) lo = (lo << 8) | buf[off++];
        uint8_t al = buf[off++];
        if ((al != 6 && al != 18) || (uint16_t)(off + al + 2) > buf_len) return -1;
        if (read_n < max_peers) {
            out_peers[read_n].holo_id.hi = hi;
            out_peers[read_n].holo_id.lo = lo;
            memset(out_peers[read_n].addr, 0, ADAPTX_ADDR_SIZE);
            memcpy(out_peers[read_n].addr, buf + off, al);
            out_peers[read_n].addr_len = al;
            out_peers[read_n].flags = buf[off + al];
            out_peers[read_n].rtt_q = buf[off + al + 1];
            read_n++;
        }
        off = (uint16_t)(off + al + 2);
    }
    return (int32_t)read_n;
}
