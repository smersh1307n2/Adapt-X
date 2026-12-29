/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

#include "adapt_x.h"
#include <string.h>

#define STUN_BINDING_REQUEST  0x0001
#define STUN_BINDING_SUCCESS  0x0101
#define STUN_MAGIC_COOKIE     0x2112A442
#define STUN_ATTR_XOR_MAPPED_ADDRESS 0x0020
#define STUN_ATTR_MAPPED_ADDRESS     0x0001

static uint16_t read_u16_be(const uint8_t* p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}
static uint32_t read_u32_be(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void write_u16_be(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}
static void write_u32_be(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFF);
}

int32_t adaptx_stun_build_binding_request(uint8_t* buf, uint16_t buf_len, const uint8_t* txid) {
    if (buf_len < 20) return -1;
    write_u16_be(buf + 0, STUN_BINDING_REQUEST);
    write_u16_be(buf + 2, 0); /* message length */
    write_u32_be(buf + 4, STUN_MAGIC_COOKIE);
    memcpy(buf + 8, txid, 12);
    return 20;
}

int32_t adaptx_stun_parse_binding_response(const uint8_t* buf, uint16_t len, uint8_t* out_addr, uint8_t* out_len) {
    if (len < 20) return -1;
    uint16_t msg_type = read_u16_be(buf + 0);
    if (msg_type != STUN_BINDING_SUCCESS) return -1;
    uint16_t msg_len = read_u16_be(buf + 2);
    uint32_t cookie = read_u32_be(buf + 4);
    if (cookie != STUN_MAGIC_COOKIE) return -1;
    if ((uint16_t)(20 + msg_len) > len) return -1;

    uint16_t off = 20;
    while (off + 4 <= len) {
        uint16_t attr_type = read_u16_be(buf + off);
        uint16_t attr_len  = read_u16_be(buf + off + 2);
        off += 4;
        if (off + attr_len > len) break;
        if (attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS || attr_type == STUN_ATTR_MAPPED_ADDRESS) {
            if (attr_len < 8) return -1;
            uint8_t family = buf[off + 1];
            uint16_t port = read_u16_be(buf + off + 2);
            if (attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS) port ^= (uint16_t)(STUN_MAGIC_COOKIE >> 16);
            if (family == 0x01) {
                uint32_t ip = read_u32_be(buf + off + 4);
                if (attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS) ip ^= STUN_MAGIC_COOKIE;
                out_addr[0] = (uint8_t)(ip >> 24);
                out_addr[1] = (uint8_t)(ip >> 16);
                out_addr[2] = (uint8_t)(ip >> 8);
                out_addr[3] = (uint8_t)(ip & 0xFF);
                out_addr[4] = (uint8_t)(port >> 8);
                out_addr[5] = (uint8_t)(port & 0xFF);
                *out_len = 6;
                return 0;
            } else if (family == 0x02 && attr_len >= 20 && ADAPTX_ENABLE_IPV6) {
                /* RFC 5389 IPv6: XOR first 4B with magic cookie, next 12B with txn_id */
                for (int i = 0; i < 16; i++) {
                    uint8_t b = buf[off + 4 + i];
                    if (attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS) b ^= buf[4 + i];
                    out_addr[i] = b;
                }
                out_addr[16] = (uint8_t)(port >> 8);
                out_addr[17] = (uint8_t)(port & 0xFF);
                *out_len = 18;
                return 0;
            }
        }
        off += (uint16_t)((attr_len + 3) & ~3); /* 32-bit padding */
    }
    return -1;
}
