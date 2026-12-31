/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * AdaptX X25519 API. Uses the public-domain 10-limb Curve25519 backend
 * adapted from ZeroTier's Matthew Dempsky / D. J. Bernstein implementation.
 * Included by adapt_x_node.c — do not compile as a separate object unit.
 */

#include <stdint.h>
#include <string.h>

#include "adapt_x_x25519_fast.c"

int32_t adaptx_x25519_scalarmult(uint8_t out[32],
                                 const uint8_t scalar[32],
                                 const uint8_t point[32]) {
    return adaptx_x25519_scalarmult_fast(out, scalar, point);
}

int32_t adaptx_x25519_public(uint8_t out_pub[32], const uint8_t priv[32]) {
    static const uint8_t basepoint[32] = { 9 };
    return adaptx_x25519_scalarmult(out_pub, priv, basepoint);
}

int32_t adaptx_x25519_shared(uint8_t out_shared[32],
                             const uint8_t priv[32],
                             const uint8_t peer_pub[32]) {
    return adaptx_x25519_scalarmult(out_shared, priv, peer_pub);
}
