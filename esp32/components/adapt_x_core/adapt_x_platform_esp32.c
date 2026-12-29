/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X Platform HAL — ESP32 implementation
 *
 * Provides hardware-accelerated crypto via mbedTLS (included in ESP-IDF).
 * ChaCha20-Poly1305 uses mbedTLS software implementation (fast on ESP32).
 * AES-GCM uses ESP32 hardware AES engine via mbedTLS.
 *
 * Usage:
 *   adaptx_platform_t plat = adaptx_esp32_platform();
 *   adaptx_node_set_platform(node, &plat);
 *
 * All callbacks are optional — set NULL to use pure-C core fallback.
 */

#include "adapt_x.h"
#include "esp_random.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/chacha20.h"
#include "mbedtls/poly1305.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/udp.h"
#include <string.h>

static const char* TAG = "adaptx_platform";

/* ═══════════════════════════════════════════════════════════════
 * Crypto: ChaCha20-Poly1305 via mbedTLS
 * Uses mbedtls_chachapoly which provides AEAD (authenticated encryption).
 * On ESP32-S3: mbedTLS uses hardware AES accelerator where available.
 * ═══════════════════════════════════════════════════════════════ */

static int32_t esp32_crypto_encrypt(const uint8_t* key,
                                    const uint8_t* nonce,
                                    uint8_t* buf, uint16_t len, uint16_t buf_max,
                                    void* ctx) {
    (void)ctx;

    if (len + 16 > buf_max) return -1;

    mbedtls_chachapoly_context chachapoly_ctx;
    mbedtls_chachapoly_init(&chachapoly_ctx);

    int ret = mbedtls_chachapoly_setkey(&chachapoly_ctx, key);
    if (ret != 0) {
        ESP_LOGE(TAG, "chachapoly_setkey failed: %d", ret);
        mbedtls_chachapoly_free(&chachapoly_ctx);
        return -1;
    }

    /* Temporary buffer for ciphertext (encrypt in-place via temp) */
    uint8_t tmp[256];
    if (len > sizeof(tmp)) {
        mbedtls_chachapoly_free(&chachapoly_ctx);
        return -1;
    }

    /* tag appended at buf[len..len+16] */
    ret = mbedtls_chachapoly_encrypt_and_tag(
        &chachapoly_ctx,
        len,            /* plaintext length */
        nonce,          /* 12-byte nonce */
        NULL, 0,        /* no AAD */
        buf,            /* plaintext input */
        tmp,            /* ciphertext output */
        buf + len       /* 16-byte tag output */
    );

    if (ret != 0) {
        ESP_LOGE(TAG, "chachapoly_encrypt_and_tag failed: %d", ret);
        mbedtls_chachapoly_free(&chachapoly_ctx);
        return -1;
    }

    memcpy(buf, tmp, len);
    memset(tmp, 0, len);
    mbedtls_chachapoly_free(&chachapoly_ctx);
    return (int32_t)(len + 16);
}

static int32_t esp32_crypto_decrypt(const uint8_t* key,
                                    const uint8_t* nonce,
                                    uint8_t* buf, uint16_t len,
                                    void* ctx) {
    (void)ctx;

    if (len < 16) return -1;
    uint16_t ciphertext_len = len - 16;

    mbedtls_chachapoly_context chachapoly_ctx;
    mbedtls_chachapoly_init(&chachapoly_ctx);

    int ret = mbedtls_chachapoly_setkey(&chachapoly_ctx, key);
    if (ret != 0) {
        ESP_LOGE(TAG, "chachapoly_setkey failed: %d", ret);
        mbedtls_chachapoly_free(&chachapoly_ctx);
        return -1;
    }

    uint8_t tmp[256];
    if (ciphertext_len > sizeof(tmp)) {
        mbedtls_chachapoly_free(&chachapoly_ctx);
        return -1;
    }

    /* tag is at buf[ciphertext_len..len] */
    ret = mbedtls_chachapoly_auth_decrypt(
        &chachapoly_ctx,
        ciphertext_len, /* ciphertext length */
        nonce,          /* 12-byte nonce */
        NULL, 0,        /* no AAD */
        buf + ciphertext_len, /* 16-byte tag input */
        buf,            /* ciphertext input */
        tmp             /* plaintext output */
    );

    if (ret != 0) {
        /* MBEDTLS_ERR_CHACHAPOLY_AUTH_FAILED = authentication failed */
        mbedtls_chachapoly_free(&chachapoly_ctx);
        return -1;
    }

    memcpy(buf, tmp, ciphertext_len);
    memset(tmp, 0, ciphertext_len);
    mbedtls_chachapoly_free(&chachapoly_ctx);
    return (int32_t)ciphertext_len;
}

/* ═══════════════════════════════════════════════════════════════
 * Platform factory: returns fully configured ESP32 platform.
 * Pass result to adaptx_node_set_platform().
 * ═══════════════════════════════════════════════════════════════ */

static int32_t esp32_random_bytes(uint8_t* out, uint16_t len, void* ctx) {
    (void)ctx;
    if (!out || len == 0) return -1;
    esp_fill_random(out, (size_t)len);
    return (int32_t)len;
}

adaptx_platform_t adaptx_esp32_platform(void) {
    adaptx_platform_t p;
    memset(&p, 0, sizeof(p));

    /* Hardware crypto via mbedTLS ChaCha20-Poly1305 + TRNG */
    p.crypto_encrypt = esp32_crypto_encrypt;
    p.crypto_decrypt = esp32_crypto_decrypt;
    p.random_bytes   = esp32_random_bytes;

    /* on_tx, on_stun_tx: set by application after getting UDP socket */
    /* p.on_tx       = your_udp_send_fn;   */
    /* p.on_stun_tx  = your_stun_send_fn;  */
    /* p.ctx         = your_app_context;   */

    return p;
}
