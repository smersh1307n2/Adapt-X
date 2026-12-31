# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

# ADAPT-X Core component for ESP-IDF
# Sources are in ../../core/ (shared with WASM build)

set(ADAPT_X_CORE_DIR ${CMAKE_CURRENT_LIST_DIR}/../../../core)

idf_component_register(
    SRCS
        "${ADAPT_X_CORE_DIR}/adapt_x_scoring.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_neighbor.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_chord.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_routing.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_wire.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_hilbert.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_node.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_bootstrap.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_vnet.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_stun.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_transport.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_discovery.c"
        "${ADAPT_X_CORE_DIR}/adapt_x_nat.c"
        # adapt_x_punch.c, adapt_x_relay.c, adapt_x_node_bootstrap.c,
        # adapt_x_socket.c, adapt_x_x25519.c, adapt_x_aead.c and adapt_x_noise.c are included by adapt_x_node.c.
        "${CMAKE_CURRENT_LIST_DIR}/adapt_x_platform_esp32.c"
    INCLUDE_DIRS
        "${ADAPT_X_CORE_DIR}"
        "${CMAKE_CURRENT_LIST_DIR}"
    REQUIRES
        mbedtls
        esp_timer
        lwip
        nvs_flash
)

# Define ADAPTX_NATIVE to strip WASM-specific export attributes
# Export the native ESP32 profile to dependent components too: public
# headers must use the same ABI and 128-bit Bloom type as the core.
target_compile_definitions(${COMPONENT_LIB} PUBLIC
    ADAPTX_NATIVE=1
    ADAPTX_PLATFORM_ESP32=1
    ADAPTX_PROFILE_ESP32=1
)
