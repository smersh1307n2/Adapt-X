# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

# Real platform-independent AdaptX core; deliberately no Wi-Fi/ESP32 HAL.
set(ADAPT_X_CORE_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../../core")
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
    INCLUDE_DIRS "${ADAPT_X_CORE_DIR}"
    PRIV_REQUIRES mbedtls
)
target_compile_definitions(${COMPONENT_LIB} PUBLIC
    ADAPTX_NATIVE=1 ADAPTX_PLATFORM_ESP32=1 ADAPTX_PROFILE_ESP32=1
)
