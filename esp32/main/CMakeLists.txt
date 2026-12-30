# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

idf_component_register(
    SRCS "app_main.c" "adaptx_tracker.c" "adaptx_candidates.c" "adaptx_mqtt_bootstrap.c"
    INCLUDE_DIRS "."
    REQUIRES adapt_x_core esp_wifi esp_netif lwip nvs_flash esp_event esp_timer esp_http_client mbedtls mqtt
)
