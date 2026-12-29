# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

idf_component_register(SRCS "qemu_main.c" INCLUDE_DIRS "." REQUIRES adapt_x_core esp_eth esp_netif esp_event esp_http_client mbedtls lwip)
