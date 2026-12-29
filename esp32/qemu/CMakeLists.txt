# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

cmake_minimum_required(VERSION 3.16)
# Keep this harness minimal: production ESP32 app/Wi-Fi path is not included.
set(COMPONENTS main adapt_x_core)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/components")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(adaptx_qemu)
