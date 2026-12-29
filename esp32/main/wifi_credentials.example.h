/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * Copy this file to wifi_credentials.h (git-ignored) and fill in both profiles.
 * Select the active network by changing ADAPTX_WIFI_PROFILE.
 */

#define ADAPTX_WIFI_PROFILE_PHONE  1
#define ADAPTX_WIFI_PROFILE_HOME   2

#ifndef ADAPTX_WIFI_PROFILE
#define ADAPTX_WIFI_PROFILE ADAPTX_WIFI_PROFILE_PHONE
#endif

#if ADAPTX_WIFI_PROFILE == ADAPTX_WIFI_PROFILE_PHONE
#define ADAPTX_WIFI_SSID "YOUR_PHONE_HOTSPOT_SSID"
#define ADAPTX_WIFI_PASS "YOUR_PHONE_HOTSPOT_PASSWORD"
#elif ADAPTX_WIFI_PROFILE == ADAPTX_WIFI_PROFILE_HOME
#define ADAPTX_WIFI_SSID "YOUR_HOME_WIFI_SSID"
#define ADAPTX_WIFI_PASS "YOUR_HOME_WIFI_PASSWORD"
#else
#error "Unknown ADAPTX_WIFI_PROFILE"
#endif
