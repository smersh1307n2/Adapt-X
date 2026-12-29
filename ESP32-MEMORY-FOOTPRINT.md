<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# ESP32 memory and firmware footprint

Current main CI baseline from ESP-IDF 5.4.4, commit `807a084fc9a06f5e4463b1f8fb59b9bbbca020a4`.
These are build-time/static measurements, not measurements from a running physical board.

## ESP32 (Xtensa)

| Metric | Value |
|---|---:|
| Application `adapt_x_node.bin` | 588,144 bytes (574.4 KiB), `0x8F970` |
| Flash code (.text) | 409,206 bytes |
| Flash data (.rodata + app descriptor) | 107,536 bytes |
| IRAM used | 59,514 / 131,072 bytes (45.41%) |
| DRAM static (.bss + .data) | 41,448 / 180,736 bytes (22.93%) |
| DRAM .bss | 29,712 bytes |
| DRAM .data | 11,736 bytes |
| RTC slow memory | 52 bytes |

### Adapt-X core

ESP-IDF component report for `libadapt_x_core.a`:

| Metric | Value |
|---|---:|
| Component total | 86,362 bytes |
| Static DRAM (.bss) | 20,753 bytes |
| Flash code | 65,429 bytes |
| Flash read-only data | 180 bytes |

The ELF symbol table reports `g_node` as `0x5110` = **20,752 bytes** in BSS. This is the statically allocated Adapt-X node object; it is not included in the heap delta around core initialization.

The Adapt-X task is created with an **8,192-byte stack reservation**. Runtime stack high-water is logged by the firmware and must be read from the physical ESP32 UART output.

## Physical ESP32 runtime measurement

Captured on 2026-12-29 from the real ESP32-D0WD-V3 (revision 3.0) at **240 MHz** over COM10. The flashed build used `CONFIG_COMPILER_OPTIMIZATION_SIZE=y`, `CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ=240`, and the local Wi-Fi profile. The ESP32-C3 is excluded from Wi-Fi hardware validation because its board is faulty.

Wi-Fi associated after two retries (RSSI -66 dBm), obtained an IPv4 address, and successfully completed STUN discovery. No global IPv6 address was observed. HTTPS tracker announces failed during TLS/connect attempts, so the node remained `DEGRADED` with zero peers. This run validates Wi-Fi/IP/STUN and memory telemetry, not peer exchange.

### Runtime heap and stack

All heap values are bytes. `heap_min` is the minimum-ever free heap since boot; `adaptx_stack_hwm` is the remaining unused stack, not the amount consumed.

| Phase | Free heap | Minimum free heap | Largest free block | Internal free | Adapt-X stack high-water |
|---|---:|---:|---:|---:|---:|
| before core | 199,260 | 199,260 | 110,592 | 199,260 | 5,676 |
| after core init | 203,868 | 198,944 | 110,592 | 203,868 | 4,028 |
| runtime, 0 s | 202,624 | 198,944 | 110,592 | 202,624 | 4,028 |
| runtime, 5 s | 154,180 | 148,752 | 110,592 | 154,180 | 4,028 |
| runtime, 10 s | 154,176 | 148,752 | 110,592 | 154,176 | 4,028 |
| runtime, 15 s | 152,432 | 145,432 | 110,592 | 152,432 | 4,028 |
| runtime, 20 s | 153,388 | 145,432 | 110,592 | 153,388 | 4,028 |

The 8,192-byte Adapt-X task stack had a minimum observed remaining high-water of 4,028 bytes, i.e. approximately 4,164 bytes used at peak. The minimum free heap observed during the TLS tracker attempts was 145,432 bytes. The largest free block remained 110,592 bytes in all snapshots.

The `MEM[core-init]` log reported `heap_delta=-4608` bytes: free heap increased by 4,608 bytes across the core initialization call. The node object itself is static BSS, not a heap allocation.

### Static footprint of the flashed size-optimized 240 MHz build

| Metric | Physical-test build |
|---|---:|
| Application `adapt_x_node.bin` | 888,176 bytes (867.4 KiB), `0xD8D70` |
| Smallest app partition | 1,048,576 bytes |
| App partition free | 160,400 bytes (15.3%) |
| Flash Code (.text) | 650,700 bytes |
| Flash Data (.rodata + app descriptor) | 132,888 bytes |
| IRAM used | 88,695 / 131,072 bytes (67.67%) |
| DRAM static (.bss + .data) | 55,064 / 180,736 bytes (30.47%) |
| DRAM .bss | 39,312 bytes |
| DRAM .data | 15,752 bytes |

### Adapt-X core on the physical-test build

| Metric | Value |
|---|---:|
| `libadapt_x_core.a` total contribution | 77,648 bytes |
| Static DRAM (.bss) | 20,753 bytes |
| Flash code | 56,731 bytes |
| Flash read-only data | 164 bytes |
| ELF symbol `g_node` | 20,752 bytes (`0x5110`) |

The static node object accounts for essentially the entire Adapt-X core BSS. The 8 KiB task stack is a separate runtime allocation and is not included in this BSS figure.

The CI baseline is 588,144 bytes, while this locally flashed size-optimized Wi-Fi image is 888,176 bytes (a 300,032-byte difference). The local test used a copy of the workstation's existing `sdkconfig`, with size optimization and 240 MHz selected; CI uses its generated default configuration and ESP-IDF 5.4.4, while the local toolchain identifies itself as `v5.4-dirty`.

The linked component maps also differ materially: CI contributes only 3,997 bytes from `libnet80211.a` and 58 bytes from `libesp_wifi.a`, while the local Wi-Fi build contributes 145,409 and 4,113 bytes respectively. The physical-test UART confirms that the local image initializes the Wi-Fi driver and associates with the AP. Therefore, the 588 KiB CI image is not a like-for-like reference for the Wi-Fi-enabled board image. The exact build/configuration reason for the component-map difference remains open; do not attribute the 300,032-byte delta to Adapt-X source code until the two build environments are reconciled.

## Build artifact

The corresponding current-main CI run is [52539893318](https://github.com/smersh1307n2/Adapt-X/actions/runs/52539893318) (all four jobs passed). Its ESP32 artifact contains the bootloader, partition table, application BIN, ELF, MAP, symbol table, and ESP-IDF size reports.
