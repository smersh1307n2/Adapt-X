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

Captured on 2026-12-29 from the real ESP32-D0WD-V3 (revision 3.0) at 240 MHz over COM10, after flashing the local Wi-Fi-enabled build. The ESP32-C3 is excluded from Wi-Fi hardware validation because its board is faulty.

The board associated with the selected Wi-Fi network (RSSI -74 dBm), obtained an IPv4 address, and successfully completed STUN discovery. No global IPv6 address was observed. HTTPS tracker announces failed during TLS/connect attempts, so the node remained `DEGRADED` with zero peers; this run validates Wi-Fi/IP/STUN and memory telemetry, not peer exchange.

### Runtime heap and stack

All heap values are bytes. `heap_min` is the minimum-ever free heap since boot; `adaptx_stack_hwm` is the remaining unused stack, not the amount consumed.

| Phase | Free heap | Minimum free heap | Largest free block | Internal free | Adapt-X stack high-water |
|---|---:|---:|---:|---:|---:|
| before core | 198,852 | 198,852 | 110,592 | 198,852 | 5,876 |
| after core init | 203,428 | 198,416 | 110,592 | 203,428 | 4,308 |
| runtime, 0 s | 201,652 | 198,416 | 110,592 | 201,652 | 4,308 |
| runtime, 5 s | 153,684 | 148,252 | 110,592 | 153,684 | 4,308 |
| runtime, 10 s | 153,388 | 148,252 | 110,592 | 153,348 | 4,308 |
| runtime, 15 s | 152,300 | 145,032 | 110,592 | 152,300 | 4,308 |
| runtime, 20 s | 185,336 | 145,032 | 110,592 | 185,336 | 4,308 |
| runtime, 25 s | 189,776 | 145,032 | 110,592 | 189,776 | 4,308 |

The 8,192-byte Adapt-X task stack had a minimum observed remaining high-water of 4,308 bytes, i.e. approximately 3,884 bytes used at peak. The minimum free heap observed during the TLS tracker attempts was 145,032 bytes. The largest free block remained 110,592 bytes in all snapshots.

The `MEM[core-init]` log reported `heap_delta=-4576` bytes: free heap increased by 4,576 bytes across the core initialization call. The node object itself is static BSS, not a heap allocation.

### Static footprint of the flashed Wi-Fi build

The local board build used the existing local `sdkconfig`, which has `CONFIG_COMPILER_OPTIMIZATION_DEBUG=y`. It is therefore a debug-configured image and must not be compared as if it were the same build configuration as the CI baseline above.

| Metric | Physical-test build |
|---|---:|
| Application `adapt_x_node.bin` | 976,784 bytes (953.9 KiB), `0xEE790` |
| Smallest app partition | 1,048,576 bytes |
| App partition free | 71,792 bytes (6.84%) |
| Flash Code (.text) | 722,754 bytes |
| Flash Data (.rodata + app descriptor) | 141,640 bytes |
| IRAM used | 96,111 / 131,072 bytes (73.33%) |
| DRAM static (.bss + .data) | 55,484 / 180,736 bytes (30.70%) |
| DRAM .bss | 39,344 bytes |
| DRAM .data | 16,140 bytes |

### Adapt-X core on the physical-test build

| Metric | Value |
|---|---:|
| `libadapt_x_core.a` total contribution | 87,326 bytes |
| Static DRAM (.bss) | 20,753 bytes |
| Flash code | 66,393 bytes |
| Flash read-only data | 180 bytes |
| ELF symbol `g_node` | 20,752 bytes (`0x5110`) |

The static node object accounts for essentially the entire Adapt-X core BSS. The 8 KiB task stack is a separate runtime allocation and is not included in this BSS figure.

The CI baseline and the local debug-configured physical-test build differ substantially in image size (588,144 vs. 976,784 bytes). The local `CONFIG_COMPILER_OPTIMIZATION_DEBUG=y` setting is a known configuration difference; a clean size-optimized local build is still required before treating that image-size delta as a source-code regression.

## Build artifact

The corresponding CI run is [52534975200](https://github.com/smersh1307n2/Adapt-X/actions/runs/52534975200). Its ESP32 artifact contains the bootloader, partition table, application BIN, ELF, MAP, symbol table, and ESP-IDF size reports.
