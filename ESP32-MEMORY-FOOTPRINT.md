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

## Runtime measurements still required

The firmware logs the following at `before-core`, `after-core`, and periodically at `runtime`:

- free heap and minimum-ever free heap;
- largest free 8-bit heap block;
- free internal 8-bit heap;
- Adapt-X task stack high-water mark;
- heap delta during core initialization.

No physical-board heap or stack values are claimed by this CI report. Those values must be captured after flashing the instrumented build to the working ESP32 and allowing Wi-Fi and Adapt-X to reach steady state. The ESP32-C3 board is excluded from Wi-Fi hardware validation because it is known to be faulty; its CI build remains a compile-time check only.

## Build artifact

The corresponding CI run is [52534975200](https://github.com/smersh1307n2/Adapt-X/actions/runs/52534975200). Its ESP32 artifact contains the bootloader, partition table, application BIN, ELF, MAP, symbol table, and ESP-IDF size reports.
