<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# AdaptX QEMU: OpenETH + real HTTPS Beacon

This project runs the AdaptX core on Espressif QEMU and tests the deployed Beacon at
https://adaptx.bsite.net through the guest's emulated Ethernet interface.

**This is not a Wi-Fi radio emulation.** QEMU's OpenETH MAC provides an Ethernet
interface. With \`-nic user,model=open_eth\`, QEMU user-mode networking supplies DHCP,
DNS and outbound TCP/UDP NAT, which is sufficient for the HTTPS Beacon and relay API.

## What the test actually verifies

The primary network test uses \`esp_http_client\` in the ESP-IDF guest, with normal TLS
certificate validation via the ESP certificate bundle. It performs:

1. OpenETH link startup and DHCP address acquisition.
2. SNTP synchronization, so TLS certificate validity dates can be checked.
3. Verified HTTPS \`GET /api/stats\`.
4. Verified HTTPS \`GET /seeds.json\`.
5. Verified HTTPS \`GET /api/peers?limit=5\`.
6. \`POST /api/register\` and \`POST /api/heartbeat\`.
7. A real AdaptX wire-level PING/PONG through the Beacon HTTP relay:
   - \`adaptx_wire_write_ping()\` creates the packet.
   - \`POST /api/send\` delivers it to the hosted Beacon.
   - The Beacon's AdaptX core processes the PING and queues its PONG.
   - \`GET /api/poll?nodeId=...\` retrieves the queued response.
   - \`adaptx_wire_read_header()\` and \`adaptx_wire_read_pong()\` validate the response
     type, server NodeID and original timestamp.

The in-memory two-node test still runs as a separate core smoke test. It is not counted
as evidence of network connectivity or Beacon operation.

## Build

Use ESP-IDF v5.4 and its activated Python environment.

### ESP32 Xtensa

From the AdaptX repository root:

\`\`\`powershell
idf.py -C esp32/qemu -B esp32/qemu/build set-target esp32
idf.py -C esp32/qemu -B esp32/qemu/build build
\`\`\`

### ESP32-C3 RISC-V

Use a separate build directory and sdkconfig:

\`\`\`powershell
$QemuProject = (Resolve-Path "esp32/qemu").Path
$BuildDir = Join-Path $QemuProject "build-c3"
$Sdkconfig = Join-Path $QemuProject "sdkconfig.c3"

idf.py -C $QemuProject -B $BuildDir -D "SDKCONFIG=$Sdkconfig" set-target esp32c3
idf.py -C $QemuProject -B $BuildDir -D "SDKCONFIG=$Sdkconfig" build
\`\`\`

The C3 profile is configured for 160 MHz. The ESP32 profile is configured for 240 MHz.

## Run the QEMU integration test

\`run_beacon_test.py\` merges the bootloader, partition table and application image with
\`esptool\`, starts QEMU with OpenETH user-mode NAT, and stops QEMU after the pass marker.

The Python interpreter used to run the script must have \`esptool\` installed (normally
the ESP-IDF Python environment).

\`\`\`powershell
# ESP32
python esp32/qemu/run_beacon_test.py \`
  --target esp32 \`
  --qemu "C:\path\to\qemu-system-xtensa.exe"

# ESP32-C3
python esp32/qemu/run_beacon_test.py \`
  --target esp32c3 \`
  --qemu "C:\path\to\qemu-system-riscv32.exe"
\`\`\`

Instead of \`--qemu\`, set one of these environment variables:

- \`ADAPTX_QEMU_XTENSA\`
- \`ADAPTX_QEMU_RISCV32\`

The script exits with code \`0\` only after it sees \`ADAPTX_QEMU_TESTS_PASSED\`.
A timeout, QEMU exit before the marker, or \`ADAPTX_QEMU_TESTS_FAILED\` is a failure.

## Network-test limitations

- User-mode NAT supports outbound HTTPS and UDP. It does not provide a publicly
  reachable inbound UDP endpoint for the guest. The test therefore registers a
  relay-capable node without claiming an external UDP address.
- The test exercises the hosted HTTP relay's actual AdaptX PING/PONG path; it does not
  claim direct UDP peer-to-peer reachability.
- User-mode NAT does not carry LAN multicast discovery across the host boundary.
  A separate TAP-based test is required for multicast discovery.
- The test creates a temporary random peer entry in the live Beacon registry. The
  server's current peer expiry is 300 seconds, so the entry expires automatically.
  It does not deploy or modify the Beacon server binary or configuration.
- Internet access is required for DNS, SNTP and the live HTTPS Beacon.

## Results verified on 2026-12-28

| Target | CPU profile | App image | App partition free | Result |
|---|---:|---:|---:|---|
| ESP32 | 240 MHz | \`0xA0650\` bytes | 37% | HTTPS + registration + relay PING/PONG passed |
| ESP32-C3 | 160 MHz | \`0xAED80\` bytes | 32% | HTTPS + registration + relay PING/PONG passed |

Both targets also passed the in-memory core smoke test: 52 frames exchanged between
the two test nodes, both reached \`ONLINE\`, and measured heap delta after destruction
was zero.

QEMU test-firmware memory usage from `idf.py size`:

| Target | DRAM used | IRAM used |
|---|---:|---:|
| ESP32 | 32,916 / 180,736 bytes (18.21%) | 55,787 / 131,072 bytes (42.56%) |
| ESP32-C3 | 82,652 / 321,296 bytes (25.72%) | not applicable |

The successful relay response came from Beacon NodeID \`4200000000000000\` and carried
the same timestamp as the guest's PING.


## Automated QEMU regression tests

GitHub Actions workflow `.github/workflows/esp32-qemu.yml` builds and boots the
ESP-IDF firmware in Espressif's QEMU for both `esp32` (Xtensa) and `esp32c3`
(RISC-V), on changes to `core/**` or `esp32/qemu/**`.

The CI build sets `ADAPTX_QEMU_OFFLINE_ONLY=ON`. This intentionally skips the live
Beacon dependency, while still running the firmware's deterministic tests under QEMU.
The regular manual run remains unchanged and continues to exercise OpenETH, DHCP, DNS,
SNTP, verified HTTPS and the deployed Beacon relay.

The ESP32-profile regression in the QEMU firmware checks:

- the actual ESP32 capacities (12 neighbor entries, 8 control-outbox slots, 128-bit Bloom);
- middle-entry removal and neighbor-array compaction at the table level;
- re-adding a removed peer and insertion into a full table (eviction);
- Bloom reconstruction after removal/eviction;
- expiry of stale entries and clearing the Bloom filter.

Each QEMU target uploads its UART log as a workflow artifact. These tests validate
firmware execution and core behavior under the emulated CPU/peripheral model. They do
not emulate ESP32 Wi-Fi radio behavior and are not substitutes for physical-board tests
of Wi-Fi, NAT traversal, multicast or real-world timing.
