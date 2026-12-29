<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# ADAPT-X Crypto Verification Checklist

## Implemented

- [x] IETF ChaCha20 state layout: 32-bit block counter + full 96-bit nonce.
- [x] RFC 8439 Poly1305 arithmetic (26-bit limbs).
- [x] AEAD tag over ciphertext, pad16, AAD length 0, ciphertext length.
- [x] Pure-C fallback verifies tag before decrypting.
- [x] ESP32 mbedTLS callback uses ChaCha20-Poly1305 AEAD.
- [x] Wire format carries ciphertext, 12-byte nonce, and 16-byte tag.
- [x] Per-peer key derivation binds both full HoloIDs and uses a shared
      high-entropy 32-byte network PSK.
- [x] APP and socket ROUTE payloads use the E2E envelope.
- [x] Intermediate nodes forward the envelope without decrypting.
- [x] Clear APP downgrade is rejected when crypto is enabled.
- [x] ROUTE_ACK is sent only after successful authentication.
- [x] Crypto refuses to enable until a tx counter is explicitly restored.
- [x] Counter wrap at UINT64_MAX is rejected.

## Still required before claiming production-complete E2E security

- [ ] Integrate durable counter-range reservation with ESP32 NVS and the
      Desktop/WASM host; persist the next range before using the current one.
- [ ] Add a per-peer sliding replay window and reject duplicate/old counters.
- [ ] Run RFC 8439 ChaCha20 and AEAD test vectors against compiled C code.
- [ ] Run two-node encrypted ROUTE round-trip and tamper tests on Desktop/WASM.
- [ ] Run the same tests on real ESP32 and ESP32-C3 hardware.
- [ ] Confirm application provisioning supplies the same PSK to both endpoints.

## Security scope

VNET and routing/control messages are intentionally not E2E-encrypted because
intermediate nodes must inspect and process them. The E2E envelope protects APP
and socket data only. Do not describe the entire mesh control plane as encrypted.
