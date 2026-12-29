<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# ADAPT-X E2E Crypto — current contract

The core implements IETF ChaCha20 (RFC 8439) and Poly1305 AEAD with empty AAD.
The wire payload is ciphertext, followed by a 12-byte nonce and a 16-byte tag.

The pure-C path authenticates ciphertext using the RFC 8439 AEAD layout:
ciphertext, pad16, 64-bit AAD length = 0, and 64-bit ciphertext length. It
checks the tag before decrypting. ESP32 mbedTLS uses the same AEAD format.

## E2E ROUTE integration

- adaptx_send and adaptx_send_by_node_id encrypt APP wire packets when crypto
  is enabled.
- Socket frames are wrapped in APP packets and use the same E2E path.
- The envelope carries the sender's full 128-bit HoloID and encrypted payload.
- Intermediate nodes route the envelope unchanged; only the final destination
  decrypts it.
- VNET and routing/control messages remain clear for intermediate processing.
- When crypto is enabled, a clear APP packet is rejected (no silent downgrade).
- ROUTE_ACK is sent only after successful authentication.

## Provisioning and nonce safety

All communicating nodes must share the same high-entropy 32-byte network PSK.
A per-peer key is derived symmetrically from the ordered pair of full endpoint
HoloIDs using domain-separated keyed ChaCha20 PRF rounds.

Before enabling crypto, the application MUST call
adaptx_crypto_set_tx_counter(node, reserved_start). The value must come from a
durably reserved counter range. For example, reserve and commit the next range
in NVS before using any counter in the current range. The core fails closed if
the counter has not been explicitly restored and refuses to wrap at UINT64_MAX.
The caller must reserve a new range before exhausting the current one.
adaptx_crypto_get_tx_counter returns the next counter for monitoring; saving
only after use is not crash-safe.

## Known limitation

The receive counter is a success statistic, not a per-peer replay window.
Authentication prevents forgery/tampering but does not yet reject a previously
captured valid ciphertext replayed to the same destination. Do not describe
the implementation as replay-proof until that window is implemented.

## Tests still required

- RFC 8439 Poly1305, ChaCha20 block, and AEAD test vectors.
- Round-trip between two nodes with the same PSK and opposite HoloIDs.
- Tamper ciphertext, transmitted nonce, and tag; all must fail.
- Reboot with a new reserved counter range; verify nonce uniqueness.
- Route through an intermediate node; verify opaque forwarding and destination
  decryption.
