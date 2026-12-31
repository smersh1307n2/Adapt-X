# AdaptX transport security

## Active protocol

AdaptX peer UDP traffic uses Noise IK with the Noise_IK_25519_ChaChaPoly_SHA256 suite.

- X25519 static identities identify the two endpoints during the IK handshake.
- The ESP32 static private key is persisted in NVS; the desktop identity is persisted locally by the .NET node.
- The IK handshake derives separate initiator-to-responder and responder-to-initiator transport keys.
- Transport frames use ChaCha20-Poly1305 with a monotonically increasing 64-bit Noise nonce and authenticated sequence metadata.
- A 64-packet replay window rejects duplicates and stale packets.
- HELLO carries a per-process random nonce. A changed remote nonce resets stale directional keys and replay state, allowing peer process restarts without rekey loops.
- Each direct UDP neighbor has its own session. A routed packet is decrypted at one hop and encrypted for the next hop.

## Bootstrap boundary

MQTT bootstrap, seed discovery, STUN and UDP hole-punching remain discovery/rendezvous mechanisms. They do not carry shared secrets and are not encrypted by Noise. Noise starts between discovered UDP peers.

## Removed legacy design

The network-wide PSK/CryptoKey path has been removed from the active core and public .NET options. There is no PSK fallback, no global node key, and no plaintext fallback for APP/ROUTE packets after a Noise session is established.

## Current scope

This is transport confidentiality and integrity between directly connected peers. Membership credentials, owner signatures, revocation and authorization policy are intentionally deferred; they are not prerequisites for the current closed-network exchange.

## Verification

- Cacophony Noise IK handshake vectors pass against the C implementation.
- Directional keys and transport AEAD are exercised by the Noise tests.
- Real ESP32 (Xtensa, COM10) and .NET Demo completed Noise IK in both directions.
- Application exchange verified both ways: C# to ESP32 and ESP32 to C#, 29-byte payloads; the C# Demo received the ESP32 message.
- ESP32 firmware build and flash completed successfully. The app partition has approximately 1% free space, so further additions must be size-conscious.
