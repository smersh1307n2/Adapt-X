# Noise IK integration checklist

- [x] Persistent X25519 static identity on ESP32 (NVS).
- [x] Persistent X25519 static identity for the .NET node.
- [x] Noise IK M1/M2 handshake using Noise_IK_25519_ChaChaPoly_SHA256.
- [x] Independent directional transport keys.
- [x] RFC 8439 ChaCha20-Poly1305 AEAD for Noise handshake payloads.
- [x] Encrypted UDP data frames and replay-window validation.
- [x] Per-neighbor sessions in ESP32 and .NET.
- [x] Per-process HELLO nonce detects peer restarts and rekeys only when the remote process nonce changes.
- [x] Remove the network-wide PSK/CryptoKey path; no fallback remains.
- [x] Keep MQTT bootstrap, STUN and hole punching as discovery only.
- [x] Build and flash real ESP32 Xtensa firmware.
- [x] Verify Noise IK establishment on ESP32 and .NET Demo.
- [x] Verify application data C# -> ESP32 and ESP32 -> C# on the real UDP path.
- [ ] Repeat hardware verification on ESP32-C3 when its Wi-Fi is available.
- [ ] Rebuild the .NET source projects after the local NuGet restore environment issue is corrected.

## Deliberately deferred

Owner-issued membership credentials, signatures, revocation and authorization are not part of this transport integration. No global PSK or shared network secret is used.
