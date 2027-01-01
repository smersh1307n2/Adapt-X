# AdaptX Noise Session Core — design and migration plan

Status: phases 1-6 are implemented and tested: shared session/timer core, retransmission and handshake state, peer identity/boot nonce, and active/candidate traffic-key lifecycle. Full manager migration remains in progress.
Base: `origin/main` at the start of this work; this document does not change wire format.

## 1. Goal

Move the complete Noise peer-session lifecycle into one portable C implementation used by ESP-IDF and the .NET node. The platform layers remain responsible for UDP, monotonic time, random bytes, and durable identity/trust storage. The C core owns protocol state and makes all handshake, retry, rekey, replay, and queue decisions.

This is not a request to replace the already shared Noise IK cryptographic primitives with a second implementation. The existing `adapt_x_noise.c` remains the cryptographic base during the first migration stage.

## 2. Current implementation audit

| Responsibility | ESP32 | .NET | Shared today |
|---|---|---|---|
| Noise IK cryptographic primitives | Calls core C functions | Calls the same C functions through the WASM core | Yes |
| Peer table / capacity / eviction | Static `s_noise_peers[8]` in `app_main.c` | `Dictionary<string, NoisePeerSession>` in `NoiseIkUdpTransport.cs` | No |
| HELLO identity and boot nonce | Shared C session fields/API; adapter parses `AXH1` | Shared C session slots/API; adapter parses `AXH1` | Yes (phase 5; trust persistence remains platform-specific) |
| M1/M2 duplicate handling | Shared C session cache; adapter sends cached bytes | Shared C session cache through WASM; adapter sends cached bytes | Yes (phase 2) |
| Candidate IK handshake state | Fixed state buffer inside shared session | Fixed WASM session-slot state buffer | Yes (phase 3) |
| Pending M1 retry buffer | Shared C session-owned fixed buffer | Shared C session-owned fixed buffer via WASM | Yes (phase 4) |
| Retry / timeout / maintenance decisions | Shared C session state machine | Shared C session state machine via WASM | Yes (phase 1) |
| HELLO throttle / rekey cooldown / responder TTL | Shared C session state machine | Shared C session state machine via WASM | Yes (phase 1) |
| Session key activation / old-key retention | Shared C session key slots | Shared C session slots through WASM | Yes (phase 6; platform retains only temporary crypto copies) |
| TX sequence / RX replay window | Shared C session state | Shared C session state via WASM | Yes |
| Pending plaintext queue | Fixed arrays in peer struct | Queue per peer | No |
| Durable peer pins | NVS | LocalApplicationData file | Platform-specific, correctly so |
| UDP and endpoint conversion | lwIP/socket | UdpClient/IPEndPoint | Platform-specific |

Phases 1-5 moved timer/state decisions, responder duplicate caching, candidate IK handshake-state storage, pending M1 retry storage, and remote identity/boot-nonce metadata into the common C session. Phase 6 moved active TX/RX traffic keys and candidate TX/RX keys into that same session. Both adapters stage a candidate pair and activate it only at commit; an abort or unstaged commit preserves the active pair. Deactivation wipes all four buffers. .NET uses Environment.TickCount64; ESP32 uses esp_timer_get_time()/1000. The core owns HELLO throttling, retry/backoff/timeout decisions, restart/rekey cooldowns, responder limits, sequence allocation and replay-window state.

The migration is intentionally not declared complete. Durable trust decisions/pin persistence, endpoint mapping, peer-table lifecycle, pending plaintext queues, and packet action dispatch still live in their platform adapters. These are the next ownership boundaries. The core does not yet own the entire peer table or all incoming packet decisions.

## 3. Ownership boundaries

### Shared C core owns

- Bounded peer-slot allocation and safe idle-slot eviction.
- Peer identity / remote boot nonce state.
- HELLO scheduling and validation inputs.
- Initiator election and handshake phase.
- M1 generation, exact M1 retransmission, retry limits and backoff.
- Responder duplicate-M1 detection and cached M2 retransmission.
- Candidate rekey state, separate from active traffic keys.
- Commit/abort of candidate handshake after platform trust-store decision.
- Atomic activation of new TX/RX keys.
- TX sequence allocation and RX replay-window checks/commit.
- Bounded pending plaintext queue, expiry and flush decisions.
- Session expiry / idle maintenance.
- Outgoing protocol actions and received plaintext events.

### Platform adapters own

- UDP socket creation, send and receive.
- Endpoint representation and endpoint-to-peer-key mapping.
- Monotonic clock source; the core never reads an OS clock.
- Secure random generation; the core requests bytes through an explicit input/API.
- Local static identity provisioning.
- Durable peer-pin persistence and user/admin trust policy.
- Logging and application delivery.

Bootstrap remains outside Noise. It discovers endpoints only and must not transport keys, derive secrets, or become a crypto dependency.

## 4. Proposed C API shape

The full manager API below remains the target contract. The implemented phase-1-to-6 session APIs are in core/adapt_x_noise_session.h; it uses fixed session slots for WASM and an embedded session object for ESP32. All timer APIs receive monotonic milliseconds explicitly.

```c
typedef struct adaptx_noise_manager adaptx_noise_manager_t;

typedef struct {
    uint64_t local_node_id;
    uint64_t local_boot_nonce;
    uint8_t  local_static_private[32];
    uint8_t  local_static_public[32];
    uint8_t  max_peers;             /* bounded; initially 8 */
    uint8_t  max_pending_per_peer;  /* bounded; initially 8 */
} adaptx_noise_config_t;

typedef enum {
    ADAPTX_NOISE_ACTION_SEND = 1,
    ADAPTX_NOISE_ACTION_AUTHENTICATED_IDENTITY = 2,
    ADAPTX_NOISE_ACTION_PLAINTEXT = 3,
    ADAPTX_NOISE_ACTION_DROP = 4
} adaptx_noise_action_type_t;

int32_t adaptx_noise_init(adaptx_noise_manager_t *manager,
                          const adaptx_noise_config_t *config);
void adaptx_noise_deinit(adaptx_noise_manager_t *manager);

int32_t adaptx_noise_on_datagram(adaptx_noise_manager_t *manager,
                                 const uint8_t *peer_endpoint,
                                 uint8_t endpoint_len,
                                 const uint8_t *data, uint16_t data_len,
                                 uint64_t now_ms);

int32_t adaptx_noise_tick(adaptx_noise_manager_t *manager,
                          uint64_t now_ms);

int32_t adaptx_noise_queue_plaintext(adaptx_noise_manager_t *manager,
                                     const uint8_t *peer_endpoint,
                                     uint8_t endpoint_len,
                                     const uint8_t *data, uint16_t data_len,
                                     uint64_t now_ms);

int32_t adaptx_noise_poll_action(adaptx_noise_manager_t *manager,
                                 adaptx_noise_action_t *action);

int32_t adaptx_noise_confirm_identity(adaptx_noise_manager_t *manager,
                                      uint64_t peer_node_id,
                                      const uint8_t authenticated_static[32],
                                      bool accept, uint64_t now_ms);
```

The current phase-1-to-5 implementation is smaller than this target manager API: ESP32 embeds one adaptx_noise_session_t in each of its eight static peer slots; .NET uses eight fixed C slots inside each WasmCore instance. Every Wasmtime instance has isolated linear memory and C static data, so different .NET nodes do not share session slots. This avoids heap allocation and does not expose C struct layout through WASM. The complete peer manager, action queue, and identity-confirmation API described above remain future work. Every implemented time-dependent API receives now_ms explicitly; adapters use monotonic milliseconds.

An action carries the endpoint bytes, exact datagram bytes and length, plus an action type. For authenticated identity, it carries the authenticated NodeID and static public key. The host persists/checks the pin and calls `confirm_identity`; the core does not silently trust an unauthenticated HELLO or write platform storage.

The core emits all network output through a bounded action queue. An `AUTHENTICATED_IDENTITY` action pauses candidate activation until the adapter has persisted/checked the pin and called `confirm_identity`. `on_datagram` receives 32 bytes of fresh platform RNG material so the core never imports a platform RNG and can still produce responder/initiator ephemerals. The manager is a singleton within one C module instance; callers serialize all calls and must initialize it exactly once before use.

## 5. Two-phase handshake and rekey invariants

1. HELLO is unauthenticated metadata. It may create or update a provisional peer slot, but it must not replace an active identity, active keys, replay state, or durable pin.
2. A new handshake runs in candidate state. Active TX/RX keys and counters remain usable while candidate M1/M2 is in flight.
3. An exact duplicate M1 for the current responder candidate returns the cached exact M2. It must not re-run the handshake or rotate keys.
4. A fresh M1 is not treated as a duplicate merely because it has the same peer NodeID.
5. The platform is notified only after the Noise IK authentication step yields the peer static key. The core pauses activation until the platform accepts the identity/pin decision.
6. On accepted candidate handshake, the core atomically installs both new traffic keys, resets TX sequence and RX replay window as one commit, and securely wipes old keys and candidate material.
7. On rejection, timeout, malformed packet, or failed authentication, candidate state is wiped; active keys, TX sequence and RX replay window remain unchanged.
8. A remote boot nonce change is a re-handshake hint only. It never directly destroys an active session.
9. Replay-window state is updated only after AEAD authentication succeeds. Failed tags and rejected sequence numbers do not mutate it.
10. A peer slot containing active keys or an in-flight candidate is never evicted. Idle eviction is deterministic and bounded.

## 6. Wire compatibility

The first migration must preserve the existing wire bytes and constants:
- `AXH1`: 52-byte HELLO.
- `AXM1`: NodeID prefix plus Noise IK message 1.
- `AXM2`: NodeID prefix plus Noise IK message 2.
- `AXD1`: 20-byte authenticated header, ciphertext, 16-byte tag.
- Existing NodeID encoding, nonce construction, AAD, Noise protocol name, and key direction.

No protocol version bump or packet layout change is part of this migration. Capture fixtures from both current implementations before replacing either adapter and verify byte-for-byte compatibility where deterministic inputs permit it.

## 7. Build and interop strategy

The .NET node hosts the shared C core as WASM through AdaptX.Core; the new session functions are exported from the same module, with no native DLL/P/Invoke dependency. ESP-IDF and WASM compile the shared adapt_x_node.c translation unit, which includes adapt_x_noise_session.c. The .NET project compile target tracks the new source/header and WASM regeneration has been verified using the installed WASI SDK. No separate duplicate compilation path is used.

This keeps one C implementation and one set of lifecycle tests while avoiding an extra native runtime/package on Windows. The WASM export surface and linear-memory layout must be extended deliberately; no private scratch offsets should leak into the new adapter.

A later native C ABI can be considered only if WASM is proven to be a material bottleneck. It is not required for shared semantics.

## 8. Migration sequence

1. **Baseline and fixtures:** capture current .NET/ESP32 wire constants, key directions, packet traces, retry timings, peer capacity, and current tests. Do not change runtime behavior.
2. **C state machine:** phases 1–6 now own session/timer state, exact responder retransmission cache, candidate IK handshake state, pending M1 retry storage, remote peer identity/boot-nonce metadata, and active/candidate traffic-key pairs with bounded fixed buffers; the full peer manager remains future work.
3. **Deterministic C tests:** fake clock, deterministic RNG input, packet loss, duplicate/reordered M1/M2/data, restart, rekey rejection, replay-window edge cases, queue expiry and slot pressure.
4. **ESP32 adapter:** phases 1–6 sequence/replay/timer, responder cache, candidate IK state, pending M1 retry storage, remote identity/boot-nonce state, and traffic-key lifecycle are migrated into the shared C session; UDP, NVS pin persistence, peer table, trust decisions, pending plaintext queue and Wi-Fi remain in the adapter.
5. **.NET adapter:** phases 1–6 sequence/replay/timer ownership, exact M1/M2 retransmission cache, candidate Noise IK state, pending M1 retry storage, remote identity/boot-nonce metadata, and traffic-key lifecycle are migrated through WASM; UDP, peer table, trust decisions, pending plaintext queue, and file-backed pin persistence remain in C#.
6. **Cross-platform conformance:** replay identical traces through native C tests, WASM/.NET, and ESP32 builds. Verify packet bytes and state transitions.
7. **Remove duplicate state machines:** delete the remaining C# and ESP32 candidate-handshake/key/queue lifecycle code only after parity tests pass.

### Phase 1-6 implementation and verification

- Shared C session state owns TX sequence, the 64-packet RX replay window, active/inactive state, HELLO throttling, initiator-pending state, M1 retry timestamps/count, restart cooldown/TTL, rekey backoff and responder cooldown.
- The same C session object owns active/inactive state, active TX/RX keys, candidate TX/RX keys, a candidate-key-valid marker, the exact responder M1/M2 cache, 256-byte candidate IK state, bounded 128-byte pending M1 retry buffer, remote NodeID, remote static public key, and current/pending remote boot nonces. Candidate keys are promoted only on commit; abort/deactivation wipes candidates, and deactivation wipes active keys. Neither adapter keeps persistent active traffic-key fields.
- All timer decisions use caller-supplied monotonic milliseconds. ESP32 supplies esp_timer_get_time()/1000; .NET supplies Environment.TickCount64.
- .NET accesses the same C functions through eight fixed slots per WasmCore; calls are serialized with _coreLock because Wasmtime Store is not thread-safe.
- ESP32 embeds adaptx_noise_session_t in each of its eight fixed peer slots.
- Strict native C11 test (-Wall -Wextra -Werror -pedantic): PASS, including slot and timer behavior.
- WASM rebuilt with the installed WASI SDK after phase 6; resulting adapt_x_core.wasm is 195,045 bytes.
- .NET Release build of AdaptX.Demo: PASS. Full AdaptX.sln Release test run: 86/86 passed.
- ESP-IDF 5.4 Xtensa build: PASS after phase 6. The ESP32-D0WD-V3 on COM10 was flashed during the earlier phase-1 live integration check; it was not reflashed for phases 2-6.
- Live hotspot test: ESP32 joined the PHONE Wi-Fi profile, obtained an IP, connected to the public MQTT rendezvous, and established Noise IK with the C# demo node across separate NAT networks.
- Bidirectional application data verified: C# -> ESP32 payload was logged by firmware; ESP32 -> C# payload was logged by the demo. C# demo reported State=ONLINE, two neighbors, Sent=4, Recv=2; two application messages were observed in each direction.
- Latest phase-6 firmware image is 1,011,456 bytes. The selected factory app partition is 1 MiB with 0x9100 bytes free (about 4%). The physical flash is 4 MiB while the current image header says 2 MiB; the bootloader warns but the previously flashed firmware runs. Review flash-size/partition configuration before further code growth.
- The local wifi_credentials.h selects PHONE and is intentionally ignored/untracked; credentials must not be committed.

The migration is still partial. Peer-table allocation/eviction, authenticated identity/trust decisions and durable pin persistence, endpoint mapping, pending plaintext queues and outgoing action dispatch remain platform-owned. Platform adapters temporarily copy active keys for AEAD calls and wipe those copies immediately. Do not describe this as the completed shared Noise manager.

## 9. Required tests

- Simultaneous HELLO and deterministic initiator election.
- Lost HELLO, lost M1, lost M2; exact retransmission and bounded retry.
- Duplicate M1 returns cached M2.
- Duplicate/reordered AXD1 frames; 64-packet replay-window boundaries.
- Invalid AEAD tag does not advance replay state.
- Remote peer restart while local session is active: active keys continue to work until candidate authentication succeeds.
- Failed candidate handshake and rejected pin preserve old keys and counters.
- Successful rekey changes both keys and resets sequence/replay state exactly once.
- Peer identity change in unauthenticated HELLO cannot evict or reset active session.
- Queue capacity, TTL expiry, socket send failure / retry behavior.
- Idle slot eviction never removes active or handshaking peers.
- Monotonic time wrap and large time jumps.
- C/WASM/ESP32 use the same test vectors and transition traces.

## 10. Constraints

- No heap allocation in the core.
- No sockets, FreeRTOS, NVS, filesystem, DateTime, or platform clock calls in the core.
- Explicit maximum packet, peer and queue capacities.
- Secure wipe for candidate and retired key material.
- Document thread-safety: single-owner calls per manager; adapters serialize calls. No callback re-entry.
- No change to bootstrap behavior or PSK paths.
- Do not flash hardware during migration unless explicitly requested.
- Do not commit or push unless explicitly requested.


## 11. Implementation progress - phases 1-6 shared session core

The implementation is present in core/adapt_x_noise_session.h and
core/adapt_x_noise_session.c. The same portable C session now owns transport
sequence/replay state, timer/retry decisions, responder duplicate cache, candidate
IK state, pending M1 retry storage, remote identity and active/candidate traffic keys:

- Initialization and deactivation leave TX unavailable.
- Authenticated session commit activates TX and resets TX/RX sequence state.
- TX allocation is bounded and refuses inactive/exhausted sessions.
- RX replay eligibility is checked before AEAD; replay state is committed only
  after successful authenticated decryption.
- HELLO throttle, initiator-pending state, pending M1 bytes and retry count/timestamp,
  initial-handshake timeout, active rekey backoff/limit, restart TTL/cooldown,
  responder cooldown and maintenance action selection are shared.
- Exact responder M1/M2 cache and candidate 256-byte Noise IK state are session-owned;
  active/candidate TX/RX key pairs are also session-owned, promoted only on explicit
  staged-key commit, and securely wiped on abort/deactivation.
- ESP32 uses embedded session state per peer; .NET uses fixed WASM slots.
- .NET serializes access to the Wasmtime Store through _coreLock.

The C host assertion test passes with strict C11 warnings. The WASM module was
regenerated with WASI SDK, the .NET Release test suite passed (86/86), and ESP-IDF
5.4 built the latest phase-6 firmware successfully. The earlier phase-1 live
PHONE-hotspot test flashed the ESP32, connected it to MQTT, and established Noise
IK with the C# demo across separate NAT networks; application payloads were
verified in both directions. Phases 2–4 have build/unit-test validation but have
not yet been flashed and rechecked on the board.

Remaining platform-owned state: peer table/capacity/eviction, endpoint mapping,
durable trust decisions/pin persistence, pending plaintext queues, and outgoing
action dispatch. These are the next migration boundaries. The complete shared Noise
manager is not yet implemented.


## 12. Audit of fixes already present on GitHub main

The isolated `feature/noise-session-core` worktree is based on `origin/main` at
`df96ab80e434c6dd1cacb7b4bbb60ffd45a1e221` (`Bound active Noise IK rekey retries
and bypass queue for bootstrap PONG`). The three preceding Noise hardening commits
are ancestors of that base; they were not absent and did not need a blind cherry-pick.

- `12620a8` (peer trust and UDP bootstrap): TOFU NodeID-to-static-key pinning,
  immutable endpoint identity checks, AX2 discovery-only MQTT bootstrap without
  the retired PSK tag, larger crypto scratch buffers, and pending application-data
  queues were present in the base. Durable pin storage remains platform-specific.
- `f6e00e3` (peer restart rekey): boot-nonce change detection, keep-old-session
  behavior while rekey is pending, exact M1 retry and responder M1/M2 duplicate
  cache, restart cooldown/TTL, and retry maintenance have been mapped to shared
  C session state and called by both adapters.
- `df96ab8` (bounded rekey and bootstrap PONG): 10 active-rekey retry limit,
  2-second retry/backoff after the initial attempts, 2-second restart cooldown,
  10-second pending-restart TTL, 1-second responder cooldown, and maintenance
  cancellation/expiry actions are represented in the shared C core. Bootstrap
  PONG bypass remains in the platform UDP send adapters, where packet framing and
  socket delivery belong; it is not routed into the encrypted application queue.

Regression coverage added to `core/_noise_session_test.c` verifies immutable
NodeID/static-key binding, rejection of a rotating HELLO while an active rekey is
already in flight, responder cooldown/TTL, active-rekey cancellation without
tearing down the established session, and candidate-key abort preservation.
Native strict C11 tests pass; the full .NET suite remains 86/86 passing.
