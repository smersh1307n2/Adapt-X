<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# Live experiment results

Date: 2026-12-28

Environment: Windows x64 developer PC, .NET 9 reference assemblies, real public UDP network tests.

## Basic protocol reachability

| Public tracker | Result | Observed RTT | Notes |
|---|---:|---:|---|
| `udp://open.demonii.com:1337/announce` | PASS | 746–866 ms | BEP 15 connect + announce succeeded |
| `udp://open.stealth.si:80/announce` | PASS | 226–333 ms | BEP 15 connect + announce succeeded |
| `udp://tracker.opentrackr.org:1337/announce` | TIMEOUT | — | No response within 2 × 2.5 s |

A separate first pass also observed Demonii at 828 ms and Stealth at 237 ms. Overall, 4 of the 5 tested public trackers answered from this PC/network.

## Does the tracker preserve and return an arbitrary port?

Tested using a unique info-hash derived from the label `adaptx-probe-20261228-01`:

1. Announce to Stealth with port `33331`: tracker returned `33331`.
2. Announce to Stealth again with the same info-hash and port `33332`: response contained both `33331` and `33332`.

Repeated with a different unique info-hash on Demonii:

1. Announce port `33341`: successful announce, no peers yet.
2. Announce port `33342`: response returned the earlier endpoint with port `33341`.

**Conclusion:** both Stealth and Demonii accepted the same BEP 15 announce format and stored/returned the advertised port for a later announce. This is a positive proof that they can act as a small address directory for a custom swarm identifier.

## What is not proven yet

- In the initial BEP 15 probe, returned endpoints were not contacted over UDP. The later cross-network tests below separately verify direct UDP reachability for the tested node pair.
- BEP 15 describes the returned port as a TCP peer port. Reusing it for AdaptX UDP is a deliberate convention, not standard BitTorrent semantics.
- The tracker sees the source IP but the announced port comes from the request. It does not discover the external NAT-mapped UDP port.
- Public trackers may change policy, expire peers, rate-limit, or block non-BitTorrent use.
- One developer PC/network is not enough to establish availability from Russia or from ESP32 networks.

## UDP listener self-test

The optional UDP listener and direct-probe mode were compiled and tested on loopback: listener bound to `0.0.0.0:33339`, received `ADAPTX-UDP-PING` from `127.0.0.1`, and returned `ADAPTX-UDP-PONG`. This validates the test harness only, not public inbound reachability.

## Later cross-network HTTPS rendezvous + UDP punch (2026-12-28)

A later experiment superseded the earlier "do not integrate yet" decision for the HTTPS tracker path. It used:

- HTTPS announce: `https://tracker.aburaya.live:443/announce`
- Two nodes on different Internet connections.
- Each node announced the IPv4 endpoint returned by STUN for its already-open UDP socket.
- Both nodes retrieved the other node's endpoint from the tracker.
- The same UDP sockets were then used for the existing direct punch exchange.
- Each side received 29 UDP packets; bidirectional PONG exchange passed 14/15.
- 30-second keepalive test passed.

This is a separate result from the earlier BEP 15 UDP-tracker probe above. The successful rendezvous test does not make the UDP trackers reliable; it validates the HTTPS announce + STUN endpoint + direct UDP punch sequence.

## Bootstrap pool target

Adapt-X requests up to **30 unique peer endpoints** from the tracker as bootstrap candidates. The tracker may return fewer; 30 is the client request/cap, not a guarantee that the public tracker stores exactly 30 active peers. Each online node announces its own STUN-derived endpoint and refreshes it using the tracker's interval.

The intended bootstrap population is up to **30 online nodes** that keep their UDP sockets open and can serve as entry points. Each node can retain up to 30 unique tracker endpoints in the core's bounded seed-candidate array (210 bytes for the 30 six-byte IPv4 endpoints plus lengths). The 30 endpoints are a candidate/failover pool, not 30 simultaneous links per node. Results are shuffled so newcomers spread their first contact across the pool. A newcomer sends JOIN to one selected entry point; while it remains in JOINING, the core retries the next candidate every 3 seconds if no response arrives. The responding bootstrap node returns itself first and its existing neighbors as referrals. Periodic NAT/relay probes are limited to a rotating two-peer batch, and seed PING fallback contacts one candidate at a time only when no directly reachable neighbor remains.

A JOIN response puts the responding bootstrap node in NEIGHBORS entry zero. The newcomer binds that entry to the actual UDP source address of the response; the remaining entries are referrals and do not inherit the responder's address. The newcomer can route FIND_NODE or application traffic through its directly reachable first hop while it learns more peers, then use direct UDP paths when endpoints are known. Adapt-X's own overlay can forward routed packets; the tracker itself never carries Adapt-X traffic.

The node also performs a local hairpin self-check by sending a probe to its own STUN-mapped endpoint through the same UDP socket. This diagnoses NAT loopback support without asking another node to run the test; a failed hairpin check does not imply that remote peers cannot reach the node.

## Current decision

**HTTPS tracker rendezvous is validated for the tested two-node scenario and is the path to integrate.** Keep the earlier UDP tracker measurements as historical probe results only. Do not treat an announce response alone as proof of UDP reachability; the direct punch test is the decisive check.
## Adapt-X local UDP bootstrap integration (2026-12-29)

A three-node integration test used three real AdaptXNode instances with separate bound UDP sockets on the same Windows host:

1. Existing peer C was joined through bootstrap node B.
2. Newcomer A knew only B's UDP endpoint and sent JOIN.
3. B returned NEIGHBORS with itself as entry zero and C as a referral.
4. A sent an application message to C without having C's UDP endpoint directly; B forwarded it through the existing Adapt-X overlay.
5. C received the exact application payload.

**Result: PASS.** This validates actual .NET UDP socket send/receive, JOIN/NEIGHBORS referral handling, and routed APP delivery on one host. It is not a substitute for the separate cross-network STUN/tracker/hole-punch test.

The regression suite completed with **73/73 tests passing**, including the 30-entry seed table, duplicate/overflow rejection, one-JOIN-for-30-candidates policy, WASM bootstrap exchange, and the three-node UDP referral test. The local .NET build environment currently prevents a normal MSBuild invocation; C# assemblies and the test assembly were compiled with the installed Roslyn compiler, then executed by VSTest.

## Full WAN bootstrap + bidirectional APP test (2026-12-29)

**Result: PASS.** A Windows developer PC and a GitHub-hosted Ubuntu Actions runner established a direct Adapt-X neighbor relationship over the public Internet and exchanged application payloads in both directions.

| Node | Public UDP endpoint | HoloID |
|---|---|---|
| Local Windows node | `188.0.30.251:7710` | `1B1784FB8C086CDD2D386E202C362EEB` |
| GitHub Actions node | `172.210.151.16:38977` | `AB0B621F6BAFC03FAFCC513F0A58FC44` |

Each node kept one UDP socket open for STUN, JOIN/punch traffic, keepalive, and application packets; the resulting STUN-derived endpoint was announced separately over HTTPS to the tracker. A fresh test-only tracker swarm (`adaptx-wan-app-probe-v3`) avoided stale endpoints from earlier Actions runs.

Both nodes reached `ONLINE` with `Neighbors=1`; packet receive/transmit counters continued increasing during the observation window. The local node's final observed counters included `PktRx=129`, `PktTx=133`, `Sent=1`, `Recv=1`. The Actions node reported `PktRx=181`, `PktTx=148`, `Sent=1`, `Recv=1`.

| Direction | Application payload | Receiver evidence |
|---|---|---|
| Local → Actions | `ADAPTX-WAN-LOCAL-TO-ACTIONS` | Actions log: received 27-byte message from `188.0.30.251:7710`; `Recv=1` |
| Actions → Local | `ADAPTX-WAN-ACTIONS-TO-LOCAL` | Local log: received 27-byte message from `172.210.151.16:38977`; `Recv=1` |

Both sender logs reported `SendAsync: sent`. Both receivers logged the exact corresponding payload. This verifies more than tracker discovery or UDP PING/PONG: the normal Adapt-X application-message path delivered payloads in both directions.

The controlled probe set `ADAPTX_TRACKER_REFRESH_OVERRIDE_SECONDS=60` because the public tracker returned an interval around 29–33 minutes, too long for a short smoke test. The default remains unchanged: with no override, Adapt-X honors the interval returned by the tracker. The test also used an isolated swarm ID; neither setting is required for ordinary deployments.

- GitHub Actions workflow run: [`52457197802`](https://github.com/smersh1307n2/Adapt-X/actions/runs/52457197802) — completed successfully.
- WAN diagnostics artifact: `adaptx-wan-bootstrap-52457197802`.
- CI run for the same source revision: `52457197597` — tests and solution build passed.
- Source/workflow revision: [`1013f972`](https://github.com/smersh1307n2/Adapt-X/commit/1013f97204c4a266d88e7dbce98db257f5d3d2d9).

This validates the tested Windows ↔ GitHub Actions network pair. It does not establish universal NAT compatibility or reachability from every ISP, country, or ESP32 network; those remain separate test targets.
