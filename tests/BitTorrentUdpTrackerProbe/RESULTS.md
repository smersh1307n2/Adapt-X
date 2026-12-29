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

- The returned endpoints were not contacted over UDP. Inbound UDP reachability through NAT/firewall remains untested.
- BEP 15 describes the returned port as a TCP peer port. Reusing it for AdaptX UDP is a deliberate convention, not standard BitTorrent semantics.
- The tracker sees the source IP but the announced port comes from the request. It does not discover the external NAT-mapped UDP port.
- Public trackers may change policy, expire peers, rate-limit, or block non-BitTorrent use.
- One developer PC/network is not enough to establish availability from Russia or from ESP32 networks.

## UDP listener self-test\n\nThe optional UDP listener and direct-probe mode were compiled and tested on loopback: listener bound to `0.0.0.0:33339`, received `ADAPTX-UDP-PING` from `127.0.0.1`, and returned `ADAPTX-UDP-PONG`. This validates the test harness only, not public inbound reachability.\n\n## Current decision

**Keep investigating; do not integrate into AdaptX yet.** The address-directory part works. The next decisive test is two real AdaptX-like UDP listeners on different Internet connections, each announcing its listening port, then sending a direct UDP packet to the peer endpoint returned by the tracker.
