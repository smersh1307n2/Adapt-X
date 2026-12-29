<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# AdaptX BitTorrent UDP Tracker Probe

A small .NET 9 console test for evaluating public BitTorrent UDP trackers as a lightweight rendezvous directory for AdaptX.

## What it tests

- DNS resolution of public UDP tracker hostnames.
- BEP 15 `connect` handshake.
- BEP 15 `announce` request/response.
- Compact IPv4/IPv6 peer endpoint parsing.
- Round-trip time, tracker interval, seeders/leechers, timeouts and protocol errors.
- Whether a tracker preserves and returns an arbitrary announced port.

No torrent payload is downloaded and no AdaptX Beacon configuration is changed.

## Run

```powershell
dotnet run --project .\tests\BitTorrentUdpTrackerProbe\BitTorrentUdpTrackerProbe.csproj -- --port 33331 --swarm adaptx-lab-01
```

Run a second instance with the same `--swarm` label and a different port:

```powershell
dotnet run --project .\tests\BitTorrentUdpTrackerProbe\BitTorrentUdpTrackerProbe.csproj -- --port 33332 --swarm adaptx-lab-01
```

The second announce should receive the first advertised endpoint if the tracker stores and returns it.\n\nTo leave a UDP test listener running after announce (for a remote test), add:\n\n```powershell\ndotnet run --project .\\tests\\BitTorrentUdpTrackerProbe\\BitTorrentUdpTrackerProbe.csproj -- --port 33331 --swarm adaptx-lab-01 --listen-seconds 300\n```\n\nFrom another Internet connection, send a UDP ping to the public endpoint returned by the tracker:\n\n```powershell\ndotnet run --project .\\tests\\BitTorrentUdpTrackerProbe\\BitTorrentUdpTrackerProbe.csproj -- --probe 203.0.113.10:33331\n```\n\nReplace the example address with the actual public IP and port. The listener replies with `ADAPTX-UDP-PONG`.

## Options

- `--port 6881`: port advertised to the tracker (1..65535).
- `--swarm <label>`: deterministic isolated test swarm label. Use the same label across instances; use a new label for each experiment.
- `--timeout-ms 2500`: timeout per UDP request.
- `--retries 1`: retry count.
- `--num-want 20`: requested peer count.\n- `--listen-seconds 300`: after announce, bind an IPv4 UDP listener to the advertised port and answer test PING packets for the given duration.\n- `--probe <ip:port>`: send one direct UDP PING and expect PONG; skips tracker announce.
- `--trackers "udp://host1:port/announce;udp://host2:port/announce"`: custom tracker list.

## Interpretation

A successful connect + announce proves that the tracker accepts BEP 15 traffic from this network. If a second instance receives the first instance's advertised endpoint, the tracker can act as a small address directory and preserves the announced port.

This does **not** prove that the returned endpoint is reachable over UDP. BitTorrent trackers normally return TCP peer endpoints, but the tracker protocol carries the port as a number and does not identify the transport expected by the application. Actual AdaptX UDP reachability must be tested separately with a UDP listener and, ideally, a second device on another Internet connection. NAT/firewall restrictions can still prevent direct inbound connectivity.

## Initial tracker set

- `udp://open.demonii.com:1337/announce`
- `udp://tracker.opentrackr.org:1337/announce`
- `udp://open.stealth.si:80/announce`
- `udp://tracker.torrent.eu.org:451/announce`
- `udp://exodus.desync.com:6969/announce`

Public trackers can disappear, rate-limit or block unusual announce patterns. Respect the interval returned by each tracker; do not poll aggressively.

Protocol reference: [BEP 15 — UDP Tracker Protocol](https://www.bittorrent.org/beps/bep_0015.html).
