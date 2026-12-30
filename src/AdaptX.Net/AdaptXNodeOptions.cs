/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Collections.Generic;

namespace AdaptX.Net;

public enum AdaptXTransport { Udp, Http }

public sealed class AdaptXNodeOptions
{
    // If NodeId == 0, a random 64-bit NodeId will be generated in AdaptXNode constructor
    public ulong NodeId { get; init; } = 0;
    public byte DeviceClass { get; init; } = 1; // MCU_STD
    public int BindPort { get; init; } = 0;     // 0 = random
    public string StunServerHost { get; init; } = "141.147.40.125";
    public int StunServerPort { get; init; } = 3478;
    public TimeSpan TickInterval { get; init; } = TimeSpan.FromMilliseconds(50);
    public byte[]? CryptoKey { get; init; }
    public List<IPEndPoint> Seeds { get; } = new();

    // Transport: Udp (default) or Http (for CGNAT / web hosting)
    public AdaptXTransport Transport { get; init; } = AdaptXTransport.Udp;

    // HTTP transport: relay endpoint URL
    // When Transport=Http, packets are sent/received via HTTP to this relay.
    // The relay is typically an AdaptX.Beacon instance running on a web host.
    public string? HttpRelayUrl { get; init; }  // null = no HTTP relay
    public TimeSpan HttpPollInterval { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan HttpSendTimeout { get; init; } = TimeSpan.FromSeconds(5);

    // LAN zeroconf discovery (multicast beacon)
    public bool LanDiscoveryEnabled { get; init; } = true;
    public string LanMulticastAddress { get; init; } = "239.255.0.1";
    public int LanMulticastPort { get; init; } = 48000;
    public TimeSpan LanBeaconInterval { get; init; } = TimeSpan.FromSeconds(2);

    // WAN bootstrap via DNS SRV
    // SRV query: _adaptx._udp.<DnsDomain>
    // Example: _adaptx._udp.myapp.com → host:port seed nodes
    public string? DnsSrvDomain { get; init; }               // null = disabled
    public TimeSpan DnsBootstrapTimeout { get; init; } = TimeSpan.FromSeconds(3);

    // WAN bootstrap via HTTP (fallback if DNS SRV unavailable)
    // Expected response: JSON array of "ip:port" strings
    // Example: ["1.2.3.4:40000", "5.6.7.8:40000"]
    public string? HttpBootstrapUrl { get; init; }            // null = disabled
    public TimeSpan HttpBootstrapTimeout { get; init; } = TimeSpan.FromSeconds(10);

    // HTTP Beacon: registration + peer discovery
    // Node registers itself on beacon and gets peer list for bootstrap.
    // Beacon URL should point to root: "http://host:port"
    // Endpoints used: POST /api/register, POST /api/heartbeat, GET /api/peers
    public string? BeaconUrl { get; init; }                   // null = disabled
    public TimeSpan BeaconRegisterTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan BeaconHeartbeatInterval { get; init; } = TimeSpan.FromSeconds(60);

    // Legacy HTTP/DNS seed lookup is opt-in. Tracker bootstrap is the default
    // public rendezvous and must not be mixed with an unrelated seed directory.
    public string? SeedDomain { get; init; } = null;
    public int SeedPort { get; init; } = 9000;

    // Public BitTorrent HTTP(S) tracker is used only to exchange STUN-derived
    // UDP endpoints. AdaptX data traffic never passes through the tracker.
    public bool TrackerBootstrapEnabled { get; init; } = true;
    public string TrackerAnnounceUrl { get; init; } = "https://tracker.aburaya.live:443/announce";
    public string TrackerSwarmId { get; init; } = "adaptx-public-v1";
    public TimeSpan TrackerStunWaitTimeout { get; init; } = TimeSpan.FromSeconds(15);
    // Opt-in diagnostic override; 0 follows the tracker-provided interval.
    // Values below 60 are ignored to avoid excessive public tracker requests.
    public int TrackerRefreshIntervalOverrideSeconds { get; init; } = 0;

    // MQTT bootstrap (primary zero-server rendezvous with 30 retained slots,
    // LWT auto-cleanup on abrupt disconnect, and simultaneous NAT punch signaling).
    // Works alongside BitTorrent tracker fallback.
    public bool MqttBootstrapEnabled { get; init; } = true;
    public List<string> MqttBrokers { get; } = ["broker.hivemq.com:8883", "broker.emqx.io:8883"];
    public bool MqttUseTls { get; init; } = true;
}
