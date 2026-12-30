/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Text;
using AdaptX.Demo;
using AdaptX.Net;

Console.OutputEncoding = Encoding.UTF8;
Console.Title = "ADAPT-X Demo";

AdaptXLogger.Separator("ADAPT-X P2P Node — Demo Console");
AdaptXLogger.Log(LogCategory.System, "Starting...");
AdaptXLogger.Log(LogCategory.System, "Commands: demo | sockets | vnet-sock | vnet-discover | multihop | node | send | sendnode | status | beacon | quit | help");

var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

// ═══════════════════════════════════════════
// Main loop
// ═══════════════════════════════════════════
DemoNode? activeNode = null;
Task? statsTask = null;
string? beaconUrl = null; // MQTT-only discovery; HTTPS Beacon is intentionally disabled.
string? relayUrl = null;

while (!cts.IsCancellationRequested)
{
    Console.ForegroundColor = ConsoleColor.DarkCyan;
    Console.Write("\n  adaptx> ");
    Console.ResetColor();

    string? input = Console.ReadLine();
    if (input == null)
    {
        // stdin closed — keep node running in idle mode
        await Task.Delay(500, cts.Token);
        continue;
    }

    input = input.Trim().TrimStart('\uFEFF', '\u200B');
    if (string.IsNullOrWhiteSpace(input)) continue;

    string[] parts = input.Split(' ', StringSplitOptions.RemoveEmptyEntries);
    string cmd = parts[0].ToLower();

    try
    {
        switch (cmd)
        {
            case "demo":
                await DemoScenario.RunAsync(cts.Token);
                break;

            case "sockets":
                await DemoScenario.RunSocketsAsync(cts.Token);
                break;

            case "vnet-sock":
            case "vnet-sockets":
                await DemoScenario.RunVnetSocketsAsync(cts.Token);
                break;

            case "vnet-discover":
            case "vnet-disc":
                await DemoScenario.RunVnetDiscoveryAsync(cts.Token);
                break;
            case "zero-config":
            case "zc":
            {
                int zcCount = parts.Length > 1 && int.TryParse(parts[1], out int zc1) ? zc1 : 5;
                if (zcCount < 2) zcCount = 2;
                if (zcCount > 50) zcCount = 50;
                await DemoScenario.RunZeroConfigAsync(
                    GetScenarioCryptoKey(),
                    zcCount,
                    cts.Token);
                break;
            }

            case "multihop":
            {
                // Optional argument: multihop [nodeCount] [testPairs]
                // e.g. "multihop 200" or "multihop 200 50"
                int mhCount = parts.Length > 1 && int.TryParse(parts[1], out int p1) ? p1 : 200;
                int mhPairs = parts.Length > 2 && int.TryParse(parts[2], out int p2) ? p2 : 50;
                if (mhCount < 2)   mhCount = 2;
                if (mhCount > 500) mhCount = 500;
                if (mhPairs < 1)   mhPairs = 1;
                if (mhPairs > mhCount / 2) mhPairs = Math.Max(1, mhCount / 2);
                await DemoScenario.RunMultiHopNodeIdAsync(
                    GetScenarioCryptoKey(),
                    mhCount, mhPairs,
                    cts.Token);
                break;
            }

            case "node":
                if (activeNode != null)
                {
                    AdaptXLogger.Log(LogCategory.System, "Node already running. Use 'stop' first.");
                    break;
                }
                // If beacon URL provided as argument: node https://adaptx.bsite.net
                string? nodeBeaconUrl = beaconUrl;
                if (parts.Length > 1 && (parts[1].StartsWith("http://") || parts[1].StartsWith("https://")))
                {
                    nodeBeaconUrl = parts[1];
                    AdaptXLogger.Log(LogCategory.System, $"Using beacon: {nodeBeaconUrl}");
                }
                activeNode = CreateInteractiveNode(parts, nodeBeaconUrl, relayUrl);
                statsTask = RunStatsLoop(activeNode, cts.Token);
                await activeNode.BootstrapAsync(cts.Token);
                break;

            case "join":
                if (activeNode == null) { PrintNoNode(); break; }
                if (parts.Length < 2) { AdaptXLogger.Log(LogCategory.System, "Usage: join <vnet_hex>"); break; }
                uint vnetId = Convert.ToUInt32(parts[1], 16);
                activeNode.JoinVnet(vnetId);
                break;

            case "send":
                if (activeNode == null) { PrintNoNode(); break; }
                if (parts.Length < 3) { AdaptXLogger.Log(LogCategory.System, "Usage: send <holo_hex> <message>"); break; }
                // Parse 128-bit HoloID: accept 32-char hex (hi+lo) or 16-char hex (lo only, hi=0)
                ulong destHoloLo, destHoloHi;
                string holoHex = parts[1].TrimStart('0', 'x', 'X');
                if (holoHex.Length > 16) {
                    destHoloHi = Convert.ToUInt64(holoHex[..^16].PadLeft(16, '0'), 16);
                    destHoloLo = Convert.ToUInt64(holoHex[^16..], 16);
                } else {
                    destHoloLo = Convert.ToUInt64(holoHex.PadLeft(16, '0'), 16);
                    destHoloHi = 0;
                }
                string msg = string.Join(' ', parts[2..]);
                await activeNode.SendAsync((destHoloLo, destHoloHi), msg);
                break;

            case "sendnode":
                if (activeNode == null) { PrintNoNode(); break; }
                if (parts.Length < 3) { AdaptXLogger.Log(LogCategory.System, "Usage: sendnode <node_id_hex> <message>"); break; }
                ulong targetNodeId = Convert.ToUInt64(parts[1].TrimStart('0', 'x', 'X'), 16);
                string nodeMessage = string.Join(' ', parts[2..]);
                await activeNode.SendToNodeAsync(targetNodeId, nodeMessage);
                break;

            case "broadcast":
            case "bcast":
                if (activeNode == null) { PrintNoNode(); break; }
                if (parts.Length < 3) { AdaptXLogger.Log(LogCategory.System, "Usage: broadcast <vnet_hex> <message>"); break; }
                uint bcastVnet = Convert.ToUInt32(parts[1], 16);
                string bcastMsg = string.Join(' ', parts[2..]);
                activeNode.Broadcast(bcastVnet, bcastMsg);
                break;

            case "seed":
                if (activeNode == null) { PrintNoNode(); break; }
                if (parts.Length < 2) { AdaptXLogger.Log(LogCategory.System, "Usage: seed <ip:port>"); break; }
                if (IPEndPoint.TryParse(parts[1], out var seedEp))
                    activeNode.AddSeed(seedEp);
                else
                    AdaptXLogger.Log(LogCategory.System, $"Invalid endpoint: {parts[1]}");
                break;

            case "beacon":
                if (parts.Length < 2)
                {
                    beaconUrl = null;
                    AdaptXLogger.Log(LogCategory.System, "Beacon disabled (use: beacon <url>)");
                }
                else
                {
                    beaconUrl = parts[1];
                    AdaptXLogger.Log(LogCategory.System, $"Beacon set: {beaconUrl}");
                }
                break;

            case "relay":
                if (parts.Length < 2)
                {
                    relayUrl = null;
                    AdaptXLogger.Log(LogCategory.System, "HTTP relay disabled (use: relay <url>)");
                }
                else
                {
                    relayUrl = parts[1];
                    AdaptXLogger.Log(LogCategory.System, $"HTTP relay set: {relayUrl}");
                }
                break;

            case "sock":
                if (activeNode == null) { PrintNoNode(); break; }
                if (parts.Length < 2)
                {
                    AdaptXLogger.Log(LogCategory.System, $"Sockets: {activeNode.Node.SockCount}");
                    break;
                }
                string sockCmd = parts[1].ToLower();
                if (sockCmd == "connect" && parts.Length >= 3)
                {
                    string peerHex = parts[2].TrimStart('0', 'x', 'X');
                    ulong pLo = 0, pHi = 0;
                    if (peerHex.Length > 16)
                    {
                        pHi = Convert.ToUInt64(peerHex[..^16].PadLeft(16, '0'), 16);
                        pLo = Convert.ToUInt64(peerHex[^16..], 16);
                    }
                    else
                    {
                        pLo = Convert.ToUInt64(peerHex.PadLeft(16, '0'), 16);
                    }
                    ushort dPort = parts.Length >= 4 ? ushort.Parse(parts[3]) : (ushort)0;
                    int cfd = activeNode.Node.SockSocket();
                    if (cfd < 0) { AdaptXLogger.Log(LogCategory.System, "sock socket() failed"); break; }
                    int rc = activeNode.Node.SockConnect(cfd, (pLo, pHi), dPort);
                    if (rc == 0)
                        AdaptXLogger.Log(LogCategory.System, $"sock connect fd={cfd} → {peerHex}:{dPort} (state={activeNode.Node.SockGetState(cfd)})");
                    else
                    { AdaptXLogger.Log(LogCategory.System, "sock connect failed"); activeNode.Node.SockClose(cfd); }
                }
                else if (sockCmd == "listen" && parts.Length >= 3)
                {
                    ushort port = ushort.Parse(parts[2]);
                    int lfd = activeNode.Node.SockSocket();
                    if (lfd < 0) { AdaptXLogger.Log(LogCategory.System, "sock socket() failed"); break; }
                    int rc = activeNode.Node.SockListen(lfd, port);
                    if (rc == 0)
                        AdaptXLogger.Log(LogCategory.System, $"sock listen fd={lfd} port={port}");
                    else
                    { AdaptXLogger.Log(LogCategory.System, "sock listen failed"); activeNode.Node.SockClose(lfd); }
                }
                else if (sockCmd == "accept" && parts.Length >= 3)
                {
                    int lfd = int.Parse(parts[2]);
                    int afd = activeNode.Node.SockAccept(lfd);
                    if (afd >= 0)
                        AdaptXLogger.Log(LogCategory.System, $"sock accept fd={afd} (state={activeNode.Node.SockGetState(afd)})");
                    else
                        AdaptXLogger.Log(LogCategory.System, "sock accept: no pending connections");
                }
                else if (sockCmd == "write" && parts.Length >= 4)
                {
                    int wfd = int.Parse(parts[2]);
                    string text = string.Join(' ', parts[3..]);
                    byte[] payload = System.Text.Encoding.UTF8.GetBytes(text);
                    int sent = activeNode.Node.SockWrite(wfd, payload);
                    AdaptXLogger.Log(LogCategory.System, $"sock write fd={wfd}: {sent} bytes");
                }
                else if (sockCmd == "read" && parts.Length >= 3)
                {
                    int rfd = int.Parse(parts[2]);
                    byte[]? data = activeNode.Node.SockRead(rfd);
                    if (data != null && data.Length > 0)
                        AdaptXLogger.Log(LogCategory.System, $"sock read fd={rfd}: [{data.Length}B] {System.Text.Encoding.UTF8.GetString(data)}");
                    else
                        AdaptXLogger.Log(LogCategory.System, $"sock read fd={rfd}: no data");
                }
                else if (sockCmd == "state" && parts.Length >= 3)
                {
                    int sfd = int.Parse(parts[2]);
                    int st = activeNode.Node.SockGetState(sfd);
                    string sn = st switch { 0=>"CLOSED", 1=>"LISTENING", 2=>"CONNECTING", 3=>"CONNECTED", 4=>"CLOSING", _=>$"?{st}" };
                    AdaptXLogger.Log(LogCategory.System, $"sock state fd={sfd}: {sn}");
                }
                else if (sockCmd == "close" && parts.Length >= 3)
                {
                    int clfd = int.Parse(parts[2]);
                    activeNode.Node.SockClose(clfd);
                    AdaptXLogger.Log(LogCategory.System, $"sock close fd={clfd}");
                }
                else
                {
                    AdaptXLogger.Log(LogCategory.System, "Usage: sock connect|listen|accept|write|read|state|close");
                }
                break;

            case "status":
                if (activeNode == null) { PrintNoNode(); break; }
                activeNode.PrintStatus();
                break;

            case "myid":
                if (activeNode == null) { PrintNoNode(); break; }
                AdaptXLogger.Log(LogCategory.System, $"HoloID={activeNode.Node.HoloIdString}");
                break;

            case "stop":
                if (activeNode == null) { PrintNoNode(); break; }
                await activeNode.DisposeAsync();
                activeNode = null;
                AdaptXLogger.Log(LogCategory.System, "Node stopped.");
                break;

            case "help":
            case "?":
                PrintHelp();
                break;

            case "quit":
            case "exit":
            case "q":
                cts.Cancel();
                break;

            default:
                AdaptXLogger.Log(LogCategory.System, $"Unknown command: '{cmd}'. Type 'help' for list.");
                break;
        }
    }
    catch (OperationCanceledException) { break; }
    catch (Exception ex)
    {
        AdaptXLogger.Log(LogCategory.System, $"Error: {ex.Message}");
    }
}

if (activeNode != null)
    await activeNode.DisposeAsync();

AdaptXLogger.Log(LogCategory.System, "Goodbye.");

// ═══════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════

static byte[] GetScenarioCryptoKey()
{
    string? keyHex = Environment.GetEnvironmentVariable("ADAPTX_CRYPTO_KEY");
    if (string.IsNullOrWhiteSpace(keyHex))
        return System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
    if (keyHex.Length != 64)
        throw new ArgumentException("ADAPTX_CRYPTO_KEY must contain exactly 64 hexadecimal characters.");
    return Convert.FromHexString(keyHex);
}

static DemoNode CreateInteractiveNode(string[] parts, string? beaconUrl = null, string? relayUrl = null)
{
    // Keep the default desktop identity stable across restarts
    // updates one peer record instead of accumulating stale peer_id entries.
    // Pass an explicit nodeId when running multiple independent nodes as one user.
    bool hasExplicitNodeId = parts.Length > 1 &&
        !parts[1].StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
        !parts[1].StartsWith("https://", StringComparison.OrdinalIgnoreCase);
    ulong nodeId = hasExplicitNodeId
        ? Convert.ToUInt64(parts[1], 16)
        : LoadOrCreateDesktopNodeId();
    int port = parts.Length > 2 ? int.Parse(parts[2]) : 9000;

    byte[]? key = null;
    if (parts.Length > 3)
    {
        string keyHex = parts[3];
        if (keyHex.Length != 64)
            throw new ArgumentException("Crypto key must be exactly 64 hexadecimal characters.");
        key = Convert.FromHexString(keyHex);
    }
    else
    {
        string? keyHex = Environment.GetEnvironmentVariable("ADAPTX_CRYPTO_KEY");
        if (!string.IsNullOrWhiteSpace(keyHex))
        {
            if (keyHex.Length != 64)
                throw new ArgumentException("ADAPTX_CRYPTO_KEY must contain exactly 64 hexadecimal characters.");
            key = Convert.FromHexString(keyHex);
        }
    }

    // Relay is only enabled when explicitly requested via "relay <url>" command.
    // LAN multicast discovery is disabled for the MQTT-only experiment.
    bool isHttp = relayUrl != null;

    var opts = new AdaptXNodeOptions
    {
        NodeId              = nodeId,
        BindPort            = port,
        CryptoKey           = string.Equals(Environment.GetEnvironmentVariable("ADAPTX_DISABLE_CRYPTO"), "1", StringComparison.Ordinal) ? null : key,
        LanDiscoveryEnabled = false,
        StunServerHost      = "141.147.40.125",
        StunServerPort      = 3478,
        Transport           = isHttp ? AdaptXTransport.Http : AdaptXTransport.Udp,
        HttpRelayUrl        = relayUrl,
        BeaconUrl           = beaconUrl,
        MqttSwarmId = Environment.GetEnvironmentVariable("ADAPTX_MQTT_SWARM_ID") ?? "adaptx-mqtt-local-csharp-test-v1",
        MqttAdvertiseLocalEndpoint = string.Equals(Environment.GetEnvironmentVariable("ADAPTX_MQTT_ADVERTISE_LOCAL"), "1", StringComparison.Ordinal),
        HttpBootstrapUrl    = isHttp && relayUrl != null ? $"{relayUrl.TrimEnd('/')}/seeds.json" : null,
    };

    return new DemoNode(opts, $"NODE-{nodeId & 0xFFFF:X4}");
}

static ulong LoadOrCreateDesktopNodeId()
{
    string directory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AdaptX");
    string path = Path.Combine(directory, "node-id.txt");

    try
    {
        if (File.Exists(path) &&
            ulong.TryParse(File.ReadAllText(path).Trim(),
                System.Globalization.NumberStyles.HexNumber,
                System.Globalization.CultureInfo.InvariantCulture, out ulong saved) &&
            saved != 0)
            return saved;

        byte[] bytes = System.Security.Cryptography.RandomNumberGenerator.GetBytes(8);
        ulong created = BitConverter.ToUInt64(bytes);
        if (created == 0) created = 1;

        Directory.CreateDirectory(directory);
        File.WriteAllText(path, created.ToString("X16",
            System.Globalization.CultureInfo.InvariantCulture));
        return created;
    }
    catch (Exception ex)
    {
        AdaptXLogger.Log(LogCategory.System,
            $"Could not persist desktop NodeId ({ex.Message}); using a temporary identity.");
        byte[] bytes = System.Security.Cryptography.RandomNumberGenerator.GetBytes(8);
        ulong temporary = BitConverter.ToUInt64(bytes);
        return temporary == 0 ? 1UL : temporary;
    }
}

static async Task RunStatsLoop(DemoNode node, CancellationToken ct)
{
    while (!ct.IsCancellationRequested)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(10), ct);
            node.PrintStatus();
        }
        catch (OperationCanceledException) { break; }
    }
}

static void PrintNoNode()
    => AdaptXLogger.Log(LogCategory.System, "No active node. Use 'node [nodeId_hex] [port]' to start one.");

static void PrintHelp()
{
    AdaptXLogger.Separator("Available Commands");
    var cmds = new[]
    {
        ("demo",                    "Run automated P2P demo (2 nodes, LAN, VNET, crypto)"),
        ("sockets",                 "Socket test: server listen + client connect + data round-trip"),
        ("zero-config [N]",         "Zero-config LAN auto-discovery test (default: 5 nodes)"),
        ("multihop [N] [pairs]",    "Run multi-hop routing test (default: 200 nodes, 50 pairs)"),
        ("node [id_hex] [port]",    "Start interactive node (random id/port if omitted)"),
        ("stop",                    "Stop active node"),
        ("join <vnet_hex>",         "Join a VNET"),
        ("send <holo_hex> <text>",  "Send encrypted direct message"),
        ("sendnode <node_id> <text>", "Send by stable NodeID (plaintext if crypto disabled)"),
        ("broadcast <vnet> <text>", "Broadcast to VNET"),
        ("seed <ip:port>",          "Add WAN seed node"),
        ("beacon [url]",            "Set beacon URL (register + heartbeat)"),
        ("relay [url]",             "Set HTTP relay URL (HTTP transport mode)"),
        ("sock connect|listen|...", "BSD socket API (connect/listen/accept/write/read/state/close)"),
        ("myid",                     "Show HoloID"),
        ("status",                  "Print node status"),
        ("help",                    "Show this help"),
        ("quit",                    "Exit"),
    };
    foreach (var (c, d) in cmds)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write($"  {c,-30}");
        Console.ForegroundColor = ConsoleColor.Gray;
        Console.WriteLine(d);
    }
    Console.ResetColor();
}
