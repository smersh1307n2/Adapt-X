/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.HttpOverrides;
using AdaptX.Net;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownNetworks.Clear();
    options.KnownProxies.Clear();
});

builder.Services.AddSingleton<BeaconNode>();
var app = builder.Build();

string? seedDomain = builder.Configuration["AdaptX:SeedDomain"]
    ?? Environment.GetEnvironmentVariable("ADAPTX_SEED_DOMAIN")
    ?? "adaptx.bsite.net";
int seedPort = int.TryParse(builder.Configuration["AdaptX:SeedPort"], out var sp) ? sp
    : int.TryParse(Environment.GetEnvironmentVariable("ADAPTX_SEED_PORT"), out var spe) ? spe
    : 9000;
string[]? configSeeds = builder.Configuration.GetSection("AdaptX:Seeds").Get<string[]>()
    ?? Environment.GetEnvironmentVariable("ADAPTX_SEEDS")?.Split(';', StringSplitOptions.RemoveEmptyEntries);

app.UseForwardedHeaders();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/error");
}

app.MapGet("/error", () => Results.Content(
    "<h1>Beacon Error</h1><p>Check stdout logs for details.</p>", "text/html"));

BeaconNode? beacon = null;
try
{
    beacon = app.Services.GetRequiredService<BeaconNode>();
    if (configSeeds != null)
    {
        foreach (string seed in configSeeds)
        {
            string[] parts = seed.Trim().Split(':');
            string addr = parts.Length >= 2 ? seed.Trim() : $"{seed.Trim()}:{seedPort}";
            beacon.RegisterPeer($"config-seed-{addr}", addr, 4, true);
            Console.WriteLine($"[Beacon] Config seed loaded: {addr}");
        }
    }
    beacon.RegisterSelfSeed(seedDomain, seedPort);
    beacon.Start();
    Console.WriteLine($"[Beacon] Started successfully | SeedDomain={seedDomain}:{seedPort}");
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[Beacon] Startup FAILED: {ex.GetType().Name}: {ex.Message}");
    Console.Error.WriteLine(ex.StackTrace);
}

// CORS
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["Access-Control-Allow-Origin"] = "*";
    ctx.Response.Headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
    ctx.Response.Headers["Access-Control-Allow-Headers"] = "Content-Type";
    if (ctx.Request.Method == "OPTIONS") { ctx.Response.StatusCode = 204; return; }
    await next();
});

// ═══════════════════════════════════════════════
// POST /api/send — receive packet from client node
// ═══════════════════════════════════════════════
app.MapPost("/api/send", (PacketRequest req) =>
{
    if (beacon == null) return Results.StatusCode(503);
    byte[] data = Convert.FromBase64String(req.Data);
    beacon.InjectPacket(req.From, data);
    return Results.Ok(new { status = "ok" });
});

// ═══════════════════════════════════════════════
// GET /api/poll?nodeId={id} — poll for incoming packets
// ═══════════════════════════════════════════════
app.MapGet("/api/poll", (string nodeId) =>
{
    if (beacon == null) return Results.StatusCode(503);
    var packets = beacon.DrainPackets(nodeId);
    var result = packets.Select(p => new
    {
        from = p.From != null
            ? Convert.ToBase64String(BeaconAddrHelper.EndPointToAddr(p.From))
            : "",
        to = p.To != null
            ? $"{p.To.Address}:{p.To.Port}"
            : "",
        data = Convert.ToBase64String(p.Data)
    });
    return Results.Json(new { packets = result });
});

// ═══════════════════════════════════════════════
// GET / — status page
// ═══════════════════════════════════════════════
app.MapGet("/", () => {
    if (beacon == null)
        return Results.Content("<h1>Beacon not started</h1><pre>Check logs</pre>", "text/html");
    return Results.Content(GetStatusPage(), "text/html");
});

// ═══════════════════════════════════════════════
// GET /seeds.json — seed list for HttpBootstrapUrl
// ═══════════════════════════════════════════════
app.MapGet("/seeds.json", () => {
    if (beacon?.GetPublicEndpoint() is string ep && ep != "unknown")
        return Results.Json(new[] { ep });
    return Results.Json(Array.Empty<string>());
});

// ═══════════════════════════════════════════════
// GET /api/stats — network stats
// ═══════════════════════════════════════════════
app.MapGet("/api/stats", () => {
    if (beacon == null) return Results.Json(new { status = "error", message = "Beacon not started" });
    return Results.Json(beacon.GetStats());
});

// ═══════════════════════════════════════════════
// POST /api/register — register node in beacon registry
// Body: { nodeId, address, deviceClass, hasRelay }
// ═══════════════════════════════════════════════
app.MapPost("/api/register", (RegisterRequest req) =>
{
    if (beacon == null) return Results.StatusCode(503);
    beacon.RegisterPeer(req.NodeId, req.Address, req.DeviceClass, req.HasRelay, req.SrflxAddress);
    Console.WriteLine($"[Beacon] Registered: {req.NodeId} @ {req.Address} srflx={req.SrflxAddress} dc={req.DeviceClass} relay={req.HasRelay}");
    var peers = beacon.GetActivePeers(20)
        .Where(p => p.NodeId != req.NodeId)
        .Select(p => new { p.NodeId, p.Address, p.SrflxAddress, p.DeviceClass, p.HasRelay })
        .ToList();
    return Results.Json(new { status = "registered", peers });
});

// ═══════════════════════════════════════════════
// POST /api/heartbeat — keepalive for registered nodes
// Body: { nodeId, address }
// ═══════════════════════════════════════════════
app.MapPost("/api/heartbeat", (HeartbeatRequest req) =>
{
    if (beacon == null) return Results.StatusCode(503);
    beacon.HeartbeatPeer(req.NodeId, req.Address);
    return Results.Ok(new { status = "ok" });
});

// ═══════════════════════════════════════════════
// GET /api/peers?limit={N} — list active peers for bootstrap
// Returns: { peers: [{ nodeId, address, deviceClass, hasRelay, lastSeen }] }
// ═══════════════════════════════════════════════
app.MapGet("/api/peers", (int? limit) =>
{
    if (beacon == null) return Results.Json(new { status = "error", message = "Beacon not started" });
    int maxPeers = limit ?? 20;
    var peers = beacon.GetActivePeers(maxPeers);
    return Results.Json(new { peers });
});

// ═══════════════════════════════════════════════
// POST /api/bootstrap — extended bootstrap endpoint
// Body: { nodeId, deviceClass, natType, capabilities }
// Returns: { seeds: [...], relayToken, wsEndpoint }
// ═══════════════════════════════════════════════
app.MapPost("/api/bootstrap", (BootstrapRequest req) =>
{
    if (beacon == null) return Results.StatusCode(503);
    beacon.RegisterPeer(req.NodeId, null, req.DeviceClass, false);
    var seeds = beacon.GetActivePeers(10)
        .Select(p => p.Address)
        .Where(a => a != null)
        .ToList();
    string? selfEp = beacon.GetPublicEndpoint();
    if (selfEp != null && !seeds.Contains(selfEp))
        seeds.Insert(0, selfEp);
    return Results.Json(new
    {
        seeds,
        relayToken = Convert.ToBase64String(Encoding.UTF8.GetBytes(req.NodeId ?? "")),
        wsEndpoint = (string?)null
    });
});

app.Run();

// ═══════════════════════════════════════════════
// Helpers (top-level static functions)
// ═══════════════════════════════════════════════
static string GetStatusPage() => """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ADAPT-X Beacon Node</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Consolas', monospace; background: #0a0e14; color: #c5c8c6; }
        .container { max-width: 800px; margin: 0 auto; padding: 20px; }
        h1 { color: #00d4aa; border-bottom: 1px solid #1a2332; padding-bottom: 10px; margin-bottom: 20px; }
        .card { background: #111922; border: 1px solid #1a2332; border-radius: 8px; padding: 15px 20px; margin: 10px 0; }
        .label { color: #5c6773; font-size: 12px; text-transform: uppercase; }
        .value { color: #00d4aa; font-size: 20px; font-weight: bold; margin-top: 5px; }
        .stats { display: flex; gap: 15px; flex-wrap: wrap; margin-bottom: 20px; }
        .code { background: #111922; border: 1px solid #1a2332; border-radius: 6px; padding: 15px; margin: 10px 0; font-size: 13px; color: #00d4aa; }
        .footer { margin-top: 30px; color: #5c6773; font-size: 11px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>ADAPT-X Beacon Node</h1>
        <div class="stats">
            <div class="card"><div class="label">Node ID</div><div class="value" id="nodeId">...</div></div>
            <div class="card"><div class="label">Holo ID</div><div class="value" id="holoId">...</div></div>
            <div class="card"><div class="label">Neighbors</div><div class="value" id="neighbors">...</div></div>
        </div>
        <div class="card"><div class="label">Public Endpoint</div><div class="value" id="publicEp">...</div></div>
        <div class="card"><div class="label">Connected Clients</div><div class="value" id="clients">...</div></div>
        <div class="card"><div class="label">Registered Peers</div><div class="value" id="peers">...</div></div>
        <h2 style="color:#37b5e0; margin-top:20px;">HTTP API Endpoints</h2>
        <div class="code">
            POST /api/send — send packet through beacon<br>
            GET /api/poll?nodeId={id} — poll for incoming packets<br>
            POST /api/register — register node in peer registry<br>
            POST /api/heartbeat — keepalive for registered nodes<br>
            GET /api/peers?limit={N} — list active peers for bootstrap<br>
            POST /api/bootstrap — extended bootstrap with seed list<br>
            GET /api/stats — beacon statistics<br>
            GET /seeds.json — seed list for HttpBootstrapUrl
        </div>
        <div class="footer">ADAPT-X Beacon v3.0 (Zero-Config) | UDP + HTTP transport</div>
    </div>
    <script>
        async function refresh() {
            try {
                const s = await fetch('/api/stats').then(r => r.json());
                document.getElementById('nodeId').textContent = s.node_id;
                document.getElementById('holoId').textContent = s.holo_id;
                document.getElementById('neighbors').textContent = s.neighbors;
                document.getElementById('publicEp').textContent = s.public_endpoint;
                document.getElementById('clients').textContent = s.connected_clients;
                document.getElementById('peers').textContent = s.registered_peers || 0;
            } catch(e) {}
        }
        refresh(); setInterval(refresh, 5000);
    </script>
</body>
</html>
""";

// ═══════════════════════════════════════════════
// BeaconNode — full AdaptXNode with UDP transport
// ═══════════════════════════════════════════════
public class BeaconNode : IAsyncDisposable
{
    private AdaptXNode? _node;
    private readonly ulong _nodeId;
    private string? _startupError;

    // Per-nodeId packet queues for HTTP poll
    private readonly ConcurrentDictionary<string, ConcurrentQueue<PacketOut>> _outbox = new();
    private readonly ConcurrentDictionary<string, DateTime> _knownClients = new();

    // Peer registry for bootstrap/discovery
    private readonly ConcurrentDictionary<string, PeerEntry> _peerRegistry = new();
    private const int PeerExpirySeconds = 300;

    // Fake endpoint ↔ nodeId mapping for HTTP relay routing
    private readonly ConcurrentDictionary<string, string> _epToNode = new();
    private readonly ConcurrentDictionary<string, IPEndPoint> _nodeToEp = new();
    private int _fakeEpCounter = 10000;

    // Track which client sent the most recent packet to beacon's WASM core,
    // so OnSendPacket can set correct From (sender's fake ep) in relayed responses.
    private volatile string? _lastSenderNodeId;

    public BeaconNode(ILogger<BeaconNode>? logger = null)
    {
        _nodeId = 0x4200000000000000;
        // Do NOT create AdaptXNode in constructor — WASM/Wasmtime init can fail
        // on shared hosting and crash the entire process before middleware registers.
        // Node is created lazily on first API call via EnsureNode().
        Console.WriteLine("[BeaconNode] Constructed (lazy init — P2P node will start on first request)");
    }

    private readonly object _initLock = new();
    private bool _initAttempted;

    private AdaptXNode? EnsureNode()
    {
        if (_node != null) return _node;
        lock (_initLock)
        {
            if (_initAttempted) return _node;
            _initAttempted = true;
            try
            {
                AdaptXNode? node = null;
                string mode = "none";
                try
                {
                    node = new AdaptXNode(new AdaptXNodeOptions
                    {
                        NodeId = _nodeId,
                        DeviceClass = 4,
                        Transport = AdaptXTransport.Udp,
                        BindPort = 0,
                        LanDiscoveryEnabled = false,
                        TickInterval = TimeSpan.FromMilliseconds(50),
                    });
                    mode = "UDP";
                }
                catch (Exception udpEx)
                {
                    Console.Error.WriteLine($"[BeaconNode] UDP failed: {udpEx.Message}");
                    node = null;
                }
                if (node == null)
                {
                    try
                    {
                        node = new AdaptXNode(new AdaptXNodeOptions
                        {
                            NodeId = _nodeId,
                            DeviceClass = 4,
                            Transport = AdaptXTransport.Http,
                            HttpRelayUrl = "http://localhost:5000",
                            LanDiscoveryEnabled = false,
                            TickInterval = TimeSpan.FromMilliseconds(50),
                        });
                        mode = "HTTP-only";
                    }
                    catch (Exception httpEx)
                    {
                        Console.Error.WriteLine($"[BeaconNode] HTTP also failed: {httpEx.Message}");
                        node = null;
                    }
                }
                if (node == null)
                {
                    _startupError = "WASM/P2P init failed. Beacon runs as registry-only.";
                    Console.Error.WriteLine($"[BeaconNode] {_startupError}");
                    return null;
                }
                _node = node;
                Console.WriteLine($"[BeaconNode] P2P node started in {mode} mode");
                _node.MessageReceived += msg =>
                {
                    try
                    {
                        string epKey = $"{msg.From.Address}:{msg.From.Port}";
                        if (_epToNode.TryGetValue(epKey, out var targetNodeId))
                        {
                            var queue = _outbox.GetOrAdd(targetNodeId, _ => new ConcurrentQueue<PacketOut>());
                            queue.Enqueue(new PacketOut { From = msg.From, Data = msg.Payload });
                        }
                    }
                    catch { }
                };
                _node.OnSendPacket = (data, len, ep) =>
                {
                    string epKey = $"{ep.Address}:{ep.Port}";
                    if (_epToNode.TryGetValue(epKey, out var targetNodeId))
                    {
                        byte[] copy = new byte[len];
                        Array.Copy(data, copy, len);
                        // From = sender's fake endpoint so receiver can match response to neighbor.
                        // Resolve via _lastSenderNodeId (set in InjectPacket just before WASM processed it).
                        IPEndPoint fromEp = ep;
                        if (_lastSenderNodeId != null && _nodeToEp.TryGetValue(_lastSenderNodeId, out var senderEp))
                        {
                            fromEp = senderEp;
                        }
                        var queue = _outbox.GetOrAdd(targetNodeId, _ => new ConcurrentQueue<PacketOut>());
                        queue.Enqueue(new PacketOut { From = fromEp, To = ep, Data = copy });
                        return true;
                    }
                    return false;
                };
            }
            catch (Exception ex)
            {
                _startupError = $"Lazy init failed: {ex.Message}";
                Console.Error.WriteLine($"[BeaconNode] {_startupError}");
            }
            return _node;
        }
    }

    public void Start()
    {
        // Eagerly init P2P node in background so /seeds.json responds with real endpoint
        Console.WriteLine($"[Beacon] Starting P2P node in background...");
        Task.Run(() =>
        {
            try
            {
                var node = EnsureNode();
                if (node != null)
                    Console.WriteLine($"[Beacon] P2P node ready | Public={node.PublicEndpoint}");
                else
                    Console.WriteLine($"[Beacon] P2P node failed to init (registry-only mode)");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[Beacon] Background init error: {ex.Message}");
            }
        });

        // Background peer expiry cleanup — remove dead nodes every 10s
        Task.Run(async () =>
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(10));
                var cutoff = DateTime.UtcNow.AddSeconds(-PeerExpirySeconds);
                var expired = _peerRegistry
                    .Where(p => p.Value.LastSeen != DateTime.MaxValue
                             && p.Value.LastSeen < cutoff
                             && !p.Key.StartsWith("self-seed-"))
                    .Select(p => p.Key)
                    .ToList();
                foreach (var key in expired)
                {
                    _peerRegistry.TryRemove(key, out _);
                    _outbox.TryRemove(key, out _);
                    _knownClients.TryRemove(key, out _);
                    // Clean up fake endpoint mappings
                    if (_nodeToEp.TryRemove(key, out var ep))
                        _epToNode.TryRemove($"{ep.Address}:{ep.Port}", out _);
                    Console.WriteLine($"[Beacon] Peer expired: {key}");
                }
                if (expired.Count > 0)
                    Console.WriteLine($"[Beacon] Cleaned {expired.Count} expired peers | Active: {_peerRegistry.Count}");
            }
        });
    }

    public void InjectPacket(string? fromNodeId, byte[] data)
    {
        if (fromNodeId != null)
            _knownClients.TryAdd(fromNodeId, DateTime.UtcNow);

        // Each client needs a unique fake endpoint so WASM core can route responses back.
        // Without this, all clients share IPAddress.Any:0 and responses can't be delivered.
        IPEndPoint fakeEp;
        if (fromNodeId != null)
        {
            if (!_nodeToEp.TryGetValue(fromNodeId, out fakeEp!))
            {
                int port = Interlocked.Increment(ref _fakeEpCounter);
                fakeEp = new IPEndPoint(IPAddress.Loopback, port);
                _nodeToEp[fromNodeId] = fakeEp;
                _epToNode[$"{fakeEp.Address}:{fakeEp.Port}"] = fromNodeId;
            }
        }
        else
        {
            fakeEp = new IPEndPoint(IPAddress.Any, 0);
        }

        _lastSenderNodeId = fromNodeId;

        var node = EnsureNode();
        if (node != null)
        {
            node.InjectPacket(data, fakeEp);
        }
    }

    public List<PacketOut> DrainPackets(string nodeId)
    {
        if (_outbox.TryRemove(nodeId, out var queue))
            return queue.ToList();
        return new List<PacketOut>();
    }

    public string? GetPublicEndpoint()
    {
        var ep = EnsureNode()?.PublicEndpoint;
        if (ep != null)
        {
            // Update self-seed with real public endpoint (STUN-resolved port)
            string selfId = $"self-seed-{_seedDomain}";
            if (_peerRegistry.TryGetValue(selfId, out var entry))
            {
                string realAddr = ep.ToString();
                if (entry.Address != realAddr)
                {
                    entry.Address = realAddr;
                    Console.WriteLine($"[Beacon] Self-seed updated to real endpoint: {realAddr}");
                }
            }
            return ep.ToString();
        }
        // STUN not resolved yet — return configured domain:port so /seeds.json
        // always has a valid entry for bootstrap
        return $"{_seedDomain}:{_seedPort}";
    }

    // Seed config (used to update self-seed entry after STUN resolves)
    private string _seedDomain = "adaptx.bsite.net";
    private int _seedPort = 9000;

    public object GetStats()
    {
        var node = EnsureNode();
        if (node == null)
        {
            return new
            {
                node_id = $"0x{_nodeId:X16}",
                holo_id = "not_initialized",
                local_endpoint = "unknown",
                public_endpoint = "unknown",
                neighbors = 0,
                state = "REGISTRY_ONLY",
                error = _startupError,
                connected_clients = _knownClients.Count,
                registered_peers = _peerRegistry.Count,
            };
        }
        var stats = node.GetStats();
        return new
        {
            node_id = $"0x{_nodeId:X16}",
            holo_id = node.HoloIdString,
            local_endpoint = node.LocalEndpoint?.ToString() ?? "unknown",
            public_endpoint = node.PublicEndpoint?.ToString() ?? "unknown",
            neighbors = stats.NeighborCount,
            state = stats.StateName,
            uptime_sec = (DateTime.UtcNow - DateTime.MinValue.AddSeconds(1)).TotalSeconds,
            connected_clients = _knownClients.Count,
            registered_peers = _peerRegistry.Count,
        };
    }

    public void RegisterPeer(string? nodeId, string? address, int deviceClass, bool hasRelay, string? srflxAddress = null)
    {
        if (string.IsNullOrEmpty(nodeId)) return;

        string registryAddr = address ?? "";
        if (hasRelay && !_nodeToEp.TryGetValue(nodeId, out _))
        {
            int port = Interlocked.Increment(ref _fakeEpCounter);
            var fakeEp = new IPEndPoint(IPAddress.Loopback, port);
            _nodeToEp[nodeId] = fakeEp;
            _epToNode[$"{fakeEp.Address}:{fakeEp.Port}"] = nodeId;
            registryAddr = $"{fakeEp.Address}:{fakeEp.Port}";
        }

        _peerRegistry[nodeId] = new PeerEntry
        {
            NodeId = nodeId,
            Address = registryAddr,
            SrflxAddress = srflxAddress,
            DeviceClass = deviceClass,
            HasRelay = hasRelay,
            LastSeen = DateTime.UtcNow
        };
        if (address != null)
            _knownClients.TryAdd(nodeId, DateTime.UtcNow);
    }

    public void HeartbeatPeer(string? nodeId, string? address)
    {
        if (string.IsNullOrEmpty(nodeId)) return;
        if (_peerRegistry.TryGetValue(nodeId, out var entry))
        {
            entry.LastSeen = DateTime.UtcNow;
            // Не перезаписываем fake endpoint для relay-клиентов
            if (address != null && !entry.HasRelay) entry.Address = address;
        }
        else
        {
            RegisterPeer(nodeId, address, 0, false);
        }
        _knownClients.TryAdd(nodeId, DateTime.UtcNow);
    }

    public void RegisterSelfSeed(string domain, int port)
    {
        _seedDomain = domain;
        _seedPort = port;
        string selfId = $"self-seed-{domain}";
        _peerRegistry[selfId] = new PeerEntry
        {
            NodeId = selfId,
            Address = $"{domain}:{port}",
            DeviceClass = 4,
            HasRelay = true,
            LastSeen = DateTime.MaxValue
        };
        Console.WriteLine($"[Beacon] Self-registered as seed: {domain}:{port}");
    }

    public List<PeerEntry> GetActivePeers(int limit)
    {
        var cutoff = DateTime.UtcNow.AddSeconds(-PeerExpirySeconds);
        return _peerRegistry.Values
            .Where(p => (p.LastSeen > cutoff || p.LastSeen == DateTime.MaxValue) && p.Address != null)
            .OrderByDescending(p => p.LastSeen)
            .Take(limit)
            .ToList();
    }

    public async ValueTask DisposeAsync()
    {
        var node = _node; // read without lock — safe for dispose
        if (node != null)
            await node.DisposeAsync();
    }
}

// ═══════════════════════════════════════════════
// DTOs
// ═══════════════════════════════════════════════
public record PacketRequest
{
    public string? From { get; init; }
    public string? To { get; init; }
    public string Data { get; init; } = "";
}

public class PacketOut
{
    public IPEndPoint? From { get; set; }
    public IPEndPoint? To { get; set; }
    public byte[] Data { get; set; } = Array.Empty<byte>();
}

public record RegisterRequest
{
    public string? NodeId { get; init; }
    public string? Address { get; init; }
    public string? SrflxAddress { get; init; }
    public int DeviceClass { get; init; }
    public bool HasRelay { get; init; }
}

public record HeartbeatRequest
{
    public string? NodeId { get; init; }
    public string? Address { get; init; }
}

public record BootstrapRequest
{
    public string? NodeId { get; init; }
    public int DeviceClass { get; init; }
    public string? NatType { get; init; }
    public string[]? Capabilities { get; init; }
}

public class PeerEntry
{
    public string? NodeId { get; set; }
    public string? Address { get; set; }
    public string? SrflxAddress { get; set; }
    public int DeviceClass { get; set; }
    public bool HasRelay { get; set; }
    public DateTime LastSeen { get; set; }
}

internal static class BeaconAddrHelper
{
    public static byte[] EndPointToAddr(IPEndPoint ep)
    {
        byte[] addr = new byte[6];
        byte[] ip = ep.Address.MapToIPv4().GetAddressBytes();
        Buffer.BlockCopy(ip, 0, addr, 0, 4);
        addr[4] = (byte)(ep.Port >> 8);
        addr[5] = (byte)(ep.Port & 0xFF);
        return addr;
    }
}
