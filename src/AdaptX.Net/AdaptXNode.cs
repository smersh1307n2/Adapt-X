/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Net.Sockets;
using System.Linq;
using AdaptX.Core;

namespace AdaptX.Net;

/// <summary>
/// High-level AdaptX P2P node for real UDP networking.
/// - Embeds WASM core via AdaptX.Core
/// - Handles STUN, punch, relay, crypto
/// - LAN zeroconf discovery (multicast beacon)
/// - Exposes events for received messages and public address changes
///
/// Example:
/// <code>
/// var node = new AdaptXNode(new AdaptXNodeOptions
/// {
///     NodeId = 0xAABBCCDDEEFF0011,
///     BindPort = 40000,
///     StunServerHost = "141.147.40.125",
///     StunServerPort = 3478,
///     CryptoKey = Enumerable.Range(0, 32).Select(i => (byte)(0xAB ^ i)).ToArray()
/// });
///
/// node.PublicAddressChanged += ep => Console.WriteLine($"Public: {ep}");
/// node.MessageReceived += msg => Console.WriteLine($"{msg.From}: {msg.Payload.Length} bytes");
///
/// node.JoinVnet(0x1234);
/// await node.SendAsync(peerHolo, Encoding.UTF8.GetBytes("hello"));
/// </code>
///
/// Zeroconfig scenario (LAN auto-discovery + WAN bootstrap):
/// <code>
/// var node = new AdaptXNode(new AdaptXNodeOptions
/// {
///     NodeId    = 0x2222,
///     BindPort  = 0,                        // random port
///     // WAN bootstrap via DNS SRV (_adaptx._udp.myapp.com)
///     DnsSrvDomain   = "myapp.com",
///     // WAN bootstrap via HTTP fallback
///     HttpBootstrapUrl = "https://bootstrap.myapp.com/seeds.json",
///     // LAN zeroconf (auto, enabled by default)
///     LanDiscoveryEnabled = true,
/// });
/// // Triggers DNS SRV + HTTP bootstrap in background
/// await node.BootstrapAsync();
/// node.PublicAddressChanged += ep => Console.WriteLine($"Public: {ep}");
/// node.MessageReceived      += msg => Console.WriteLine($"{msg.From}: {msg.Payload.Length}B");
/// node.JoinVnet(0xABCD);
/// </code>
/// </summary>
public sealed class AdaptXNode : IAsyncDisposable
{
    private readonly WasmCore _core;
    private readonly object _coreLock = new();
    private readonly AdaptXNodeOptions _options;
    private readonly ulong _nodeId;
    private readonly bool _isHttpTransport;
    private readonly string? _httpRelayUrl;
    private readonly int _ncPtr;
    private const int NAT_UNKNOWN = 0, NAT_NONE = 1, NAT_FULL_CONE = 2, NAT_RESTRICTED = 3, NAT_SYMMETRIC = 4;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _punchOpenPeers = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _relayFallbackPeers = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (ulong lo, ulong hi, DateTime startedAt)> _epToHolo = new();
    private readonly UdpClient? _udp;
    private readonly UdpClient? _lanUdp;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private readonly Task _rxLoop;
    private readonly Task? _lanRxLoop;
    private readonly Task? _beaconHeartbeatLoop;
    private readonly int _nodePtr;
    private readonly int _wireBuf;
    private readonly int _wireBufSize;

    // Profile-dependent buffer layout (read from WASM at startup).
    // Desktop: MAX_PACKET=512, MISC_OFFSET=1800
    // ESP32:   MAX_PACKET=256, MISC_OFFSET=900
    private readonly int _maxPacket;
    private readonly int _addrSize;
    private readonly int _miscOffset;
    private readonly int _outboxSize;
    private readonly int _dataOutboxSize;
    private readonly int _outgoingSlotOffset;
    private readonly int _deliveredSlotOffset;
    private readonly int _rxDataOffset;
    private readonly int _rxFromOffset;
    private readonly int _stunReqOffset;
    private readonly int _outgoingDataLenOffset;
    private readonly int _nodeMapGetAllOffset;

    // NodeID → HoloID resolve cache (v8.1)
    private readonly Dictionary<ulong, (ulong lo, ulong hi, DateTime expiry)> _holoCache = new();
    private readonly Dictionary<ulong, TaskCompletionSource<(ulong lo, ulong hi)>> _pendingResolves = new();
    private readonly SemaphoreSlim _resolveLock = new(1, 1);
    private const int ResolveCacheTtlSec = 300;
    private const int ResolveTimeoutMs   = 3000;
    private readonly byte[] _stunAddr = new byte[6];
    private IPEndPoint? _stunEndpoint;
    private IPEndPoint? _publicEndpoint;
    private IPEndPoint? _lastTrackerEndpoint; // last endpoint successfully registered
    private IPEndPoint? _lastTrackerAttemptEndpoint;
    private readonly SemaphoreSlim _trackerBootstrapLock = new(1, 1);
    private Task? _trackerRefreshTask;
    private MqttBootstrapClient? _mqttBootstrap;
    private IPEndPoint? _localEndpoint;
    private DateTime _lastLanBeacon = DateTime.MinValue.AddSeconds(1); // send first beacon immediately
    private readonly bool _cryptoEnabled;
    // Thread-safe seed deduplication (HashSet for O(1) lookup vs List.Any O(n))
    private readonly HashSet<string> _knownSeeds = new();
    // Tracker peers are staged and probed before the core sees them as neighbors.
    // The core itself expires unresponsive neighbors; this bounded table expires
    // unresponsive Tracker candidates without consuming the permanent seed slots.
    private readonly object _trackerCandidateLock = new();
    private readonly Dictionary<string, TrackerCandidate> _trackerCandidates = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTime> _trackerCandidateCooldowns = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _trackerCandidateFailures = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTime> _verifiedPeerLastPong = new(StringComparer.Ordinal);
    private int _trackerMinIntervalSeconds = 60;
    private int _trackerRetryCount;
    private const int MaxTrackerCandidates = 30;
    private const int MaxTrackerProbeAttempts = 3;
    private const int MaxTrackerCandidateCooldowns = 60;
    private static readonly TimeSpan TrackerCandidateFailureCooldown = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan VerifiedPeerTtl = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan TrackerCandidateTtl = TimeSpan.FromSeconds(90);
    private sealed class TrackerCandidate(IPEndPoint endpoint, DateTime seenUtc)
    {
        public IPEndPoint Endpoint { get; } = endpoint;
        public DateTime LastSeenUtc { get; set; } = seenUtc;
        public DateTime LastProbeUtc { get; set; } = DateTime.MinValue;
        public int Attempts { get; set; }
        public HashSet<uint> PendingProbeTimestamps { get; } = new();
    }
    private int _udpRxDiagnosticCount;
    private int _udpJoinTxDiagnosticCount;
    private int _stunKeepaliveLogCount;
    // Lock-free RX queue: RX loop enqueues raw packets, RunAsync processes them under _coreLock
    /// <summary>
    /// Симулированная задержка входящих пакетов (мс). Используется для тестирования
    /// RTT-based HoloID routing без реальной географической распределённости.
    /// При SimulatedLatencyMs > 0 пакеты задерживаются перед передачей в WASM.
    /// </summary>
    public int SimulatedLatencyMs { get; set; } = 0;

    private readonly System.Collections.Concurrent.ConcurrentQueue<(byte[] data, byte[] from, long deliverAt)> _rxQueue = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, TaskCompletionSource<bool>> _hairpinProbes = new(StringComparer.Ordinal);
    public bool? HairpinReachability { get; private set; }
    public event Action<bool>? HairpinCheckCompleted;
    private static readonly System.Net.Http.HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(5) };

    public event Action<AdaptXMessage>? MessageReceived;      // P2P APP messages (and VNET broadcasts)
    public event Action<IPEndPoint>? PublicAddressChanged;
    public event Action<IPEndPoint>? SeedDiscovered;
    public event Action<IPEndPoint>? SeedJoinSent;

    /// <summary>Interceptor: called before sending packet. Return true to consume (skip normal send).</summary>
    public Func<byte[], int, IPEndPoint, bool>? OnSendPacket { get; set; }

    /// <summary>
    /// Inject a raw packet into the RX queue for WASM core processing.
    /// Used by HTTP transport (beacon relay) to feed packets from other nodes.
    /// </summary>
    public void InjectPacket(byte[] data, IPEndPoint from)
    {
        long deliverAt = Environment.TickCount64 + SimulatedLatencyMs;
        _rxQueue.Enqueue((data, EndPointToAddr(from), deliverAt));
    }

    public ulong NodeId => _nodeId;
    public string NodeIdString => $"{_nodeId:X16}";
    /// <summary>WASM profile total outbox size (ctrl + data combined).</summary>
    public int OutboxSize => _outboxSize;
    /// <summary>WASM profile data outbox size (large slots for ROUTE/VNET/APP packets).</summary>
    public int DataOutboxSize => _dataOutboxSize;

    public (ulong lo, ulong hi) HoloId => _core.NodeGetHoloId(_nodePtr);
    public string HoloIdString => $"{HoloId.hi:X16}{HoloId.lo:X16}";
    public static (ulong lo, ulong hi) HoloFrom64(ulong lo) => (lo, 0);
    public IPEndPoint? LocalEndpoint => _localEndpoint;
    public IPEndPoint? PublicEndpoint => _publicEndpoint;

    public string GetDisplayPublic()
    {
        if (_publicEndpoint != null)
            return $"{_publicEndpoint.Address}:{_publicEndpoint.Port}";
        return "unknown";
    }

    public AdaptX.Core.AdaptXStats GetStats()
    {
        lock (_coreLock)
        {
            return _core.NodeReadStats(_nodePtr);
        }
    }

    public AdaptXNode(AdaptXNodeOptions options)
    {
        _options = options;
        _isHttpTransport = options.Transport == AdaptXTransport.Http;
        _core = new WasmCore();
        ulong nodeId = options.NodeId;
        if (nodeId == 0)
        {
            // Random 64-bit NodeId for uniqueness
            Span<byte> rnd = stackalloc byte[8];
            System.Security.Cryptography.RandomNumberGenerator.Fill(rnd);
            nodeId = BitConverter.ToUInt64(rnd);
            if (nodeId == 0) nodeId = 1; // avoid zero
        }
        _nodeId = nodeId;
        _nodePtr = _core.NodeCreate(nodeId, options.DeviceClass);
        _wireBuf = _core.WireGetBuf();
        _wireBufSize = _core.WireGetBufSize();
        if (_wireBufSize < 80)
            throw new InvalidOperationException("WASM wire buffer is too small for Tracker probes");

        // Read profile-dependent layout from WASM (Desktop vs ESP32 vs ESP32_SIM)
        _maxPacket      = _core.GetMaxPacket();
        _addrSize       = _core.GetAddrSize();
        _miscOffset     = _core.GetMiscOffset();
        _outboxSize     = Math.Max(4, _core.GetOutboxSize()); // at least 4 for rxBudget
        _dataOutboxSize = Math.Max(2, _core.GetDataOutboxSize());
        // Wire buffer layout derived from MAX_PACKET (see adapt_x_config.h comments)
        // adaptx_outgoing_t (packed): addr[ADAPTX_ADDR_SIZE] + data[MAX_PACKET] + data_len[2] + addr_len[1]
        int outgoingSlotSize    = _addrSize + _maxPacket + 2 + 1;
        int outgoingSlotPadded  = ((outgoingSlotSize + 7) / 8) * 8; // 8-byte align
        _outgoingSlotOffset     = 0;
        _deliveredSlotOffset    = outgoingSlotPadded;
        // adaptx_delivered_t (packed): from_addr[ADAPTX_ADDR_SIZE] + data[MAX_PACKET] + data_len[2]
        int deliveredSlotSize   = _addrSize + _maxPacket + 3;
        int deliveredSlotPadded = ((deliveredSlotSize + 7) / 8) * 8;
        _rxDataOffset           = _deliveredSlotOffset + deliveredSlotPadded;
        _rxFromOffset           = _rxDataOffset + _maxPacket;
        _stunReqOffset          = _miscOffset - 80;  // STUN temp buf before MISC
        _outgoingDataLenOffset  = _addrSize + _maxPacket; // data_len offset within outgoing slot
        _nodeMapGetAllOffset    = _miscOffset + 136;  // ADAPTX_MISC_NODE_MAP_OFF=136

        if (options.CryptoKey is { Length: 32 })
        {
            int keyPtr = _wireBuf + _miscOffset + 256;
            _core.WriteBytes(keyPtr, options.CryptoKey);

            // Desktop/WASM nodes are ephemeral: use a random 63-bit starting
            // counter to avoid nonce reuse across process restarts. Embedded
            // targets must reserve a durable counter range in platform NVS.
            Span<byte> counterSeed = stackalloc byte[sizeof(ulong)];
            System.Security.Cryptography.RandomNumberGenerator.Fill(counterSeed);
            ulong initialCounter = BitConverter.ToUInt64(counterSeed) & 0x7FFF_FFFF_FFFF_FFFFUL;
            if (initialCounter == 0) initialCounter = 1;

            int counterResult = _core.CryptoSetTxCounter(_nodePtr, initialCounter);
            int enableResult = counterResult == 0
                ? _core.CryptoEnable(_nodePtr, keyPtr, 32)
                : -1;
            if (counterResult != 0 || enableResult != 0)
            {
                _core.NodeDestroy(_nodePtr);
                _core.Dispose();
                throw new InvalidOperationException(
                    $"Failed to initialize node encryption (counter={counterResult}, enable={enableResult}).");
            }
            _cryptoEnabled = true;
        }

        foreach (var seed in options.Seeds)
        {
            string key = $"{seed.Address}:{seed.Port}";
            var addr = EndPointToAddr(seed);
            int addrPtr = _wireBuf + _miscOffset + 500;
            _core.WriteBytes(addrPtr, addr);
            if (_core.NodeAddSeed(_nodePtr, addrPtr, (byte)addr.Length) > 0)
                _knownSeeds.Add(key);
        }

        _httpRelayUrl = options.HttpRelayUrl ?? options.BeaconUrl;

        // NAT classify struct: offset 2100 from WireGetBuf per ZERO_CONFIG_ARCHITECTURE §9.2
        _ncPtr = _wireBuf + 2100;
        try { _core.NatClassifyInit(_ncPtr); } catch { /* ZC module may not be linked */ }

        // Always create UDP socket for STUN + LAN discovery + direct P2P.
        // HTTP relay is an additional transport, not a replacement for UDP.
        _udp = CreateUdpSocket(options.BindPort);
        if (_udp != null)
        {
            var rawLocal = (IPEndPoint?)_udp.Client.LocalEndPoint;
            IPAddress localIp = GetLocalIpAddress();
            _localEndpoint = rawLocal != null
                ? new IPEndPoint(localIp, rawLocal.Port)
                : rawLocal;

            if (_options.LanDiscoveryEnabled)
                _lanUdp = CreateLanSocket();

            ResolveStunServer();
            if (_stunEndpoint != null)
            {
                _core.IceSetStunServer(_nodePtr, _stunAddr);
                _core.IceEnable(_nodePtr, 1);
                Task.Run(async () =>
                {
                    await Task.Delay(200);
                    int reqPtr = _wireBuf + _stunReqOffset;
                    int reqLen = _core.IcePrepareRequest(_nodePtr, 0, reqPtr, 80);
                    if (reqLen > 0)
                    {
                        byte[] req = _core.ReadBytes(reqPtr, reqLen);
                        try { _udp.Send(req, reqLen, _stunEndpoint!); } catch { }
                    }
                });
            }
        }
        else
        {
            _localEndpoint = new IPEndPoint(IPAddress.Loopback, 0);
        }

        // Start receive loops — UDP always, HTTP relay as additional transport
        _rxLoop = Task.Run(ReceiveUdpLoopAsync);
        _lanRxLoop = _lanUdp != null ? Task.Run(ReceiveLanLoopAsync) : null;
        if (_isHttpTransport && !string.IsNullOrEmpty(_httpRelayUrl))
            _ = Task.Run(HttpReceiveLoopAsync);
        _loop = Task.Run(RunAsync);

        // Beacon: register + heartbeat loop
        if (options.BeaconUrl != null)
        {
            _beaconHeartbeatLoop = Task.Run(BeaconLoopAsync);
        }
    }

    /// <summary>
    /// Run WAN bootstrap (DNS SRV + HTTP). Call after construction.
    /// Seeds discovered are added automatically.
    /// </summary>
    public async Task BootstrapAsync(CancellationToken ct = default)
    {
        var seeds = await AdaptXBootstrap.ResolveAsync(_options, ct).ConfigureAwait(false);
        foreach (var seed in seeds)
            AddSeed(seed);

        // Start MQTT bootstrap immediately (does NOT wait for STUN to read slots
        // or receive NAT punch signals). BitTorrent tracker remains as fallback.
        StartMqttBootstrap();
        await BootstrapViaTrackerAsync(ct).ConfigureAwait(false);

        if (_options.BeaconUrl != null)
            await BeaconFetchPeersAsync().ConfigureAwait(false);
    }

    private void StartMqttBootstrap()
    {
        if (!_options.MqttBootstrapEnabled || _udp == null || _isHttpTransport || _mqttBootstrap != null)
            return;

        _mqttBootstrap = new MqttBootstrapClient(
            _options.MqttBrokers,
            _options.MqttUseTls,
            _options.TrackerSwarmId,
            _nodeId,
            getPublicEndpoint: () => _publicEndpoint,
            onPeerDiscovered: ep => AddTrackerSeeds([ep]),
            onPunchSignal: (ep, fromId) =>
            {
                Console.WriteLine($"[MQTT] Punch signal from {fromId} ({ep}) — sending UDP PING");
                SendDirectProbePing(ep);
                AddTrackerSeeds([ep]);
            });
        _mqttBootstrap.Start();
    }

    private void SendDirectProbePing(IPEndPoint target)
    {
        if (_udp == null) return;
        try
        {
            byte[] ping;
            int pingLen;
            uint ts = NowMs();
            lock (_coreLock)
            {
                int pingPtr = _wireBuf + _wireBufSize - 80;
                pingLen = _core.WireWritePing(
                    pingPtr, 80, (uint)(_nodeId & 0xFFFFFFFF), ts, _nodeId);
                if (pingLen <= 0) return;
                ping = _core.ReadBytes(pingPtr, pingLen);
            }
            _udp.Send(ping, pingLen, target);
        }
        catch { /* ignore transient send errors */ }
    }

    private async Task BootstrapViaTrackerAsync(CancellationToken ct)
    {
        if (!_options.TrackerBootstrapEnabled || _udp == null || _isHttpTransport ||
            string.IsNullOrWhiteSpace(_options.TrackerAnnounceUrl))
            return;

        await _trackerBootstrapLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_trackerRefreshTask != null)
                return;

            IPEndPoint? stunEndpoint = await WaitForPublicEndpointAsync(
                _options.TrackerStunWaitTimeout, ct).ConfigureAwait(false);
            if (stunEndpoint == null)
            {
                Console.WriteLine("[Tracker] STUN endpoint not ready yet; waiting in background.");
                _trackerRefreshTask = Task.Run(
                    () => TrackerWaitLoopAsync(_cts.Token));
                return;
            }

            var result = await BitTorrentTrackerBootstrap.AnnounceAsync(
                _options.TrackerAnnounceUrl, _options.TrackerSwarmId,
                stunEndpoint, _nodeId, started: true, ct).ConfigureAwait(false);

            int added = AddTrackerSeeds(result.Peers);
            _lastTrackerAttemptEndpoint = stunEndpoint;
            if (result.Succeeded)
                _lastTrackerEndpoint = stunEndpoint;
            if (result.Succeeded)
                _trackerMinIntervalSeconds = result.MinIntervalSeconds;
            int refreshSeconds = ResolveTrackerRefreshSeconds(
                result.Succeeded ? result.RefreshIntervalSeconds : 60,
                result.Succeeded ? result.MinIntervalSeconds : 60);
            Console.WriteLine(
                $"[Tracker] STUN {stunEndpoint} announced; peers={result.Peers.Count}, newCandidates={added}, " +
                $"refresh={refreshSeconds}s (tracker={result.RefreshIntervalSeconds}s, min={result.MinIntervalSeconds}s), trackerOk={result.Succeeded}");
            _trackerRefreshTask = Task.Run(
                () => TrackerRefreshLoopAsync(refreshSeconds, _cts.Token));
        }
        finally
        {
            _trackerBootstrapLock.Release();
        }
    }

    private async Task<IPEndPoint?> WaitForPublicEndpointAsync(
        TimeSpan timeout, CancellationToken ct)
    {
        if (_publicEndpoint != null)
            return _publicEndpoint;

        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (_publicEndpoint != null)
                return _publicEndpoint;
            await Task.Delay(200, ct).ConfigureAwait(false);
        }
        return _publicEndpoint;
    }

    private int AddTrackerSeeds(IEnumerable<IPEndPoint> peers)
    {
        DateTime now = DateTime.UtcNow;
        var discovered = new List<IPEndPoint>();
        lock (_trackerCandidateLock)
        {
            foreach (string expired in _trackerCandidates
                .Where(pair => now - pair.Value.LastSeenUtc > TrackerCandidateTtl)
                .Select(pair => pair.Key).ToArray())
                _trackerCandidates.Remove(expired);

            foreach (string expired in _trackerCandidateCooldowns.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToArray())
                _trackerCandidateCooldowns.Remove(expired);

            foreach (string expired in _verifiedPeerLastPong.Where(pair => now - pair.Value > VerifiedPeerTtl).Select(pair => pair.Key).ToArray())
                _verifiedPeerLastPong.Remove(expired);

            foreach (IPEndPoint peer in peers)
            {
                if (peer.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                    peer.Port is < 1 or > 65535 ||
                    (_publicEndpoint != null && _publicEndpoint.Equals(peer)))
                    continue;

                string key = $"{peer.Address}:{peer.Port}";
                if (_verifiedPeerLastPong.TryGetValue(key, out DateTime lastPong) &&
                    now - lastPong <= VerifiedPeerTtl)
                    continue;
                if (_trackerCandidateCooldowns.TryGetValue(key, out DateTime retryAfter) && now < retryAfter)
                    continue;
                if (_trackerCandidates.TryGetValue(key, out TrackerCandidate? existing))
                {
                    existing.LastSeenUtc = now;
                    // A fresh Tracker snapshot permits a bounded retry of a peer
                    // that failed the previous probe window.
                    if (existing.Attempts >= MaxTrackerProbeAttempts &&
                        now - existing.LastProbeUtc >= TimeSpan.FromSeconds(30))
                    {
                        existing.Attempts = 0;
                        existing.PendingProbeTimestamps.Clear();
                    }
                    continue;
                }

                if (_trackerCandidates.Count >= MaxTrackerCandidates)
                    continue;

                _trackerCandidates.Add(key, new TrackerCandidate(peer, now));
                discovered.Add(peer);
            }
        }

        foreach (IPEndPoint peer in discovered)
            SeedDiscovered?.Invoke(peer);

        ProbeTrackerCandidates();
        return discovered.Count;
    }

    private void ProbeTrackerCandidates()
    {
        if (_udp == null || _cts.IsCancellationRequested)
            return;

        DateTime now = DateTime.UtcNow;
        var due = new List<(TrackerCandidate Candidate, uint Timestamp)>();
        lock (_trackerCandidateLock)
        {
            foreach (TrackerCandidate candidate in _trackerCandidates.Values
                .OrderBy(c => c.LastProbeUtc).ThenBy(c => c.LastSeenUtc))
            {
                if (due.Count >= 3)
                    break;
                if (candidate.Attempts >= MaxTrackerProbeAttempts ||
                    now - candidate.LastProbeUtc < TimeSpan.FromSeconds(2))
                    continue;

                uint timestamp = NowMs();
                candidate.LastProbeUtc = now;
                candidate.Attempts++;
                candidate.PendingProbeTimestamps.Add(timestamp);
                due.Add((candidate, timestamp));
            }
        }

        foreach (var item in due)
        {
            try
            {
                byte[] ping;
                int pingLen;
                lock (_coreLock)
                {
                    // Use the reserved tail after node-map/resolve scratch; MISC+700 overlaps Node Map.
                    int pingPtr = _wireBuf + _wireBufSize - 80;
                    pingLen = _core.WireWritePing(
                        pingPtr, 80, (uint)(_nodeId & 0xFFFFFFFF), item.Timestamp, _nodeId);
                    if (pingLen <= 0)
                        continue;
                    ping = _core.ReadBytes(pingPtr, pingLen);
                }

                _udp.Send(ping, pingLen, item.Candidate.Endpoint);
                Console.WriteLine(
                    $"[Tracker] Probe {item.Candidate.Endpoint} attempt={item.Candidate.Attempts}/{MaxTrackerProbeAttempts}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Tracker] Probe send failed to {item.Candidate.Endpoint}: {ex.Message}");
            }
        }
    }

    private bool TryConfirmTrackerCandidate(byte[] packet, IPEndPoint endpoint)
    {
        // PONG = 20-byte header + 29-byte payload. Timestamp is echoed in
        // network byte order and must match one of our outstanding probes.
        if (packet.Length < 49 || packet[0] != 0x02)
            return false;

        uint timestamp = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(
            packet.AsSpan(20, 4));
        // Dual-mode UdpClient reports IPv4 senders as IPv4-mapped IPv6.
        // Tracker candidates are IPv4, so normalize before dictionary lookup.
        IPAddress address = endpoint.Address.IsIPv4MappedToIPv6
            ? endpoint.Address.MapToIPv4()
            : endpoint.Address;
        string key = $"{address}:{endpoint.Port}";
        lock (_trackerCandidateLock)
        {
            if (!_trackerCandidates.TryGetValue(key, out TrackerCandidate? candidate) ||
                !candidate.PendingProbeTimestamps.Remove(timestamp))
                return false;

            _trackerCandidates.Remove(key);
            _trackerCandidateCooldowns.Remove(key);
            _trackerCandidateFailures.Remove(key);
            _verifiedPeerLastPong[key] = DateTime.UtcNow;
        }

        Console.WriteLine($"[Tracker] Peer verified by matching PONG: {endpoint}");
        // PONG proves the advertised UDP endpoint is live. Promote it into
        // the core seed table so the normal JOIN/NEIGHBORS handshake starts.
        if (!AddSeed(new IPEndPoint(address, endpoint.Port)))
            Console.WriteLine($"[Tracker] Verified peer could not be queued for JOIN: {endpoint}");
        return true;
    }

    private void PruneTrackerCandidates()
    {
        DateTime now = DateTime.UtcNow;
        lock (_trackerCandidateLock)
        {
            foreach (string expired in _trackerCandidates
                .Where(pair => now - pair.Value.LastSeenUtc > TrackerCandidateTtl ||
                    (pair.Value.Attempts >= MaxTrackerProbeAttempts &&
                     now - pair.Value.LastProbeUtc > TimeSpan.FromSeconds(10)))
                .Select(pair => pair.Key).ToArray())
            {
                if (_trackerCandidates.TryGetValue(expired, out TrackerCandidate? candidate) &&
                    candidate.Attempts >= MaxTrackerProbeAttempts)
                {
                    int failures = _trackerCandidateFailures.TryGetValue(expired, out int prev)
                        ? Math.Min(prev + 1, 3)
                        : 1;
                    _trackerCandidateFailures[expired] = failures;
                    TimeSpan backoff = failures switch
                    {
                        1 => TrackerCandidateFailureCooldown,
                        2 => TimeSpan.FromMinutes(10),
                        _ => TimeSpan.FromMinutes(30)
                    };
                    _trackerCandidateCooldowns[expired] = now + backoff;
                }
                _trackerCandidates.Remove(expired);
            }

            foreach (string expired in _trackerCandidateCooldowns
                .Where(pair => pair.Value <= now).Select(pair => pair.Key).ToArray())
                _trackerCandidateCooldowns.Remove(expired);

            foreach (string expired in _verifiedPeerLastPong
                .Where(pair => now - pair.Value > VerifiedPeerTtl).Select(pair => pair.Key).ToArray())
                _verifiedPeerLastPong.Remove(expired);

            while (_trackerCandidateCooldowns.Count > MaxTrackerCandidateCooldowns)
            {
                string oldest = _trackerCandidateCooldowns.OrderBy(pair => pair.Value).First().Key;
                _trackerCandidateCooldowns.Remove(oldest);
                _trackerCandidateFailures.Remove(oldest);
            }

            while (_trackerCandidateFailures.Count > MaxTrackerCandidateCooldowns * 2)
            {
                string oldest = _trackerCandidateFailures.Keys.First();
                _trackerCandidateFailures.Remove(oldest);
            }
        }
    }

    private void RecordVerifiedPong(byte[] packet, IPEndPoint endpoint)
    {
        if (packet.Length < 49 || packet[0] != 0x02)
            return;

        IPAddress address = endpoint.Address.IsIPv4MappedToIPv6
            ? endpoint.Address.MapToIPv4()
            : endpoint.Address;
        string key = $"{address}:{endpoint.Port}";
        lock (_trackerCandidateLock)
        {
            _verifiedPeerLastPong[key] = DateTime.UtcNow;
            _trackerCandidateCooldowns.Remove(key);
            _trackerCandidateFailures.Remove(key);
        }
    }

    private bool HasVerifiedNeighbor(AdaptX.Core.AdaptXStats stats)
    {
        if (stats.NeighborCount <= 0)
            return false;

        DateTime now = DateTime.UtcNow;
        lock (_trackerCandidateLock)
        {
            foreach (string expired in _verifiedPeerLastPong
                .Where(pair => now - pair.Value > VerifiedPeerTtl)
                .Select(pair => pair.Key).ToArray())
                _verifiedPeerLastPong.Remove(expired);
            return _verifiedPeerLastPong.Count > 0;
        }
    }

    private async Task TrackerWaitLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                IPEndPoint? endpoint = _publicEndpoint;
                if (endpoint == null)
                {
                    await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
                    continue;
                }

                var result = await BitTorrentTrackerBootstrap.AnnounceAsync(
                    _options.TrackerAnnounceUrl, _options.TrackerSwarmId,
                    endpoint, _nodeId, started: true, ct).ConfigureAwait(false);

                int added = AddTrackerSeeds(result.Peers);
                _lastTrackerAttemptEndpoint = endpoint;
                if (result.Succeeded)
                    _lastTrackerEndpoint = endpoint;
                if (result.Succeeded)
                    _trackerMinIntervalSeconds = result.MinIntervalSeconds;
                int refreshSeconds = ResolveTrackerRefreshSeconds(
                    result.Succeeded ? result.RefreshIntervalSeconds : 60,
                    result.Succeeded ? result.MinIntervalSeconds : 60);
                Console.WriteLine(
                    $"[Tracker] STUN {endpoint} announced; peers={result.Peers.Count}, " +
                    $"newCandidates={added}, trackerOk={result.Succeeded}");

                await TrackerRefreshLoopAsync(refreshSeconds, ct).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Tracker] Initial announce failed: {ex.Message}");
                await Task.Delay(TimeSpan.FromSeconds(60), ct).ConfigureAwait(false);
            }
        }
    }

    private int ResolveTrackerRefreshSeconds(int trackerSeconds, int minIntervalSeconds = 60)
    {
        int requested = _options.TrackerRefreshIntervalOverrideSeconds;
        if (requested >= 60)
            return Math.Clamp(requested, 60, 86400);

        int serverFloor = Math.Clamp(
            minIntervalSeconds > 0 ? minIntervalSeconds : _trackerMinIntervalSeconds,
            60, 1800);
        int retryDelay = _trackerRetryCount switch
        {
            0 => 60,
            1 => 120,
            2 => 300,
            _ => serverFloor
        };
        return Math.Clamp(Math.Min(retryDelay, serverFloor), 60, Math.Max(60, trackerSeconds));
    }

    private async Task TrackerRefreshLoopAsync(int refreshSeconds, CancellationToken ct)
    {
        // Tracker is a rendezvous/bootstrap point, not a live-node registry.
        // Keep local candidate probes running, and pause Tracker requests only
        // once at least one neighbor has confirmed bidirectional PONG reachability.
        DateTime nextBootstrap = DateTime.UtcNow.AddSeconds(
            Math.Clamp(ResolveTrackerRefreshSeconds(refreshSeconds, _trackerMinIntervalSeconds), 30, 1800));

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                PruneTrackerCandidates();
                ProbeTrackerCandidates();

                IPEndPoint? current = _publicEndpoint;
                if (current == null)
                    continue;

                AdaptX.Core.AdaptXStats stats = GetStats();
                if (HasVerifiedNeighbor(stats))
                {
                    // Existing verified peers exchange referrals and maintain the overlay.
                    // Do not keep re-registering a healthy node in the Tracker.
                    _trackerRetryCount = 0;
                    nextBootstrap = DateTime.UtcNow.AddSeconds(
                        Math.Clamp(ResolveTrackerRefreshSeconds(refreshSeconds, _trackerMinIntervalSeconds), 30, 1800));
                    continue;
                }

                bool endpointChanged = _lastTrackerEndpoint == null ||
                                       !_lastTrackerEndpoint.Equals(current);
                bool endpointNeedsAttempt = _lastTrackerAttemptEndpoint == null ||
                                            !_lastTrackerAttemptEndpoint.Equals(current);
                if (!endpointNeedsAttempt && DateTime.UtcNow < nextBootstrap)
                    continue;

                // tracker.aburaya.live keys records by (info_hash, source_ip, port, peer_id):
                // a new port does NOT overwrite the old one, so unregister the old endpoint first.
                if (_lastTrackerEndpoint != null && !_lastTrackerEndpoint.Equals(current))
                {
                    IPEndPoint previousEndpoint = _lastTrackerEndpoint;
                    if (!await StopTrackerEndpointAsync(previousEndpoint).ConfigureAwait(false))
                    {
                        Console.WriteLine(
                            $"[Tracker] WARNING: could not stop previous endpoint {previousEndpoint} before re-announcing {current}");
                    }
                    else
                    {
                        _lastTrackerEndpoint = null;
                    }
                }

                var result = await BitTorrentTrackerBootstrap.AnnounceAsync(
                    _options.TrackerAnnounceUrl, _options.TrackerSwarmId,
                    current, _nodeId, started: endpointChanged, ct).ConfigureAwait(false);

                int added = AddTrackerSeeds(result.Peers);
                _lastTrackerAttemptEndpoint = current;
                if (result.Succeeded)
                {
                    _lastTrackerEndpoint = current;
                    _trackerMinIntervalSeconds = result.MinIntervalSeconds;
                    if (_trackerRetryCount < 10)
                        _trackerRetryCount++;
                }
                refreshSeconds = ResolveTrackerRefreshSeconds(
                    result.Succeeded ? result.RefreshIntervalSeconds : 60,
                    result.Succeeded ? result.MinIntervalSeconds : _trackerMinIntervalSeconds);
                nextBootstrap = DateTime.UtcNow.AddSeconds(
                    result.Succeeded ? Math.Clamp(refreshSeconds, 30, 1800) : 30);

                Console.WriteLine(
                    $"[Tracker] Bootstrap retry endpoint={current}, candidates={result.Peers.Count}, " +
                    $"newCandidates={added}, next={refreshSeconds}s, trackerOk={result.Succeeded}");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Tracker] Bootstrap retry failed: {ex.Message}");
                nextBootstrap = DateTime.UtcNow.AddSeconds(30);
            }
        }
    }

    // ── Beacon integration ──────────────────────────────────────────────
    private string GetNodeAddress()
    {
        if (_publicEndpoint != null)
            return $"{_publicEndpoint.Address}:{_publicEndpoint.Port}";
        if (_options.Transport == AdaptXTransport.Http && !string.IsNullOrEmpty(_options.HttpRelayUrl))
            return _options.HttpRelayUrl.TrimEnd('/');
        return "unknown";
    }

    private async Task BeaconLoopAsync()
    {
        if (_options.Transport == AdaptXTransport.Udp)
        {
            for (int i = 0; i < 60 && _publicEndpoint == null && !_cts.IsCancellationRequested; i++)
                await Task.Delay(500, _cts.Token).ConfigureAwait(false);
        }

        if (_options.Transport == AdaptXTransport.Udp && _publicEndpoint == null) return;

        string lastRegisteredAddr = GetNodeAddress();
        await BeaconRegisterAsync().ConfigureAwait(false);

        int tickCount = 0;
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_options.BeaconHeartbeatInterval, _cts.Token).ConfigureAwait(false);
                tickCount++;

                string currentAddr = GetNodeAddress();
                if (currentAddr != lastRegisteredAddr)
                {
                    Console.WriteLine($"[Beacon] Node address changed: {lastRegisteredAddr} → {currentAddr} — re-registering");
                    lastRegisteredAddr = currentAddr;
                    await BeaconRegisterAsync().ConfigureAwait(false);
                }

                await BeaconHeartbeatAsync().ConfigureAwait(false);

                // Periodically re-fetch peers from beacon (every ~30s)
                if (tickCount % (int)(TimeSpan.FromSeconds(30).TotalSeconds / _options.BeaconHeartbeatInterval.TotalSeconds) == 0)
                {
                    int added = await BeaconFetchPeersAsync().ConfigureAwait(false);
                    if (added > 0)
                        Console.WriteLine($"[Beacon] Discovered {added} new peers via refresh");
                }
            }
            catch (OperationCanceledException) { break; }
            catch { /* ignore transient errors */ }
        }
    }

    private async Task BeaconRegisterAsync()
    {
        if (_options.BeaconUrl == null) return;
        try
        {
            var srflx = _publicEndpoint != null ? $"{_publicEndpoint.Address}:{_publicEndpoint.Port}" : null;
            var req = new
            {
                nodeId = NodeIdString,
                address = GetNodeAddress(),
                srflxAddress = srflx,
                deviceClass = _options.DeviceClass,
                hasRelay = _isHttpTransport
            };
            var json = System.Text.Json.JsonSerializer.Serialize(req);
            using var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync($"{_options.BeaconUrl.TrimEnd('/')}/api/register", content)
                                         .ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            var body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            using var doc = System.Text.Json.JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("peers", out var peersArr))
            {
                int added = 0;
                foreach (var p in peersArr.EnumerateArray())
                {
                    if (!p.TryGetProperty("address", out var addrEl)) continue;
                    string? addr = addrEl.GetString();
                    if (string.IsNullOrEmpty(addr)) continue;
                    if (!TryParseAddress(addr, out var ep) || !AddSeed(ep)) continue;
                    added++;

                        // If peer has a real srflx address, start UDP hole punch
                        if (p.TryGetProperty("srflxAddress", out var srflxEl))
                        {
                            string? srflxStr = srflxEl.GetString();
                            if (!string.IsNullOrEmpty(srflxStr) && TryParseAddress(srflxStr, out var srflxEp))
                            {
                                ulong holoLo = 0, holoHi = 0;
                                if (p.TryGetProperty("nodeId", out var nidEl))
                                {
                                    string? nid = nidEl.GetString();
                                    if (!string.IsNullOrEmpty(nid) && nid.Length >= 16)
                                    {
                                        try
                                        {
                                            holoLo = Convert.ToUInt64(nid[^16..], 16);
                                            if (nid.Length > 16)
                                                holoHi = Convert.ToUInt64(nid[..^16].PadLeft(16, '0'), 16);
                                        }
                                        catch { }
                                    }
                                }
                                int natType = NatType;
                                if (natType == NAT_SYMMETRIC)
                                {
                                    _relayFallbackPeers.TryAdd(srflxStr, true);
                                    Console.WriteLine($"[Punch] Symmetric NAT — skipping punch for {srflxStr}, using relay");
                                }
                                else
                                {
                                    PunchStart(srflxEp, (holoLo, holoHi));
                                    _epToHolo[srflxStr] = (holoLo, holoHi, DateTime.UtcNow);
                                    Console.WriteLine($"[Punch] Started hole punch to {srflxStr} (NAT={natType})");
                                }
                        }
                    }
                }
                if (added > 0)
                    Console.WriteLine($"[Beacon] Register returned {added} peers, added as seeds");
            }
        }
        catch { /* best-effort */ }
    }

    private async Task BeaconHeartbeatAsync()
    {
        if (_options.BeaconUrl == null) return;
        try
        {
            var req = new
            {
                nodeId = NodeIdString,
                address = GetNodeAddress()
            };
            var json = System.Text.Json.JsonSerializer.Serialize(req);
            using var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync($"{_options.BeaconUrl.TrimEnd('/')}/api/heartbeat", content)
                                         .ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// Fetch peers from beacon and add as seeds.
    /// Called during BootstrapAsync after DNS/HTTP SRV lookup.
    /// </summary>
    private async Task<int> BeaconFetchPeersAsync()
    {
        if (_options.BeaconUrl == null) return 0;
        try
        {
            using var resp = await _http.GetAsync($"{_options.BeaconUrl.TrimEnd('/')}/api/peers?limit=20")
                                         .ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            var body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            var doc = System.Text.Json.JsonDocument.Parse(body);
            int added = 0;
            if (doc.RootElement.TryGetProperty("peers", out var peersArr))
            {
                foreach (var p in peersArr.EnumerateArray())
                {
                    if (!p.TryGetProperty("address", out var addrEl)) continue;
                    string addr = addrEl.GetString() ?? "";
                    if (string.IsNullOrEmpty(addr)) continue;
                    if (TryParseAddress(addr, out var ep) && AddSeed(ep))
                        added++;
                }
            }
            return added;
        }
        catch { return 0; }
    }

    private static bool TryParseAddress(string addr, out IPEndPoint ep)
    {
        ep = null!;
        var parts = addr.Split(':');
        if (parts.Length != 2) return false;
        if (!IPAddress.TryParse(parts[0], out var ip)) return false;
        if (!int.TryParse(parts[1], out var port)) return false;
        ep = new IPEndPoint(ip, port);
        return true;
    }

    private async Task<bool> StopTrackerEndpointAsync(IPEndPoint endpoint)
    {
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
            try
            {
                var result = await BitTorrentTrackerBootstrap.StopAsync(
                    _options.TrackerAnnounceUrl,
                    _options.TrackerSwarmId,
                    endpoint,
                    _nodeId,
                    timeout.Token).ConfigureAwait(false);

                if (result.Succeeded)
                {
                    Console.WriteLine($"[Tracker] stopped endpoint={endpoint}, successfulSwarms={result.SuccessfulSwarmCount}/4");
                    return true;
                }

                Console.WriteLine(
                    $"[Tracker] stop incomplete endpoint={endpoint}, successfulSwarms={result.SuccessfulSwarmCount}/4 " +
                    $"(attempt {attempt}/3)");
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    $"[Tracker] stop failed endpoint={endpoint}, attempt {attempt}/3: {ex.Message}");
            }

            if (attempt < 3)
                await Task.Delay(TimeSpan.FromSeconds(2 << (attempt - 1))).ConfigureAwait(false);
        }

        return false;
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { await _loop.ConfigureAwait(false); } catch { /* ignore */ }
        try { await _rxLoop.ConfigureAwait(false); } catch { /* ignore */ }
        if (_lanRxLoop != null)
        {
            try { await _lanRxLoop.ConfigureAwait(false); } catch { /* ignore */ }
        }
        if (_mqttBootstrap != null)
        {
            try { await _mqttBootstrap.DisposeAsync().ConfigureAwait(false); } catch { /* ignore */ }
            _mqttBootstrap = null;
        }
        if (_trackerRefreshTask != null)
        {
            try { await _trackerRefreshTask.ConfigureAwait(false); } catch { /* ignore */ }
        }

        if (_options.TrackerBootstrapEnabled && !_isHttpTransport)
        {
            var endpointsToStop = new List<IPEndPoint>(2);
            if (_lastTrackerEndpoint != null)
                endpointsToStop.Add(_lastTrackerEndpoint);
            if (_lastTrackerAttemptEndpoint != null &&
                !endpointsToStop.Contains(_lastTrackerAttemptEndpoint))
                endpointsToStop.Add(_lastTrackerAttemptEndpoint);

            foreach (IPEndPoint endpoint in endpointsToStop)
            {
                if (!await StopTrackerEndpointAsync(endpoint).ConfigureAwait(false))
                {
                    Console.WriteLine(
                        $"[Tracker] WARNING: could not confirm stopped announce for {endpoint}; " +
                        "the peer record may remain until tracker expiry.");
                }
            }
        }

        _udp?.Dispose();
        _lanUdp?.Dispose();
        _core.NodeDestroy(_nodePtr);
        _core.Dispose();
        _cts.Dispose();
    }

    public Task<bool> SendAsync((ulong lo, ulong hi) destHolo, byte[] payload, CancellationToken ct = default)
    {
        int sendOk = 0;
        lock (_coreLock)
        {
            int dataPtr = _wireBuf + _miscOffset;
            if (_cryptoEnabled)
            {
                // Format: [0xE1][sender_holo(16B)][ciphertext+nonce+tag]
                _core.WriteBytes(dataPtr + 1 + 16, payload);
                int encLen = _core.CryptoEncrypt(_nodePtr, destHolo.lo, destHolo.hi,
                    dataPtr + 1 + 16, (ushort)payload.Length, (ushort)(_maxPacket - 17));
                if (encLen > 0)
                {
                    _core.WriteBytes(dataPtr, new byte[] { 0xE1 });
                    // Write 128-bit sender HoloId (16 bytes, little-endian)
                    WriteU128ToCore(dataPtr + 1, HoloId.lo, HoloId.hi);
                    int appBuf = _wireBuf + _miscOffset + 200;
                    int appLen = _core.WireWriteApp(appBuf, (ushort)(_maxPacket - 20), (uint)(HoloId.lo & 0xFFFFFFFF),
                                                    dataPtr, (ushort)(encLen + 17));
                    if (appLen > 0)
                        sendOk = _core.NodeSend(_nodePtr, destHolo.lo, destHolo.hi, appBuf, (ushort)appLen, NowMs());
                }
            }
            else
            {
                _core.WriteBytes(dataPtr, payload);
                int appBuf = _wireBuf + _miscOffset + 200;
                int appLen = _core.WireWriteApp(appBuf, (ushort)(_maxPacket - 20), (uint)(HoloId.lo & 0xFFFFFFFF),
                                                dataPtr, (ushort)payload.Length);
                if (appLen > 0)
                    sendOk = _core.NodeSend(_nodePtr, destHolo.lo, destHolo.hi, appBuf, (ushort)appLen, NowMs());
            }
        }
        // Flush outgoing queue so the packet is sent immediately (not deferred to next tick).
        if (sendOk > 0) FlushOutgoing();
        return Task.FromResult(sendOk > 0);
    }

    /// <summary>
    /// Send a message to a node identified by its stable NodeID.
    ///
    /// Strategy (zero extra RTT for common cases):
    /// 1. Write payload to WASM wire buf.
    /// 2. Call adaptx_send_by_node_id which:
    ///    a. Computes HoloID = holoid_from_node_id(nodeId) deterministically (no network).
    ///    b. Checks local node_map for updated HoloID (if Hilbert switch happened).
    ///    c. Builds ROUTE packet with dst_node_id embedded (FLAG_NODE_ID).
    ///    d. Intermediate nodes that know target's real HoloID correct routing on-the-fly.
    /// 3. Flush outgoing queue.
    ///
    /// Works for ANY topology: local LAN, multi-hop, global network.
    /// User never sees HoloID — NodeID is the only address.
    /// </summary>
    public async Task<bool> SendToNodeAsync(ulong targetNodeId, byte[] payload,
                                             CancellationToken ct = default)
    {
        if (targetNodeId == 0 || payload == null || payload.Length == 0) return false;

        int sendOk = 0;
        lock (_coreLock)
        {
            int dataPtr = _wireBuf + _miscOffset; // scratch for plaintext/ciphertext
            if (_cryptoEnabled)
            {
                // Format: [0xE1][sender_holo(16B)][ciphertext+nonce+tag]
                // Encrypt using DESTINATION HoloID.
                // Prefer node_map (if we already know updated HoloID), else use deterministic hash.
                var destHolo = _core.HoloFromNodeId(targetNodeId, 0);
                var lookup = _core.NodeMapLookup(_nodePtr, targetNodeId);
                if (lookup.found)
                    destHolo = (lookup.lo, lookup.hi);

                _core.WriteBytes(dataPtr + 1 + 16, payload);
                int encLen = _core.CryptoEncrypt(_nodePtr, destHolo.lo, destHolo.hi,
                    dataPtr + 1 + 16, (ushort)payload.Length, 256);
                if (encLen > 0)
                {
                    _core.WriteBytes(dataPtr, new byte[] { 0xE1 });
                    WriteU128ToCore(dataPtr + 1, HoloId.lo, HoloId.hi);
                    int appBuf = _wireBuf + _miscOffset + 200;
                    int appLen = _core.WireWriteApp(appBuf, (ushort)(_maxPacket - 20), (uint)(HoloId.lo & 0xFFFFFFFF),
                                                    dataPtr, (ushort)(encLen + 17));
                    if (appLen > 0)
                        sendOk = _core.NodeSendByNodeId(_nodePtr, targetNodeId, 0,
                                                        appBuf, (ushort)appLen, NowMs());
                }
            }
            else
            {
                _core.WriteBytes(dataPtr, payload);
                int appBuf = _wireBuf + _miscOffset + 200;
                int appLen = _core.WireWriteApp(appBuf, (ushort)(_maxPacket - 20), (uint)(HoloId.lo & 0xFFFFFFFF),
                                                dataPtr, (ushort)payload.Length);
                if (appLen > 0)
                    sendOk = _core.NodeSendByNodeId(_nodePtr, targetNodeId, 0,
                                                    appBuf, (ushort)appLen, NowMs());
            }
        }

        if (sendOk <= 0) return false;

        FlushOutgoing();
        await Task.Yield();
        return true;
    }

    /// <summary>
    /// Resolve NodeID → current HoloID.
    /// 1. Check C# cache (TTL=5min)
    /// 2. Check WASM node_map (populated passively from JOIN packets)
    /// 3. Send RESOLVE_REQ broadcast and wait up to 3s for RESOLVE_RSP
    /// Returns null if not found within timeout.
    /// </summary>
    public async Task<(ulong lo, ulong hi)?> ResolveNodeIdAsync(ulong targetNodeId,
                                                                  CancellationToken ct = default)
    {
        if (targetNodeId == 0) return null;

        // 1. Check C# cache
        lock (_holoCache)
        {
            if (_holoCache.TryGetValue(targetNodeId, out var cached) &&
                DateTime.UtcNow < cached.expiry)
                return (cached.lo, cached.hi);
            _holoCache.Remove(targetNodeId);
        }

        // 2. Check WASM node_map (passively populated from JOIN packets)
        (bool found, ulong lo, ulong hi) wasmResult;
        lock (_coreLock)
        {
            wasmResult = _core.NodeMapLookup(_nodePtr, targetNodeId);
        }
        System.Diagnostics.Debug.WriteLine(
            $"[ResolveNodeIdAsync] WASM lookup nodeId={targetNodeId:X16} found={wasmResult.found}");
        if (wasmResult.found)
        {
            var expiry = DateTime.UtcNow.AddSeconds(ResolveCacheTtlSec);
            lock (_holoCache)
                _holoCache[targetNodeId] = (wasmResult.lo, wasmResult.hi, expiry);
            return (wasmResult.lo, wasmResult.hi);
        }

        // 3. Send RESOLVE_REQ and wait for RESOLVE_RSP
        await _resolveLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // Double-check after acquiring lock
            lock (_holoCache)
            {
                if (_holoCache.TryGetValue(targetNodeId, out var cached) &&
                    DateTime.UtcNow < cached.expiry)
                    return (cached.lo, cached.hi);
            }

            TaskCompletionSource<(ulong lo, ulong hi)> tcs;
            lock (_pendingResolves)
            {
                if (!_pendingResolves.TryGetValue(targetNodeId, out tcs!))
                {
                    tcs = new TaskCompletionSource<(ulong lo, ulong hi)>(
                        TaskCreationOptions.RunContinuationsAsynchronously);
                    _pendingResolves[targetNodeId] = tcs;
                }
            }

            // Send RESOLVE_REQ broadcast
            lock (_coreLock)
            {
                _core.NodeResolveReq(_nodePtr, targetNodeId, NowMs());
            }

            // Flush outgoing so the packet gets sent immediately
            FlushOutgoing();

            // Wait for RSP
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(ResolveTimeoutMs);
            try
            {
                var result = await tcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
                var expiry = DateTime.UtcNow.AddSeconds(ResolveCacheTtlSec);
                lock (_holoCache)
                    _holoCache[targetNodeId] = (result.lo, result.hi, expiry);
                return result;
            }
            catch (OperationCanceledException)
            {
                // Сетевой resolve не успел — делаем ещё одну попытку из node_map
                // (за время ожидания JOIN мог дойти и заполнить кеш)
                bool found2; ulong lo2, hi2;
                lock (_coreLock)
                    (found2, lo2, hi2) = _core.NodeMapLookup(_nodePtr, targetNodeId);
                if (found2)
                {
                    var expiry = DateTime.UtcNow.AddSeconds(ResolveCacheTtlSec);
                    lock (_holoCache)
                        _holoCache[targetNodeId] = (lo2, hi2, expiry);
                    return (lo2, hi2);
                }

                // Последний fallback: детерминированный хеш NodeID→HoloID.
                // Корректен для устройств где HoloID = holoid_from_node_id(NodeID)
                // (т.е. RTT-Hilbert не сработал или дал тот же результат).
                (ulong flo, ulong fhi) = _core.HoloFromNodeId(targetNodeId, 0);
                if (flo != 0 || fhi != 0)
                {
                    // Не кешируем с длинным TTL — это приблизительное значение
                    lock (_holoCache)
                        _holoCache[targetNodeId] = (flo, fhi, DateTime.UtcNow.AddSeconds(30));
                    return (flo, fhi);
                }

                return null;
            }
            finally
            {
                lock (_pendingResolves)
                    _pendingResolves.Remove(targetNodeId);
            }
        }
        finally
        {
            _resolveLock.Release();
        }
    }

    /// <summary>
    /// Called internally when a RESOLVE_RSP or HOLO_UPDATE is received for a pending resolve.
    /// </summary>
    private void CompleteResolve(ulong nodeId, ulong holoLo, ulong holoHi)
    {
        // Update WASM node_map
        lock (_coreLock)
        {
            _core.NodeMapUpdate(_nodePtr, nodeId, holoLo, holoHi,
                                (ushort)(Environment.TickCount / 1000));
        }
        // Update C# cache
        var expiry = DateTime.UtcNow.AddSeconds(ResolveCacheTtlSec);
        lock (_holoCache)
            _holoCache[nodeId] = (holoLo, holoHi, expiry);
        // Complete pending resolve TCS
        lock (_pendingResolves)
        {
            if (_pendingResolves.TryGetValue(nodeId, out var tcs))
                tcs.TrySetResult((holoLo, holoHi));
        }
    }

    /// <summary>
    /// Invalidate cached HoloID for a node (call when send fails or HOLO_UPDATE received).
    /// </summary>
    public void InvalidateNodeCache(ulong nodeId)
    {
        lock (_holoCache)
            _holoCache.Remove(nodeId);
    }

    /// <summary>
    /// Compute deterministic HoloID from NodeID (hash) without network.
    /// Useful for debugging NodeID routing.
    /// </summary>
    public (ulong lo, ulong hi) ComputeHoloFromNodeId(ulong nodeId)
    {
        lock (_coreLock)
            return _core.HoloFromNodeId(nodeId, 0);
    }


    /// <summary>
    /// Sync WASM node_map entries → C# _holoCache.
    /// Called on every tick so that entries passively filled from JOIN packets
    /// (inside WASM on receive) become visible to ResolveNodeIdAsync.
    /// Also completes any pending resolve TCS.
    /// </summary>
    // Called only from within lock (_coreLock) in RunAsync tick loop.
    private void SyncNodeMapFromWasm()
    {
        // NOTE: _coreLock is already held by the caller (RunAsync tick).
        // Do NOT acquire _coreLock here — that would deadlock.
        var entries = _core.NodeMapGetAll(_nodePtr, _wireBuf + _nodeMapGetAllOffset, 64);

        if (entries.Count == 0) return;

        var expiry = DateTime.UtcNow.AddSeconds(ResolveCacheTtlSec);
        lock (_holoCache)
        {
            foreach (var (nodeId, holoLo, holoHi) in entries)
            {
                if (!_holoCache.TryGetValue(nodeId, out var cached) ||
                    cached.lo != holoLo || cached.hi != holoHi)
                {
                    _holoCache[nodeId] = (holoLo, holoHi, expiry);
                    // Complete any pending resolve for this nodeId
                    lock (_pendingResolves)
                    {
                        if (_pendingResolves.TryGetValue(nodeId, out var tcs))
                            tcs.TrySetResult((holoLo, holoHi));
                    }
                }
            }
        }
    }

    public void JoinVnet(uint vnetId)
    {
        lock (_coreLock) _core.NodeVnetJoin(_nodePtr, vnetId);
    }

    public void LeaveVnet(uint vnetId)
    {
        lock (_coreLock) _core.NodeVnetLeave(_nodePtr, vnetId);
    }

    public void Broadcast(uint vnetId, byte[] payload)
    {
        lock (_coreLock)
        {
            int dataPtr = _wireBuf + _miscOffset;
            _core.WriteBytes(dataPtr, payload);
            _core.NodeVnetBroadcast(_nodePtr, vnetId, dataPtr, (ushort)payload.Length, NowMs());
        }
    }

    public List<(ulong lo, ulong hi)> GetVnetMembers(uint vnetId, byte maxCount = 32)
    {
        lock (_coreLock)
        {
            int outPtr = _wireBuf + _miscOffset + 600;
            int count = _core.NodeVnetGetMembers(_nodePtr, vnetId, outPtr, maxCount);
            var result = new List<(ulong lo, ulong hi)>();
            if (count <= 0) return result;
            for (int i = 0; i < count; i++)
            {
                ulong lo = BitConverter.ToUInt64(_core.ReadBytes(outPtr + i * 16, 8), 0);
                ulong hi = BitConverter.ToUInt64(_core.ReadBytes(outPtr + i * 16 + 8, 8), 0);
                result.Add((lo, hi));
            }
            return result;
        }
    }

    public int PunchStart(IPEndPoint peerSrflx, (ulong lo, ulong hi) peerHolo)
    {
        lock (_coreLock)
        {
            byte[] addr = EndPointToAddr(peerSrflx);
            int addrPtr = _wireBuf + _miscOffset + 340;
            _core.WriteBytes(addrPtr, addr);
            return _core.PunchStart(_nodePtr, addrPtr, (byte)addr.Length, peerHolo.lo, peerHolo.hi, NowMs());
        }
    }

    public int RelayEstablish((ulong lo, ulong hi) peerHolo)
    {
        lock (_coreLock) return _core.RelayEstablish(_nodePtr, peerHolo.lo, peerHolo.hi, NowMs());
    }

    public int RelaySend((ulong lo, ulong hi) peerHolo, byte[] payload)
    {
        lock (_coreLock)
        {
            int dataPtr = _wireBuf + _miscOffset;
            _core.WriteBytes(dataPtr, payload);
            return _core.RelaySend(_nodePtr, peerHolo.lo, peerHolo.hi, dataPtr, (ushort)payload.Length, NowMs());
        }
    }

    public int PunchGetState((ulong lo, ulong hi) peerHolo)
    {
        lock (_coreLock) return _core.PunchGetState(_nodePtr, peerHolo.lo, peerHolo.hi);
    }

    public int NatType
    {
        get
        {
            try { lock (_coreLock) return _core.NatGetNATType(_ncPtr); }
            catch { return NAT_UNKNOWN; }
        }
    }

    private const int PunchTimeoutSec = 5;
    private const int PunchTimeoutSymmetricSec = 3;

    private void UpdatePunchStates()
    {
        foreach (var kvp in _epToHolo)
        {
            string epKey = kvp.Key;
            var (holoLo, holoHi, startedAt) = kvp.Value;

            if (_punchOpenPeers.ContainsKey(epKey)) continue;

            int state;
            lock (_coreLock)
                state = _core.PunchGetState(_nodePtr, holoLo, holoHi);

            if (state == 2)
            {
                _punchOpenPeers[epKey] = true;
                Console.WriteLine($"[Punch] Hole open to {epKey} — switching to direct UDP");
            }
            else if (state == 3)
            {
                _relayFallbackPeers.TryAdd(epKey, true);
                Console.WriteLine($"[Punch] Failed to {epKey} — enabling relay fallback");
            }
            else if (state == 1 && (DateTime.UtcNow - startedAt).TotalSeconds > PunchTimeoutSec)
            {
                _relayFallbackPeers.TryAdd(epKey, true);
                Console.WriteLine($"[Punch] Timeout probing {epKey} — enabling relay fallback");
            }
        }
    }

    private bool IsPunchOpen(IPEndPoint ep)
    {
        return _punchOpenPeers.ContainsKey($"{ep.Address}:{ep.Port}");
    }

    public bool CanRoute((ulong lo, ulong hi) targetHolo)
    {
        lock (_coreLock) return _core.NodeDebugCanRoute(_nodePtr, targetHolo.lo, targetHolo.hi) > 0;
    }

    // ═══════════════════════════════════════════
    // Socket Layer API (BSD-like)
    // ═══════════════════════════════════════════

    public int SockSocket()
    {
        lock (_coreLock) return _core.SockSocket(_nodePtr);
    }

    public int SockConnect(int fd, (ulong lo, ulong hi) peerHolo, ushort destPort = 0)
    {
        lock (_coreLock)
            return _core.SockConnect(_nodePtr, fd, peerHolo.lo, peerHolo.hi, destPort, NowMs());
    }

    public int SockListen(int fd, ushort port)
    {
        lock (_coreLock) return _core.SockListen(_nodePtr, fd, port);
    }

    public int SockAccept(int listenFd)
    {
        lock (_coreLock) return _core.SockAccept(_nodePtr, listenFd);
    }

    public int SockWrite(int fd, byte[] data)
    {
        lock (_coreLock)
        {
            int dataPtr = _wireBuf + _miscOffset;
            _core.WriteBytes(dataPtr, data);
            return _core.SockWrite(_nodePtr, fd, dataPtr, (ushort)data.Length, NowMs());
        }
    }

    public byte[]? SockRead(int fd)
    {
        lock (_coreLock)
        {
            int bufPtr = _wireBuf + _miscOffset;
            int len = _core.SockRead(_nodePtr, fd, bufPtr, 4096);
            if (len <= 0) return null;
            return _core.ReadBytes(bufPtr, len);
        }
    }

    public void SockClose(int fd)
    {
        lock (_coreLock) _core.SockClose(_nodePtr, fd, NowMs());
    }

    public int SockGetState(int fd)
    {
        lock (_coreLock) return _core.SockGetState(_nodePtr, fd);
    }

    public int SockCount
    {
        get { lock (_coreLock) return _core.SockCount(_nodePtr); }
    }

    public bool AddSeed(IPEndPoint seed, ulong peerNodeId = 0)
        => AddSeedInternal(seed, peerNodeId, connectImmediately: true);

    private bool AddSeedInternal(IPEndPoint seed, ulong peerNodeId, bool connectImmediately)
    {
        string key = $"{seed.Address}:{seed.Port}";
        byte[] addr = EndPointToAddr(seed);
        int addrPtr = _wireBuf + _miscOffset + 320;
        int joinSent = 0;
        byte[]? directJoinPkt = null;
        lock (_coreLock)
        {
            // Do not poison the dedup set when the bounded core seed table rejects an endpoint.
            if (_knownSeeds.Contains(key)) return false;
            _core.WriteBytes(addrPtr, addr);
            if (_core.NodeAddSeed(_nodePtr, addrPtr, (byte)addr.Length) <= 0)
                return false;
            _knownSeeds.Add(key);

            if (connectImmediately)
            {
                // Tracker discovery stores the full candidate pool but contacts
                // only one entry point. The core retries the next seed if JOIN
                // receives no response; a live bootstrap node returns referrals.
                joinSent = _core.BootstrapStep(_nodePtr, NowMs());

                // If already ONLINE, BootstrapStep intentionally does not restart
                // joining. Send one direct JOIN to this newly selected entry point.
                if (joinSent <= 0)
                {
                    var (holoLo, holoHi) = _core.NodeGetHoloId(_nodePtr);
                    int joinBufPtr = _wireBuf + _miscOffset + 450;
                    int joinLen = _core.WireWriteJoin(
                        joinBufPtr, 100,
                        (uint)(_nodeId & 0xFFFFFFFF),
                        _nodeId, (ulong)0,
                        holoLo, holoHi,
                        _options.DeviceClass);
                    if (joinLen > 0)
                    {
                        directJoinPkt = _core.ReadBytes(joinBufPtr, joinLen);
                        joinSent = 1;
                    }
                }
            }

            if (peerNodeId != 0)
                _core.NodeSetNeighborNodeId(_nodePtr, addrPtr, (byte)addr.Length, peerNodeId);
        }

        if (directJoinPkt != null && _udp != null)
        {
            try { _udp.Send(directJoinPkt, directJoinPkt.Length, seed); }
            catch { /* ignore transient send errors */ }
        }
        if (joinSent > 0)
            SeedJoinSent?.Invoke(seed);
        return true;
    }
    private async Task RunAsync()
    {
        var token = _cts.Token;
        var tickDelay = _options.TickInterval;

        while (!token.IsCancellationRequested)
        {

            // Process all queued RX packets under a single lock acquisition
            List<AdaptXMessage> allMessages = [];
            IPEndPoint? newPublic = null;
            List<(byte[] data, int len, IPEndPoint ep)> outgoing = [];

            lock (_coreLock)
            {
                // 1. Process incoming packets per tick.
                // rxBudget is set to match OUTBOX_SIZE so forwarded packets always
                // find a free outbox slot. After each packet we drain the outbox
                // immediately — this mirrors how real ESP32 processes packets
                // (handle → transmit → next packet).
                // Process more packets per tick to avoid RX queue buildup under high concurrent load.
                // rxBudget must be large enough to handle bursts (50 pairs × forwarding ≈ 150 pkts/tick).
                int rxBudget = Math.Max(_outboxSize * 4, 64);
                long nowTick = Environment.TickCount64;
                while (rxBudget-- > 0 && _rxQueue.TryPeek(out var peekPkt) && peekPkt.deliverAt <= nowTick && _rxQueue.TryDequeue(out var pkt))
                {
                    int rxDataPtr = _wireBuf + _rxDataOffset;
                    int rxFromPtr = _wireBuf + _rxFromOffset;
                    _core.WriteBytes(rxDataPtr, pkt.data);
                    _core.WriteBytes(rxFromPtr, pkt.from);
                    if (IsStunPacket(pkt.data))
                        _core.IceOnPacket(_nodePtr, rxDataPtr, (ushort)pkt.data.Length, NowMs());
                    else
                        _core.NodeOnReceive(_nodePtr, rxDataPtr, (ushort)pkt.data.Length,
                                            rxFromPtr, (byte)pkt.from.Length, NowMs());
                    // Drain outbox immediately after each receive so forwarded packets
                    // leave before the next packet can fill the outbox past capacity.
                    outgoing.AddRange(CollectOutgoingCore());
                }

                // 2. Tick
                _core.NodeTick(_nodePtr, NowMs());

                // Sync WASM node_map → C# _holoCache (passively filled by JOIN packets)
                SyncNodeMapFromWasm();
                int stunKeepaliveQueued = _core.IceKeepalive(_nodePtr, NowMs());
                if (stunKeepaliveQueued > 0 &&
                    System.Threading.Interlocked.Increment(ref _stunKeepaliveLogCount) <= 32)
                    Console.WriteLine("[STUN] Binding Request queued through the bound AdaptX UDP socket.");
                _core.PunchStep(_nodePtr, NowMs());
                UpdatePunchStates();
                _core.BootstrapStep(_nodePtr, NowMs());
                _core.BootstrapSeedKeepalive(_nodePtr, NowMs());

                // IceKeepalive above queues STUN through the common ICE state machine.
                // CollectOutgoingCore sends it via the already-bound UDP socket.

                // 3. Drain inbox + collect outgoing
                var (msgs, pub) = DrainDeliveredCore();
                allMessages = msgs;
                newPublic = pub;
                outgoing.AddRange(CollectOutgoingCore());
            }

            // 4. Fire events and send packets outside lock
            FirePendingEvents(allMessages, newPublic);
            SendPackets(outgoing);
            SendLanBeacon();

            try { await Task.Delay(tickDelay, token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task ReceiveUdpLoopAsync()
    {
        var token = _cts.Token;
        UdpClient? udp = _udp;
        if (udp is null) return;
        while (!token.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult result = await udp.ReceiveAsync(token).ConfigureAwait(false);
                // Consume private hairpin-probe replies here; never pass them into the AdaptX wire core.
                if (TryCompleteHairpinProbe(result.Buffer))
                    continue;
                if (!TryConfirmTrackerCandidate(result.Buffer, result.RemoteEndPoint))
                    RecordVerifiedPong(result.Buffer, result.RemoteEndPoint);
                if (!IsStunPacket(result.Buffer) &&
                    System.Threading.Interlocked.Increment(ref _udpRxDiagnosticCount) <= 64)
                {
                    byte type = result.Buffer.Length > 0 ? result.Buffer[0] : (byte)0;
                    Console.WriteLine($"[UDP RX] from={result.RemoteEndPoint} bytes={result.Buffer.Length} type=0x{type:X2}");
                }
                // Lock-free enqueue — RX loop never holds _coreLock, so Broadcast/Tick never starve
                long deliverAt = Environment.TickCount64 + SimulatedLatencyMs;
                _rxQueue.Enqueue((result.Buffer, EndPointToAddr(result.RemoteEndPoint), deliverAt));
            }
            catch (OperationCanceledException) { return; }
            catch { /* ignore packet errors */ }
        }
    }

    /// <summary>
    /// HTTP transport receive loop: polls relay for incoming packets.
    /// Protocol: GET /api/poll?nodeId={id} → [{ from, data }]
    /// </summary>
    private async Task HttpReceiveLoopAsync()
    {
        var token = _cts.Token;
        while (!token.IsCancellationRequested)
        {
            try
            {
                using var resp = await _http.GetAsync(
                    $"{_httpRelayUrl}/api/poll?nodeId={NodeIdString}",
                    token).ConfigureAwait(false);
                resp.EnsureSuccessStatusCode();
                var body = await resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(body))
                {
                    var doc = System.Text.Json.JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("packets", out var packetsArr))
                    {
                        foreach (var pkt in packetsArr.EnumerateArray())
                        {
                            if (!pkt.TryGetProperty("from", out var fromEl) ||
                                !pkt.TryGetProperty("data", out var dataEl)) continue;
                            string fromAddr = fromEl.GetString() ?? "";
                            string dataB64 = dataEl.GetString() ?? "";
                            if (string.IsNullOrEmpty(fromAddr) || string.IsNullOrEmpty(dataB64)) continue;
                            byte[] fromBytes = Convert.FromBase64String(fromAddr);
                            byte[] data = Convert.FromBase64String(dataB64);
                            long deliverAt = Environment.TickCount64 + SimulatedLatencyMs;
                            _rxQueue.Enqueue((data, fromBytes, deliverAt));
                        }
                    }
                }
                await Task.Delay(_options.HttpPollInterval, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch { await Task.Delay(1000, token).ConfigureAwait(false); }
        }
    }

    private static UdpClient? CreateUdpSocket(int bindPort)
    {
        // Prefer one dual-mode IPv6 socket: it accepts native IPv6 endpoints and
        // IPv4-mapped traffic on the same port, so the receive loop sees both families.
        UdpClient? udp6 = null;
        try
        {
            udp6 = new UdpClient(AddressFamily.InterNetworkV6);
            udp6.Client.DualMode = true;
            udp6.Client.Bind(new IPEndPoint(IPAddress.IPv6Any, bindPort));
            return udp6;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or UnauthorizedAccessException)
        {
            udp6?.Dispose();
        }

        // Compatibility fallback for hosts without IPv6/dual-mode socket support.
        try
        {
            var udp4 = new UdpClient(AddressFamily.InterNetwork);
            udp4.Client.Bind(new IPEndPoint(IPAddress.Any, bindPort));
            return udp4;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or UnauthorizedAccessException)
        {
            // UDP unavailable in this environment (e.g. web hosting).
            return null;
        }
    }

    private UdpClient CreateLanSocket()
    {
        var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        udp.Client.Bind(new IPEndPoint(IPAddress.Any, _options.LanMulticastPort));
        udp.JoinMulticastGroup(IPAddress.Parse(_options.LanMulticastAddress));
        udp.MulticastLoopback = true; // allow receive of own LAN beacons on same host
        return udp;
    }

    private const byte MsgLanBeacon = 0x50; // ADAPTX_MSG_LAN_BEACON

    private async Task ReceiveLanLoopAsync()
    {
        if (_lanUdp == null) return;
        var token = _cts.Token;
        while (!token.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult result = await _lanUdp.ReceiveAsync(token).ConfigureAwait(false);
                byte[] data = result.Buffer;
                if (data.Length < 15 || data[0] != MsgLanBeacon) continue;

                // Parse LAN beacon directly (type + ip + node_id + port)
                byte[] ipBytes = data.Skip(1).Take(4).ToArray();
                ulong beaconNodeId = ReadU64(data, 5);
                int port = (data[13] << 8) | data[14];
                if (port < 1024) continue;
                if (beaconNodeId == _nodeId) continue; // ignore self

                var ep = new IPEndPoint(new IPAddress(ipBytes), port);
                if (_localEndpoint != null && ep.Address.Equals(_localEndpoint.Address) && ep.Port == _localEndpoint.Port)
                    continue;

                if (AddSeed(ep))
                {
                    SeedDiscovered?.Invoke(ep);
                    // No separate BootstrapAsync needed — AddSeed already calls BootstrapStep internally
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch
            {
                // ignore
            }
        }
    }

    private void SendLanBeacon()
    {
        if (_lanUdp == null || _localEndpoint == null) return;
        if (DateTime.UtcNow - _lastLanBeacon < _options.LanBeaconInterval) return;

        // Ask core to build the beacon
        int beaconPtr = _wireBuf + _miscOffset + 400;
        byte[] ipBytes = _localEndpoint.Address.MapToIPv4().GetAddressBytes();
        int ipPtr = _wireBuf + _miscOffset + 460;
        int len;
        byte[] beacon;
        lock (_coreLock)
        {
            _core.WriteBytes(ipPtr, ipBytes);
            len = _core.WireWriteLanBeacon(beaconPtr, 64, _nodeId,
                                            ipPtr, (ushort)_localEndpoint.Port);
            if (len <= 0) return;
            beacon = _core.ReadBytes(beaconPtr, len);
        }
        var ep = new IPEndPoint(IPAddress.Parse(_options.LanMulticastAddress), _options.LanMulticastPort);
        _lanUdp.Send(beacon, beacon.Length, ep);
        _lastLanBeacon = DateTime.UtcNow;
    }

    // Buffer layout (offsets from _wireBuf) for ADAPTX_MAX_PACKET=512:
    // g_wire_buf in WASM is 4096 bytes — all offsets below are safe.
    // 0     - 532 : outgoing slot  (addr[18] + data[512] + len[2] + addr_len[1])
    // Dynamic: delivered slot (addr[18] + addr_len[1] + data[512] + len[2])
    // 1200  - 1711: rx data buffer (512 bytes)
    // 1712  - 1717: rx from addr   (6 bytes)
    // 1720  - 1799: STUN request/temp (80 bytes)
    // 1800+         misc/crypto buffers (up to offset 2600+, fits in 4096)

    // Wire buffer layout offsets — computed dynamically in constructor from WASM profile.
    // (Desktop: MAX_PACKET=512, MISC_OFFSET=1800 | ESP32_SIM: MAX_PACKET=256, MISC_OFFSET=900)
    //
    // adaptx_outgoing_t layout:
    //   addr[ADAPTX_ADDR_SIZE] @ offset 0
    //   data[MAX_PACKET]       @ offset ADAPTX_ADDR_SIZE
    //   data_len[2]            @ offset ADAPTX_ADDR_SIZE + MAX_PACKET
    //   addr_len[1]            @ offset ADAPTX_ADDR_SIZE + MAX_PACKET + 2
    private const int OutgoingDataOffset    = 0; // data starts at byte 0

    // Collect outgoing packets while holding _coreLock, return them for sending.
    // Must be called WITH _coreLock held.
    private List<(byte[] data, int len, IPEndPoint ep)> CollectOutgoingCore()
    {
        var toSend = new List<(byte[] data, int len, IPEndPoint ep)>();
        int outPtr = _wireBuf + _outgoingSlotOffset;
        while (_core.NodePollOutgoing(_nodePtr, outPtr) != 0)
        {
            // adaptx_outgoing_t layout:
            //   addr[ADAPTX_ADDR_SIZE] @ offset 0
            //   data[MAX_PACKET]       @ offset ADAPTX_ADDR_SIZE
            //   data_len[2]            @ offset ADAPTX_ADDR_SIZE + MAX_PACKET
            //   addr_len[1]            @ offset ADAPTX_ADDR_SIZE + MAX_PACKET + 2
            int dataLenOff  = _addrSize + _maxPacket;
            int addrLenOff  = _addrSize + _maxPacket + 2;

            byte[] lenBuf   = _core.ReadBytes(outPtr + dataLenOff, 2);
            int dataLen     = lenBuf[0] | (lenBuf[1] << 8);
            if (dataLen <= 0 || dataLen > _maxPacket) continue;

            byte[] addrLenB = _core.ReadBytes(outPtr + addrLenOff, 1);
            int addrLen     = addrLenB[0];
            if (addrLen != 6 && addrLen != _addrSize) continue;

            byte[] addr = _core.ReadBytes(outPtr + 0, addrLen);       // addr @ offset 0
            byte[] data = _core.ReadBytes(outPtr + _addrSize, dataLen); // data @ offset ADAPTX_ADDR_SIZE
            var endpoint = AddrToEndPoint(addr);

            if (_localEndpoint != null &&
                endpoint.Address.Equals(_localEndpoint.Address) &&
                endpoint.Port == _localEndpoint.Port) continue;

            toSend.Add((data, dataLen, endpoint));
        }
        return toSend;
    }

    private void SendPackets(List<(byte[] data, int len, IPEndPoint ep)> packets)
    {
        foreach (var (data, dataLen, ep) in packets)
        {
            bool isJoin = dataLen > 0 && data[0] == 0x10;
            bool logJoin = isJoin &&
                System.Threading.Interlocked.Increment(ref _udpJoinTxDiagnosticCount) <= 64;
            try
            {
                if (OnSendPacket?.Invoke(data, dataLen, ep) == true) continue;

                bool punchOpen = IsPunchOpen(ep);
                bool isStun = IsStunPacket(data);

                // Always send via UDP if socket available.
                // STUN packets always go UDP. Regular packets go UDP always too
                // (dual-send during probe phase, direct after punch open).
                if (_udp != null)
                {
                    _udp.Send(data, dataLen, ep);
                    if (logJoin)
                        Console.WriteLine($"[UDP TX] JOIN to={ep} bytes={dataLen} punchOpen={punchOpen}");
                }
                else if (logJoin)
                {
                    Console.WriteLine($"[UDP TX] JOIN dropped (UDP socket unavailable) to={ep}");
                }

                // Send via HTTP relay: when explicitly in HTTP mode, or auto-fallback after punch failure
                bool useRelay = _relayFallbackPeers.ContainsKey($"{ep.Address}:{ep.Port}") || (_isHttpTransport && !punchOpen);
                if (useRelay && !isStun && !string.IsNullOrEmpty(_httpRelayUrl))
                {
                    var req = new
                    {
                        from = NodeIdString,
                        to = $"{ep.Address}:{ep.Port}",
                        data = Convert.ToBase64String(data, 0, dataLen)
                    };
                    var json = System.Text.Json.JsonSerializer.Serialize(req);
                    using var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
                    using var resp = _http.PostAsync($"{_httpRelayUrl}/api/send", content).Result;
                    resp.EnsureSuccessStatusCode();
                }
            }
            catch (Exception ex)
            {
                if (logJoin)
                    Console.WriteLine($"[UDP TX] JOIN failed to={ep}: {ex.Message}");
                // Ignore transient send errors after logging the first bounded JOIN diagnostics.
            }
        }
    }



    // FlushOutgoing: kept for external use (STUN initial request in constructor)
    private void FlushOutgoing()
    {
        List<(byte[] data, int len, IPEndPoint ep)> toSend;
        lock (_coreLock) { toSend = CollectOutgoingCore(); }
        SendPackets(toSend);
    }

    // Must be called with _coreLock held.
    // Returns collected messages and updated public endpoint (if any).
    private (List<AdaptXMessage> msgs, IPEndPoint? newPublic) DrainDeliveredCore()
    {
        var messages = new List<AdaptXMessage>();
        IPEndPoint? newPublic = null;

        int msgPtr = _wireBuf + _deliveredSlotOffset;
        // delivered slot layout: from_addr[ADAPTX_ADDR_SIZE] + data[MAX_PACKET] + data_len[2] + from_addr_len[1]
        int deliveredDataOffset    = _addrSize;
        int deliveredDataLenOffset = _addrSize + _maxPacket;
        int deliveredAddrLenOffset = _addrSize + _maxPacket + 2;
        while (_core.NodePollDelivered(_nodePtr, msgPtr) != 0)
        {
            int fromAddrLen = _core.ReadBytes(msgPtr + deliveredAddrLenOffset, 1)[0];
            if (fromAddrLen != 6 && fromAddrLen != _addrSize) continue;
            byte[] fromAddr = _core.ReadBytes(msgPtr, fromAddrLen);
            byte[] lenBytes = _core.ReadBytes(msgPtr + deliveredDataLenOffset, 2);
            int dataLen = lenBytes[0] | (lenBytes[1] << 8);
            if (dataLen <= 0 || dataLen > _maxPacket) continue;
            byte[] data = _core.ReadBytes(msgPtr + deliveredDataOffset, dataLen);

            // Intercept RESOLVE_RSP (0x25) and HOLO_UPDATE (0x26) before APP delivery.
            // Wire format after header(20B): node_id(8B) + holo_lo(8B) + holo_hi(8B)
            if (dataLen >= 20 + 8 + 16 && (data[0] == 0x25 || data[0] == 0x26))
            {
                ulong rspNodeId  = ReadU64LE(data, 20);
                ulong rspHoloLo  = ReadU64LE(data, 28);
                ulong rspHoloHi  = ReadU64LE(data, 36);
                if (rspNodeId != 0)
                    CompleteResolve(rspNodeId, rspHoloLo, rspHoloHi);
                continue; // don't deliver to user
            }

            if (_cryptoEnabled && dataLen > 17 && data[0] == 0xE1)
            {
                // Read 128-bit sender HoloId (16 bytes, little-endian)
                ulong senderHoloLo = ReadU64LE(data, 1);
                ulong senderHoloHi = ReadU64LE(data, 9);
                int cipherPtr = _wireBuf + _miscOffset;
                _core.WriteBytes(cipherPtr, data.AsSpan(17).ToArray());
                int decLen = _core.CryptoDecrypt(_nodePtr, senderHoloLo, senderHoloHi, cipherPtr, (ushort)(dataLen - 17));
                if (decLen > 0)
                {
                    byte[] plain = _core.ReadBytes(cipherPtr, decLen);
                    messages.Add(new AdaptXMessage(AddrToEndPoint(fromAddr), plain));
                }
                else
                {
                    // Silently discard: this node is an intermediate hop for an encrypted packet
                    // addressed to another node (session key mismatch is expected in that case).
                    // Uncomment the line below for diagnostics only:
                    // Console.Error.WriteLine($"[DBG] Crypto decrypt skipped from {AddrToEndPoint(fromAddr)} | senderHolo={senderHoloHi:X16}{senderHoloLo:X16} | localHolo={HoloIdString} | len={dataLen}");
                }
                continue;
            }
            messages.Add(new AdaptXMessage(AddrToEndPoint(fromAddr), data));
        }

        // Check srflx update
        int srflxPtr = _wireBuf + _miscOffset + 128;
        int srflxLen = _core.IceGetSrflx(_nodePtr, srflxPtr, 6);
        if (srflxLen >= 6)
        {
            byte[] addr = _core.ReadBytes(srflxPtr, 6);
            var ep = AddrToEndPoint(addr);
            if (_publicEndpoint == null || !_publicEndpoint.Equals(ep))
            {
                _publicEndpoint = ep;
                newPublic = ep;
            }
        }

        return (messages, newPublic);
    }

    private void DrainDelivered()
    {
        List<AdaptXMessage> messages;
        IPEndPoint? newPublic;
        lock (_coreLock) { (messages, newPublic) = DrainDeliveredCore(); }
        FirePendingEvents(messages, newPublic);
    }

    private void FirePendingEvents(List<AdaptXMessage> messages, IPEndPoint? newPublic)
    {
        foreach (var msg in messages)
            MessageReceived?.Invoke(msg);
        if (newPublic != null)
        {
            PublicAddressChanged?.Invoke(newPublic);
            // Diagnostic only: never gate tracker announce or peer connectivity on hairpin support.
            _ = CheckHairpinAsync(newPublic);
        }
    }

    private bool TryCompleteHairpinProbe(byte[] packet)
    {
        if (packet.Length != 20 ||
            packet[0] != (byte)'A' || packet[1] != (byte)'X' ||
            packet[2] != (byte)'H' || packet[3] != (byte)'P')
            return false;

        string key = Convert.ToHexString(packet.AsSpan(4, 16));
        if (_hairpinProbes.TryRemove(key, out var completion))
            completion.TrySetResult(true);
        return true;
    }

    private async Task CheckHairpinAsync(IPEndPoint endpoint)
    {
        if (_udp == null || endpoint.AddressFamily != AddressFamily.InterNetwork)
            return;

        int received = 0;
        const int attempts = 3;
        for (int i = 0; i < attempts && !_cts.IsCancellationRequested; i++)
        {
            byte[] token = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
            string key = Convert.ToHexString(token);
            var completion = new TaskCompletionSource<bool>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            if (!_hairpinProbes.TryAdd(key, completion))
                continue;

            byte[] packet = new byte[20];
            packet[0] = (byte)'A';
            packet[1] = (byte)'X';
            packet[2] = (byte)'H';
            packet[3] = (byte)'P';
            token.CopyTo(packet, 4);

            try
            {
                _udp.Send(packet, packet.Length, endpoint);
                Task timeout = Task.Delay(TimeSpan.FromMilliseconds(700), _cts.Token);
                Task completed = await Task.WhenAny(completion.Task, timeout).ConfigureAwait(false);
                if (completed == completion.Task && await completion.Task.ConfigureAwait(false))
                    received++;
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[NAT] Hairpin probe failed: {ex.Message}");
            }
            finally
            {
                _hairpinProbes.TryRemove(key, out _);
            }
        }

        if (_cts.IsCancellationRequested)
            return;

        bool reachable = received > 0;
        HairpinReachability = reachable;
        Console.WriteLine(
            $"[NAT] Hairpin self-check {(reachable ? "PASS" : "NO_LOOPBACK")}: {received}/{attempts} replies via {endpoint}. " +
            "This is diagnostic only; a failed hairpin check does not mean external peers cannot connect.");
        HairpinCheckCompleted?.Invoke(reachable);
    }

    private static bool IsStunPacket(ReadOnlySpan<byte> data)
    {
        if (data.Length < 20) return false;
        ushort type = (ushort)((data[0] << 8) | data[1]);
        // STUN message types have top two bits = 0
        if ((type & 0xC000) != 0) return false;
        return data[4] == 0x21 && data[5] == 0x12 && data[6] == 0xA4 && data[7] == 0x42;
    }

    private void ResolveStunServer()
    {
        try
        {
            IPAddress ip = Dns.GetHostAddresses(_options.StunServerHost)
                               .First(a => a.AddressFamily == AddressFamily.InterNetwork);
            _stunEndpoint = new IPEndPoint(ip, _options.StunServerPort);
            byte[] ipBytes = ip.GetAddressBytes();
            Buffer.BlockCopy(ipBytes, 0, _stunAddr, 0, 4);
            _stunAddr[4] = (byte)(_options.StunServerPort >> 8);
            _stunAddr[5] = (byte)(_options.StunServerPort & 0xFF);
        }
        catch
        {
            _stunEndpoint = null;
        }
    }

    private static uint NowMs() => (uint)Environment.TickCount;

    private static IPAddress GetLocalIpAddress()
    {
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            udp.Connect("8.8.8.8", 80);
            return ((IPEndPoint)udp.Client.LocalEndPoint!).Address;
        }
        catch
        {
            return IPAddress.Loopback;
        }
    }

    private void WriteU128ToCore(int ptr, ulong lo, ulong hi)
    {
        // Little-endian 128-bit write (lo first, then hi)
        byte[] tmp = new byte[16];
        for (int i = 0; i < 8; i++) tmp[i]     = (byte)(lo >> (i * 8));
        for (int i = 0; i < 8; i++) tmp[i + 8] = (byte)(hi >> (i * 8));
        _core.WriteBytes(ptr, tmp);
    }

    private static ulong ReadU64LE(byte[] data, int offset)
    {
        ulong v = 0;
        for (int i = 0; i < 8; i++) v |= (ulong)data[offset + i] << (i * 8);
        return v;
    }

    // Legacy big-endian read (kept for compatibility with old beacons)
    private static ulong ReadU64(byte[] data, int offset)
    {
        return ((ulong)data[offset] << 56) |
               ((ulong)data[offset + 1] << 48) |
               ((ulong)data[offset + 2] << 40) |
               ((ulong)data[offset + 3] << 32) |
               ((ulong)data[offset + 4] << 24) |
               ((ulong)data[offset + 5] << 16) |
               ((ulong)data[offset + 6] << 8) |
               data[offset + 7];
    }

    private static byte[] EndPointToAddr(IPEndPoint ep)
    {
        IPAddress address = ep.Address;
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        byte[] ip = address.GetAddressBytes();
        byte[] addr = new byte[ip.Length + 2];
        Buffer.BlockCopy(ip, 0, addr, 0, ip.Length);
        addr[^2] = (byte)(ep.Port >> 8);
        addr[^1] = (byte)(ep.Port & 0xFF);
        return addr;
    }

    private static IPEndPoint AddrToEndPoint(byte[] addr)
    {
        if (addr.Length == 6)
        {
            var ip4 = new IPAddress(addr.AsSpan(0, 4));
            int port4 = (addr[4] << 8) | addr[5];
            return new IPEndPoint(ip4, port4);
        }

        if (addr.Length == 18)
        {
            var ip6 = new IPAddress(addr.AsSpan(0, 16));
            int port6 = (addr[16] << 8) | addr[17];
            return new IPEndPoint(ip6, port6);
        }

        throw new ArgumentException($"Unsupported packed endpoint length: {addr.Length}.", nameof(addr));
    }
}

public readonly record struct AdaptXMessage(IPEndPoint From, byte[] Payload);
