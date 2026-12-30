/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace AdaptX.Net;

/// <summary>
/// Minimal zero-dependency MQTT 3.1.1 bootstrap client (TLS/TCP) for Adapt-X.
/// Uses 30 retained slots (adaptx/v1/{swarm}/boot/0..29) with Last Will (LWT)
/// empty-retained auto-cleanup on abrupt disconnect, plus ephemeral punch
/// signaling (adaptx/v1/{swarm}/punch/{nodeId}) for simultaneous NAT traversal.
/// Wire format matches esp32/main/adaptx_mqtt_bootstrap.c byte-for-byte.
/// </summary>
internal sealed class MqttBootstrapClient : IAsyncDisposable
{
    public const int SlotCount = 30;
    public const long SlotStaleSeconds = 600; // 10 min
    public const long MinValidUnixSec = 1_700_000_000L; // 2023-11-14; below means SNTP unsynced

    private readonly string[] _brokers;
    private readonly bool _useTls;
    private readonly string _swarmId;
    private readonly string _nodeIdHex;
    private readonly string _baseTopic;
    private readonly Func<IPEndPoint?> _getAdvertisedEndpoint;
    private readonly Action<IPEndPoint> _onPeerDiscovered;
    private readonly Action<IPEndPoint, string> _onPunchSignal;
    private readonly CancellationTokenSource _cts = new();

    private readonly object _stateLock = new();
    private readonly Dictionary<int, SlotEntry> _slots = new();
    private int _mySlot = -1;
    private int _myVersion;
    private IPEndPoint? _lastPublishedEndpoint;
    private DateTime _lastPublishUtc = DateTime.MinValue;
    private Task? _loopTask;

    private sealed record SlotEntry(string NodeIdHex, IPEndPoint Endpoint, long TimestampSec, int Version, DateTime SeenUtc);

    public MqttBootstrapClient(
        IReadOnlyList<string> brokers,
        bool useTls,
        string swarmId,
        ulong nodeId,
        Func<IPEndPoint?> getAdvertisedEndpoint,
        Action<IPEndPoint> onPeerDiscovered,
        Action<IPEndPoint, string> onPunchSignal)
    {
        _brokers = brokers.Count > 0
            ? brokers.ToArray()
            : ["broker.hivemq.com:8883", "broker.emqx.io:8883"];
        _useTls = useTls;
        _swarmId = swarmId;
        _nodeIdHex = nodeId.ToString("X16", CultureInfo.InvariantCulture);
        _baseTopic = $"adaptx/v1/{swarmId}";
        _getAdvertisedEndpoint = getAdvertisedEndpoint;
        _onPeerDiscovered = onPeerDiscovered;
        _onPunchSignal = onPunchSignal;
    }

    public void Start()
    {
        if (_loopTask != null) return;
        _loopTask = Task.Run(() => RunLoopAsync(_cts.Token));
    }

    public async Task NotifyPunchAsync(string targetNodeIdHex, IPEndPoint myPublicEndpoint, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(targetNodeIdHex) ||
            string.Equals(targetNodeIdHex, _nodeIdHex, StringComparison.OrdinalIgnoreCase))
            return;

        Stream? stream = _activeStream;
        SemaphoreSlim sendLock = _sendLock;
        if (stream == null) return;

        string topic = $"{_baseTopic}/punch/{targetNodeIdHex.ToUpperInvariant()}";
        string payload = FormatPunch(_nodeIdHex, myPublicEndpoint);
        await sendLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_activeStream == stream)
                await SendPublishAsync(stream, topic, Encoding.ASCII.GetBytes(payload), retain: false, ct).ConfigureAwait(false);
        }
        catch { /* best-effort */ }
        finally
        {
            sendLock.Release();
        }
    }

    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private volatile Stream? _activeStream;

    private async Task RunLoopAsync(CancellationToken ct)
    {
        int brokerIndex = 0;
        while (!ct.IsCancellationRequested)
        {
            string broker = _brokers[brokerIndex % _brokers.Length];
            brokerIndex++;
            try
            {
                await RunSessionAsync(broker, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[MQTT] Session on {broker} ended: {ex.Message}");
            }
            finally
            {
                _activeStream = null;
            }

            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task RunSessionAsync(string brokerHostPort, CancellationToken ct)
    {
        if (!TrySplitHostPort(brokerHostPort, out string host, out int port))
            throw new FormatException($"Invalid MQTT broker endpoint: {brokerHostPort}");

        using var tcp = new TcpClient();
        using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            connectCts.CancelAfter(TimeSpan.FromSeconds(8));
            await tcp.ConnectAsync(host, port, connectCts.Token).ConfigureAwait(false);
        }

        Stream stream = tcp.GetStream();
        SslStream? ssl = null;
        if (_useTls)
        {
            ssl = new SslStream(stream, leaveInnerStreamOpen: false);
            using var tlsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            tlsCts.CancelAfter(TimeSpan.FromSeconds(8));
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, tlsCts.Token)
                     .ConfigureAwait(false);
            stream = ssl;
        }

        try
        {
            int willSlot;
            lock (_stateLock)
            {
                willSlot = _mySlot >= 0 ? _mySlot : ComputePreferredSlot(_nodeIdHex);
            }
            string clientId = $"ax-{_nodeIdHex.ToLowerInvariant()}-{Random.Shared.Next(1000, 9999)}";
            string willTopic = $"{_baseTopic}/boot/{willSlot}";

            await SendConnectAsync(stream, clientId, keepAliveSec: 45, willTopic, [], willRetain: true, ct)
                .ConfigureAwait(false);

            var connAck = await ReadPacketAsync(stream, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
            if (connAck == null || connAck.Value.Type != 2 || connAck.Value.Body.Length < 2 || connAck.Value.Body[1] != 0)
                throw new IOException("MQTT CONNACK rejected.");

            lock (_stateLock)
            {
                // Broker LWT clears our previous slot on abrupt drop; force republish after sync.
                _lastPublishedEndpoint = null;
            }
            _activeStream = stream;
            Console.WriteLine($"[MQTT] Connected to {brokerHostPort} (swarm={_swarmId})");

            // Subscribe to all 30 bootstrap slots + our own punch mailbox.
            await SendSubscribeAsync(stream, 1, $"{_baseTopic}/boot/+", ct).ConfigureAwait(false);
            await SendSubscribeAsync(stream, 2, $"{_baseTopic}/punch/{_nodeIdHex}", ct).ConfigureAwait(false);

            DateTime sessionStart = DateTime.UtcNow;
            DateTime lastPing = DateTime.UtcNow;

            while (!ct.IsCancellationRequested)
            {
                var pkt = await ReadPacketAsync(stream, TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                if (pkt != null)
                {
                    if (pkt.Value.Type == 3) // PUBLISH
                    {
                        HandlePublish(pkt.Value.Body);
                    }
                    else if (pkt.Value.Type == 13) // PINGRESP
                    {
                        // alive
                    }
                }

                DateTime now = DateTime.UtcNow;
                // Wait briefly after subscribe so existing retained slots arrive before picking a slot.
                if (now - sessionStart >= TimeSpan.FromSeconds(2))
                {
                    await MaybePublishOwnSlotAsync(stream, willSlot, now, ct).ConfigureAwait(false);
                }

                if (now - lastPing >= TimeSpan.FromSeconds(25))
                {
                    await _sendLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        await stream.WriteAsync(new byte[] { 0xC0, 0x00 }, ct).ConfigureAwait(false);
                        await stream.FlushAsync(ct).ConfigureAwait(false);
                    }
                    finally { _sendLock.Release(); }
                    lastPing = now;
                }
            }
        }
        finally
        {
            _activeStream = null;
            if (ssl != null) await ssl.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task MaybePublishOwnSlotAsync(Stream stream, int willSlot, DateTime now, CancellationToken ct)
    {
        IPEndPoint? ep = _getAdvertisedEndpoint();
        if (ep == null || ep.AddressFamily != AddressFamily.InterNetwork)
            return;

        int prevSlot;
        int slotToUse;
        int versionToUse;
        lock (_stateLock)
        {
            bool changed = _lastPublishedEndpoint == null || !_lastPublishedEndpoint.Equals(ep);
            bool refreshDue = now - _lastPublishUtc >= TimeSpan.FromMinutes(3);
            if (!changed && !refreshDue && _mySlot >= 0)
                return;

            prevSlot = _mySlot;
            slotToUse = PickSlotLocked(willSlot, now);
            if (slotToUse < 0)
                return; // All 30 slots occupied by fresh live peers; remain a silent reader.

            _mySlot = slotToUse;
            if (changed) _myVersion++;
            if (_myVersion <= 0) _myVersion = 1;
            versionToUse = _myVersion;
            _lastPublishedEndpoint = ep;
            _lastPublishUtc = now;
        }

        long unixSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string topic = $"{_baseTopic}/boot/{slotToUse}";
        string payload = FormatSlot(_swarmId, _nodeIdHex, ep, unixSec, versionToUse);

        await _sendLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (prevSlot >= 0 && prevSlot != slotToUse)
            {
                await SendPublishAsync(stream, $"{_baseTopic}/boot/{prevSlot}", [], retain: true, ct)
                    .ConfigureAwait(false);
            }
            await SendPublishAsync(stream, topic, Encoding.ASCII.GetBytes(payload), retain: true, ct)
                .ConfigureAwait(false);
        }
        finally { _sendLock.Release(); }
        Console.WriteLine($"[MQTT] Published slot={slotToUse} ep={ep} v={versionToUse}");
    }

    private bool IsSlotReusableLocked(SlotEntry existing, long nowSec)
    {
        if (string.Equals(existing.NodeIdHex, _nodeIdHex, StringComparison.OrdinalIgnoreCase))
            return true;
        // TimestampSec == 0 means publisher has no SNTP clock yet; rely on broker LWT instead.
        if (existing.TimestampSec > 0 && nowSec >= MinValidUnixSec && nowSec - existing.TimestampSec > SlotStaleSeconds)
            return true;
        return false;
    }

    private int PickSlotLocked(int preferredSlot, DateTime now)
    {
        long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (_mySlot >= 0 && _mySlot < SlotCount &&
            (!_slots.TryGetValue(_mySlot, out var cur) || IsSlotReusableLocked(cur, nowSec)))
            return _mySlot;

        for (int i = 0; i < SlotCount; i++)
        {
            if (_slots.TryGetValue(i, out var mine) &&
                string.Equals(mine.NodeIdHex, _nodeIdHex, StringComparison.OrdinalIgnoreCase))
                return i;
        }

        if (preferredSlot >= 0 && preferredSlot < SlotCount &&
            (!_slots.TryGetValue(preferredSlot, out var pref) || IsSlotReusableLocked(pref, nowSec)))
            return preferredSlot;

        for (int i = 0; i < SlotCount; i++)
        {
            if (!_slots.TryGetValue(i, out var existing) || IsSlotReusableLocked(existing, nowSec))
                return i;
        }
        return -1;
    }

    private void HandlePublish(byte[] body)
    {
        if (body.Length < 2) return;
        int topicLen = BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(0, 2));
        if (2 + topicLen > body.Length) return;
        string topic = Encoding.UTF8.GetString(body, 2, topicLen);
        int payloadOffset = 2 + topicLen;
        byte[] payloadBytes = body[payloadOffset..];

        string bootPrefix = $"{_baseTopic}/boot/";
        if (topic.StartsWith(bootPrefix, StringComparison.Ordinal))
        {
            if (!int.TryParse(topic[bootPrefix.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out int slot) ||
                slot < 0 || slot >= SlotCount)
                return;

            if (payloadBytes.Length == 0)
            {
                lock (_stateLock) { _slots.Remove(slot); }
                return;
            }

            string text = Encoding.ASCII.GetString(payloadBytes);
            if (!TryParseSlot(_swarmId, text, out var entry))
                return;

            lock (_stateLock)
            {
                _slots[slot] = entry;
            }

            if (!string.Equals(entry.NodeIdHex, _nodeIdHex, StringComparison.OrdinalIgnoreCase))
            {
                long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                bool fresh = entry.TimestampSec == 0 || nowSec < MinValidUnixSec ||
                             Math.Abs(nowSec - entry.TimestampSec) <= SlotStaleSeconds;
                if (fresh)
                {
                    _onPeerDiscovered(entry.Endpoint);
                    // Opportunistically signal simultaneous punch if we already know our public endpoint.
                    IPEndPoint? myEp = _getAdvertisedEndpoint();
                    if (myEp != null && myEp.AddressFamily == AddressFamily.InterNetwork)
                    {
                        _ = NotifyPunchAsync(entry.NodeIdHex, myEp, _cts.Token);
                    }
                }
            }
            return;
        }

        string punchPrefix = $"{_baseTopic}/punch/";
        if (topic.StartsWith(punchPrefix, StringComparison.Ordinal) && payloadBytes.Length > 0)
        {
            string text = Encoding.ASCII.GetString(payloadBytes);
            if (TryParsePunch(text, out string fromId, out IPEndPoint? fromEp) && fromEp != null &&
                !string.Equals(fromId, _nodeIdHex, StringComparison.OrdinalIgnoreCase))
            {
                _onPunchSignal(fromEp, fromId);
            }
        }
    }

    internal static string FormatSlot(string swarmId, string nodeIdHex, IPEndPoint ep, long unixSec, int version)
    {
        string core = $"AX1|{nodeIdHex.ToUpperInvariant()}|{ep.Address}:{ep.Port}|{unixSec}|{version}";
        string tag = ComputeTag16(swarmId, core);
        return $"{core}|{tag}";
    }

    private static bool TryParseSlot(string swarmId, string text, out SlotEntry entry)
    {
        entry = null!;
        string[] parts = text.Split('|');
        if (parts.Length != 6 || parts[0] != "AX1") return false;
        string nodeId = parts[1].ToUpperInvariant();
        if (!IsValidNodeIdHex(nodeId)) return false;
        if (!TrySplitHostPort(parts[2], out string ipStr, out int port) ||
            !IPAddress.TryParse(ipStr, out IPAddress? ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork ||
            port is < 1 or > 65535)
            return false;
        if (!long.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out long ts))
            return false;
        if (!int.TryParse(parts[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out int ver) || ver < 1)
            return false;

        string core = $"{parts[0]}|{nodeId}|{parts[2]}|{parts[3]}|{parts[4]}";
        string expected = ComputeTag16(swarmId, core);
        if (!string.Equals(parts[5], expected, StringComparison.OrdinalIgnoreCase))
            return false;

        entry = new SlotEntry(nodeId, new IPEndPoint(ip, port), ts, ver, DateTime.UtcNow);
        return true;
    }

    internal static string FormatPunch(string fromIdHex, IPEndPoint fromEp)
        => $"P1|{fromIdHex.ToUpperInvariant()}|{fromEp.Address}:{fromEp.Port}";

    internal static bool TryParsePunch(string text, out string fromIdHex, out IPEndPoint? fromEp)
    {
        fromIdHex = "";
        fromEp = null;
        string[] parts = text.Split('|');
        if (parts.Length != 3 || parts[0] != "P1") return false;
        fromIdHex = parts[1].ToUpperInvariant();
        if (!IsValidNodeIdHex(fromIdHex)) return false;
        if (!TrySplitHostPort(parts[2], out string ipStr, out int port) ||
            !IPAddress.TryParse(ipStr, out IPAddress? ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork ||
            port is < 1 or > 65535)
            return false;
        fromEp = new IPEndPoint(ip, port);
        return true;
    }

    internal static int ComputePreferredSlot(string nodeIdHex)
    {
        uint h = 2166136261u;
        foreach (char c in nodeIdHex.ToUpperInvariant())
        {
            h ^= (byte)c;
            h *= 16777619u;
        }
        return (int)(h % SlotCount);
    }

    private static bool IsValidNodeIdHex(string s)
    {
        if (s.Length < 8 || s.Length > 32) return false;
        foreach (char c in s)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')))
                return false;
        }
        return true;
    }

    private static string ComputeTag16(string swarmId, string core)
    {
        byte[] key = Encoding.UTF8.GetBytes($"ADAPTX-MQTT-V1\n{swarmId}");
        byte[] hash = HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(core));
        return Convert.ToHexString(hash.AsSpan(0, 8));
    }

    private static bool TrySplitHostPort(string hostPort, out string host, out int port)
    {
        host = "";
        port = 0;
        int idx = hostPort.LastIndexOf(':');
        if (idx <= 0 || idx >= hostPort.Length - 1) return false;
        host = hostPort[..idx];
        return int.TryParse(hostPort[(idx + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
               port is >= 1 and <= 65535;
    }

    private static void WriteMqttString(List<byte> buf, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        buf.Add((byte)(bytes.Length >> 8));
        buf.Add((byte)(bytes.Length & 0xFF));
        buf.AddRange(bytes);
    }

    private static void WriteRemainingLength(List<byte> buf, int len)
    {
        do
        {
            byte encoded = (byte)(len % 128);
            len /= 128;
            if (len > 0) encoded |= 0x80;
            buf.Add(encoded);
        } while (len > 0);
    }

    private static async Task SendConnectAsync(
        Stream stream, string clientId, ushort keepAliveSec,
        string willTopic, byte[] willPayload, bool willRetain, CancellationToken ct)
    {
        var body = new List<byte>(128);
        WriteMqttString(body, "MQTT");
        body.Add(4); // MQTT 3.1.1
        byte flags = 0x02; // Clean session
        if (!string.IsNullOrEmpty(willTopic))
        {
            flags |= 0x04;
            if (willRetain) flags |= 0x20;
        }
        body.Add(flags);
        body.Add((byte)(keepAliveSec >> 8));
        body.Add((byte)(keepAliveSec & 0xFF));
        WriteMqttString(body, clientId);
        if (!string.IsNullOrEmpty(willTopic))
        {
            WriteMqttString(body, willTopic);
            body.Add((byte)(willPayload.Length >> 8));
            body.Add((byte)(willPayload.Length & 0xFF));
            body.AddRange(willPayload);
        }

        var pkt = new List<byte>(body.Count + 5) { 0x10 };
        WriteRemainingLength(pkt, body.Count);
        pkt.AddRange(body);
        await stream.WriteAsync(pkt.ToArray(), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task SendSubscribeAsync(Stream stream, ushort packetId, string topicFilter, CancellationToken ct)
    {
        var body = new List<byte>(64)
        {
            (byte)(packetId >> 8),
            (byte)(packetId & 0xFF)
        };
        WriteMqttString(body, topicFilter);
        body.Add(0x00); // QoS 0

        var pkt = new List<byte>(body.Count + 5) { 0x82 };
        WriteRemainingLength(pkt, body.Count);
        pkt.AddRange(body);
        await stream.WriteAsync(pkt.ToArray(), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task SendPublishAsync(Stream stream, string topic, byte[] payload, bool retain, CancellationToken ct)
    {
        var body = new List<byte>(topic.Length + payload.Length + 4);
        WriteMqttString(body, topic);
        body.AddRange(payload);

        var pkt = new List<byte>(body.Count + 5) { (byte)(retain ? 0x31 : 0x30) };
        WriteRemainingLength(pkt, body.Count);
        pkt.AddRange(body);
        await stream.WriteAsync(pkt.ToArray(), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<(int Type, byte[] Body)?> ReadPacketAsync(Stream stream, TimeSpan timeout, CancellationToken ct)
    {
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(timeout);

        byte[] header = new byte[1];
        int read;
        try
        {
            read = await stream.ReadAsync(header.AsMemory(0, 1), readCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        if (read == 0) throw new IOException("MQTT broker closed connection.");

        int multiplier = 1;
        int remaining = 0;
        byte[] digit = new byte[1];
        for (int i = 0; i < 4; i++)
        {
            if (await stream.ReadAsync(digit.AsMemory(0, 1), ct).ConfigureAwait(false) == 0)
                throw new IOException("MQTT truncated remaining length.");
            remaining += (digit[0] & 127) * multiplier;
            if ((digit[0] & 128) == 0) break;
            multiplier *= 128;
        }
        if (remaining > 4096) throw new IOException("MQTT packet too large.");

        byte[] body = new byte[remaining];
        int offset = 0;
        while (offset < remaining)
        {
            int n = await stream.ReadAsync(body.AsMemory(offset, remaining - offset), ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("MQTT truncated payload.");
            offset += n;
        }
        return (header[0] >> 4, body);
    }

    public async ValueTask DisposeAsync()
    {
        Stream? stream = _activeStream;
        int slot;
        lock (_stateLock) { slot = _mySlot; }
        if (stream != null)
        {
            try
            {
                await _sendLock.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                try
                {
                    if (slot >= 0)
                        await SendPublishAsync(stream, $"{_baseTopic}/boot/{slot}", [], retain: true, CancellationToken.None)
                            .ConfigureAwait(false);
                    await stream.WriteAsync(new byte[] { 0xE0, 0x00 }, CancellationToken.None).ConfigureAwait(false);
                    await stream.FlushAsync(CancellationToken.None).ConfigureAwait(false);
                }
                finally { _sendLock.Release(); }
            }
            catch { /* broker LWT clears slot automatically on disconnect */ }
        }

        _cts.Cancel();
        if (_loopTask != null)
        {
            try { await _loopTask.ConfigureAwait(false); } catch { /* ignore */ }
        }
        _sendLock.Dispose();
        _cts.Dispose();
    }
}
