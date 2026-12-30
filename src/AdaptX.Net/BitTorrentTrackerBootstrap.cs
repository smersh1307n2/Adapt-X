/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace AdaptX.Net;

internal sealed record TrackerBootstrapResult(
    IReadOnlyList<IPEndPoint> Peers,
    int RefreshIntervalSeconds,
    int SuccessfulSwarmCount,
    int MinIntervalSeconds = 60)
{
    public bool Succeeded => SuccessfulSwarmCount == 4;
}

/// <summary>
/// BitTorrent HTTP(S) tracker used only as an endpoint rendezvous.
/// The advertised endpoint is always the IPv4 IP:port obtained from STUN
/// on AdaptX's existing UDP socket. Tracker TCP is a separate control channel.
/// </summary>
internal static class BitTorrentTrackerBootstrap
{
    private const int SwarmCount = 4;
    private const int DefaultRefreshSeconds = 1800;
    // Request extra candidates so stale entries still waiting for tracker TTL
    // expiry do not crowd out live bootstrap peers; AdaptXNode caps staging at 30.
    private const int MaxPeers = 50;
    private const int MaxResponseBytes = 32768;

    private static readonly int[][] Permutations = BuildPermutations();

    private static readonly HttpClient Http = new(
        new SocketsHttpHandler
        {
            ConnectCallback = ConnectIpv4Async,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30)
        })
    {
        Timeout = TimeSpan.FromSeconds(8)
    };

    public static Task<TrackerBootstrapResult> AnnounceAsync(
        string trackerUrl,
        string swarmId,
        IPEndPoint stunEndpoint,
        ulong nodeId,
        bool started,
        CancellationToken ct) =>
        AnnounceCoreAsync(trackerUrl, swarmId, stunEndpoint, nodeId,
            started ? "started" : null, ct);

    public static Task<TrackerBootstrapResult> StopAsync(
        string trackerUrl,
        string swarmId,
        IPEndPoint stunEndpoint,
        ulong nodeId,
        CancellationToken ct) =>
        AnnounceCoreAsync(trackerUrl, swarmId, stunEndpoint, nodeId, "stopped", ct);

    private static async Task<TrackerBootstrapResult> AnnounceCoreAsync(
        string trackerUrl,
        string swarmId,
        IPEndPoint stunEndpoint,
        ulong nodeId,
        string? trackerEvent,
        CancellationToken ct)
    {
        if (stunEndpoint.AddressFamily != AddressFamily.InterNetwork ||
            stunEndpoint.Port is < 1 or > 65535)
        {
            return new TrackerBootstrapResult([], DefaultRefreshSeconds, 0);
        }

        byte[][] infoHashes = BuildInfoHashes(swarmId);
        byte[] peerId = BuildPeerId(nodeId);
        int permutationIndex = GetPermutationIndex(nodeId);
        int[] order = Permutations[permutationIndex];

        var peers = new List<IPEndPoint>(MaxPeers);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int refreshSeconds = 60;
        int minIntervalSeconds = 60;
        int successfulSwarms = 0;

        foreach (int swarmIndex in order)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var response = await AnnounceOneAsync(
                    trackerUrl, infoHashes[swarmIndex], peerId,
                    stunEndpoint, trackerEvent, ct).ConfigureAwait(false);

                successfulSwarms++;
                refreshSeconds = Math.Max(refreshSeconds, response.IntervalSeconds);
                minIntervalSeconds = Math.Max(minIntervalSeconds, response.MinIntervalSeconds);

                if (trackerEvent == "stopped")
                    continue;

                foreach (IPEndPoint peer in response.Peers)
                {
                    if (peer.Address.Equals(stunEndpoint.Address) &&
                        peer.Port == stunEndpoint.Port)
                        continue;

                    string key = $"{peer.Address}:{peer.Port}";
                    if (seen.Add(key) && peers.Count < MaxPeers)
                        peers.Add(peer);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Tracker] Announce swarm {swarmIndex} failed: {ex.Message}");
            }

            // Avoid bursting the public tracker and allow concurrent peers to interleave.
            await Task.Delay(250, ct).ConfigureAwait(false);
        }

        int effectiveRefresh = successfulSwarms == SwarmCount
            ? Math.Clamp(refreshSeconds, 60, 86400)
            : DefaultRefreshSeconds;
        int effectiveMinInterval = successfulSwarms == SwarmCount
            ? Math.Clamp(minIntervalSeconds, 60, effectiveRefresh)
            : 60;
        return new TrackerBootstrapResult(
            peers,
            effectiveRefresh,
            successfulSwarms,
            effectiveMinInterval);
    }

    private static async Task<(List<IPEndPoint> Peers, int IntervalSeconds, int MinIntervalSeconds)> AnnounceOneAsync(
        string trackerUrl,
        byte[] infoHash,
        byte[] peerId,
        IPEndPoint endpoint,
        string? trackerEvent,
        CancellationToken ct)
    {
        var query = new StringBuilder(512);
        AppendBytes(query, "info_hash", infoHash);
        AppendBytes(query, "peer_id", peerId);
        AppendText(query, "port", endpoint.Port.ToString(CultureInfo.InvariantCulture));
        AppendText(query, "uploaded", "0");
        AppendText(query, "downloaded", "0");
        AppendText(query, "left", "1");
        AppendText(query, "compact", "1");
        AppendText(query, "numwant", "50");
        AppendText(query, "ip", endpoint.Address.ToString());
        if (trackerEvent != null)
            AppendText(query, "event", trackerEvent);

        var baseUri = new Uri(trackerUrl, UriKind.Absolute);
        string separator = string.IsNullOrEmpty(baseUri.Query) ? "?" : "&";
        var requestUri = new Uri(
            baseUri.GetLeftPart(UriPartial.Path) + baseUri.Query + separator + query);

        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        request.Headers.UserAgent.ParseAdd("AdaptX/1.0");

        using var response = await Http.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long length &&
            length > MaxResponseBytes)
            throw new InvalidDataException("Tracker response is too large.");

        byte[] body = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        if (body.Length > MaxResponseBytes)
            throw new InvalidDataException("Tracker response is too large.");

        return ParseResponse(body);
    }

    private static (List<IPEndPoint> Peers, int IntervalSeconds, int MinIntervalSeconds) ParseResponse(
        ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || data[0] != (byte)'d')
            throw new InvalidDataException("Invalid bencoded tracker response.");

        int offset = 1;
        int interval = DefaultRefreshSeconds;
        int minInterval = 0;
        var peers = new List<IPEndPoint>();

        while (offset < data.Length && data[offset] != (byte)'e')
        {
            ReadOnlySpan<byte> key = ReadBytes(data, ref offset);

            if (key.SequenceEqual("peers"u8))
            {
                ReadOnlySpan<byte> compact = ReadBytes(data, ref offset);
                if (compact.Length % 6 != 0)
                    throw new InvalidDataException("Invalid compact IPv4 peer list.");

                for (int i = 0; i < compact.Length; i += 6)
                {
                    var address = new IPAddress(compact.Slice(i, 4));
                    int port = BinaryPrimitives.ReadUInt16BigEndian(compact.Slice(i + 4, 2));
                    if (port == 0 || !IsPublicIpv4Candidate(address))
                        continue;
                    peers.Add(new IPEndPoint(address, port));
                }
            }
            else if (key.SequenceEqual("interval"u8))
            {
                interval = ReadInteger(data, ref offset);
            }
            else if (key.SequenceEqual("min interval"u8))
            {
                minInterval = ReadInteger(data, ref offset);
            }
            else if (key.SequenceEqual("failure reason"u8))
            {
                string reason = Encoding.UTF8.GetString(ReadBytes(data, ref offset));
                throw new InvalidOperationException($"Tracker rejected announce: {reason}");
            }
            else
            {
                SkipValue(data, ref offset, 0);
            }
        }

        int clampedInterval = Math.Clamp(interval, 60, 86400);
        int clampedMinInterval = minInterval > 0
            ? Math.Clamp(minInterval, 60, clampedInterval)
            : Math.Clamp(clampedInterval / 2, 60, clampedInterval);
        return (peers, clampedInterval, clampedMinInterval);
    }

    private static ReadOnlySpan<byte> ReadBytes(ReadOnlySpan<byte> data, ref int offset)
    {
        int colon = data[offset..].IndexOf((byte)':');
        if (colon <= 0)
            throw new InvalidDataException("Invalid bencoded string.");

        int length = 0;
        for (int i = 0; i < colon; i++)
        {
            byte c = data[offset + i];
            if (c is < (byte)'0' or > (byte)'9')
                throw new InvalidDataException("Invalid bencoded string length.");
            checked { length = length * 10 + c - (byte)'0'; }
        }

        offset += colon + 1;
        if (length < 0 || offset + length > data.Length)
            throw new InvalidDataException("Truncated bencoded string.");

        ReadOnlySpan<byte> value = data.Slice(offset, length);
        offset += length;
        return value;
    }

    private static int ReadInteger(ReadOnlySpan<byte> data, ref int offset)
    {
        if (data[offset++] != (byte)'i')
            throw new InvalidDataException("Invalid bencoded integer.");

        int end = data[offset..].IndexOf((byte)'e');
        if (end < 0 ||
            !int.TryParse(Encoding.ASCII.GetString(data.Slice(offset, end)),
                NumberStyles.Integer, CultureInfo.InvariantCulture, out int value))
            throw new InvalidDataException("Invalid bencoded integer.");

        offset += end + 1;
        return value;
    }

    private static void SkipValue(ReadOnlySpan<byte> data, ref int offset, int depth)
    {
        if (depth > 16 || offset >= data.Length)
            throw new InvalidDataException("Invalid bencoded value.");

        byte type = data[offset];
        if (type == (byte)'i')
        {
            _ = ReadInteger(data, ref offset);
            return;
        }

        if (type == (byte)'l')
        {
            offset++;
            while (offset < data.Length && data[offset] != (byte)'e')
                SkipValue(data, ref offset, depth + 1);
            if (offset >= data.Length) throw new InvalidDataException("Truncated bencoded list.");
            offset++;
            return;
        }

        if (type == (byte)'d')
        {
            offset++;
            while (offset < data.Length && data[offset] != (byte)'e')
            {
                _ = ReadBytes(data, ref offset);
                SkipValue(data, ref offset, depth + 1);
            }
            if (offset >= data.Length) throw new InvalidDataException("Truncated bencoded dictionary.");
            offset++;
            return;
        }

        _ = ReadBytes(data, ref offset);
    }

    private static bool IsPublicIpv4Candidate(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            return false;

        byte[] b = address.GetAddressBytes();
        return b[0] != 0 && b[0] != 10 && b[0] != 127 &&
               b[0] != 224 && b[0] != 255 &&
               !(b[0] == 169 && b[1] == 254) &&
               !(b[0] == 172 && b[1] is >= 16 and <= 31) &&
               !(b[0] == 192 && b[1] == 168);
    }

    private static byte[][] BuildInfoHashes(string swarmId)
    {
        byte[][] hashes = new byte[SwarmCount][];
        for (int i = 0; i < SwarmCount; i++)
        {
            string material = $"ADAPTX-TRACKER-V1\n{swarmId}\nswarm-{i}";
            hashes[i] = SHA1.HashData(Encoding.UTF8.GetBytes(material));
        }
        return hashes;
    }

    private static byte[] BuildPeerId(ulong nodeId)
    {
        byte[] identity = Encoding.ASCII.GetBytes(nodeId.ToString("X16", CultureInfo.InvariantCulture));
        byte[] hash = SHA1.HashData(identity);
        byte[] peerId = new byte[20];
        Encoding.ASCII.GetBytes("-AX0001-").CopyTo(peerId, 0);
        hash.AsSpan(0, 12).CopyTo(peerId.AsSpan(8));
        return peerId;
    }

    private static int GetPermutationIndex(ulong nodeId)
    {
        byte[] identity = Encoding.ASCII.GetBytes(nodeId.ToString("X16", CultureInfo.InvariantCulture));
        byte[] hash = SHA256.HashData(identity);
        return (int)(BinaryPrimitives.ReadUInt32LittleEndian(hash) % Permutations.Length);
    }

    private static int[][] BuildPermutations()
    {
        var result = new List<int[]>(24);
        void Add(int a, int b, int c, int d) => result.Add([a, b, c, d]);

        for (int a = 0; a < 4; a++)
        for (int b = 0; b < 4; b++)
        {
            if (b == a) continue;
            for (int c = 0; c < 4; c++)
            {
                if (c == a || c == b) continue;
                int d = 6 - a - b - c;
                Add(a, b, c, d);
            }
        }
        return result.ToArray();
    }

    private static void AppendBytes(StringBuilder query, string name, ReadOnlySpan<byte> value)
    {
        if (query.Length > 0) query.Append('&');
        query.Append(name).Append('=');
        foreach (byte b in value)
            query.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
    }

    private static void AppendText(StringBuilder query, string name, string value)
    {
        if (query.Length > 0) query.Append('&');
        query.Append(name).Append('=').Append(Uri.EscapeDataString(value));
    }

    private static async ValueTask<Stream> ConnectIpv4Async(
        SocketsHttpConnectionContext context,
        CancellationToken ct)
    {
        IPAddress[] addresses = await Dns.GetHostAddressesAsync(
            context.DnsEndPoint.Host, ct).ConfigureAwait(false);
        IPAddress? ipv4 = addresses.FirstOrDefault(
            address => address.AddressFamily == AddressFamily.InterNetwork);
        if (ipv4 == null)
            throw new SocketException((int)SocketError.AddressFamilyNotSupported);

        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        try
        {
            await socket.ConnectAsync(
                new IPEndPoint(ipv4, context.DnsEndPoint.Port), ct).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
