/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

internal static class Program
{
    private const long ProtocolId = 0x41727101980L;
    private const int ConnectAction = 0;
    private const int AnnounceAction = 1;
    private static readonly string[] DefaultTrackers =
    [
        "udp://open.demonii.com:1337/announce",
        "udp://tracker.opentrackr.org:1337/announce",
        "udp://open.stealth.si:80/announce",
        "udp://tracker.torrent.eu.org:451/announce",
        "udp://exodus.desync.com:6969/announce"
    ];

    public static async Task<int> Main(string[] args)
    {
        int advertisedPort = GetInt(args, "--port", 6881, 1, 65535);
        int timeoutMs = GetInt(args, "--timeout-ms", 2500, 250, 15000);
        int retries = GetInt(args, "--retries", 1, 0, 4);
        int numWant = GetInt(args, "--num-want", 20, 1, 100);
        int listenSeconds = GetInt(args, "--listen-seconds", 0, 0, 3600);
        if (GetOption(args, "--probe") is { Length: > 0 } probeTarget)
            return await ProbeUdpPeerAsync(probeTarget);
        string swarm = GetOption(args, "--swarm") ?? Guid.NewGuid().ToString("N");
        byte[] infoHash = SHA1.HashData(Encoding.UTF8.GetBytes("AdaptX-UDP-Tracker-Probe:" + swarm));
        string[] trackers = GetOption(args, "--trackers") is { Length: > 0 } custom
            ? custom.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : DefaultTrackers;

        Console.WriteLine("AdaptX BitTorrent UDP Tracker probe");
        Console.WriteLine($"Swarm label: {swarm}");
        Console.WriteLine($"Info-hash: {Convert.ToHexString(infoHash).ToLowerInvariant()}");
        Console.WriteLine($"Announced peer port: {advertisedPort} | timeout: {timeoutMs} ms | retries: {retries}");
        Console.WriteLine("No torrent data is transferred. This only tests BEP 15 connect/announce.");
        Console.WriteLine();

        int ok = 0, failed = 0, peerTotal = 0;
        foreach (string tracker in trackers)
        {
            Console.WriteLine($"[{tracker}]");
            if (!Uri.TryCreate(tracker, UriKind.Absolute, out var uri) ||
                uri.Scheme != "udp" || uri.Port <= 0 || string.IsNullOrWhiteSpace(uri.Host))
            {
                Console.WriteLine("  INVALID: expected udp://host:port/announce");
                failed++;
                continue;
            }

            IPAddress[] addresses;
            try
            {
                addresses = await Dns.GetHostAddressesAsync(uri.Host);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  DNS ERROR: {ex.Message}");
                failed++;
                continue;
            }

            if (addresses.Length == 0)
            {
                Console.WriteLine("  DNS returned no addresses");
                failed++;
                continue;
            }

            bool trackerSucceeded = false;
            foreach (var address in addresses.DistinctBy(a => a.AddressFamily))
            {
                try
                {
                    var result = await ProbeEndpointAsync(new IPEndPoint(address, uri.Port), infoHash, advertisedPort, timeoutMs, retries, numWant);
                    trackerSucceeded = true;
                    peerTotal += result.Peers.Count;
                    Console.WriteLine($"  {address.AddressFamily} {address}: CONNECT OK, ANNOUNCE OK, RTT {result.Elapsed.TotalMilliseconds:F0} ms");
                    Console.WriteLine($"  interval={result.Interval}s seeders={result.Seeders} leechers={result.Leechers} peers={result.Peers.Count}");
                    foreach (var peer in result.Peers.Take(10))
                        Console.WriteLine($"    peer {peer}");
                    if (result.Peers.Count > 10)
                        Console.WriteLine($"    ... and {result.Peers.Count - 10} more");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  {address.AddressFamily} {address}: FAIL: {ex.Message}");
                }
            }

            if (trackerSucceeded) ok++; else failed++;
            Console.WriteLine();
        }

        Console.WriteLine("Summary");
        Console.WriteLine($"  Trackers successful: {ok}");
        Console.WriteLine($"  Trackers failed:     {failed}");
        Console.WriteLine($"  Peer endpoints seen: {peerTotal}");
        Console.WriteLine("Note: the tracker returns the advertised port unchanged; it does not know whether AdaptX uses TCP or UDP.");
        Console.WriteLine("A returned endpoint is not proof that inbound UDP is reachable through the peer NAT/firewall.");
        Console.WriteLine("Use the same --swarm label on two runs to test whether a tracker returns the first run to the second.");
        if (listenSeconds > 0)
            await RunUdpListenerAsync(advertisedPort, listenSeconds);

        return ok > 0 ? 0 : 2;
    }

    private static async Task<int> ProbeUdpPeerAsync(string target)
    {
        if (!IPEndPoint.TryParse(target, out var endpoint) || endpoint is null)
        {
            Console.Error.WriteLine("Invalid --probe endpoint. Use IPv4:port or [IPv6]:port.");
            return 2;
        }

        using var udp = new UdpClient(endpoint.AddressFamily);
        udp.Connect(endpoint);
        byte[] ping = Encoding.ASCII.GetBytes("ADAPTX-UDP-PING");
        await udp.SendAsync(ping);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            var response = await udp.ReceiveAsync(cts.Token);
            string text = Encoding.ASCII.GetString(response.Buffer);
            Console.WriteLine($"UDP response from {response.RemoteEndPoint}: {text}");
            return text == "ADAPTX-UDP-PONG" ? 0 : 1;
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine($"No UDP response from {endpoint} within 3 seconds.");
            return 1;
        }
    }

    private static async Task RunUdpListenerAsync(int port, int seconds)
    {
        using var listener = new UdpClient(new IPEndPoint(IPAddress.Any, port));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        Console.WriteLine();
        Console.WriteLine($"UDP test listener active on 0.0.0.0:{port} for {seconds}s.");
        Console.WriteLine("Send --probe <public-ip>:<port> from another Internet connection.");
        try
        {
            while (!cts.IsCancellationRequested)
            {
                var packet = await listener.ReceiveAsync(cts.Token);
                string payload = Encoding.ASCII.GetString(packet.Buffer);
                Console.WriteLine($"Received {packet.Buffer.Length} bytes from {packet.RemoteEndPoint}: {payload}");
                if (payload == "ADAPTX-UDP-PING")
                {
                    byte[] pong = Encoding.ASCII.GetBytes("ADAPTX-UDP-PONG");
                    await listener.SendAsync(pong, packet.RemoteEndPoint);
                }
            }
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            Console.WriteLine("UDP listener stopped.");
        }
    }

    private static async Task<AnnounceResult> ProbeEndpointAsync(
        IPEndPoint endpoint, byte[] infoHash, int advertisedPort, int timeoutMs, int retries, int numWant)
    {
        using var udp = new UdpClient(endpoint.AddressFamily);
        udp.Connect(endpoint);
        var total = Stopwatch.StartNew();

        uint connectTx = RandomUInt32();
        byte[] connect = new byte[16];
        BinaryPrimitives.WriteInt64BigEndian(connect.AsSpan(0, 8), ProtocolId);
        BinaryPrimitives.WriteInt32BigEndian(connect.AsSpan(8, 4), ConnectAction);
        BinaryPrimitives.WriteUInt32BigEndian(connect.AsSpan(12, 4), connectTx);
        byte[] connectResponse = await SendAndReceiveAsync(udp, connect, ConnectAction, connectTx, timeoutMs, retries);
        if (connectResponse.Length < 16)
            throw new InvalidDataException($"short connect response ({connectResponse.Length} bytes)");
        long connectionId = BinaryPrimitives.ReadInt64BigEndian(connectResponse.AsSpan(8, 8));

        uint announceTx = RandomUInt32();
        byte[] announce = new byte[98];
        BinaryPrimitives.WriteInt64BigEndian(announce.AsSpan(0, 8), connectionId);
        BinaryPrimitives.WriteInt32BigEndian(announce.AsSpan(8, 4), AnnounceAction);
        BinaryPrimitives.WriteUInt32BigEndian(announce.AsSpan(12, 4), announceTx);
        infoHash.CopyTo(announce, 16);
        CreatePeerId().CopyTo(announce, 36);
        BinaryPrimitives.WriteInt64BigEndian(announce.AsSpan(56, 8), 0); // downloaded
        BinaryPrimitives.WriteInt64BigEndian(announce.AsSpan(64, 8), 1); // left: non-seeder
        BinaryPrimitives.WriteInt64BigEndian(announce.AsSpan(72, 8), 0); // uploaded
        BinaryPrimitives.WriteInt32BigEndian(announce.AsSpan(80, 4), 2); // started
        BinaryPrimitives.WriteInt32BigEndian(announce.AsSpan(84, 4), 0); // let tracker infer our IP
        BinaryPrimitives.WriteUInt32BigEndian(announce.AsSpan(88, 4), RandomUInt32());
        BinaryPrimitives.WriteInt32BigEndian(announce.AsSpan(92, 4), numWant);
        BinaryPrimitives.WriteUInt16BigEndian(announce.AsSpan(96, 2), (ushort)advertisedPort);

        byte[] response = await SendAndReceiveAsync(udp, announce, AnnounceAction, announceTx, timeoutMs, retries);
        if (response.Length < 20)
            throw new InvalidDataException($"short announce response ({response.Length} bytes)");

        int interval = BinaryPrimitives.ReadInt32BigEndian(response.AsSpan(8, 4));
        int leechers = BinaryPrimitives.ReadInt32BigEndian(response.AsSpan(12, 4));
        int seeders = BinaryPrimitives.ReadInt32BigEndian(response.AsSpan(16, 4));
        var peers = ParseCompactPeers(response.AsSpan(20), endpoint.AddressFamily);
        total.Stop();
        return new AnnounceResult(total.Elapsed, interval, leechers, seeders, peers);
    }

    private static async Task<byte[]> SendAndReceiveAsync(
        UdpClient udp, byte[] request, int expectedAction, uint expectedTx, int timeoutMs, int retries)
    {
        for (int attempt = 0; attempt <= retries; attempt++)
        {
            await udp.SendAsync(request);
            using var cts = new CancellationTokenSource(timeoutMs);
            try
            {
                while (true)
                {
                    byte[] response = (await udp.ReceiveAsync(cts.Token)).Buffer;
                    if (response.Length < 8) continue;
                    int action = BinaryPrimitives.ReadInt32BigEndian(response.AsSpan(0, 4));
                    uint tx = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(4, 4));
                    if (tx != expectedTx) continue;
                    if (action == 3)
                    {
                        string error = response.Length > 8 ? Encoding.UTF8.GetString(response, 8, response.Length - 8) : "tracker error";
                        throw new InvalidOperationException(error);
                    }
                    if (action != expectedAction) continue;
                    return response;
                }
            }
            catch (OperationCanceledException) when (attempt < retries)
            {
                // Retry the same transaction; connect IDs are obtained afresh per tracker probe.
            }
            catch (OperationCanceledException)
            {
                throw new TimeoutException($"no UDP response after {retries + 1} attempt(s), {timeoutMs} ms each");
            }
        }
        throw new TimeoutException("tracker did not respond");
    }

    private static List<IPEndPoint> ParseCompactPeers(ReadOnlySpan<byte> data, AddressFamily family)
    {
        var peers = new List<IPEndPoint>();
        int stride = family == AddressFamily.InterNetworkV6 ? 18 : 6;
        if (data.Length % stride != 0)
            throw new InvalidDataException($"compact peer payload has {data.Length} bytes; expected a multiple of {stride}");

        for (int offset = 0; offset < data.Length; offset += stride)
        {
            IPAddress ip = new(data.Slice(offset, stride - 2));
            int port = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + stride - 2, 2));
            if (port != 0)
                peers.Add(new IPEndPoint(ip, port));
        }
        return peers;
    }

    private static byte[] CreatePeerId()
    {
        byte[] id = Encoding.ASCII.GetBytes("-AX0001-");
        byte[] random = RandomNumberGenerator.GetBytes(12);
        return [.. id, .. random];
    }

    private static uint RandomUInt32() =>
        BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4));

    private static int GetInt(string[] args, string name, int fallback, int min, int max)
    {
        string? value = GetOption(args, name);
        return int.TryParse(value, out int parsed) && parsed >= min && parsed <= max ? parsed : fallback;
    }

    private static string? GetOption(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        return null;
    }

    private sealed record AnnounceResult(TimeSpan Elapsed, int Interval, int Leechers, int Seeders, List<IPEndPoint> Peers);
}
