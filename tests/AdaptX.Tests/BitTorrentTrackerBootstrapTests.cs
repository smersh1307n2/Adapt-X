using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using AdaptX.Net;
using Xunit;

namespace AdaptX.Tests;

public sealed class BitTorrentTrackerBootstrapTests
{
    [Fact]
    public async Task Announce_UsesStunPort_AndKeepsPeerIdStableForSameNodeId()
    {
        using var tracker = new MockTracker(requestCount: 12);
        Task server = tracker.RunAsync();
        string url = $"http://127.0.0.1:{tracker.Port}/announce";
        var stun1584 = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 1584);
        var changedPort = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 9000);

        IPEndPoint[] firstPeers = await AnnounceAsync(url, stun1584, nodeId: 0x1111222233334444, started: true);
        IPEndPoint[] updatedPeers = await AnnounceAsync(url, changedPort, nodeId: 0x1111222233334444, started: false);
        IPEndPoint[] secondNodePeers = await AnnounceAsync(url, changedPort, nodeId: 0x5555666677778888, started: true);
        await server;

        Assert.Contains(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 9000), firstPeers);
        Assert.Empty(updatedPeers); // exact self endpoint is filtered
        Assert.Empty(secondNodePeers);

        var firstNode = tracker.Requests.Take(4).ToArray();
        var sameNodeUpdate = tracker.Requests.Skip(4).Take(4).ToArray();
        var secondNode = tracker.Requests.Skip(8).Take(4).ToArray();

        string[] firstPeerIds = firstNode.Select(r => r.PeerId).Distinct().ToArray();
        string[] updatedPeerIds = sameNodeUpdate.Select(r => r.PeerId).Distinct().ToArray();
        string[] secondPeerIds = secondNode.Select(r => r.PeerId).Distinct().ToArray();
        Assert.Single(firstPeerIds);
        Assert.Single(updatedPeerIds);
        Assert.Single(secondPeerIds);
        Assert.Equal(firstPeerIds[0], updatedPeerIds[0]);
        Assert.NotEqual(firstPeerIds[0], secondPeerIds[0]);

        Assert.All(firstNode, r => Assert.Equal("1584", r.Port));
        Assert.All(sameNodeUpdate, r => Assert.Equal("9000", r.Port));
        Assert.All(secondNode, r => Assert.Equal("9000", r.Port));
        Assert.All(tracker.Requests, r => Assert.Equal("203.0.113.9", r.Ip));
        Assert.All(firstNode, r => Assert.Equal("started", r.Event));
        Assert.All(sameNodeUpdate, r => Assert.Null(r.Event));
        Assert.All(secondNode, r => Assert.Equal("started", r.Event));

        // A compliant tracker keys peers by (info_hash, peer_id): a second
        // announce from the same identity updates its endpoint, not its identity.
        Assert.Equal(8, tracker.PeerRecords.Length);
        Assert.All(tracker.PeerRecords.Where(p => p.PeerId == firstPeerIds[0]),
            p => Assert.Equal("9000", p.Port));
    }

    [Fact]
    public async Task StopAsync_SendsStoppedForAllSwarms_AndRemovesPeerRecords()
    {
        using var tracker = new MockTracker(requestCount: 8);
        Task server = tracker.RunAsync();
        string url = $"http://127.0.0.1:{tracker.Port}/announce";
        var endpoint = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 1584);

        _ = await AnnounceAsync(url, endpoint, nodeId: 0x1111222233334444, started: true);
        await StopAsync(url, endpoint, nodeId: 0x1111222233334444);
        await server;

        Assert.Equal(8, tracker.Requests.Length);
        Assert.All(tracker.Requests.Take(4), request => Assert.Equal("started", request.Event));
        Assert.All(tracker.Requests.Skip(4), request =>
        {
            Assert.Equal("1584", request.Port);
            Assert.Equal("203.0.113.9", request.Ip);
            Assert.Equal("stopped", request.Event);
        });
        Assert.Single(tracker.Requests.Select(request => request.PeerId).Distinct());
        Assert.Empty(tracker.PeerRecords);
    }

    [Fact]
    public async Task StopAsync_PartialSwarmFailure_IsNotReportedAsComplete()
    {
        using var tracker = new MockTracker(requestCount: 8, failRequestIndices: [5]);
        Task server = tracker.RunAsync();
        string url = $"http://127.0.0.1:{tracker.Port}/announce";
        var endpoint = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 1584);

        _ = await AnnounceAsync(url, endpoint, nodeId: 0x1111222233334444, started: true);
        var result = await StopResultAsync(
            url, endpoint, nodeId: 0x1111222233334444);
        await server;

        Assert.Equal(8, tracker.Requests.Length);
        Assert.Equal(3, result.SuccessfulSwarmCount);
        Assert.False(result.Succeeded);
        Assert.Single(tracker.PeerRecords);
    }
    private static async Task StopAsync(string url, IPEndPoint endpoint, ulong nodeId)
    {
        _ = await StopResultAsync(url, endpoint, nodeId);
    }

    private static async Task<(int SuccessfulSwarmCount, bool Succeeded)> StopResultAsync(
        string url, IPEndPoint endpoint, ulong nodeId)
    {
        Type type = typeof(AdaptXNode).Assembly.GetType(
            "AdaptX.Net.BitTorrentTrackerBootstrap", throwOnError: true)!;
        MethodInfo method = type.GetMethod("StopAsync", BindingFlags.Public | BindingFlags.Static)!;
        object taskObject = method.Invoke(null,
            [url, "offline-mock-swarm", endpoint, nodeId, CancellationToken.None])!;
        Task task = (Task)taskObject;
        await task;
        object result = task.GetType().GetProperty("Result")!.GetValue(task)!;
        int successful = (int)result.GetType().GetProperty("SuccessfulSwarmCount")!.GetValue(result)!;
        bool succeeded = (bool)result.GetType().GetProperty("Succeeded")!.GetValue(result)!;
        return (successful, succeeded);
    }

    private static async Task<IPEndPoint[]> AnnounceAsync(
        string url, IPEndPoint endpoint, ulong nodeId, bool started)
    {
        Type type = typeof(AdaptXNode).Assembly.GetType(
            "AdaptX.Net.BitTorrentTrackerBootstrap", throwOnError: true)!;
        MethodInfo method = type.GetMethod("AnnounceAsync", BindingFlags.Public | BindingFlags.Static)!;
        object taskObject = method.Invoke(null,
            [url, "offline-mock-swarm", endpoint, nodeId, started, CancellationToken.None])!;
        Task task = (Task)taskObject;
        await task;
        object result = task.GetType().GetProperty("Result")!.GetValue(task)!;
        return ((IReadOnlyList<IPEndPoint>)result.GetType().GetProperty("Peers")!.GetValue(result)!).ToArray();
    }

    private sealed class MockTracker : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly int _requestCount;
        private readonly HashSet<int> _failRequestIndices;
        private readonly ConcurrentQueue<RecordedRequest> _requests = new();
        private readonly ConcurrentDictionary<string, RecordedRequest> _peers = new();

        public MockTracker(int requestCount, int[]? failRequestIndices = null)
        {
            _requestCount = requestCount;
            _failRequestIndices = (failRequestIndices ?? []).ToHashSet();
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        }

        public int Port { get; }
        public RecordedRequest[] Requests => _requests.ToArray();
        public RecordedRequest[] PeerRecords => _peers.Values.ToArray();

        public async Task RunAsync()
        {
            for (int i = 0; i < _requestCount; i++)
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync();
                await using NetworkStream stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                string? requestLine = await reader.ReadLineAsync();
                if (requestLine is null) throw new InvalidDataException("Missing HTTP request line.");
                string? header;
                do { header = await reader.ReadLineAsync(); }
                while (!string.IsNullOrEmpty(header));

                Match match = Regex.Match(requestLine, @"^GET (?<target>\S+) HTTP/");
                if (!match.Success) throw new InvalidDataException($"Unexpected request: {requestLine}");
                var uri = new Uri($"http://127.0.0.1{match.Groups["target"].Value}");
                var query = ParseQuery(uri.Query);
                var record = new RecordedRequest(
                    query["info_hash"], query["peer_id"], query["port"], query["ip"],
                    query.TryGetValue("event", out string? ev) ? ev : null);
                _requests.Enqueue(record);
                if (_failRequestIndices.Contains(i))
                {
                    byte[] failure = Encoding.ASCII.GetBytes(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(failure);
                    await stream.FlushAsync();
                    continue;
                }

                string peerKey = $"{record.InfoHash}:{record.PeerId}";
                if (record.Event == "stopped")
                    _peers.TryRemove(peerKey, out _);
                else
                    _peers[peerKey] = record;

                byte[] prefix = Encoding.ASCII.GetBytes("d8:intervali60e5:peers6:");
                byte[] peer = [203, 0, 113, 9, 0x23, 0x28]; // same public IP, port 9000
                byte[] suffix = Encoding.ASCII.GetBytes("e");
                byte[] body = prefix.Concat(peer).Concat(suffix).ToArray();
                byte[] response = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(response);
                await stream.WriteAsync(body);
                await stream.FlushAsync();
            }
        }

        private static Dictionary<string, string> ParseQuery(string query)
        {
            return query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Select(part => part.Split('=', 2))
                .ToDictionary(pair => Uri.UnescapeDataString(pair[0]),
                    pair => Uri.UnescapeDataString(pair.Length > 1 ? pair[1] : ""));
        }

        public void Dispose() => _listener.Stop();
    }

    private sealed record RecordedRequest(
        string InfoHash, string PeerId, string Port, string Ip, string? Event);
}
