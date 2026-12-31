/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Reflection;
using AdaptX.Net;
using Xunit;

namespace AdaptX.Tests;

public sealed class UdpBootstrapIntegrationTests
{
    [Fact]
    public async Task BootstrapPool_IsBoundedToThirty_AndDoesNotJoinUnverifiedPeers()
    {
        await using var node = new AdaptXNode(CreateOptions(0x1111222233334444));
        int joinCount = 0;
        int discoveredCount = 0;
        node.SeedJoinSent += _ => Interlocked.Increment(ref joinCount);
        node.SeedDiscovered += _ => Interlocked.Increment(ref discoveredCount);

        var peers = Enumerable.Range(1, 35)
            .Select(i => new IPEndPoint(IPAddress.Parse($"192.0.2.{i}"), 40000 + i))
            .ToArray();

        MethodInfo method = typeof(AdaptXNode).GetMethod(
            "AddBootstrapPeers", BindingFlags.Instance | BindingFlags.NonPublic)!;
        int added = (int)method.Invoke(node, [peers])!;

        Assert.Equal(30, added);
        Assert.Equal(30, discoveredCount);
        Assert.Equal(0, joinCount);
    }

    [Fact]
    public async Task BootstrapCandidate_ConfirmsPongFromIpv4MappedIpv6Endpoint()
    {
        await using var node = new AdaptXNode(CreateOptions(0x1111222233334444));
        var peer = new IPEndPoint(IPAddress.Parse("192.0.2.77"), 45678);
        MethodInfo add = typeof(AdaptXNode).GetMethod(
            "AddBootstrapPeers", BindingFlags.Instance | BindingFlags.NonPublic)!;
        Assert.Equal(1, (int)add.Invoke(node, [new[] { peer }])!);

        FieldInfo field = typeof(AdaptXNode).GetField(
            "_bootstrapCandidates", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var candidates = (System.Collections.IDictionary)field.GetValue(node)!;
        object candidate = candidates.Values.Cast<object>().Single();
        var pending = (HashSet<uint>)candidate.GetType()
            .GetProperty("PendingProbeTimestamps")!.GetValue(candidate)!;
        uint timestamp = Assert.Single(pending);

        byte[] pong = new byte[49];
        pong[0] = 0x02;
        pong[20] = (byte)(timestamp >> 24);
        pong[21] = (byte)(timestamp >> 16);
        pong[22] = (byte)(timestamp >> 8);
        pong[23] = (byte)timestamp;

        MethodInfo confirm = typeof(AdaptXNode).GetMethod(
            "TryConfirmBootstrapCandidate", BindingFlags.Instance | BindingFlags.NonPublic)!;
        bool verified = (bool)confirm.Invoke(node, [pong,
            new IPEndPoint(IPAddress.Parse("::ffff:192.0.2.77"), 45678)])!;

        Assert.True(verified);
        Assert.Empty(candidates);

        // A verified Bootstrap candidate must be promoted to the real core seed
        // table so JOIN/NEIGHBORS can establish the overlay connection.
        FieldInfo knownSeedsField = typeof(AdaptXNode).GetField(
            "_knownSeeds", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var knownSeeds = (HashSet<string>)knownSeedsField.GetValue(node)!;
        Assert.Contains("192.0.2.77:45678", knownSeeds);
    }
    [Fact]
    public async Task BootstrapPool_DoesNotReAddEndpointDuringFailureCooldown()
    {
        await using var node = new AdaptXNode(CreateOptions(0x1111222233334444));
        var peer = new IPEndPoint(IPAddress.Parse("192.0.2.78"), 45679);
        MethodInfo add = typeof(AdaptXNode).GetMethod(
            "AddBootstrapPeers", BindingFlags.Instance | BindingFlags.NonPublic)!;
        Assert.Equal(1, (int)add.Invoke(node, [new[] { peer }])!);

        FieldInfo field = typeof(AdaptXNode).GetField(
            "_bootstrapCandidates", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var candidates = (System.Collections.IDictionary)field.GetValue(node)!;
        object candidate = candidates.Values.Cast<object>().Single();
        candidate.GetType().GetProperty("Attempts")!.SetValue(candidate, 3);
        candidate.GetType().GetProperty("LastProbeUtc")!
            .SetValue(candidate, DateTime.UtcNow.AddSeconds(-11));

        MethodInfo prune = typeof(AdaptXNode).GetMethod(
            "PruneBootstrapCandidates", BindingFlags.Instance | BindingFlags.NonPublic)!;
        prune.Invoke(node, null);
        Assert.Empty(candidates);

        int reAdded = (int)add.Invoke(node, [new[] { peer }])!;
        Assert.Equal(0, reAdded);
        Assert.Empty(candidates);
    }
    [Fact]
    public async Task BootstrapNode_RefersItsNeighbor_AndNewcomerRoutesThroughIt()
    {
        await using var newcomer = new AdaptXNode(CreateOptions(0x1111222233334444));
        await using var bootstrap = new AdaptXNode(CreateOptions(0xAAAABBBBCCCCDDDD));
        await using var existingPeer = new AdaptXNode(CreateOptions(0x1234567890ABCDEF));

        Assert.NotNull(newcomer.LocalEndpoint);
        Assert.NotNull(bootstrap.LocalEndpoint);
        Assert.NotNull(existingPeer.LocalEndpoint);

        var received = new TaskCompletionSource<byte[]>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        existingPeer.MessageReceived += message => received.TrySetResult(message.Payload);

        // First make the bootstrap node a live member with an existing neighbor.
        Assert.True(bootstrap.AddSeed(existingPeer.LocalEndpoint!));
        await Task.Delay(1000);

        // The newcomer knows only the bootstrap endpoint. Its JOIN response
        // must include the bootstrap itself first and the existing peer as referral.
        Assert.True(newcomer.AddSeed(bootstrap.LocalEndpoint!));
        await Task.Delay(400);

        // The newcomer has no direct UDP address for existingPeer. Delivery can
        // succeed only if NEIGHBORS carried the referral and routing used bootstrap.
        byte[] payload = System.Text.Encoding.UTF8.GetBytes("newcomer-via-bootstrap");
        Assert.True(await newcomer.SendAsync(existingPeer.HoloId, payload));
        Assert.Equal(payload, await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task NoiseIkDirectMessage_IsDelivered()
    {
        await using var sender = new AdaptXNode(CreateOptions(0x1111222233334444));
        await using var receiver = new AdaptXNode(CreateOptions(0xAAAABBBBCCCCDDDD));

        var received = new TaskCompletionSource<byte[]>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        receiver.MessageReceived += message => received.TrySetResult(message.Payload);

        Assert.True(sender.AddSeed(receiver.LocalEndpoint!));
        await Task.Delay(300);

        byte[] payload = System.Text.Encoding.UTF8.GetBytes("encrypted-direct-delivery");
        Assert.True(await sender.SendToNodeAsync(0xAAAABBBBCCCCDDDD, payload));
        Assert.Equal(payload, await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task NoiseIkTrustStore_PinsFirstKeyAndRejectsReplacementAfterRestart()
    {
        ulong localNodeId = BitConverter.ToUInt64(Guid.NewGuid().ToByteArray(), 0);
        if (localNodeId == 0) localNodeId = 1;
        const ulong remoteNodeId = 0xD00DFEED12345678;
        string trustPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AdaptX", "identity", $"{localNodeId:X16}.peers");
        if (File.Exists(trustPath))
            throw new InvalidOperationException("Generated test NodeID unexpectedly collides with an existing trust store.");

        byte[] firstKey = Enumerable.Repeat((byte)0x31, 32).ToArray();
        byte[] replacementKey = Enumerable.Repeat((byte)0x72, 32).ToArray();
        MethodInfo trust = typeof(AdaptXNode).GetMethod(
            "TrustNoiseIdentity", BindingFlags.Instance | BindingFlags.NonPublic)!;

        try
        {
            await using (var node = new AdaptXNode(CreateOptions(localNodeId)))
            {
                Assert.True((bool)trust.Invoke(node, [remoteNodeId, firstKey])!);
                Assert.True((bool)trust.Invoke(node, [remoteNodeId, firstKey])!);
                Assert.False((bool)trust.Invoke(node, [remoteNodeId, replacementKey])!);
            }

            await using (var restarted = new AdaptXNode(CreateOptions(localNodeId)))
            {
                Assert.False((bool)trust.Invoke(restarted, [remoteNodeId, replacementKey])!);
                Assert.True((bool)trust.Invoke(restarted, [remoteNodeId, firstKey])!);
            }
        }
        finally
        {
            try { if (File.Exists(trustPath)) File.Delete(trustPath); } catch { }
        }
    }

    [Fact]
    public async Task SendToNodeAsync_MaxInteropPayload_IsDeliveredOverNoiseIk()
    {
        await using var sender = new AdaptXNode(CreateOptions(0x1111222233334444));
        await using var receiver = new AdaptXNode(CreateOptions(0xAAAABBBBCCCCDDDD));

        var received = new TaskCompletionSource<byte[]>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        receiver.MessageReceived += message => received.TrySetResult(message.Payload);

        Assert.True(sender.AddSeed(receiver.LocalEndpoint!));
        await Task.Delay(300);

        byte[] payload = Enumerable.Range(0, sender.MaxApplicationPayloadBytes)
            .Select(i => (byte)(i & 0xFF)).ToArray();
        Assert.Equal(392, sender.MaxApplicationPayloadBytes);
        Assert.True(await sender.SendToNodeAsync(receiver.NodeId, payload));
        Assert.Equal(payload, await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task SendMethods_RejectPayloadAboveInteropLimit()
    {
        await using var node = new AdaptXNode(CreateOptions(0x1111222233334444));
        byte[] oversized = new byte[node.MaxApplicationPayloadBytes + 1];

        Assert.False(await node.SendAsync((0xAAAABBBBCCCCDDDD, 0), oversized));
        Assert.False(await node.SendToNodeAsync(0xAAAABBBBCCCCDDDD, oversized));
    }
    private static AdaptXNodeOptions CreateOptions(ulong nodeId) => new()
    {
        NodeId = nodeId,
        BindPort = 0,
        StunServerHost = IPAddress.Loopback.ToString(),
        StunServerPort = 9,
        TickInterval = TimeSpan.FromMilliseconds(10),
        LanDiscoveryEnabled = false,
        MqttBootstrapEnabled = false,
    };
}
