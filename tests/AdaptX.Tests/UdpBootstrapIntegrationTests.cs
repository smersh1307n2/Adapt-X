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
    public async Task TrackerPool_StoresThirtyCandidates_ButContactsOnlyOneEntryPoint()
    {
        await using var node = new AdaptXNode(CreateOptions(0x1111222233334444));
        int joinCount = 0;
        node.SeedJoinSent += _ => Interlocked.Increment(ref joinCount);

        var peers = Enumerable.Range(1, 30)
            .Select(i => new IPEndPoint(IPAddress.Parse($"192.0.2.{i}"), 40000 + i))
            .ToArray();

        MethodInfo method = typeof(AdaptXNode).GetMethod(
            "AddTrackerSeeds", BindingFlags.Instance | BindingFlags.NonPublic)!;
        int added = (int)method.Invoke(node, [peers])!;

        Assert.Equal(30, added);
        Assert.Equal(1, joinCount);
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
        await Task.Delay(300);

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

    private static AdaptXNodeOptions CreateOptions(ulong nodeId) => new()
    {
        NodeId = nodeId,
        BindPort = 0,
        StunServerHost = IPAddress.Loopback.ToString(),
        StunServerPort = 9,
        TickInterval = TimeSpan.FromMilliseconds(10),
        LanDiscoveryEnabled = false,
        TrackerBootstrapEnabled = false
    };
}
