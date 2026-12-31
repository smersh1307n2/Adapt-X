/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using AdaptX.Net;
using Xunit;

namespace AdaptX.Tests;

[Collection("AdaptXNodeIntegration")]
public sealed class CryptoRouteIntegrationTests
{
    [Fact]
    public async Task EncryptedRouteThroughBootstrap_AllowsMutableHopFields()
    {
        await using var newcomer = new AdaptXNode(CreateOptions(0x1111222233334444));
        await using var bootstrap = new AdaptXNode(CreateOptions(0xAAAABBBBCCCCDDDD));
        await using var destination = new AdaptXNode(CreateOptions(0x1234567890ABCDEF));

        Assert.NotNull(newcomer.LocalEndpoint);
        Assert.NotNull(bootstrap.LocalEndpoint);
        Assert.NotNull(destination.LocalEndpoint);

        var received = new TaskCompletionSource<byte[]>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        destination.MessageReceived += message => received.TrySetResult(message.Payload);

        // The bootstrap is the only next hop known to the newcomer. It already
        // knows the destination, so the encrypted ROUTE must cross an intermediate
        // node which decrements TTL and increments hop_count.
        Assert.True(bootstrap.AddSeed(destination.LocalEndpoint!));
        await Task.Delay(1000);
        Assert.True(newcomer.AddSeed(bootstrap.LocalEndpoint!));
        await Task.Delay(400);
        for (int i = 0; i < 100 &&
             (newcomer.NoiseSessionCount < 1 || bootstrap.NoiseSessionCount < 2 ||
              destination.NoiseSessionCount < 1); i++)
            await Task.Delay(50);

        Assert.True(newcomer.NoiseSessionCount >= 1, "Newcomer did not establish Noise IK with bootstrap.");
        Assert.True(bootstrap.NoiseSessionCount >= 2, "Bootstrap did not establish Noise IK with both neighbors.");
        Assert.True(destination.NoiseSessionCount >= 1, "Destination did not establish Noise IK with bootstrap.");

        byte[] payload = Enumerable.Range(0, 192)
            .Select(i => (byte)((i * 29 + 7) & 0xFF)).ToArray();

        Assert.True(await newcomer.SendAsync(destination.HoloId, payload));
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
        MqttBootstrapEnabled = false,
    };
}
