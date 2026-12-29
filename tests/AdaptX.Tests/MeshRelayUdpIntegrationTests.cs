/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Reflection;
using AdaptX.Core;
using AdaptX.Net;
using Xunit;

namespace AdaptX.Tests;

public sealed class MeshRelayUdpIntegrationTests
{
    [Fact]
    public async Task RelaySession_ForwardsThroughThirdNode_AndReturnRouteWorks()
    {
        await using var source = new AdaptXNode(CreateOptions(0xA001, deviceClass: 1));
        await using var relay = new AdaptXNode(CreateOptions(0xB001, deviceClass: 4));
        await using var target = new AdaptXNode(CreateOptions(0xC001, deviceClass: 1));

        Assert.NotNull(source.LocalEndpoint);
        Assert.NotNull(relay.LocalEndpoint);
        Assert.NotNull(target.LocalEndpoint);

        var forwardReceived = NewMessageSource();
        var reverseReceived = NewMessageSource();
        target.MessageReceived += message => forwardReceived.TrySetResult(message.Payload);
        source.MessageReceived += message => reverseReceived.TrySetResult(message.Payload);

        // A and B know only R. R has direct UDP links to both.
        Assert.True(source.AddSeed(relay.LocalEndpoint!));
        Assert.True(relay.AddSeed(source.LocalEndpoint!));
        Assert.True(relay.AddSeed(target.LocalEndpoint!));
        Assert.True(target.AddSeed(relay.LocalEndpoint!));

        // Wait for the three real UDP sockets to exchange JOIN/PING/NEIGHBORS.
        await WaitUntilAsync(
            () => relay.CanRoute(source.HoloId) && relay.CanRoute(target.HoloId),
            TimeSpan.FromSeconds(8));

        int established = 0;
        await WaitUntilAsync(() =>
        {
            established = source.RelayEstablish(target.HoloId);
            return established > 0;
        }, TimeSpan.FromSeconds(8));

        Assert.True(established > 0, "Source did not establish a session through the relay-capable neighbor.");

        byte[] forwardPayload = System.Text.Encoding.UTF8.GetBytes("A-to-B-via-R");
        byte[] appFrame = BuildAppFrame(source, forwardPayload);
        Assert.True(source.RelaySend(target.HoloId, appFrame) > 0,
            "RelaySend did not enqueue a RELAY_REQ.");

        Assert.Equal(forwardPayload,
            await forwardReceived.Task.WaitAsync(TimeSpan.FromSeconds(5)));

        // B has no direct address for A. Its only neighbor is R, which routes
        // the response back to A over the same three-node UDP topology.
        byte[] reversePayload = System.Text.Encoding.UTF8.GetBytes("B-to-A-via-R");
        Assert.True(await target.SendAsync(source.HoloId, reversePayload));
        Assert.Equal(reversePayload,
            await reverseReceived.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task RelayFailure_DoesNotDeliverSubsequentPackets()
    {
        await using var source = new AdaptXNode(CreateOptions(0xA201, deviceClass: 1));
        var relay = new AdaptXNode(CreateOptions(0xB201, deviceClass: 4));
        await using var target = new AdaptXNode(CreateOptions(0xC201, deviceClass: 1));

        bool relayStopped = false;
        try
        {
            Assert.True(source.AddSeed(relay.LocalEndpoint!));
            Assert.True(relay.AddSeed(source.LocalEndpoint!));
            Assert.True(relay.AddSeed(target.LocalEndpoint!));
            Assert.True(target.AddSeed(relay.LocalEndpoint!));

            await WaitUntilAsync(
                () => relay.CanRoute(source.HoloId) && relay.CanRoute(target.HoloId),
                TimeSpan.FromSeconds(8));

            int established = 0;
            await WaitUntilAsync(() =>
            {
                established = source.RelayEstablish(target.HoloId);
                return established > 0;
            }, TimeSpan.FromSeconds(8));
            Assert.True(established > 0);

            // First prove the path is live before simulating relay loss.
            var firstDelivery = NewMessageSource();
            target.MessageReceived += message => firstDelivery.TrySetResult(message.Payload);
            byte[] firstPayload = System.Text.Encoding.UTF8.GetBytes("before-relay-loss");
            Assert.True(source.RelaySend(target.HoloId, BuildAppFrame(source, firstPayload)) > 0);
            Assert.Equal(firstPayload,
                await firstDelivery.Task.WaitAsync(TimeSpan.FromSeconds(5)));

            // Stop the intermediate UDP node. A successful local enqueue is
            // not proof of delivery; the receiver must remain silent.
            await relay.DisposeAsync();
            relayStopped = true;

            var afterFailure = NewMessageSource();
            target.MessageReceived += message => afterFailure.TrySetResult(message.Payload);
            byte[] secondPayload = System.Text.Encoding.UTF8.GetBytes("after-relay-loss");
            Assert.True(source.RelaySend(target.HoloId, BuildAppFrame(source, secondPayload)) > 0);
            await Task.Delay(750);
            Assert.False(afterFailure.Task.IsCompleted,
                "Target received a packet after the relay node had stopped.");
        }
        finally
        {
            if (!relayStopped) await relay.DisposeAsync();
        }
    }

    [Fact]
    public async Task Relay_RejectsRelayRequestsFromUnknownEndpoint()
    {
        await using var relay = new AdaptXNode(CreateOptions(0xB301, deviceClass: 4));
        await using var target = new AdaptXNode(CreateOptions(0xC301, deviceClass: 1));
        await using var attacker = new AdaptXNode(CreateOptions(0xD301, deviceClass: 1));

        var delivered = NewMessageSource();
        target.MessageReceived += message => delivered.TrySetResult(message.Payload);

        Assert.True(relay.AddSeed(target.LocalEndpoint!));
        Assert.True(target.AddSeed(relay.LocalEndpoint!));
        await WaitUntilAsync(
            () => relay.CanRoute(target.HoloId),
            TimeSpan.FromSeconds(8));

        // The attacker is not a neighbor of R. Inject a syntactically valid
        // RELAY_REQ from an unrelated endpoint to verify that R does not act
        // as an unauthenticated UDP proxy.
        byte[] payload = System.Text.Encoding.UTF8.GetBytes("forged-relay-request");
        byte[] forgedRequest = BuildRelayRequest(attacker, target.HoloId, payload);
        relay.InjectPacket(forgedRequest, new IPEndPoint(IPAddress.Loopback, 49123));

        await Task.Delay(750);
        Assert.False(delivered.Task.IsCompleted,
            "Relay forwarded a RELAY_REQ from an endpoint that is not a known direct neighbor.");
    }

    [Fact]
    public async Task EdgeRouter_IsNotAdvertisedAsTransitRelay()
    {
        await using var source = new AdaptXNode(CreateOptions(0xA101, deviceClass: 1));
        await using var edge = new AdaptXNode(CreateOptions(0xB101, deviceClass: 1));
        await using var target = new AdaptXNode(CreateOptions(0xC101, deviceClass: 1));

        Assert.True(source.AddSeed(edge.LocalEndpoint!));
        Assert.True(edge.AddSeed(source.LocalEndpoint!));
        Assert.True(edge.AddSeed(target.LocalEndpoint!));
        Assert.True(target.AddSeed(edge.LocalEndpoint!));

        await WaitUntilAsync(
            () => edge.CanRoute(source.HoloId) && edge.CanRoute(target.HoloId),
            TimeSpan.FromSeconds(8));

        Assert.Equal(-1, source.RelayEstablish(target.HoloId));
    }

    private static TaskCompletionSource<byte[]> NewMessageSource() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static byte[] BuildAppFrame(AdaptXNode node, byte[] payload)
    {
        const BindingFlags Flags = BindingFlags.Instance | BindingFlags.NonPublic;
        var type = typeof(AdaptXNode);
        var core = (WasmCore)type.GetField("_core", Flags)!.GetValue(node)!;
        int wireBuffer = (int)type.GetField("_wireBuf", Flags)!.GetValue(node)!;
        int miscOffset = (int)type.GetField("_miscOffset", Flags)!.GetValue(node)!;
        int payloadPtr = wireBuffer + miscOffset;
        int appPtr = payloadPtr + 200;

        core.WriteBytes(payloadPtr, payload);
        int frameLength = core.WireWriteApp(
            appPtr,
            (ushort)(core.GetMaxPacket() - 20),
            (uint)(node.HoloId.lo & 0xFFFFFFFF),
            payloadPtr,
            (ushort)payload.Length);

        Assert.True(frameLength > 0, "Failed to encode APP frame for RELAY_REQ.");
        return core.ReadBytes(appPtr, frameLength);
    }

    private static byte[] BuildRelayRequest(
        AdaptXNode node,
        (ulong lo, ulong hi) target,
        byte[] payload)
    {
        const BindingFlags Flags = BindingFlags.Instance | BindingFlags.NonPublic;
        var type = typeof(AdaptXNode);
        var core = (WasmCore)type.GetField("_core", Flags)!.GetValue(node)!;
        int wireBuffer = (int)type.GetField("_wireBuf", Flags)!.GetValue(node)!;
        int miscOffset = (int)type.GetField("_miscOffset", Flags)!.GetValue(node)!;
        int payloadPtr = wireBuffer + miscOffset;
        int appPtr = payloadPtr + 200;
        int relayPtr = appPtr + 200;

        core.WriteBytes(payloadPtr, payload);
        int appLength = core.WireWriteApp(
            appPtr,
            (ushort)(core.GetMaxPacket() - 20),
            (uint)(node.HoloId.lo & 0xFFFFFFFF),
            payloadPtr,
            (ushort)payload.Length);
        Assert.True(appLength > 0, "Failed to encode inner APP frame.");
        byte[] appFrame = core.ReadBytes(appPtr, appLength);
        core.WriteBytes(payloadPtr, appFrame);

        int relayLength = core.WireWriteRelayReq(
            relayPtr,
            core.GetMaxPacket(),
            (uint)(node.HoloId.lo & 0xFFFFFFFF),
            target.lo,
            target.hi,
            payloadPtr,
            (ushort)appFrame.Length);
        Assert.True(relayLength > 0, "Failed to encode forged RELAY_REQ.");
        return core.ReadBytes(relayPtr, relayLength);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (condition()) return;
            await Task.Delay(50);
        }

        Assert.True(condition(), $"Condition was not met within {timeout}.");
    }

    private static AdaptXNodeOptions CreateOptions(ulong nodeId, byte deviceClass) => new()
    {
        NodeId = nodeId,
        DeviceClass = deviceClass,
        BindPort = 0,
        StunServerHost = IPAddress.Loopback.ToString(),
        StunServerPort = 9,
        TickInterval = TimeSpan.FromMilliseconds(10),
        LanDiscoveryEnabled = false,
        TrackerBootstrapEnabled = false
    };
}
