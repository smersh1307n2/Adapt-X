/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Reflection;
using AdaptX.Net;
using Xunit;

namespace AdaptX.Tests;

[CollectionDefinition("AdaptXNodeIntegration", DisableParallelization = true)]
public sealed class AdaptXNodeIntegrationCollection { }

[Collection("AdaptXNodeIntegration")]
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
    public Task NoiseIkRemoteRestart_ActiveInitiatorRekeysAndContinuesDelivery() =>
        RunNoiseIkRemoteRestartAsync(senderIsLowerNode: true);

    [Fact]
    public Task NoiseIkRemoteRestart_ActiveResponderRekeysAndContinuesDelivery() =>
        RunNoiseIkRemoteRestartAsync(senderIsLowerNode: false);

    private async Task RunNoiseIkRemoteRestartAsync(bool senderIsLowerNode)
    {
        ulong senderId = 0;
        ulong receiverId = 0;
        do
        {
            senderId = BitConverter.ToUInt64(Guid.NewGuid().ToByteArray(), 0);
            receiverId = BitConverter.ToUInt64(Guid.NewGuid().ToByteArray(), 0);
        }
        while (senderId == 0 || receiverId == 0 ||
               (senderIsLowerNode ? senderId >= receiverId : senderId <= receiverId));

        int receiverPort;
        using (var portProbe = new System.Net.Sockets.UdpClient(0))
            receiverPort = ((IPEndPoint)portProbe.Client.LocalEndPoint!).Port;

        string identityDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AdaptX", "identity");
        string[] identityFiles =
        [
            Path.Combine(identityDirectory, $"{senderId:X16}.x25519"),
            Path.Combine(identityDirectory, $"{senderId:X16}.peers"),
            Path.Combine(identityDirectory, $"{receiverId:X16}.x25519"),
            Path.Combine(identityDirectory, $"{receiverId:X16}.peers")
        ];

        try
        {
            await using var sender = new AdaptXNode(CreateOptions(senderId));
            AdaptXNode? receiver = null;
            try
            {
                receiver = new AdaptXNode(CreateOptions(receiverId, receiverPort));
                var firstReceived = new TaskCompletionSource<byte[]>(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                receiver.MessageReceived += message => firstReceived.TrySetResult(message.Payload);

                Assert.True(sender.AddSeed(receiver.LocalEndpoint!));
                Assert.True(receiver.AddSeed(sender.LocalEndpoint!));

                for (int i = 0; i < 100 &&
                     (sender.NoiseSessionCount == 0 || receiver.NoiseSessionCount == 0 ||
                      sender.GetStats().NeighborCount == 0 || receiver.GetStats().NeighborCount == 0); i++)
                    await Task.Delay(50);
                Assert.True(sender.NoiseSessionCount > 0, "Initial Noise IK session was not established.");
                Assert.True(receiver.NoiseSessionCount > 0, "Initial responder Noise IK session was not established.");
                Assert.True(sender.GetStats().NeighborCount > 0, "Sender has no direct neighbor route after Noise IK.");
                Assert.True(receiver.GetStats().NeighborCount > 0, "Responder has no direct neighbor route after Noise IK.");

                byte[] firstPayload = System.Text.Encoding.UTF8.GetBytes("before-peer-restart");
                Assert.True(await sender.SendToNodeAsync(receiverId, firstPayload));
                Assert.Equal(firstPayload, await firstReceived.Task.WaitAsync(TimeSpan.FromSeconds(5)));
                byte[] oldTxKey = ReadNoiseTxKey(sender, receiverId)!;
                Assert.Equal(32, oldTxKey.Length);

                await receiver.DisposeAsync();
                receiver = null;

                receiver = new AdaptXNode(CreateOptions(receiverId, receiverPort));
                var secondReceived = new TaskCompletionSource<byte[]>(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                receiver.MessageReceived += message => secondReceived.TrySetResult(message.Payload);
                Assert.True(receiver.AddSeed(sender.LocalEndpoint!));

                byte[]? newTxKey = null;
                for (int i = 0; i < 120; i++)
                {
                    newTxKey = ReadNoiseTxKey(sender, receiverId);
                    if (newTxKey is { Length: 32 } &&
                        !newTxKey.SequenceEqual(oldTxKey) &&
                        receiver.NoiseSessionCount > 0)
                        break;
                    await Task.Delay(50);
                }

                Assert.NotNull(newTxKey);
                Assert.False(oldTxKey.SequenceEqual(newTxKey));
                Assert.True(receiver.NoiseSessionCount > 0,
                    "Restarted peer did not establish its responder session after rekey.");

                byte[] secondPayload = System.Text.Encoding.UTF8.GetBytes("after-peer-restart-rekey");
                Assert.True(await sender.SendToNodeAsync(receiverId, secondPayload));
                Assert.Equal(secondPayload, await secondReceived.Task.WaitAsync(TimeSpan.FromSeconds(5)));
            }
            finally
            {
                if (receiver != null)
                    await receiver.DisposeAsync();
            }
        }
        finally
        {
            foreach (string path in identityFiles)
            {
                try { if (File.Exists(path)) File.Delete(path); } catch { }
            }
        }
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
                Assert.True((bool)trust.Invoke(node, [remoteNodeId, firstKey, true])!);
                Assert.True((bool)trust.Invoke(node, [remoteNodeId, firstKey, true])!);
                Assert.False((bool)trust.Invoke(node, [remoteNodeId, replacementKey, true])!);
            }

            await using (var restarted = new AdaptXNode(CreateOptions(localNodeId)))
            {
                Assert.False((bool)trust.Invoke(restarted, [remoteNodeId, replacementKey, true])!);
                Assert.True((bool)trust.Invoke(restarted, [remoteNodeId, firstKey, true])!);
            }
        }
        finally
        {
            try { if (File.Exists(trustPath)) File.Delete(trustPath); } catch { }
        }
    }

    [Fact]
    public async Task NoiseIkActiveRekeyMaintenance_RetransmitsHelloAndExactM1()
    {
        ulong nodeId;
        do { nodeId = BitConverter.ToUInt64(Guid.NewGuid().ToByteArray(), 0); }
        while (nodeId == 0);

        string identityDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AdaptX", "identity");
        string identityPath = Path.Combine(identityDirectory, $"{nodeId:X16}.x25519");
        string trustPath = Path.Combine(identityDirectory, $"{nodeId:X16}.peers");

        try
        {
            using var listener = new System.Net.Sockets.UdpClient(
                new IPEndPoint(IPAddress.Loopback, 0));
            await using var node = new AdaptXNode(CreateOptions(nodeId));
            var endpoint = (IPEndPoint)listener.Client.LocalEndPoint!;
            Assert.True(node.AddSeed(endpoint));

            var initialHello = await listener.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal("AXH1", System.Text.Encoding.ASCII.GetString(initialHello.Buffer, 0, 4));

            object sync = typeof(AdaptXNode).GetField(
                "_noiseSync", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(node)!;
            object peer;
            lock (sync)
            {
                var peers = (System.Collections.IDictionary)typeof(AdaptXNode).GetField(
                    "_noisePeers", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(node)!;
                peer = peers.Values.Cast<object>().Single();
            }

            Type peerType = peer.GetType();
            FieldInfo Field(string name) => peerType.GetField(
                name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!;
            byte[] activeTx = Enumerable.Repeat((byte)0x51, 32).ToArray();
            byte[] activeRx = Enumerable.Repeat((byte)0x62, 32).ToArray();
            byte[] pendingM1 = Enumerable.Range(0, 96).Select(i => (byte)i).ToArray();
            int sessionSlot = (int)Field("SessionSlot").GetValue(peer)!;
            lock (sync)
            {
                Assert.True((bool)InvokePrivate(node, "NoiseSessionSetRemoteIdentityCore",
                    sessionSlot, nodeId ^ 0xA5A5A5A5A5A5A5A5UL,
                    Enumerable.Repeat((byte)0x33, 32).ToArray())!);
                InvokePrivate(node, "NoiseSessionStageKeysCore", sessionSlot, activeTx, activeRx);
                InvokePrivate(node, "NoiseSessionCommitCore", sessionSlot);
                ulong nowMs = (ulong)Environment.TickCount64;
                InvokePrivate(node, "NoiseSessionSetRemoteBootNonceCore", sessionSlot, 100UL);
                InvokePrivate(node, "NoiseSessionSetPendingRemoteBootNonceCore", sessionSlot, 200UL);
                InvokePrivate(node, "NoiseSessionSetPendingMessage1Core", sessionSlot, pendingM1);
                Assert.True((bool)InvokePrivate(node, "NoiseSessionNoteRemoteRestartCore",
                    sessionSlot, nowMs - 2000UL, 2000UL)!);
                InvokePrivate(node, "NoiseSessionBeginInitiatorCore", sessionSlot);
                InvokePrivate(node, "NoiseSessionMarkMessage1SentCore",
                    sessionSlot, nowMs - 2000UL);
                InvokePrivate(node, "NoiseSessionMarkHelloSentCore",
                    sessionSlot, nowMs - 2000UL);
                typeof(AdaptXNode).GetMethod(
                    "MaintainNoiseHandshakes", BindingFlags.Instance | BindingFlags.NonPublic)!
                    .Invoke(node, null);
            }

            bool gotHello = false;
            byte[]? sentM1 = null;
            for (int i = 0; i < 4 && (!gotHello || sentM1 == null); i++)
            {
                var received = await listener.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
                byte[] packet = received.Buffer;
                if (packet.Length == 52 &&
                    System.Text.Encoding.ASCII.GetString(packet, 0, 4) == "AXH1")
                    gotHello = true;
                if (packet.Length == 12 + pendingM1.Length &&
                    System.Text.Encoding.ASCII.GetString(packet, 0, 4) == "AXM1")
                    sentM1 = packet.AsSpan(12).ToArray();
            }

            Assert.True(gotHello, "Active rekey maintenance did not retransmit HELLO.");
            Assert.Equal(pendingM1, sentM1);
            Assert.Equal(pendingM1, (byte[])InvokePrivate(node,
                "NoiseSessionGetPendingMessage1Core", (int)Field("SessionSlot").GetValue(peer)!)!);
            Assert.Equal(activeTx, (byte[])InvokePrivate(node, "NoiseSessionGetTxKeyCore", sessionSlot)!);
            Assert.Equal(activeRx, (byte[])InvokePrivate(node, "NoiseSessionGetRxKeyCore", sessionSlot)!);
        }
        finally
        {
            try { if (File.Exists(identityPath)) File.Delete(identityPath); } catch { }
            try { if (File.Exists(trustPath)) File.Delete(trustPath); } catch { }
        }
    }

    [Fact]
    public async Task NoiseIkRekey_ResetsReplayWindowOnlyWhenNewKeysAreCommitted()
    {
        await using var node = new AdaptXNode(CreateOptions(0x1020304050607080));
        Type peerType = typeof(AdaptXNode).GetNestedType(
            "NoisePeerSession", BindingFlags.NonPublic)!;
        object peer = Activator.CreateInstance(peerType, nonPublic: true)!;
        FieldInfo Field(string name) => peerType.GetField(
            name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!;

        const int sessionSlot = 0;
        Field("SessionSlot").SetValue(peer, sessionSlot);
        InvokePrivate(node, "NoiseSessionInitCore", sessionSlot);
        InvokePrivate(node, "NoiseSessionCommitCore", sessionSlot);
        for (int i = 0; i < 77; i++)
            _ = InvokePrivate(node, "NoiseSessionNextTxCore", sessionSlot);
        Assert.True((bool)InvokePrivate(node, "NoiseSessionReplayCommitCore",
            sessionSlot, 123UL)!);

        byte[] oldTx = Enumerable.Repeat((byte)0x11, 32).ToArray();
        byte[] oldRx = Enumerable.Repeat((byte)0x22, 32).ToArray();
        byte[] newTx = Enumerable.Repeat((byte)0x33, 32).ToArray();
        byte[] newRx = Enumerable.Repeat((byte)0x44, 32).ToArray();
        byte[] responderM1 = [1, 2, 3];
        byte[] responderM2 = [4, 5, 6];
        byte[] pendingM1 = [7, 8, 9];
        InvokePrivate(node, "NoiseSessionStageKeysCore", sessionSlot, oldTx, oldRx);
        InvokePrivate(node, "NoiseSessionCommitCore", sessionSlot);
        InvokePrivate(node, "NoiseSessionSetRemoteBootNonceCore", sessionSlot, 100UL);
        InvokePrivate(node, "NoiseSessionSetPendingRemoteBootNonceCore", sessionSlot, 200UL);
        InvokePrivate(node, "NoiseSessionCacheResponderMessagesCore",
            sessionSlot, responderM1, responderM2);
        Assert.Equal(responderM2, (byte[])InvokePrivate(node,
            "NoiseSessionGetCachedResponderMessage2Core", sessionSlot, responderM1)!);
        InvokePrivate(node, "NoiseSessionSetPendingMessage1Core", sessionSlot, pendingM1);
        InvokePrivate(node, "NoiseSessionBeginInitiatorCore", sessionSlot);

        MethodInfo commit = typeof(AdaptXNode).GetMethod(
            "CommitNoiseRekey", BindingFlags.Instance | BindingFlags.NonPublic)!;
        commit.Invoke(node, [peer, newTx, newRx]);

        Assert.All(newTx, value => Assert.Equal(0, value));
        Assert.All(newRx, value => Assert.Equal(0, value));
        Assert.Equal(Enumerable.Repeat((byte)0x33, 32),
            (byte[])InvokePrivate(node, "NoiseSessionGetTxKeyCore", sessionSlot)!);
        Assert.Equal(Enumerable.Repeat((byte)0x44, 32),
            (byte[])InvokePrivate(node, "NoiseSessionGetRxKeyCore", sessionSlot)!);
        Assert.Equal(1UL, (ulong)InvokePrivate(node, "NoiseSessionNextTxCore", sessionSlot)!);
        Assert.True((bool)InvokePrivate(node, "NoiseSessionReplayAllowedCore",
            sessionSlot, 123UL)!);
        Assert.Equal(200UL, (ulong)InvokePrivate(node, "NoiseSessionRemoteBootNonceCore", sessionSlot)!);
        Assert.Equal(0UL, (ulong)InvokePrivate(node, "NoiseSessionPendingRemoteBootNonceCore", sessionSlot)!);
        Assert.Null(InvokePrivate(node, "NoiseSessionGetPendingMessage1Core", sessionSlot));
        Assert.Null(InvokePrivate(node, "NoiseSessionGetCachedResponderMessage2Core",
            sessionSlot, responderM1));
        Assert.False((bool)InvokePrivate(node, "NoiseSessionIsInitiatorPendingCore",
            sessionSlot)!);
    }

    [Fact]
    public async Task NoiseIkCancelPendingRekey_PreservesCurrentSessionAndReplayWindow()
    {
        await using var node = new AdaptXNode(CreateOptions(0x1020304050607081));
        Type peerType = typeof(AdaptXNode).GetNestedType(
            "NoisePeerSession", BindingFlags.NonPublic)!;
        object peer = Activator.CreateInstance(peerType, nonPublic: true)!;
        FieldInfo Field(string name) => peerType.GetField(
            name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!;

        const int sessionSlot = 0;
        Field("SessionSlot").SetValue(peer, sessionSlot);
        InvokePrivate(node, "NoiseSessionInitCore", sessionSlot);
        byte[] activeTx = Enumerable.Repeat((byte)0x51, 32).ToArray();
        byte[] activeRx = Enumerable.Repeat((byte)0x62, 32).ToArray();
        InvokePrivate(node, "NoiseSessionStageKeysCore", sessionSlot, activeTx, activeRx);
        InvokePrivate(node, "NoiseSessionCommitCore", sessionSlot);
        for (int i = 0; i < 42; i++)
            _ = InvokePrivate(node, "NoiseSessionNextTxCore", sessionSlot);
        Assert.True((bool)InvokePrivate(node, "NoiseSessionReplayCommitCore",
            sessionSlot, 88UL)!);

        byte[] handshake = Enumerable.Repeat((byte)0x73, 256).ToArray();
        byte[] message1 = [9, 8, 7, 6];
        int handshakePtr = (int)InvokePrivate(node,
            "NoiseSessionHandshakeStatePtrCore", sessionSlot)!;
        var core = (AdaptX.Core.WasmCore)typeof(AdaptXNode).GetField(
            "_core", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(node)!;
        core.WriteBytes(handshakePtr, handshake);
        InvokePrivate(node, "NoiseSessionSetPendingMessage1Core", sessionSlot, message1);
        InvokePrivate(node, "NoiseSessionBeginInitiatorCore", sessionSlot);
        InvokePrivate(node, "NoiseSessionMarkMessage1SentCore",
            sessionSlot, (ulong)Environment.TickCount64);

        MethodInfo cancel = typeof(AdaptXNode).GetMethod(
            "CancelNoiseInitiator", BindingFlags.Instance | BindingFlags.NonPublic)!;
        cancel.Invoke(node, [peer]);

        Assert.Equal(activeTx, (byte[])InvokePrivate(node, "NoiseSessionGetTxKeyCore", sessionSlot)!);
        Assert.Equal(activeRx, (byte[])InvokePrivate(node, "NoiseSessionGetRxKeyCore", sessionSlot)!);
        Assert.All(core.ReadBytes(handshakePtr, 256), value => Assert.Equal(0, value));
        Assert.Null(InvokePrivate(node, "NoiseSessionGetPendingMessage1Core", sessionSlot));
        Assert.False((bool)InvokePrivate(node, "NoiseSessionIsInitiatorPendingCore",
            sessionSlot)!);
        Assert.Equal(43UL, (ulong)InvokePrivate(node, "NoiseSessionNextTxCore",
            sessionSlot)!);
        Assert.False((bool)InvokePrivate(node, "NoiseSessionReplayAllowedCore",
            sessionSlot, 88UL)!);
        Assert.True((bool)InvokePrivate(node, "NoiseSessionReplayAllowedCore",
            sessionSlot, 87UL)!);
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
    private static byte[]? ReadNoiseTxKey(AdaptXNode node, ulong remoteNodeId)
    {
        object sync = typeof(AdaptXNode).GetField(
            "_noiseSync", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(node)!;
        lock (sync)
        {
            var peers = (System.Collections.IDictionary)typeof(AdaptXNode).GetField(
                "_noisePeers", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(node)!;
            foreach (System.Collections.DictionaryEntry entry in peers)
            {
                object session = entry.Value!;
                Type sessionType = session.GetType();
                int sessionSlot = (int)sessionType.GetField("SessionSlot")!.GetValue(session)!;
                ulong peerNodeId = (ulong)InvokePrivate(node, "NoiseSessionRemoteNodeIdCore", sessionSlot)!;
                if (peerNodeId != remoteNodeId) continue;
                if (InvokePrivate(node, "NoiseSessionGetTxKeyCore", sessionSlot) is byte[] key)
                    return key;
            }
        }
        return null;
    }

    private static object? InvokePrivate(AdaptXNode node, string methodName, params object?[] args)
        => typeof(AdaptXNode).GetMethod(
            methodName, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(node, args);

    private static AdaptXNodeOptions CreateOptions(ulong nodeId, int bindPort = 0) => new()
    {
        NodeId = nodeId,
        BindPort = bindPort,
        StunServerHost = IPAddress.Loopback.ToString(),
        StunServerPort = 9,
        TickInterval = TimeSpan.FromMilliseconds(10),
        LanDiscoveryEnabled = false,
        MqttBootstrapEnabled = false,
    };
}
