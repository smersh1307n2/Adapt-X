/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using AdaptX.Core;
using Xunit;

namespace AdaptX.Tests;

public sealed class BootstrapExchangeTests
{
    [Fact]
    public void SeedTable_AcceptsThirtyUniqueCandidates_AndRejectsDuplicatesOrOverflow()
    {
        using var core = new WasmCore();
        int node = core.NodeCreate(0xAABBCCDDEEFF0011, 1);
        int addrPtr = core.WireGetBuf() + 3000;

        try
        {
            for (int i = 0; i < 30; i++)
            {
                byte[] endpoint =
                [
                    10, 1, 0, (byte)(i + 1),
                    (byte)(9000 + i >> 8), (byte)(9000 + i)
                ];
                core.WriteBytes(addrPtr, endpoint);
                Assert.Equal(1, core.NodeAddSeed(node, addrPtr, 6));
            }

            byte[] duplicate = [10, 1, 0, 1, (byte)(9000 >> 8), (byte)(9000 & 0xFF)];
            core.WriteBytes(addrPtr, duplicate);
            Assert.Equal(0, core.NodeAddSeed(node, addrPtr, 6));

            byte[] overflow = [10, 1, 0, 31, 0x23, 0x29];
            core.WriteBytes(addrPtr, overflow);
            Assert.Equal(0, core.NodeAddSeed(node, addrPtr, 6));
        }
        finally
        {
            core.NodeDestroy(node);
        }
    }

    [Fact]
    public void BootstrapJoin_LearnsResponderAddress_AndExchangesAppPayloadsBothWays()
    {
        using var coreA = new WasmCore();
        using var coreB = new WasmCore();
        int nodeA = coreA.NodeCreate(0x1111222233334444, 1);
        int nodeB = coreB.NodeCreate(0xAAAABBBBCCCCDDDD, 1);

        byte[] addrA = [127, 0, 0, 1, 0x4E, 0x21]; // 127.0.0.1:20001
        byte[] addrB = [127, 0, 0, 1, 0x4E, 0x22]; // 127.0.0.1:20002

        try
        {
            int seedPtr = coreA.WireGetBuf() + 3000;
            coreA.WriteBytes(seedPtr, addrB);
            Assert.Equal(1, coreA.NodeAddSeed(nodeA, seedPtr, 6));

            // A starts with only B's endpoint and sends JOIN.
            Assert.True(coreA.BootstrapStep(nodeA, 5000) > 0);
            var join = PollOutgoing(coreA, nodeA);
            Assert.Equal(0x10, join.Data[0]);
            Assert.Equal(addrB, join.Address);

            // B receives JOIN and replies with NEIGHBORS (self is entry zero).
            Deliver(coreB, nodeB, join.Data, addrA, 6000);
            var neighbors = PollOutgoing(coreB, nodeB);
            Assert.Equal(0x11, neighbors.Data[0]);
            Assert.Equal(addrA, neighbors.Address);

            // A must bind entry zero to the actual UDP source address of NEIGHBORS.
            Deliver(coreA, nodeA, neighbors.Data, addrB, 7000);
            var ping = PollOutgoing(coreA, nodeA);
            Assert.Equal(0x01, ping.Data[0]);
            Assert.Equal(addrB, ping.Address);

            // B answers PING; this proves the first direct peer path is bidirectional.
            Deliver(coreB, nodeB, ping.Data, addrA, 8000);
            var pong = PollOutgoing(coreB, nodeB);
            Assert.Equal(0x02, pong.Data[0]);
            Assert.Equal(addrA, pong.Address);
            Deliver(coreA, nodeA, pong.Data, addrB, 9000);

            byte[] payloadA = System.Text.Encoding.UTF8.GetBytes("hello-from-A");
            SendApp(coreA, nodeA, 0xAAAABBBBCCCCDDDD, payloadA, 10000);
            var appA = PollOutgoing(coreA, nodeA);
            Deliver(coreB, nodeB, appA.Data, addrA, 11000);
            Assert.Equal(payloadA, PollDelivered(coreB, nodeB));

            byte[] payloadB = System.Text.Encoding.UTF8.GetBytes("hello-from-B");
            SendApp(coreB, nodeB, 0x1111222233334444, payloadB, 12000);
            var appB = PollOutgoing(coreB, nodeB);
            Deliver(coreA, nodeA, appB.Data, addrB, 13000);
            Assert.Equal(payloadB, PollDelivered(coreA, nodeA));
        }
        finally
        {
            coreA.NodeDestroy(nodeA);
            coreB.NodeDestroy(nodeB);
        }
    }

    private static (byte[] Address, byte[] Data) PollOutgoing(WasmCore core, int node)
    {
        int maxPacket = core.GetMaxPacket();
        int outPtr = core.WireGetBuf() + 256;
        Assert.Equal(1, core.NodePollOutgoing(node, outPtr));

        int addrSize = core.GetAddrSize();
        byte[] addrLenBytes = core.ReadBytes(outPtr + addrSize + maxPacket + 2, 1);
        int addrLen = addrLenBytes[0];
        byte[] address = core.ReadBytes(outPtr, addrLen);
        byte[] lenBytes = core.ReadBytes(outPtr + addrSize + maxPacket, 2);
        int dataLen = lenBytes[0] | (lenBytes[1] << 8);
        byte[] data = core.ReadBytes(outPtr + addrSize, dataLen);
        return (address, data);
    }

    private static void Deliver(WasmCore core, int node, byte[] data, byte[] from, uint nowMs)
    {
        int buf = core.WireGetBuf();
        int dataPtr = buf + 3000;
        int fromPtr = buf + 3600;
        core.WriteBytes(dataPtr, data);
        core.WriteBytes(fromPtr, from);
        core.NodeOnReceive(node, dataPtr, (ushort)data.Length, fromPtr, (byte)from.Length, nowMs);
    }

    private static void SendApp(
        WasmCore core, int node, ulong destinationNodeId, byte[] payload, uint nowMs)
    {
        int buf = core.WireGetBuf();
        int payloadPtr = buf + 1200;
        int appPtr = buf + 1800;
        core.WriteBytes(payloadPtr, payload);
        int appLen = core.WireWriteApp(appPtr, (ushort)(core.GetMaxPacket() - 20),
            (uint)core.NodeGetHoloId(node).lo, payloadPtr, (ushort)payload.Length);
        Assert.True(appLen > 0);
        Assert.True(core.NodeSend(node, destinationNodeId, 0, appPtr, (ushort)appLen, nowMs) > 0);
    }

    private static byte[] PollDelivered(WasmCore core, int node)
    {
        int maxPacket = core.GetMaxPacket();
        int outPtr = core.WireGetBuf() + 256;
        Assert.Equal(1, core.NodePollDelivered(node, outPtr));
        int addrSize = core.GetAddrSize();
        int dataOffset = addrSize + 1;
        byte[] lenBytes = core.ReadBytes(outPtr + dataOffset + maxPacket, 2);
        int dataLen = lenBytes[0] | (lenBytes[1] << 8);
        return core.ReadBytes(outPtr + dataOffset, dataLen);
    }
}
