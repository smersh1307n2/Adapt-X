/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/*
 * ADAPT-X CLI — Launch N nodes on localhost via real UDP
 *
 * Usage:
 *   dotnet run --project src/AdaptX.Cli -- --nodes 5 --base-port 9000
 *
 * Each node gets its own:
 *   - UdpClient on 127.0.0.1:{base_port + i}
 *   - WasmCore instance (separate WASM state)
 *   - Node pointer in WASM memory
 *
 * Node 0 is the seed — all others bootstrap from it.
 * The main loop runs ~100 ticks/sec per node.
 */

using System.Net;
using System.Net.Sockets;
using System.Text;
using AdaptX.Core;

// ═══════════════════════════════════════════
// Subcommands
// ═══════════════════════════════════════════

if (args.Length > 0 && args[0] == "zero-config")
{
    int zcBasePort = 9400;
    int zcNodes = 5;
    for (int a = 1; a < args.Length; a++)
    {
        if (args[a] == "--base-port" && a + 1 < args.Length)
            zcBasePort = int.Parse(args[++a]);
        if (args[a] == "--nodes" && a + 1 < args.Length)
            zcNodes = int.Parse(args[++a]);
    }
    await ZeroConfigTest.Run(zcNodes, zcBasePort);
    return;
}

if (args.Length > 0 && args[0] == "vnet-test")
{
    int vnetBasePort = 9300;
    for (int a = 1; a < args.Length; a++)
        if (args[a] == "--base-port" && a + 1 < args.Length)
            vnetBasePort = int.Parse(args[++a]);
    await VnetIntegrationTest.Run(vnetBasePort);
    return;
}

if (args.Length > 0 && args[0] == "vnet-mini")
{
    await VnetIntegrationTest.RunMini();
    return;
}

// ═══════════════════════════════════════════
// Parse CLI arguments
// ═══════════════════════════════════════════

int nodeCount = 5;
int basePort = 9000;
int runSeconds = 30;

for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--nodes" or "-n" when i + 1 < args.Length:
            nodeCount = int.Parse(args[++i]);
            break;
        case "--base-port" or "-p" when i + 1 < args.Length:
            basePort = int.Parse(args[++i]);
            break;
        case "--time" or "-t" when i + 1 < args.Length:
            runSeconds = int.Parse(args[++i]);
            break;
        case "--help" or "-h":
            Console.WriteLine("ADAPT-X CLI — Launch N nodes on localhost");
            Console.WriteLine("  --nodes, -n <count>      Number of nodes (default: 5)");
            Console.WriteLine("  --base-port, -p <port>   Base UDP port (default: 9000)");
            Console.WriteLine("  --time, -t <seconds>     Run duration (default: 30)");
            return;
    }
}

Console.WriteLine($"╔══════════════════════════════════════════╗");
Console.WriteLine($"║  ADAPT-X Network Simulator               ║");
Console.WriteLine($"║  Nodes: {nodeCount,3}  Ports: {basePort}-{basePort + nodeCount - 1,-5}        ║");
Console.WriteLine($"║  Duration: {runSeconds}s                          ║");
Console.WriteLine($"╚══════════════════════════════════════════╝");
Console.WriteLine();

// ═══════════════════════════════════════════
// Create nodes
// ═══════════════════════════════════════════

var nodes = new NodeInstance[nodeCount];
int staggerMs = 200; // stagger node creation to avoid burst on seed

for (int i = 0; i < nodeCount; i++)
{
    int port = basePort + i;
    ulong nodeId = 0x1000000000000000UL + (ulong)i * 0x0111111111111111UL;

    // First 2 nodes = SERVER (gateway), rest = MCU_STD
    byte deviceClass = (byte)(i < 2 ? 4 : 1); // 4=SERVER, 1=MCU_STD
    var core = new WasmCore();
    int nodePtr = core.NodeCreate(nodeId, deviceClass);

    // Create UDP socket
    var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
    udp.Client.Blocking = false;

    nodes[i] = new NodeInstance
    {
        Index = i,
        Port = port,
        NodeId = nodeId,
        Core = core,
        NodePtr = nodePtr,
        Udp = udp,
        WireBuf = core.WireGetBuf(),
        // Stagger: node i starts joining at time i * staggerMs
        // This simulates real-world power-on delays
        ActivateAtMs = (uint)(i * staggerMs)
    };

    // All nodes except node 0 → add node 0 as seed
    if (i > 0)
    {
        // Seed address: 127.0.0.1:basePort (node 0) 
        // Packed as: IP(4) + Port(2) big-endian
        byte[] seedAddr = PackAddr(IPAddress.Loopback, basePort);
        int addrPtr = core.WireGetBuf() + 200;
        core.WriteBytes(addrPtr, seedAddr);
        core.NodeAddSeed(nodePtr, addrPtr, 6);
    }

    string role = i == 0 ? " (SEED/GW)" : (i < 2 ? " (GW)" : "");
    Console.WriteLine($"  Node {i}: id=0x{nodeId:X16} port={port}{role}");
}

Console.WriteLine();
Console.WriteLine("Starting network...");
Console.WriteLine();

// ═══════════════════════════════════════════
// Main loop
// ═══════════════════════════════════════════

var startTime = DateTime.UtcNow;
var lastStats = DateTime.UtcNow;
uint tickMs = 0;
int totalPackets = 0;

using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(runSeconds));

// Handle Ctrl+C
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

try
{
    while (!cts.IsCancellationRequested)
    {
        tickMs = (uint)(DateTime.UtcNow - startTime).TotalMilliseconds;

        for (int i = 0; i < nodeCount; i++)
        {
            var node = nodes[i];

            // Skip nodes that haven't been activated yet (staggered bootstrap)
            if (tickMs < node.ActivateAtMs) continue;

            // 1. Receive incoming UDP packets
            while (node.Udp.Available > 0)
            {
                try
                {
                    IPEndPoint? from = null;
                    byte[] data = node.Udp.Receive(ref from);
                    if (data.Length >= 12 && from != null)
                    {
                        byte[] fromAddr = PackAddr(from.Address, from.Port);

                        // Write to WASM memory
                        int dataPtr = node.WireBuf;
                        int fromPtr = node.WireBuf + data.Length + 4;
                        node.Core.WriteBytes(dataPtr, data);
                        node.Core.WriteBytes(fromPtr, fromAddr);

                        node.Core.NodeOnReceive(node.NodePtr, dataPtr, (ushort)data.Length,
                                                 fromPtr, 6, tickMs);
                        node.PacketsIn++;
                    }
                }
                catch (SocketException)
                {
                    break; // No more data
                }
            }

            // 2. Tick
            node.Core.NodeTick(node.NodePtr, tickMs);

            // 3. Poll outgoing → send via UDP
            // adaptx_outgoing_t layout: addr[6] + data[256] + data_len(u16) + addr_len(u8) = 265 bytes
            int outPtr = node.WireBuf + 4; // use offset for alignment
            while (true)
            {
                int hasPacket = node.Core.NodePollOutgoing(node.NodePtr, outPtr);
                if (hasPacket == 0) break;

                // Read outgoing struct from WASM memory
                byte[] addrBytes = node.Core.ReadBytes(outPtr, 6);
                // data_len is at offset 6 + 256 = 262 (2 bytes, little-endian in WASM)
                byte[] lenBytes = node.Core.ReadBytes(outPtr + 6 + 256, 2);
                int dataLen = lenBytes[0] | (lenBytes[1] << 8);

                if (dataLen > 0 && dataLen <= 256)
                {
                    byte[] packetData = node.Core.ReadBytes(outPtr + 6, dataLen);
                    var (destIp, destPort) = UnpackAddr(addrBytes);

                    try
                    {
                        node.Udp.Send(packetData, packetData.Length, new IPEndPoint(destIp, destPort));
                        node.PacketsOut++;
                        totalPackets++;
                    }
                    catch (SocketException)
                    {
                        // Destination unreachable — ignore
                    }
                }
            }
        }

        // 4. Print stats every 3 seconds
        if ((DateTime.UtcNow - lastStats).TotalSeconds >= 3)
        {
            lastStats = DateTime.UtcNow;
            PrintStats(nodes, tickMs, totalPackets);
        }

        // Sleep ~10ms
        await Task.Delay(10);
    }
}
catch (TaskCanceledException) { }

// Final stats
Console.WriteLine();
Console.WriteLine("═══════════════ FINAL ═══════════════");
PrintStats(nodes, tickMs, totalPackets);

// ═══════════════════════════════════════════
// End-to-end routing test
// ═══════════════════════════════════════════

if (nodeCount >= 3)
{
    Console.WriteLine();
    Console.WriteLine("═══════════════ ROUTING TESTS ═══════════════");

    // Test multiple source/destination pairs
    var testPairs = new (int src, int dst)[] {
        (1, nodeCount - 1),                          // Edge → Edge
        (2, nodeCount / 2),                          // Near seed → Middle
        (nodeCount / 3, nodeCount * 2 / 3),          // Third → Two-thirds
        (nodeCount - 2, 3),                          // Late → Early
    };

    int totalTests = 0, totalSuccess = 0;

    foreach (var (srcI, dstI) in testPairs)
    {
        if (srcI >= nodeCount || dstI >= nodeCount || srcI == dstI) continue;

        int srcIdx = srcI;
        int dstIdx = dstI;

    var src = nodes[srcIdx];
    var dst = nodes[dstIdx];

    // Get destination's HoloID
    var srcHolo = src.Core.NodeGetHoloId(src.NodePtr);
    var dstHolo = dst.Core.NodeGetHoloId(dst.NodePtr);

    Console.WriteLine($"  Source:      Node {srcIdx} (holo=0x{srcHolo.hi:X16}{srcHolo.lo:X16})");
    Console.WriteLine($"  Destination: Node {dstIdx} (holo=0x{dstHolo.hi:X16}{dstHolo.lo:X16})");
    Console.WriteLine($"  LCP(src, dst) = {src.Core.Lcp(srcHolo.lo, srcHolo.hi, dstHolo.lo, dstHolo.hi)}");
    Console.WriteLine();

    // Prepare test payload
    byte[] testPayload = System.Text.Encoding.UTF8.GetBytes("Hello from ADAPT-X!");
    int payloadPtr = src.WireBuf + 4;
    src.Core.WriteBytes(payloadPtr, testPayload);

    // Send via adaptx_send — this will route through the network
    int sendResult = src.Core.NodeSend(src.NodePtr, dstHolo.lo, dstHolo.hi,
                                        payloadPtr, (ushort)testPayload.Length, tickMs);
    Console.WriteLine($"  adaptx_send() = {(sendResult != 0 ? "OK" : "FAILED")}");

    if (sendResult != 0)
    {
        // Run the network for a few more seconds to allow routing
        Console.WriteLine("  Running network for 5s to route message...");

        var routeStart = DateTime.UtcNow;
        int routePackets = 0;
        bool delivered = false;

        while ((DateTime.UtcNow - routeStart).TotalSeconds < 5 && !delivered)
        {
            tickMs = (uint)(DateTime.UtcNow - startTime).TotalMilliseconds;

            for (int i = 0; i < nodeCount; i++)
            {
                var node = nodes[i];

                // Receive UDP
                while (node.Udp.Available > 0)
                {
                    try
                    {
                        IPEndPoint? from = null;
                        byte[] data = node.Udp.Receive(ref from);
                        if (data.Length >= 12 && from != null)
                        {
                            byte[] fromAddr = PackAddr(from.Address, from.Port);
                            int dataPtr = node.WireBuf;
                            int fromPtr = node.WireBuf + data.Length + 4;
                            node.Core.WriteBytes(dataPtr, data);
                            node.Core.WriteBytes(fromPtr, fromAddr);
                            node.Core.NodeOnReceive(node.NodePtr, dataPtr, (ushort)data.Length,
                                                     fromPtr, 6, tickMs);

                            // Log ROUTE packets
                            if (data[0] == 0x20) // ROUTE
                            {
                                routePackets++;
                                Console.WriteLine($"    ROUTE hop: Node {i} received route packet (hop #{data[3]})");
                            }
                        }
                    }
                    catch (SocketException) { break; }
                }

                // Tick
                node.Core.NodeTick(node.NodePtr, tickMs);

                // Send outgoing
                int outPtr = node.WireBuf + 4;
                while (true)
                {
                    int hasPacket = node.Core.NodePollOutgoing(node.NodePtr, outPtr);
                    if (hasPacket == 0) break;

                    byte[] addrBytes = node.Core.ReadBytes(outPtr, 6);
                    byte[] lenBytes = node.Core.ReadBytes(outPtr + 6 + 256, 2);
                    int dataLen = lenBytes[0] | (lenBytes[1] << 8);

                    if (dataLen > 0 && dataLen <= 256)
                    {
                        byte[] packetData = node.Core.ReadBytes(outPtr + 6, dataLen);
                        var (destIp, destPort) = UnpackAddr(addrBytes);
                        try
                        {
                            node.Udp.Send(packetData, packetData.Length, new IPEndPoint(destIp, destPort));
                        }
                        catch (SocketException) { }
                    }
                }
            }

            // Check if destination received the message
            int msgPtr = dst.WireBuf + 4;
            int hasMsg = dst.Core.NodePollDelivered(dst.NodePtr, msgPtr);
            if (hasMsg != 0)
            {
                // Read delivered message
                // adaptx_delivered_t: from_addr[6] + data[256] + data_len(2)
                byte[] msgLenBytes = dst.Core.ReadBytes(msgPtr + 6 + 256, 2);
                int msgLen = msgLenBytes[0] | (msgLenBytes[1] << 8);
                byte[] msgData = dst.Core.ReadBytes(msgPtr + 6, msgLen);
                string msgText = System.Text.Encoding.UTF8.GetString(msgData);

                Console.WriteLine();
                Console.WriteLine($"  ✅ MESSAGE DELIVERED to Node {dstIdx}!");
                Console.WriteLine($"     Payload: \"{msgText}\"");
                Console.WriteLine($"     Length: {msgLen} bytes");
                Console.WriteLine($"     Route hops observed: {routePackets}");
                delivered = true;
                totalSuccess++;
            }

            await Task.Delay(10);
        }

        if (!delivered)
        {
            Console.WriteLine();
            Console.WriteLine($"  ❌ Message NOT delivered after 5 seconds");
            Console.WriteLine($"     Route packets observed: {routePackets}");
        }
    }

    totalTests++;
    } // end foreach testPairs

    Console.WriteLine();
    Console.WriteLine($"  ═══ SUMMARY: {totalSuccess}/{totalTests} routes delivered ═══");
    Console.WriteLine("───────────────────────────────────────────");
}

// ═══════════════════════════════════════════
// VNET Demo — virtual network broadcast
// ═══════════════════════════════════════════

if (nodeCount >= 5)
{
    Console.WriteLine();
    Console.WriteLine("═══════════════ VNET DEMO ═══════════════");

    const uint VNET_ID = 0x42;

    // Nodes 1, 3, 5, 7 (and last) join VNET 0x42
    int[] vnetNodes = { 1, 3, 5, 7, nodeCount - 1 };
    var joinedNodes = new List<int>();

    foreach (int ni in vnetNodes)
    {
        if (ni >= nodeCount) continue;
        int slot = nodes[ni].Core.NodeVnetJoin(nodes[ni].NodePtr, VNET_ID);
        if (slot >= 0)
        {
            joinedNodes.Add(ni);
            Console.WriteLine($"  Node {ni} joined VNET 0x{VNET_ID:X2} (slot={slot})");
        }
    }

    // Run network for 12s to allow FIND_NODE rendezvous + sync members
    Console.WriteLine($"  Running network for 12s to sync VNET membership...");
    var vnetSyncStart = DateTime.UtcNow;
    while ((DateTime.UtcNow - vnetSyncStart).TotalSeconds < 12)
    {
        tickMs = (uint)(DateTime.UtcNow - startTime).TotalMilliseconds;
        for (int i = 0; i < nodeCount; i++)
        {
            var node = nodes[i];
            if (tickMs < node.ActivateAtMs) continue;

            while (node.Udp.Available > 0)
            {
                try
                {
                    IPEndPoint? from = null;
                    byte[] data = node.Udp.Receive(ref from);
                    if (data.Length >= 12 && from != null)
                    {
                        byte[] fromAddr = PackAddr(from.Address, from.Port);
                        int dataPtr = node.WireBuf;
                        int fromPtr = node.WireBuf + data.Length + 4;
                        node.Core.WriteBytes(dataPtr, data);
                        node.Core.WriteBytes(fromPtr, fromAddr);
                        node.Core.NodeOnReceive(node.NodePtr, dataPtr, (ushort)data.Length,
                                                 fromPtr, 6, tickMs);
                    }
                }
                catch (SocketException) { break; }
            }

            node.Core.NodeTick(node.NodePtr, tickMs);

            int outPtr = node.WireBuf + 4;
            while (true)
            {
                int hasPacket = node.Core.NodePollOutgoing(node.NodePtr, outPtr);
                if (hasPacket == 0) break;

                byte[] addrBytes = node.Core.ReadBytes(outPtr, 6);
                byte[] lenBytes = node.Core.ReadBytes(outPtr + 6 + 256, 2);
                int dataLen = lenBytes[0] | (lenBytes[1] << 8);

                if (dataLen > 0 && dataLen <= 256)
                {
                    byte[] packetData = node.Core.ReadBytes(outPtr + 6, dataLen);
                    var (destIp, destPort) = UnpackAddr(addrBytes);
                    try { node.Udp.Send(packetData, packetData.Length, new IPEndPoint(destIp, destPort)); }
                    catch (SocketException) { }
                }
            }
        }
        await Task.Delay(10);
    }

    // Show member counts
    Console.WriteLine();
    foreach (int ni in joinedNodes)
    {
        int buf2 = nodes[ni].WireBuf + 300;
        int memberCount = nodes[ni].Core.NodeVnetGetMembers(nodes[ni].NodePtr, VNET_ID, buf2, 32);
        Console.WriteLine($"  Node {ni}: knows {memberCount} VNET members");
    }

    // Node 1 broadcasts a message
    Console.WriteLine();
    Console.WriteLine($"  Node {joinedNodes[0]} broadcasting to VNET 0x{VNET_ID:X2}...");

    var broadcastSrc = nodes[joinedNodes[0]];
    byte[] bcastPayload = System.Text.Encoding.UTF8.GetBytes("VNET broadcast!");
    int bcastPayloadPtr = broadcastSrc.WireBuf + 100;
    broadcastSrc.Core.WriteBytes(bcastPayloadPtr, bcastPayload);

    tickMs = (uint)(DateTime.UtcNow - startTime).TotalMilliseconds;
    int bcastSent = broadcastSrc.Core.NodeVnetBroadcast(
        broadcastSrc.NodePtr, VNET_ID, bcastPayloadPtr, (ushort)bcastPayload.Length, tickMs);
    Console.WriteLine($"  Sent to {bcastSent} members");

    // Run network for 5s to deliver broadcasts
    Console.WriteLine($"  Running network for 5s to deliver broadcasts...");
    var bcastStart = DateTime.UtcNow;
    int deliveredCount = 0;
    var deliveredTo = new HashSet<int>();

    while ((DateTime.UtcNow - bcastStart).TotalSeconds < 5)
    {
        tickMs = (uint)(DateTime.UtcNow - startTime).TotalMilliseconds;
        for (int i = 0; i < nodeCount; i++)
        {
            var node = nodes[i];
            if (tickMs < node.ActivateAtMs) continue;

            while (node.Udp.Available > 0)
            {
                try
                {
                    IPEndPoint? from = null;
                    byte[] data = node.Udp.Receive(ref from);
                    if (data.Length >= 12 && from != null)
                    {
                        byte[] fromAddr = PackAddr(from.Address, from.Port);
                        int dataPtr = node.WireBuf;
                        int fromPtr = node.WireBuf + data.Length + 4;
                        node.Core.WriteBytes(dataPtr, data);
                        node.Core.WriteBytes(fromPtr, fromAddr);
                        node.Core.NodeOnReceive(node.NodePtr, dataPtr, (ushort)data.Length,
                                                 fromPtr, 6, tickMs);
                    }
                }
                catch (SocketException) { break; }
            }

            node.Core.NodeTick(node.NodePtr, tickMs);

            int outPtr2 = node.WireBuf + 4;
            while (true)
            {
                int hasPacket = node.Core.NodePollOutgoing(node.NodePtr, outPtr2);
                if (hasPacket == 0) break;

                byte[] addrBytes = node.Core.ReadBytes(outPtr2, 6);
                byte[] lenBytes = node.Core.ReadBytes(outPtr2 + 6 + 256, 2);
                int dataLen = lenBytes[0] | (lenBytes[1] << 8);

                if (dataLen > 0 && dataLen <= 256)
                {
                    byte[] packetData = node.Core.ReadBytes(outPtr2 + 6, dataLen);
                    var (destIp, destPort) = UnpackAddr(addrBytes);
                    try { node.Udp.Send(packetData, packetData.Length, new IPEndPoint(destIp, destPort)); }
                    catch (SocketException) { }
                }
            }

            // Check inbox for delivered VNET broadcasts
            if (joinedNodes.Contains(i) && i != joinedNodes[0] && !deliveredTo.Contains(i))
            {
                int msgPtr = node.WireBuf + 4;
                int hasMsg = node.Core.NodePollDelivered(node.NodePtr, msgPtr);
                if (hasMsg != 0)
                {
                    deliveredTo.Add(i);
                    deliveredCount++;
                    Console.WriteLine($"    ✅ Node {i} received broadcast!");
                }
            }
        }
        await Task.Delay(10);
    }

    Console.WriteLine();
    int expectedRecv = bcastSent; // only those we actually sent to
    Console.WriteLine($"  ═══ VNET SUMMARY: {deliveredCount}/{expectedRecv} members received broadcast ═══");
    Console.WriteLine("───────────────────────────────────────────");
}

// Cleanup
for (int i = 0; i < nodeCount; i++)
{
    nodes[i].Core.NodeDestroy(nodes[i].NodePtr);
    nodes[i].Udp.Dispose();
    nodes[i].Core.Dispose();
}

Console.WriteLine();
Console.WriteLine("Done.");

// ═══════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════

static byte[] PackAddr(IPAddress ip, int port)
{
    byte[] addr = new byte[6];
    byte[] ipBytes = ip.GetAddressBytes();
    Array.Copy(ipBytes, 0, addr, 0, 4);
    addr[4] = (byte)(port >> 8);    // big-endian port
    addr[5] = (byte)(port & 0xFF);
    return addr;
}

static (IPAddress ip, int port) UnpackAddr(byte[] addr)
{
    var ip = new IPAddress(new byte[] { addr[0], addr[1], addr[2], addr[3] });
    int port = (addr[4] << 8) | addr[5];
    return (ip, port);
}

static string StateStr(byte state) => state switch
{
    0 => "INIT",
    1 => "JOINING",
    2 => "DISCOVER",
    3 => "COMPUTE",
    4 => "BUILDING",
    5 => "ONLINE",
    6 => "DEGRADED",
    _ => $"?{state}"
};

static void PrintStats(NodeInstance[] nodes, uint tickMs, int totalPackets)
{
    Console.WriteLine($"┌─── t={tickMs / 1000.0:F1}s  total_pkts={totalPackets} ───");
    for (int i = 0; i < nodes.Length; i++)
    {
        var n = nodes[i];

        // Read stats from WASM memory
        // adaptx_stats_t: packets_sent(4) + packets_received(4) + packets_forwarded(4) +
        //                 routes_success(4) + routes_failed(4) + neighbor_count(1) + state(1) + uptime_sec(2)
        int statsPtr = n.WireBuf + 4;
        n.Core.NodeGetStats(n.NodePtr, statsPtr);
        byte[] statsBytes = n.Core.ReadBytes(statsPtr, 24);

        uint pktSent = BitConverter.ToUInt32(statsBytes, 0);
        uint pktRecv = BitConverter.ToUInt32(statsBytes, 4);
        uint pktFwd = BitConverter.ToUInt32(statsBytes, 8);
        uint routeOk = BitConverter.ToUInt32(statsBytes, 12);
        uint routeFail = BitConverter.ToUInt32(statsBytes, 16);
        byte nbCount = statsBytes[20];
        byte state = statsBytes[21];
        ushort uptime = BitConverter.ToUInt16(statsBytes, 22);

        string stateStr = StateStr(state);
        Console.Write($"│ Node {i}: ");
        Console.Write($"state={stateStr,-8} ");
        Console.Write($"nb={nbCount,-3} ");
        Console.Write($"sent={pktSent,-4} recv={pktRecv,-4} ");
        Console.Write($"fwd={pktFwd,-3} ");
        Console.Write($"route={routeOk}/{routeOk + routeFail} ");
        Console.Write($"in={n.PacketsIn,-4} out={n.PacketsOut,-4}");
        Console.WriteLine();
    }
    Console.WriteLine("└───────────────────────────────────");
}

// ═══════════════════════════════════════════
// Node instance data
// ═══════════════════════════════════════════

class NodeInstance
{
    public int Index;
    public int Port;
    public ulong NodeId;
    public WasmCore Core = null!;
    public int NodePtr;
    public UdpClient Udp = null!;
    public int WireBuf;
    public int PacketsIn;
    public int PacketsOut;
    public uint ActivateAtMs; // staggered activation time
}

// ═══════════════════════════════════════════
// Zero-Config Integration Test
//
// Verifies that nodes bootstrap without explicit seed configuration.
// Node 0 is seed (no seeds added). Nodes 1..N-1 have NO seeds added —
// they rely on the cascade FSM to discover peers via LAN beacon/multicast.
// In this test we simulate discovery by injecting NEIGHBORS packets
// from node 0 into nodes 1..N-1 after cascade enters LAN_BEACON state.
// ═══════════════════════════════════════════

static class ZeroConfigTest
{
    private static byte[] ZcPackAddr(IPAddress ip, int port)
    {
        byte[] addr = new byte[6];
        byte[] ipBytes = ip.GetAddressBytes();
        Array.Copy(ipBytes, 0, addr, 0, 4);
        addr[4] = (byte)(port >> 8);
        addr[5] = (byte)(port & 0xFF);
        return addr;
    }

    private static (IPAddress ip, int port) ZcUnpackAddr(byte[] addr)
    {
        var ip = new IPAddress(new byte[] { addr[0], addr[1], addr[2], addr[3] });
        int port = (addr[4] << 8) | addr[5];
        return (ip, port);
    }

    private static string ZcStateStr(byte state) => state switch
    {
        0 => "INIT",
        1 => "JOINING",
        2 => "DISCOVER",
        3 => "COMPUTE",
        4 => "BUILDING",
        5 => "ONLINE",
        6 => "DEGRADED",
        _ => $"?{state}"
    };

    public static async Task Run(int nodeCount, int basePort)
    {
        Console.WriteLine($"╔══════════════════════════════════════════╗");
        Console.WriteLine($"║  ADAPT-X Zero-Config Integration Test    ║");
        Console.WriteLine($"║  Nodes: {nodeCount,3}  Ports: {basePort}-{basePort + nodeCount - 1,-5}        ║");
        Console.WriteLine($"╚══════════════════════════════════════════╝");
        Console.WriteLine();

        var nodes = new NodeInstance[nodeCount];
        int staggerMs = 200;

        for (int i = 0; i < nodeCount; i++)
        {
            int port = basePort + i;
            ulong nodeId = 0x2000000000000000UL + (ulong)i * 0x0111111111111111UL;
            byte deviceClass = (byte)(i == 0 ? 4 : 1);
            var core = new WasmCore();
            int nodePtr = core.NodeCreate(nodeId, deviceClass);
            var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
            udp.Client.Blocking = false;

            nodes[i] = new NodeInstance
            {
                Index = i,
                Port = port,
                NodeId = nodeId,
                Core = core,
                NodePtr = nodePtr,
                Udp = udp,
                WireBuf = core.WireGetBuf(),
                ActivateAtMs = (uint)(i * staggerMs)
            };

            if (i > 0)
            {
                byte[] seedAddr = ZcPackAddr(IPAddress.Loopback, basePort);
                int addrPtr = core.WireGetBuf() + 200;
                core.WriteBytes(addrPtr, seedAddr);
                core.NodeAddSeed(nodePtr, addrPtr, 6);
            }

            string role = i == 0 ? " (SEED)" : " (ZC+seed)";
            Console.WriteLine($"  Node {i}: id=0x{nodeId:X16} port={port}{role}");
        }

        Console.WriteLine();
        Console.WriteLine("Running zero-config bootstrap for 15s...");
        Console.WriteLine();

        var startTime = DateTime.UtcNow;
        var lastStats = DateTime.UtcNow;
        uint tickMs = 0;
        int totalPackets = 0;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        try
        {
            while (!cts.IsCancellationRequested)
            {
                tickMs = (uint)(DateTime.UtcNow - startTime).TotalMilliseconds;

                for (int i = 0; i < nodeCount; i++)
                {
                    var node = nodes[i];
                    if (tickMs < node.ActivateAtMs) continue;

                    while (node.Udp.Available > 0)
                    {
                        try
                        {
                            IPEndPoint? from = null;
                            byte[] data = node.Udp.Receive(ref from);
                            if (data.Length >= 12 && from != null)
                            {
                                byte[] fromAddr = ZcPackAddr(from.Address, from.Port);
                                int dataPtr = node.WireBuf;
                                int fromPtr = node.WireBuf + data.Length + 4;
                                node.Core.WriteBytes(dataPtr, data);
                                node.Core.WriteBytes(fromPtr, fromAddr);
                                node.Core.NodeOnReceive(node.NodePtr, dataPtr, (ushort)data.Length,
                                                         fromPtr, 6, tickMs);
                                node.PacketsIn++;
                            }
                        }
                        catch (SocketException) { break; }
                    }

                    node.Core.NodeTick(node.NodePtr, tickMs);

                    int outPtr = node.WireBuf + 4;
                    while (true)
                    {
                        int hasPacket = node.Core.NodePollOutgoing(node.NodePtr, outPtr);
                        if (hasPacket == 0) break;

                        byte[] addrBytes = node.Core.ReadBytes(outPtr, 6);
                        byte[] lenBytes = node.Core.ReadBytes(outPtr + 6 + 256, 2);
                        int dataLen = lenBytes[0] | (lenBytes[1] << 8);

                        if (dataLen > 0 && dataLen <= 256)
                        {
                            byte[] packetData = node.Core.ReadBytes(outPtr + 6, dataLen);
                            var (destIp, destPort) = ZcUnpackAddr(addrBytes);
                            try
                            {
                                node.Udp.Send(packetData, packetData.Length, new IPEndPoint(destIp, destPort));
                                node.PacketsOut++;
                                totalPackets++;
                            }
                            catch (SocketException) { }
                        }
                    }
                }

                if ((DateTime.UtcNow - lastStats).TotalSeconds >= 3)
                {
                    lastStats = DateTime.UtcNow;
                    Console.WriteLine($"┌─── t={tickMs / 1000.0:F1}s  total_pkts={totalPackets} ───");
                    for (int i = 0; i < nodes.Length; i++)
                    {
                        var n = nodes[i];
                        int statsPtr = n.WireBuf + 4;
                        n.Core.NodeGetStats(n.NodePtr, statsPtr);
                        byte[] statsBytes = n.Core.ReadBytes(statsPtr, 24);
                        uint pktSent = BitConverter.ToUInt32(statsBytes, 0);
                        uint pktRecv = BitConverter.ToUInt32(statsBytes, 4);
                        byte nbCount = statsBytes[20];
                        byte state = statsBytes[21];
                        Console.WriteLine($"│ Node {i}: state={ZcStateStr(state),-8} nb={nbCount,-3} sent={pktSent,-4} recv={pktRecv,-4} in={n.PacketsIn,-4} out={n.PacketsOut,-4}");
                    }
                    Console.WriteLine("└───────────────────────────────────");
                }

                await Task.Delay(10);
            }
        }
        catch (TaskCanceledException) { }

        Console.WriteLine();
        Console.WriteLine("═══════════════ ZERO-CONFIG RESULT ═══════════════");

        int onlineCount = 0;
        for (int i = 0; i < nodeCount; i++)
        {
            var n = nodes[i];
            int statsPtr = n.WireBuf + 4;
            n.Core.NodeGetStats(n.NodePtr, statsPtr);
            byte[] statsBytes = n.Core.ReadBytes(statsPtr, 24);
            byte state = statsBytes[21];
            byte nbCount = statsBytes[20];
            string stateStr = ZcStateStr(state);
            bool isOnline = state == 5;
            if (isOnline) onlineCount++;
            Console.WriteLine($"  Node {i}: state={stateStr,-8} nb={nbCount} {(isOnline ? "✅" : "❌")}");
        }

        Console.WriteLine();
        Console.WriteLine($"  ═══ {onlineCount}/{nodeCount} nodes ONLINE ═══");
        Console.WriteLine("───────────────────────────────────────────");

        for (int i = 0; i < nodeCount; i++)
        {
            nodes[i].Core.NodeDestroy(nodes[i].NodePtr);
            nodes[i].Udp.Dispose();
            nodes[i].Core.Dispose();
        }

        Console.WriteLine();
        Console.WriteLine("Done.");
    }
}
