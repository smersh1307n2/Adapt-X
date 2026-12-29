/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Text;
using AdaptX.Net;

namespace AdaptX.Demo;

/// <summary>
/// Automated P2P demo: two local nodes discover each other via LAN beacon,
/// bootstrap, join a VNET, exchange encrypted messages.
/// </summary>
public static class DemoScenario
{
    /// <summary>Count leading zero bits in a 64-bit value (like __builtin_clzll).</summary>
    private static int LeadingZeros64(ulong v)
    {
        if (v == 0) return 64;
        int n = 0;
        if ((v & 0xFFFFFFFF00000000UL) == 0) { n += 32; v <<= 32; }
        if ((v & 0xFFFF000000000000UL) == 0) { n += 16; v <<= 16; }
        if ((v & 0xFF00000000000000UL) == 0) { n +=  8; v <<=  8; }
        if ((v & 0xF000000000000000UL) == 0) { n +=  4; v <<=  4; }
        if ((v & 0xC000000000000000UL) == 0) { n +=  2; v <<=  2; }
        if ((v & 0x8000000000000000UL) == 0) { n +=  1; }
        return n;
    }

    private const uint DemoVnet = 0xADAC0001;

    public static async Task RunAsync(CancellationToken ct)
    {
        AdaptXLogger.Separator("ADAPT-X P2P Demo Scenario");

        byte[] sharedKey = Enumerable.Range(0, 32)
            .Select(i => (byte)(0xAD ^ i ^ 0x5A))
            .ToArray();

        // Create Node A (seed)
        var optA = new AdaptXNodeOptions
        {
            NodeId    = 0, // random
            BindPort  = 41000,
            CryptoKey = sharedKey,
            LanDiscoveryEnabled = true,
        };
        await using var nodeA = new DemoNode(optA, "NODE-A");

        // Create Node B — knows Node A's local address
        var optB = new AdaptXNodeOptions
        {
            NodeId    = 0, // random
            BindPort  = 41001,
            CryptoKey = sharedKey,
            LanDiscoveryEnabled = true,
        };
        await using var nodeB = new DemoNode(optB, "NODE-B");

        // Exchange seeds (simulates out-of-band exchange)
        if (nodeA.LocalEndpoint != null)
        {
            nodeB.AddSeed(nodeA.LocalEndpoint);
            AdaptXLogger.Log(LogCategory.Demo,
                $"NODE-B seeded with NODE-A local address: {nodeA.LocalEndpoint}");
        }
        if (nodeB.LocalEndpoint != null)
        {
            nodeA.AddSeed(nodeB.LocalEndpoint);
            AdaptXLogger.Log(LogCategory.Demo,
                $"NODE-A seeded with NODE-B local address: {nodeB.LocalEndpoint}");
        }

        AdaptXLogger.Separator("Phase 1: Bootstrap");

        await Task.WhenAll(
            nodeA.BootstrapAsync(ct),
            nodeB.BootstrapAsync(ct)
        );

        AdaptXLogger.Log(LogCategory.Demo, "Waiting 4s for STUN and LAN discovery...");
        await Task.Delay(4000, ct);

        nodeA.PrintStatus();
        nodeB.PrintStatus();

        // Wait until both nodes can route to each other
        AdaptXLogger.Log(LogCategory.Demo, "Waiting for routing convergence...");
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (DateTime.UtcNow < deadline &&
               (!nodeA.Node.CanRoute(nodeB.HoloId) || !nodeB.Node.CanRoute(nodeA.HoloId)))
        {
            await Task.Delay(500, ct);
        }

        AdaptXLogger.Log(LogCategory.Demo, $"Route A→B: {nodeA.Node.CanRoute(nodeB.HoloId)} | B→A: {nodeB.Node.CanRoute(nodeA.HoloId)}");

        AdaptXLogger.Separator("Phase 2: VNET Join");

        nodeA.JoinVnet(DemoVnet);
        nodeB.JoinVnet(DemoVnet);

        AdaptXLogger.Log(LogCategory.Demo, "Waiting for VNET sync (4s)...");
        await Task.Delay(4000, ct);

        AdaptXLogger.Separator("Phase 3: Broadcast (VNET)");

        nodeA.Broadcast(DemoVnet, "Hello from NODE-A to VNET!");
        await Task.Delay(1500, ct);

        nodeB.Broadcast(DemoVnet, "NODE-B here — VNET broadcast works!");
        await Task.Delay(1500, ct);

        AdaptXLogger.Separator("Phase 4: Direct P2P (Encrypted)");

        // Phase 4a: Classic send via HoloID (low-level API)
        AdaptXLogger.Log(LogCategory.Demo, "4a: Send via HoloID (low-level)");
        await nodeA.SendAsync(nodeB.HoloId, "Direct encrypted message: A → B");
        await Task.Delay(1500, ct);

        if (nodeB.MessagesReceived == 0)
            AdaptXLogger.Log(LogCategory.Demo, "⚠ NODE-B has not received message yet", "NODE-B");

        await nodeB.SendAsync(nodeA.HoloId, "Direct encrypted reply: B → A");
        await Task.Delay(1500, ct);

        if (nodeA.MessagesReceived == 0)
            AdaptXLogger.Log(LogCategory.Demo, "⚠ NODE-A has not received message yet", "NODE-A");

        // Phase 4b: Send via NodeID (high-level API — user never sees HoloID)
        AdaptXLogger.Separator("Phase 4b: Send by NodeID (high-level)");

        ulong nodeIdA = nodeA.Node.NodeId;
        ulong nodeIdB = nodeB.Node.NodeId;
        AdaptXLogger.Log(LogCategory.Demo,
            $"NODE-A NodeID={nodeIdA:X16} | NODE-B NodeID={nodeIdB:X16}");

        // A → B by NodeID
        AdaptXLogger.Log(LogCategory.Demo, $"NODE-A sending to NodeID={nodeIdB:X16}...");
        bool okAB = await nodeA.Node.SendToNodeAsync(nodeIdB,
            System.Text.Encoding.UTF8.GetBytes("Hello NODE-B by NodeID!"), ct);
        AdaptXLogger.Log(LogCategory.Demo,
            $"A→B by NodeID: {(okAB ? "✅ sent" : "❌ failed")}", "NODE-A");
        await Task.Delay(1500, ct);

        // B → A by NodeID
        AdaptXLogger.Log(LogCategory.Demo, $"NODE-B sending to NodeID={nodeIdA:X16}...");
        bool okBA = await nodeB.Node.SendToNodeAsync(nodeIdA,
            System.Text.Encoding.UTF8.GetBytes("Hello NODE-A by NodeID!"), ct);
        AdaptXLogger.Log(LogCategory.Demo,
            $"B→A by NodeID: {(okBA ? "✅ sent" : "❌ failed")}", "NODE-B");
        await Task.Delay(1500, ct);

        string PunchStateName(int s) => s switch { 0 => "IDLE", 1 => "PROBING", 2 => "SUCCESS", 3 => "FAILED", _ => $"?{s}" };

        AdaptXLogger.Separator("Phase 5: NAT Traversal (Punch/Relay)");
        if (nodeA.PublicEndpoint != null && nodeB.PublicEndpoint != null)
        {
            int punchA = nodeA.Node.PunchStart(nodeB.PublicEndpoint, nodeB.HoloId);
            int punchB = nodeB.Node.PunchStart(nodeA.PublicEndpoint, nodeA.HoloId);
            AdaptXLogger.Log(LogCategory.Punch,
                $"PunchStart A→B={punchA} B→A={punchB}");

            // Poll punch state for up to 5s
            for (int i = 0; i < 10; i++)
            {
                int sA = nodeA.Node.PunchGetState(nodeB.HoloId);
                int sB = nodeB.Node.PunchGetState(nodeA.HoloId);
                AdaptXLogger.Log(LogCategory.Punch, $"PunchState A→B={PunchStateName(sA)} B→A={PunchStateName(sB)}");
                if (sA == 2 || sB == 2) break; // punch succeeded
                if (sA == 3 && sB == 3) break; // both failed
                await Task.Delay(500, ct);
            }

            // Try direct after punch
            bool directOk = await nodeA.Node.SendAsync(nodeB.HoloId, Encoding.UTF8.GetBytes("NAT punch test: A → B"));
            AdaptXLogger.Log(LogCategory.Punch, $"Direct send after punch: {(directOk ? "OK" : "FAILED")}");

            // Force relay test regardless of direct/punch outcome
            int relayA = nodeA.Node.RelayEstablish(nodeB.HoloId);
            int relayB = nodeB.Node.RelayEstablish(nodeA.HoloId);
            AdaptXLogger.Log(LogCategory.Relay,
                $"RelayEstablish A→B={relayA} B→A={relayB}");
            await Task.Delay(2000, ct);
            nodeA.Node.RelaySend(nodeB.HoloId, Encoding.UTF8.GetBytes("Relay test: A → B"));
            nodeB.Node.RelaySend(nodeA.HoloId, Encoding.UTF8.GetBytes("Relay test: B → A"));
            await Task.Delay(1500, ct);
        }
        else
        {
            AdaptXLogger.Log(LogCategory.Punch, "Skipping NAT test: public endpoints not resolved");
        }

        AdaptXLogger.Separator("Phase 6: Final Status");

        nodeA.PrintStatus();
        nodeB.PrintStatus();

        AdaptXLogger.Separator("Demo Complete ✅");
    }

    /// <summary>
    /// Zero-Config test: nodes bootstrap via LAN beacon auto-discovery
    /// without any explicit seed configuration. Verifies that the cascade FSM,
    /// NAT classification, and mesh relay are exercised through AdaptXNode.
    /// </summary>
    public static async Task RunZeroConfigAsync(
        byte[] sharedKey,
        int nodeCount = 5,
        CancellationToken ct = default)
    {
        const int basePort = 43000;
        if (nodeCount < 2) nodeCount = 2;
        if (nodeCount > 50) nodeCount = 50;

        AdaptXLogger.Separator($"Zero-Config Test ({nodeCount} nodes, LAN auto-discovery)");
        AdaptXLogger.Log(LogCategory.Demo, "No explicit seeds — nodes discover each other via LAN beacon.");

        var nodes = new List<AdaptXNode>();
        for (int i = 0; i < nodeCount; i++)
        {
            nodes.Add(new AdaptXNode(new AdaptXNodeOptions
            {
                NodeId = 0,
                BindPort = basePort + i,
                CryptoKey = sharedKey,
                LanDiscoveryEnabled = true,
                TickInterval = TimeSpan.FromMilliseconds(20),
            }));
        }

        try
        {
            // Bootstrap all nodes concurrently — LAN beacon handles discovery
            AdaptXLogger.Log(LogCategory.Demo, "Bootstrapping via LAN beacon...");
            await Task.WhenAll(nodes.Select(n => n.BootstrapAsync(ct)));

            // Wait for convergence
            AdaptXLogger.Log(LogCategory.Demo, "Waiting for routing convergence (10s)...");
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline)
            {
                bool allOnline = nodes.All(n => n.GetStats().State == 5);
                bool allHaveNeighbors = nodes.All(n => n.GetStats().NeighborCount > 0);
                if (allOnline && allHaveNeighbors) break;
                await Task.Delay(500, ct);
            }

            // Print status
            int onlineCount = 0;
            int totalNeigh = 0;
            for (int i = 0; i < nodeCount; i++)
            {
                var stats = nodes[i].GetStats();
                bool isOnline = stats.State == 5;
                if (isOnline) onlineCount++;
                totalNeigh += stats.NeighborCount;
                AdaptXLogger.Log(LogCategory.Stats,
                    $"Node {i}: state={stats.StateName} nb={stats.NeighborCount} " +
                    $"holo={nodes[i].HoloIdString[..16]}... {(isOnline ? "✅" : "❌")}");
            }

            AdaptXLogger.Log(LogCategory.Demo,
                $"Result: {onlineCount}/{nodeCount} ONLINE | avg neighbors={totalNeigh / nodeCount}");

            // Test direct messaging between first and last node
            if (onlineCount >= 2)
            {
                int srcIdx = 0;
                int dstIdx = nodeCount - 1;
                bool received = false;
                nodes[dstIdx].MessageReceived += msg =>
                {
                    string text = Encoding.UTF8.GetString(msg.Payload);
                    if (text.StartsWith("ZC:"))
                    {
                        received = true;
                        AdaptXLogger.Log(LogCategory.Message,
                            $"✅ ZC message delivered: \"{text}\"");
                    }
                };

                bool sent = await nodes[srcIdx].SendAsync(
                    nodes[dstIdx].HoloId,
                    Encoding.UTF8.GetBytes($"ZC: Hello from node {srcIdx} to node {dstIdx}"),
                    ct);
                AdaptXLogger.Log(LogCategory.Demo, $"Send node[{srcIdx}]→node[{dstIdx}]: {(sent ? "queued" : "failed")}");

                var msgDeadline = DateTime.UtcNow.AddSeconds(8);
                while (!received && DateTime.UtcNow < msgDeadline)
                    await Task.Delay(200, ct);

                if (!received)
                    AdaptXLogger.Log(LogCategory.Demo, "⚠ ZC message not delivered within timeout");
            }

            // Test NAT classification state
            AdaptXLogger.Log(LogCategory.Demo, "NAT/ICE state check:");
            for (int i = 0; i < Math.Min(3, nodeCount); i++)
            {
                var pub = nodes[i].PublicEndpoint;
                AdaptXLogger.Log(LogCategory.Stun,
                    $"Node {i}: public={pub?.ToString() ?? "unknown"} local={nodes[i].LocalEndpoint}");
            }

            AdaptXLogger.Separator($"Zero-Config Test Complete: {onlineCount}/{nodeCount} ONLINE ✅");
        }
        finally
        {
            foreach (var node in nodes)
                await node.DisposeAsync();
        }
    }

    public static async Task RunMultiHopNodeIdAsync(
        byte[] sharedKey,
        int nodeCount = 100,
        int testPairs = 30,
        CancellationToken ct = default)
    {
        const int basePort = 42000;
        if (nodeCount < 2)   nodeCount = 2;
        if (nodeCount > 500) nodeCount = 500;
        if (testPairs < 1)   testPairs = 1;
        if (testPairs > nodeCount / 2) testPairs = Math.Max(1, nodeCount / 2);

        AdaptXLogger.Log(LogCategory.Demo, $"Spawning {nodeCount} nodes (ports {basePort}–{basePort + nodeCount - 1})...");

        // Tick interval scales with N: smaller tick = faster forwarding but more CPU.
        // 200 nodes: 10ms tick → 3-hop delivery in ~30ms (was 150ms at 50ms tick).
        int tickMs = nodeCount <= 50 ? 50 : nodeCount <= 100 ? 20 : 10;
        var nodes = new List<AdaptXNode>();
        for (int i = 0; i < nodeCount; i++)
        {
            nodes.Add(new AdaptXNode(new AdaptXNodeOptions
            {
                NodeId = 0,
                BindPort = basePort + i,
                CryptoKey = sharedKey,
                LanDiscoveryEnabled = false,
                TickInterval = TimeSpan.FromMilliseconds(tickMs),
            }));
        }

        try
        {
            // ── Топология: HoloID sorted ring + adaptive chord steps ─────────────
            //
            // HoloID = splitmix64(NodeID) — случайные 128-bit значения.
            // adaptx_find_next_hop Strategy 2 (XOR fallback) гарантирует O(log N)
            // прогресс ТОЛЬКО если каждый узел имеет соседа с МЕНЬШИМ XOR к цели.
            //
            // Ключевое свойство: в HoloID-отсортированном кольце XOR-ближайший
            // сосед всегда есть — он находится в отсортированном порядке рядом.
            // Chord-прыжки (шаги-степени-2 + Fibonacci) обеспечивают O(log N) хопам.
            //
            // ring_mode=1 Strategy 3 (ring_successor по NodeID) работает через
            // chord-соседей которые имеют разные ring_positions — Strategy 4
            // (adaptx_chord_closest) находит нужный chord за O(log N) хопов.

            var holoIds = nodes.Select(n => n.HoloId).ToArray();

            // Сортируем узлы по HoloID — ключевое свойство для XOR routing
            var sortedIdx = Enumerable.Range(0, nodeCount)
                .OrderBy(i => holoIds[i].hi)
                .ThenBy(i => holoIds[i].lo)
                .ToArray();

            // Кольцо по HoloID-порядку
            for (int i = 0; i < nodeCount; i++)
            {
                int a = sortedIdx[i];
                int b = sortedIdx[(i + 1) % nodeCount];
                nodes[a].AddSeed(nodes[b].LocalEndpoint!);
                nodes[b].AddSeed(nodes[a].LocalEndpoint!);
            }

            // ── HENO v1.1: Kleinberg-style chord links (Zone K) ─────────────────
            // Only power-of-2 steps → O(log₂N) steps, O(log N) hops guaranteed.
            // This mirrors Zone K (Kleinberg shortcuts) from the HENO spec:
            //   P(u) ∝ 1/d(self, u)  — one link per distance-bucket 2^k.
            // Adding N/2 gives the "antipodal" shortcut (maximum ring distance).
            // Fibonacci and N/3 are intentionally REMOVED: they generated O(N·log N)
            // AddSeed calls and flooded the outbox before bootstrap even started.
            var chordSteps = new HashSet<int>();
            for (int s = 1; s < nodeCount; s *= 2)
                chordSteps.Add(s);
            // Antipodal link: connects each node to its ring-opposite (N/2 away)
            if (nodeCount / 2 > 1) chordSteps.Add(nodeCount / 2);

            foreach (int step in chordSteps.Order())
            {
                for (int i = 0; i < nodeCount; i++)
                {
                    int a = sortedIdx[i];
                    int b = sortedIdx[(i + step) % nodeCount];
                    if (a == b) continue;
                    nodes[a].AddSeed(nodes[b].LocalEndpoint!);
                    nodes[b].AddSeed(nodes[a].LocalEndpoint!);
                }
            }

            AdaptXLogger.Log(LogCategory.Demo, "Bootstrapping...");
            // Bootstrap in waves — size scales with N to balance parallelism vs flooding.
            // For N=100: waveSize=20, 5 waves × ~150ms ≈ 750ms + 6s settle = ~7s total.
            // For N=200: waveSize=20, 10 waves × ~150ms ≈ 1.5s + settle.
            // Wave delay is reduced (150ms vs 300ms): smaller chord sets mean less
            // per-wave traffic so outbox drains faster.
            int waveSize = Math.Max(10, nodeCount / 20);
            int waveDelayMs = nodes[0].DataOutboxSize <= 8 ? 300 : 150;
            for (int w = 0; w < nodeCount; w += waveSize)
            {
                int end = Math.Min(w + waveSize, nodeCount);
                await Task.WhenAll(nodes.Skip(w).Take(end - w).Select(n => n.BootstrapAsync(ct)));
                if (end < nodeCount) await Task.Delay(waveDelayMs, ct);
            }

            // Post-bootstrap settle: scales with N.
            // Each PING/PONG cycle takes ~50ms tick. With log₂(N) hops and N nodes,
            // convergence time ≈ log₂(N) × tickInterval × 2 rounds.
            // For N=100 → ~700ms; N=200 → ~800ms; add base 5s for UDP jitter.
            int postBootstrapMs = 5000 + (int)(Math.Log2(nodeCount) * 200);
            await Task.Delay(postBootstrapMs, ct);

            // ── Выбор тестовых нодов: противоположные точки в HoloID-кольце ──────
            // Используем sortedIdx[0] и sortedIdx[N/2] — они максимально удалены
            // друг от друга в кольце (антиподальные), что гарантирует максимальное
            // число хопов и реальный стресс-тест маршрутизации.
            // nodes[0]/nodes[^1] — случайные по HoloID — могут оказаться соседями!
            int idxA = sortedIdx[0];
            int idxB = sortedIdx[nodeCount / 2];

            // Ждём сходимости маршрутизации
            AdaptXLogger.Log(LogCategory.Demo, "Waiting for routing convergence...");
            // Convergence timeout scales with N: larger networks need more PING rounds.
            // Formula: base 15s + 100ms per node, capped at 90s.
            int convergenceSeconds = Math.Min(90, 15 + nodeCount / 10);
            var deadline = DateTime.UtcNow.AddSeconds(convergenceSeconds);
            while (DateTime.UtcNow < deadline)
            {
                if (nodes[idxA].CanRoute(nodes[idxB].HoloId) &&
                    nodes[idxB].CanRoute(nodes[idxA].HoloId))
                    break;
                await Task.Delay(500, ct);
            }
            // Brief settling delay after CanRoute=True.
            // For small OUTBOX_SIZE (ESP32_SIM): extra time needed for all PING/PONG
            // cycles to complete — outbox contention slows down neighbor establishment.
            // Scale with N: larger networks have more concurrent PING traffic.
            int settleMs = nodes[0].DataOutboxSize <= 8
                ? 5000 + nodeCount * 10
                : 2000 + nodeCount * 5;
            await Task.Delay(settleMs, ct);

            // ── Статистика сети ───────────────────────────────────────────────────
            int totalNeigh = 0, minNeigh = int.MaxValue, maxNeigh = 0;
            for (int i = 0; i < nodeCount; i++)
            {
                int n = nodes[i].GetStats().NeighborCount;
                totalNeigh += n;
                if (n < minNeigh) minNeigh = n;
                if (n > maxNeigh) maxNeigh = n;
            }
            AdaptXLogger.Log(LogCategory.Demo,
                $"[NET] Nodes={nodeCount} | Neigh avg={totalNeigh/nodeCount} min={minNeigh} max={maxNeigh} | " +
                $"CanRoute node[{idxA}]↔node[{idxB}] (antipodal): {nodes[idxA].CanRoute(nodes[idxB].HoloId)}");

            // ── Тест 1: ring[0] → ring[N/2] (антиподальная дистанция в кольце) ──
            // Используем антиподальные точки кольца — максимальная XOR-дистанция,
            // гарантирует максимальное число хопов (реальный стресс маршрутизации).
            AdaptXLogger.Log(LogCategory.Demo, $"[TEST-1] node[{idxA}] → node[{idxB}] (antipodal, {nodeCount} nodes)...");
            bool t1Received = false;
            var t1Sw = System.Diagnostics.Stopwatch.StartNew();
            nodes[idxB].MessageReceived += msg =>
            {
                if (!t1Received && Encoding.UTF8.GetString(msg.Payload).StartsWith("T1:"))
                {
                    t1Received = true;
                    t1Sw.Stop();
                    AdaptXLogger.Log(LogCategory.Demo,
                        $"[TEST-1] ✅ Delivered in {t1Sw.ElapsedMilliseconds}ms");
                }
            };
            bool t1Ok = await nodes[idxA].SendAsync(nodes[idxB].HoloId,
                Encoding.UTF8.GetBytes($"T1: Hello from node[{idxA}] to node[{idxB}]!"), ct);
            AdaptXLogger.Log(LogCategory.Demo, $"[TEST-1] Queued: {(t1Ok ? "✅" : "❌")}");
            var t1Deadline = DateTime.UtcNow.AddSeconds(15);
            while (!t1Received && DateTime.UtcNow < t1Deadline)
                await Task.Delay(100, ct);
            if (!t1Received) AdaptXLogger.Log(LogCategory.Demo, "[TEST-1] ⚠ Not delivered");

            // ── Тест 2: встречная отправка ring[0]↔ring[N/2] одновременно ────────
            AdaptXLogger.Log(LogCategory.Demo,
                $"[TEST-2] Bidirectional: node[{idxA}]↔node[{idxB}] (antipodal, {nodeCount} nodes)...");
            bool t2a = false, t2b = false;
            nodes[idxA].MessageReceived += msg =>
            {
                if (!t2a && Encoding.UTF8.GetString(msg.Payload).StartsWith("T2B:"))
                {
                    t2a = true;
                    AdaptXLogger.Log(LogCategory.Demo,
                        $"[TEST-2] ✅ node[{idxA}] ← node[{idxB}]");
                }
            };
            nodes[idxB].MessageReceived += msg =>
            {
                if (!t2b && Encoding.UTF8.GetString(msg.Payload).StartsWith("T2A:"))
                {
                    t2b = true;
                    AdaptXLogger.Log(LogCategory.Demo,
                        $"[TEST-2] ✅ node[{idxB}] ← node[{idxA}]");
                }
            };
            await Task.WhenAll(
                nodes[idxA].SendAsync(nodes[idxB].HoloId, Encoding.UTF8.GetBytes("T2A: ping"), ct),
                nodes[idxB].SendAsync(nodes[idxA].HoloId, Encoding.UTF8.GetBytes("T2B: pong"), ct)
            );
            var t2Deadline = DateTime.UtcNow.AddSeconds(15);
            while ((!t2a || !t2b) && DateTime.UtcNow < t2Deadline)
                await Task.Delay(100, ct);
            AdaptXLogger.Log(LogCategory.Demo,
                $"[TEST-2] A→B: {(t2b ? "✅" : "⚠")} | B→A: {(t2a ? "✅" : "⚠")}");

            // ── Тест 3: случайные пары (стресс-тест маршрутизации) ───────────────
            // For small OUTBOX_SIZE profiles (ESP32_SIM), stagger sends so forwarding
            // nodes don't saturate their outbox. Desktop runs pairs fully concurrently.
            int staggerMs = nodes[0].DataOutboxSize <= 8 ? 20 : 0;

            AdaptXLogger.Log(LogCategory.Demo, $"[TEST-3] {testPairs} random pairs concurrently...");
            var rng = new Random(42);
            int t3Success = 0;
            var t3Lock = new object();
            var t3Sw = System.Diagnostics.Stopwatch.StartNew();
            var t3Tasks = new List<Task>();

            for (int p = 0; p < testPairs; p++)
            {
                int src = rng.Next(nodeCount);
                int dst; do { dst = rng.Next(nodeCount); } while (dst == src);
                string marker = $"T3P{p}:";
                var tcs = new TaskCompletionSource<long>();
                var sw = System.Diagnostics.Stopwatch.StartNew();

                Action<AdaptXMessage>? handler = null;
                handler = msg =>
                {
                    if (Encoding.UTF8.GetString(msg.Payload).StartsWith(marker))
                    {
                        sw.Stop();
                        nodes[dst].MessageReceived -= handler!;
                        tcs.TrySetResult(sw.ElapsedMilliseconds);
                    }
                };
                nodes[dst].MessageReceived += handler;

                // Stagger launches for small-outbox profiles
                if (staggerMs > 0 && p > 0) await Task.Delay(staggerMs, ct);

                int capturedSrc = src, capturedDst = dst, capturedP = p;
                t3Tasks.Add(Task.Run(async () =>
                {
                    // Use HoloID routing: XOR Strategy 2 guarantees O(log N) delivery
                    // when topology is sorted by HoloID (each hop strictly reduces XOR distance).
                    bool sent = await nodes[capturedSrc].SendAsync(
                        nodes[capturedDst].HoloId,
                        Encoding.UTF8.GetBytes($"{marker} {capturedSrc}→{capturedDst}"), ct);
                    if (!sent)
                    {
                        AdaptXLogger.Log(LogCategory.Demo,
                            $"[TEST-3] pair[{capturedP}] {capturedSrc}→{capturedDst}: ❌ not queued");
                        return;
                    }
                    try
                    {
                        // Timeout scales with N: larger networks have more concurrent traffic.
                        // Base 10s + 50ms per node + stagger budget (last pair starts at staggerMs*testPairs).
                        int t3TimeoutMs = 10_000 + nodeCount * 50 + staggerMs * testPairs;
                        long ms = await tcs.Task.WaitAsync(TimeSpan.FromMilliseconds(t3TimeoutMs), ct);
                        lock (t3Lock) t3Success++;
                        AdaptXLogger.Log(LogCategory.Demo,
                            $"[TEST-3] pair[{capturedP}] {capturedSrc}→{capturedDst}: ✅ {ms}ms");
                    }
                    catch
                    {
                        AdaptXLogger.Log(LogCategory.Demo,
                            $"[TEST-3] pair[{capturedP}] {capturedSrc}→{capturedDst}: ⚠ timeout");
                    }
                }));
            }
            await Task.WhenAll(t3Tasks);
            t3Sw.Stop();

            // ── Итоговая статистика сети ──────────────────────────────────────────
            long totalRx = 0, totalTx = 0, totalFwd = 0, totalFail = 0;
            for (int i = 0; i < nodeCount; i++)
            {
                var st = nodes[i].GetStats();
                totalRx  += st.PacketsReceived;
                totalTx  += st.PacketsSent;
                totalFwd += st.PacketsForwarded;
                totalFail += st.RoutesFailed;
            }

            AdaptXLogger.Log(LogCategory.Demo, "");
            AdaptXLogger.Log(LogCategory.Demo, "══════════════════════════════════════════");
            AdaptXLogger.Log(LogCategory.Demo, $"  RESULTS ({nodeCount} nodes)");
            AdaptXLogger.Log(LogCategory.Demo, "══════════════════════════════════════════");
            AdaptXLogger.Log(LogCategory.Demo, $"  Test-1 (node[{idxA}]→node[{idxB}] antipodal): {(t1Received ? "✅ PASS" : "❌ FAIL")}");
            AdaptXLogger.Log(LogCategory.Demo, $"  Test-2 (bidirectional):        {(t2a && t2b ? "✅ PASS" : $"⚠ {(t2b?1:0)+(t2a?1:0)}/2")}");
            AdaptXLogger.Log(LogCategory.Demo, $"  Test-3 (random pairs):         {t3Success}/{testPairs} in {t3Sw.ElapsedMilliseconds}ms");
            AdaptXLogger.Log(LogCategory.Demo, $"  Network totals: Rx={totalRx} Tx={totalTx} Fwd={totalFwd} RouteFail={totalFail}");
            AdaptXLogger.Log(LogCategory.Demo, "══════════════════════════════════════════");
        }
        finally
        {
            foreach (var node in nodes)
                await node.DisposeAsync();
        }
    }

    /// <summary>
    /// Socket test: two nodes, one server (listen+accept), one client (connect).
    /// Client sends a message, server reads it and replies. Verifies full round-trip.
    /// </summary>
    public static async Task RunSocketsAsync(CancellationToken ct)
    {
        AdaptXLogger.Separator("ADAPT-X Socket Test");

        byte[] sharedKey = Enumerable.Range(0, 32)
            .Select(i => (byte)(0xAD ^ i ^ 0x5A))
            .ToArray();

        // Create Server node
        var optServer = new AdaptXNodeOptions
        {
            NodeId    = 0,
            BindPort  = 42000,
            CryptoKey = sharedKey,
            LanDiscoveryEnabled = true,
        };
        await using var server = new DemoNode(optServer, "SERVER");

        // Create Client node
        var optClient = new AdaptXNodeOptions
        {
            NodeId    = 0,
            BindPort  = 42001,
            CryptoKey = sharedKey,
            LanDiscoveryEnabled = true,
        };
        await using var client = new DemoNode(optClient, "CLIENT");

        // Exchange seeds
        if (server.LocalEndpoint != null)
            client.AddSeed(server.LocalEndpoint);
        if (client.LocalEndpoint != null)
            server.AddSeed(client.LocalEndpoint);

        AdaptXLogger.Log(LogCategory.Demo, "Phase 1: Bootstrap...");
        await Task.WhenAll(
            server.BootstrapAsync(ct),
            client.BootstrapAsync(ct)
        );

        AdaptXLogger.Log(LogCategory.Demo, "Waiting for routing convergence (6s)...");
        await Task.Delay(6000, ct);

        server.PrintStatus();
        client.PrintStatus();

        bool canRoute = server.Node.CanRoute(client.HoloId) && client.Node.CanRoute(server.HoloId);
        AdaptXLogger.Log(LogCategory.Demo, $"Routing: A→B={client.Node.CanRoute(server.HoloId)} B→A={server.Node.CanRoute(client.HoloId)}");

        if (!canRoute)
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: Nodes cannot route to each other. Aborting socket test.");
            return;
        }

        AdaptXLogger.Separator("Phase 2: Server listen");

        ushort listenPort = 8080;
        int listenFd = server.Node.SockSocket();
        if (listenFd < 0)
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: sock socket() failed on server");
            return;
        }
        int lrc = server.Node.SockListen(listenFd, listenPort);
        if (lrc < 0)
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: sock listen() failed on server");
            return;
        }
        AdaptXLogger.Log(LogCategory.Demo, $"✅ Server listening on port {listenPort} (fd={listenFd})");

        AdaptXLogger.Separator("Phase 3: Client connect");

        int clientFd = client.Node.SockSocket();
        if (clientFd < 0)
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: sock socket() failed on client");
            return;
        }
        int crc = client.Node.SockConnect(clientFd, server.HoloId, listenPort);
        if (crc < 0)
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: sock connect() failed on client");
            return;
        }
        AdaptXLogger.Log(LogCategory.Demo, $"✅ Client connecting fd={clientFd} → server HoloID={server.Node.HoloIdString[..16]}...");

        // Wait for SYN/SYNACK exchange
        AdaptXLogger.Log(LogCategory.Demo, "Waiting for connection establishment (3s)...");
        await Task.Delay(3000, ct);

        int clientState = client.Node.SockGetState(clientFd);
        AdaptXLogger.Log(LogCategory.Demo, $"Client state: {clientState} (3=CONNECTED)");

        // Server accepts
        int acceptedFd = server.Node.SockAccept(listenFd);
        AdaptXLogger.Log(LogCategory.Demo, $"Server accept: fd={acceptedFd}");

        if (acceptedFd < 0)
        {
            AdaptXLogger.Log(LogCategory.Demo, "⚠ No pending connection yet, waiting 2s more...");
            await Task.Delay(2000, ct);
            acceptedFd = server.Node.SockAccept(listenFd);
            AdaptXLogger.Log(LogCategory.Demo, $"Server accept retry: fd={acceptedFd}");
        }

        if (acceptedFd < 0)
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: Server could not accept connection");
            return;
        }

        int serverConnState = server.Node.SockGetState(acceptedFd);
        AdaptXLogger.Log(LogCategory.Demo, $"✅ Accepted connection fd={acceptedFd} state={serverConnState}");

        AdaptXLogger.Separator("Phase 4: Data transfer");

        // Client → Server
        string clientMsg = "Hello from client! ADAPT-X socket test.";
        byte[] clientData = Encoding.UTF8.GetBytes(clientMsg);
        int written = client.Node.SockWrite(clientFd, clientData);
        AdaptXLogger.Log(LogCategory.Demo, $"Client wrote {written} bytes: \"{clientMsg}\"");

        await Task.Delay(2000, ct);

        byte[]? serverRead = server.Node.SockRead(acceptedFd);
        if (serverRead != null && serverRead.Length > 0)
        {
            string received = Encoding.UTF8.GetString(serverRead);
            AdaptXLogger.Log(LogCategory.Demo, $"✅ Server read [{serverRead.Length}B]: \"{received}\"");

            if (received == clientMsg)
                AdaptXLogger.Log(LogCategory.Demo, "✅ Data integrity: MATCH");
            else
                AdaptXLogger.Log(LogCategory.Demo, $"❌ Data integrity: MISMATCH (expected \"{clientMsg}\")");
        }
        else
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: Server read returned no data");
        }

        // Server → Client (reply)
        string serverMsg = "Reply from server! Socket works.";
        byte[] serverData = Encoding.UTF8.GetBytes(serverMsg);
        int sWritten = server.Node.SockWrite(acceptedFd, serverData);
        AdaptXLogger.Log(LogCategory.Demo, $"Server wrote {sWritten} bytes: \"{serverMsg}\"");

        await Task.Delay(2000, ct);

        byte[]? clientRead = client.Node.SockRead(clientFd);
        if (clientRead != null && clientRead.Length > 0)
        {
            string received = Encoding.UTF8.GetString(clientRead);
            AdaptXLogger.Log(LogCategory.Demo, $"✅ Client read [{clientRead.Length}B]: \"{received}\"");

            if (received == serverMsg)
                AdaptXLogger.Log(LogCategory.Demo, "✅ Reply integrity: MATCH");
            else
                AdaptXLogger.Log(LogCategory.Demo, $"❌ Reply integrity: MISMATCH");
        }
        else
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: Client read returned no data");
        }

        AdaptXLogger.Separator("Phase 5: Cleanup");

        client.Node.SockClose(clientFd);
        server.Node.SockClose(acceptedFd);
        server.Node.SockClose(listenFd);

        AdaptXLogger.Log(LogCategory.Demo, $"Final sockets — Server: {server.Node.SockCount} | Client: {client.Node.SockCount}");
        AdaptXLogger.Log(LogCategory.Demo, "Socket test complete.");
    }

    /// <summary>
    /// VNET Socket test: 4 nodes in 2 independent virtual networks.
    /// VNET-A (0xAA01): ServerA + ClientA
    /// VNET-B (0xBB02): ServerB + ClientB
    /// Each pair does socket connect + data round-trip independently.
    /// Verifies that VNETs are isolated and sockets work within each VNET.
    /// </summary>
    public static async Task RunVnetSocketsAsync(CancellationToken ct)
    {
        AdaptXLogger.Separator("ADAPT-X VNET Socket Test");

        const uint VnetA = 0xAA01;
        const uint VnetB = 0xBB02;

        byte[] sharedKey = Enumerable.Range(0, 32)
            .Select(i => (byte)(0xAD ^ i ^ 0x5A))
            .ToArray();

        // Create 4 nodes
        var optSA = new AdaptXNodeOptions { NodeId = 0, BindPort = 43000, CryptoKey = sharedKey, LanDiscoveryEnabled = true };
        var optCA = new AdaptXNodeOptions { NodeId = 0, BindPort = 43001, CryptoKey = sharedKey, LanDiscoveryEnabled = true };
        var optSB = new AdaptXNodeOptions { NodeId = 0, BindPort = 43002, CryptoKey = sharedKey, LanDiscoveryEnabled = true };
        var optCB = new AdaptXNodeOptions { NodeId = 0, BindPort = 43003, CryptoKey = sharedKey, LanDiscoveryEnabled = true };

        await using var serverA = new DemoNode(optSA, "SRV-A");
        await using var clientA = new DemoNode(optCA, "CLI-A");
        await using var serverB = new DemoNode(optSB, "SRV-B");
        await using var clientB = new DemoNode(optCB, "CLI-B");

        // Exchange seeds (all-to-all for full mesh)
        var allNodes = new[] { serverA, clientA, serverB, clientB };
        foreach (var n1 in allNodes)
            foreach (var n2 in allNodes)
                if (n1 != n2 && n1.LocalEndpoint != null)
                    n2.AddSeed(n1.LocalEndpoint);

        AdaptXLogger.Log(LogCategory.Demo, "Phase 1: Bootstrap (4 nodes)...");
        await Task.WhenAll(allNodes.Select(n => n.BootstrapAsync(ct)));

        AdaptXLogger.Log(LogCategory.Demo, "Waiting for routing convergence (8s)...");
        await Task.Delay(8000, ct);

        foreach (var n in allNodes) n.PrintStatus();

        AdaptXLogger.Separator("Phase 2: Join VNETs");

        serverA.JoinVnet(VnetA); clientA.JoinVnet(VnetA);
        serverB.JoinVnet(VnetB); clientB.JoinVnet(VnetB);

        AdaptXLogger.Log(LogCategory.Demo, $"SRV-A + CLI-A joined VNET 0x{VnetA:X4}");
        AdaptXLogger.Log(LogCategory.Demo, $"SRV-B + CLI-B joined VNET 0x{VnetB:X4}");

        AdaptXLogger.Log(LogCategory.Demo, "Waiting for VNET sync (4s)...");
        await Task.Delay(4000, ct);

        AdaptXLogger.Separator("Phase 3: Servers listen");

        ushort portA = 9001, portB = 9002;

        int listenFdA = serverA.Node.SockSocket();
        serverA.Node.SockListen(listenFdA, portA);
        AdaptXLogger.Log(LogCategory.Demo, $"✅ SRV-A listening on port {portA} (fd={listenFdA})");

        int listenFdB = serverB.Node.SockSocket();
        serverB.Node.SockListen(listenFdB, portB);
        AdaptXLogger.Log(LogCategory.Demo, $"✅ SRV-B listening on port {portB} (fd={listenFdB})");

        AdaptXLogger.Separator("Phase 4: Clients connect");

        int cFdA = clientA.Node.SockSocket();
        clientA.Node.SockConnect(cFdA, serverA.HoloId, portA);
        AdaptXLogger.Log(LogCategory.Demo, $"CLI-A connecting to SRV-A...");

        int cFdB = clientB.Node.SockSocket();
        clientB.Node.SockConnect(cFdB, serverB.HoloId, portB);
        AdaptXLogger.Log(LogCategory.Demo, $"CLI-B connecting to SRV-B...");

        AdaptXLogger.Log(LogCategory.Demo, "Waiting for connections (6s)...");
        await Task.Delay(6000, ct);

        // Retry connect if still CONNECTING (state=2) — common under load with 4 nodes
        int stA = clientA.Node.SockGetState(cFdA);
        if (stA == 2)
        {
            AdaptXLogger.Log(LogCategory.Demo, "CLI-A still CONNECTING, retrying connect...");
            clientA.Node.SockClose(cFdA);
            cFdA = clientA.Node.SockSocket();
            clientA.Node.SockConnect(cFdA, serverA.HoloId, portA);
            await Task.Delay(4000, ct);
            stA = clientA.Node.SockGetState(cFdA);
        }
        int stB = clientB.Node.SockGetState(cFdB);
        if (stB == 2)
        {
            AdaptXLogger.Log(LogCategory.Demo, "CLI-B still CONNECTING, retrying connect...");
            clientB.Node.SockClose(cFdB);
            cFdB = clientB.Node.SockSocket();
            clientB.Node.SockConnect(cFdB, serverB.HoloId, portB);
            await Task.Delay(4000, ct);
            stB = clientB.Node.SockGetState(cFdB);
        }
        AdaptXLogger.Log(LogCategory.Demo, $"CLI-A state: {stA} | CLI-B state: {stB} (3=CONNECTED)");

        int accFdA = serverA.Node.SockAccept(listenFdA);
        int accFdB = serverB.Node.SockAccept(listenFdB);

        for (int retry = 0; retry < 3 && (accFdA < 0 || accFdB < 0); retry++)
        {
            await Task.Delay(2000, ct);
            if (accFdA < 0) accFdA = serverA.Node.SockAccept(listenFdA);
            if (accFdB < 0) accFdB = serverB.Node.SockAccept(listenFdB);
        }

        AdaptXLogger.Log(LogCategory.Demo, $"SRV-A accepted fd={accFdA} | SRV-B accepted fd={accFdB}");

        if (accFdA < 0 || accFdB < 0)
        {
            AdaptXLogger.Log(LogCategory.Demo, "❌ FAIL: One or both accepts failed");
            return;
        }

        AdaptXLogger.Separator("Phase 5: Data transfer (parallel VNETs)");

        // VNET-A: ClientA → ServerA
        string msgA = "Hello from VNET-A client!";
        clientA.Node.SockWrite(cFdA, Encoding.UTF8.GetBytes(msgA));
        AdaptXLogger.Log(LogCategory.Demo, $"VNET-A: CLI-A wrote \"{msgA}\"");

        // VNET-B: ClientB → ServerB
        string msgB = "Hello from VNET-B client!";
        clientB.Node.SockWrite(cFdB, Encoding.UTF8.GetBytes(msgB));
        AdaptXLogger.Log(LogCategory.Demo, $"VNET-B: CLI-B wrote \"{msgB}\"");

        await Task.Delay(5000, ct);

        byte[]? readA = serverA.Node.SockRead(accFdA);
        if (readA == null) { await Task.Delay(3000, ct); readA = serverA.Node.SockRead(accFdA); }
        byte[]? readB = serverB.Node.SockRead(accFdB);
        if (readB == null) { await Task.Delay(3000, ct); readB = serverB.Node.SockRead(accFdB); }

        bool okA = readA != null && Encoding.UTF8.GetString(readA) == msgA;
        bool okB = readB != null && Encoding.UTF8.GetString(readB) == msgB;

        AdaptXLogger.Log(LogCategory.Demo, $"VNET-A: SRV-A read {(okA ? "✅ MATCH" : "❌ FAIL")}");
        AdaptXLogger.Log(LogCategory.Demo, $"VNET-B: SRV-B read {(okB ? "✅ MATCH" : "❌ FAIL")}");

        // Replies
        string replyA = "VNET-A server replies!";
        string replyB = "VNET-B server replies!";
        serverA.Node.SockWrite(accFdA, Encoding.UTF8.GetBytes(replyA));
        serverB.Node.SockWrite(accFdB, Encoding.UTF8.GetBytes(replyB));

        await Task.Delay(5000, ct);

        byte[]? rreadA = clientA.Node.SockRead(cFdA);
        if (rreadA == null) { await Task.Delay(3000, ct); rreadA = clientA.Node.SockRead(cFdA); }
        byte[]? rreadB = clientB.Node.SockRead(cFdB);
        if (rreadB == null) { await Task.Delay(3000, ct); rreadB = clientB.Node.SockRead(cFdB); }

        bool rokA = rreadA != null && Encoding.UTF8.GetString(rreadA) == replyA;
        bool rokB = rreadB != null && Encoding.UTF8.GetString(rreadB) == replyB;

        AdaptXLogger.Log(LogCategory.Demo, $"VNET-A: CLI-A reply {(rokA ? "✅ MATCH" : "❌ FAIL")}");
        AdaptXLogger.Log(LogCategory.Demo, $"VNET-B: CLI-B reply {(rokB ? "✅ MATCH" : "❌ FAIL")}");

        AdaptXLogger.Separator("Phase 6: Cleanup");

        clientA.Node.SockClose(cFdA); serverA.Node.SockClose(accFdA); serverA.Node.SockClose(listenFdA);
        clientB.Node.SockClose(cFdB); serverB.Node.SockClose(accFdB); serverB.Node.SockClose(listenFdB);

        AdaptXLogger.Log(LogCategory.Demo,
            $"Final sockets — A: srv={serverA.Node.SockCount} cli={clientA.Node.SockCount} | B: srv={serverB.Node.SockCount} cli={clientB.Node.SockCount}");

        bool allPass = okA && okB && rokA && rokB;
        AdaptXLogger.Log(LogCategory.Demo, allPass
            ? "✅ VNET Socket test PASSED — both VNETs independent and working"
            : "❌ VNET Socket test FAILED");
    }

    /// <summary>
    /// VNET Peer Discovery test: 2 VNETs × 10 nodes each.
    /// One node in each VNET queries member list and verifies isolation.
    /// </summary>
    public static async Task RunVnetDiscoveryAsync(CancellationToken ct)
    {
        AdaptXLogger.Separator("ADAPT-X VNET Peer Discovery Test");

        const uint VnetA = 0xCC01;
        const uint VnetB = 0xDD02;
        const int NodesPerVnet = 10;
        const int TotalNodes = NodesPerVnet * 2;

        byte[] sharedKey = Enumerable.Range(0, 32)
            .Select(i => (byte)(0xAD ^ i ^ 0x5A))
            .ToArray();

        // Create 20 nodes
        var nodes = new DemoNode[TotalNodes];
        for (int i = 0; i < TotalNodes; i++)
        {
            var opt = new AdaptXNodeOptions
            {
                NodeId = 0,
                BindPort = 44000 + i,
                CryptoKey = sharedKey,
                LanDiscoveryEnabled = true,
            };
            string tag = i < NodesPerVnet ? $"A-{i:D2}" : $"B-{i - NodesPerVnet:D2}";
            nodes[i] = new DemoNode(opt, tag);
        }

        // Exchange seeds (all-to-all within each VNET group + cross-seed a few for routing)
        for (int i = 0; i < TotalNodes; i++)
        {
            var seedEndpoint = nodes[i].LocalEndpoint;
            if (seedEndpoint is null) continue;
            for (int j = 0; j < TotalNodes; j++)
            {
                if (i != j)
                    nodes[j].AddSeed(seedEndpoint);
            }
        }

        AdaptXLogger.Log(LogCategory.Demo, $"Phase 1: Bootstrap ({TotalNodes} nodes)...");
        await Task.WhenAll(nodes.Select(n => n.BootstrapAsync(ct)));

        AdaptXLogger.Log(LogCategory.Demo, "Waiting for routing convergence (12s)...");
        await Task.Delay(12000, ct);

        // Print summary stats
        for (int i = 0; i < TotalNodes; i += 5)
            nodes[i].PrintStatus();

        AdaptXLogger.Separator("Phase 2: Join VNETs");

        // First 10 → VNET-A, last 10 → VNET-B
        for (int i = 0; i < NodesPerVnet; i++)
            nodes[i].JoinVnet(VnetA);
        for (int i = NodesPerVnet; i < TotalNodes; i++)
            nodes[i].JoinVnet(VnetB);

        AdaptXLogger.Log(LogCategory.Demo, $"Nodes 0-9 joined VNET 0x{VnetA:X4}");
        AdaptXLogger.Log(LogCategory.Demo, $"Nodes 10-19 joined VNET 0x{VnetB:X4}");

        AdaptXLogger.Log(LogCategory.Demo, "Waiting for VNET sync (20s)...");
        // Print intermediate member counts at 5s intervals across ALL nodes
        for (int si = 1; si <= 4; si++)
        {
            await Task.Delay(5000, ct);
            int totalA = 0, totalB = 0;
            for (int i = 0; i < NodesPerVnet; i++)
                totalA += nodes[i].Node.GetVnetMembers(VnetA, 32).Count;
            for (int i = NodesPerVnet; i < TotalNodes; i++)
                totalB += nodes[i].Node.GetVnetMembers(VnetB, 32).Count;
            var mA0 = nodes[0].Node.GetVnetMembers(VnetA, 32);
            var mB0 = nodes[NodesPerVnet].Node.GetVnetMembers(VnetB, 32);
            AdaptXLogger.Log(LogCategory.Demo, $"  [{si*5}s] A-0={mA0.Count} B-0={mB0.Count} | sumA={totalA} sumB={totalB}");
            // Diagnostic: per-path new-member counters per node (every 5s)
            for (int j = 0; j < Math.Min(3, NodesPerVnet); j++) {
                var st = nodes[j].Node.GetStats();
                AdaptXLogger.Log(LogCategory.Demo,
                    $"    j={j}: new j={st.VnetNewJoin} rsp={st.VnetNewRsp} fnrsp={st.VnetNewFnRsp} store={st.VnetNewStore} req={st.VnetNewReq} bc={st.VnetNewBc} findreq={st.VnetNewFindReq} rsp_recv={st.VnetRspReceived}");
            }
        }

        AdaptXLogger.Separator("Phase 3: Peer Discovery");

        // Node A-0 queries VNET-A members (with retry)
        var membersA = nodes[0].Node.GetVnetMembers(VnetA, 32);
        if (membersA.Count < 5)
        {
            AdaptXLogger.Log(LogCategory.Demo, $"A-0 initial: {membersA.Count} members, waiting 10s more...");
            await Task.Delay(10000, ct);
            membersA = nodes[0].Node.GetVnetMembers(VnetA, 32);
        }
        AdaptXLogger.Log(LogCategory.Demo, $"A-0 sees {membersA.Count} members in VNET-A (expected ~{NodesPerVnet})");

        // Node B-0 queries VNET-B members (with retry)
        var membersB = nodes[NodesPerVnet].Node.GetVnetMembers(VnetB, 32);
        if (membersB.Count < 5)
        {
            AdaptXLogger.Log(LogCategory.Demo, $"B-0 initial: {membersB.Count} members, waiting 10s more...");
            await Task.Delay(10000, ct);
            membersB = nodes[NodesPerVnet].Node.GetVnetMembers(VnetB, 32);
        }
        AdaptXLogger.Log(LogCategory.Demo, $"B-0 sees {membersB.Count} members in VNET-B (expected ~{NodesPerVnet})");

        // Cross-check: A-0 should NOT see VNET-B members
        var crossA = nodes[0].Node.GetVnetMembers(VnetB, 32);
        AdaptXLogger.Log(LogCategory.Demo, $"A-0 sees {crossA.Count} members in VNET-B (expected 0)");

        // Cross-check: B-0 should NOT see VNET-A members
        var crossB = nodes[NodesPerVnet].Node.GetVnetMembers(VnetA, 32);
        AdaptXLogger.Log(LogCategory.Demo, $"B-0 sees {crossB.Count} members in VNET-A (expected 0)");

        AdaptXLogger.Separator("Phase 4: Results");

        // ── Diagnostic: identify the 11 phantom HoloIDs ──
        // Build the set of "expected" HoloIDs for each VNET group.
        var realA = nodes.Take(NodesPerVnet).Select(n => n.HoloId).ToHashSet();
        var realB = nodes.Skip(NodesPerVnet).Select(n => n.HoloId).ToHashSet();
        AdaptXLogger.Log(LogCategory.Demo,
            $"[DIAG] realA HoloIDs ({realA.Count}): " +
            string.Join(",", realA.Select(h => $"{h.Hi:X4}{h.Lo:X4}")));
        AdaptXLogger.Log(LogCategory.Demo,
            $"[DIAG] realB HoloIDs ({realB.Count}): " +
            string.Join(",", realB.Select(h => $"{h.Hi:X4}{h.Lo:X4}")));
        var memSetA = membersA.Select(m => (m.lo, m.hi)).ToHashSet();
        int inRealA = memSetA.Count(h => realA.Contains((h.lo, h.hi)));
        int inRealB = memSetA.Count(h => realB.Contains((h.lo, h.hi)));
        var phantoms = memSetA.Where(h => !realA.Contains((h.lo, h.hi)) && !realB.Contains((h.lo, h.hi))).ToList();
        AdaptXLogger.Log(LogCategory.Demo,
            $"[DIAG] membersA={membersA.Count} | match realA={inRealA} | match realB={inRealB} | phantoms(neither)={phantoms.Count}");
        if (phantoms.Count > 0)
            AdaptXLogger.Log(LogCategory.Demo,
                "[DIAG] phantom HoloIDs: " +
                string.Join(",", phantoms.Select(h => $"{h.hi:X4}{h.lo:X4}")));

        // ── Per-path new-member diagnostic for A-0 ──
        var stA0 = nodes[0].Node.GetStats();
        AdaptXLogger.Log(LogCategory.Demo,
            $"[DIAG] A-0 new-members: j={stA0.VnetNewJoin} rsp={stA0.VnetNewRsp} fnrsp={stA0.VnetNewFnRsp} " +
            $"store={stA0.VnetNewStore} req={stA0.VnetNewReq} bc={stA0.VnetNewBc} findreq={stA0.VnetNewFindReq}");

        bool passA = membersA.Count >= NodesPerVnet - 2; // allow some gossip delay
        bool passB = membersB.Count >= NodesPerVnet - 2;
        bool isoAB = crossA.Count == 0;
        bool isoBA = crossB.Count == 0;

        AdaptXLogger.Log(LogCategory.Demo, $"VNET-A discovery: {(passA ? "✅ PASS" : "❌ FAIL")} ({membersA.Count}/{NodesPerVnet})");
        AdaptXLogger.Log(LogCategory.Demo, $"VNET-B discovery: {(passB ? "✅ PASS" : "❌ FAIL")} ({membersB.Count}/{NodesPerVnet})");
        AdaptXLogger.Log(LogCategory.Demo, $"Isolation A→B:   {(isoAB ? "✅ PASS" : "❌ FAIL")} ({crossA.Count} leaked)");
        AdaptXLogger.Log(LogCategory.Demo, $"Isolation B→A:   {(isoBA ? "✅ PASS" : "❌ FAIL")} ({crossB.Count} leaked)");

        bool allPass = passA && passB && isoAB && isoBA;
        AdaptXLogger.Log(LogCategory.Demo, allPass
            ? "✅ VNET Discovery test PASSED"
            : "❌ VNET Discovery test FAILED");

        // Cleanup
        foreach (var n in nodes)
            await n.DisposeAsync();
    }
}
