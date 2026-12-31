/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Text;
using AdaptX.Net;

namespace AdaptX.Demo;

/// <summary>
/// Wraps AdaptXNode with demo-specific logging and helpers.
/// </summary>
public sealed class DemoNode : IAsyncDisposable
{
    private readonly AdaptXNode _node;
    private readonly string _tag;
    private IPEndPoint? _publicEndpoint;
    private int _messagesReceived;
    private int _messagesSent;

    public (ulong Lo, ulong Hi) HoloId => _node.HoloId;
    public IPEndPoint? LocalEndpoint => _node.LocalEndpoint;
    public IPEndPoint? PublicEndpoint => _publicEndpoint;
    public AdaptXNode Node => _node;
    public string Tag => _tag;
    public int MessagesReceived => _messagesReceived;
    public int MessagesSent => _messagesSent;

    public DemoNode(AdaptXNodeOptions options, string tag)
    {
        _tag = tag;
        _node = new AdaptXNode(options);

        _node.PublicAddressChanged += ep =>
        {
            _publicEndpoint = ep;
            AdaptXLogger.Log(LogCategory.Stun,
                $"Public address resolved: {ep}", _tag);
        };

        _node.SeedDiscovered += ep =>
        {
            AdaptXLogger.Log(LogCategory.Bootstrap, $"Bootstrap seed discovered: {ep}", _tag);
        };
        _node.SeedJoinSent += ep =>
        {
            AdaptXLogger.Log(LogCategory.Bootstrap, $"JOIN sent to seed: {ep}", _tag);
        };
        _node.MessageReceived += msg =>
        {
            Interlocked.Increment(ref _messagesReceived);
            string text = TryDecodeText(msg.Payload);
            AdaptXLogger.Log(LogCategory.Message,
                $"← From {msg.From} | {msg.Payload.Length}B | \"{text}\"", _tag);
        };

        AdaptXLogger.Log(LogCategory.System,
            $"Node created | NodeID={_node.NodeIdString} | HoloID={_node.HoloIdString} | Local={_node.LocalEndpoint}", _tag);
    }

    public async Task BootstrapAsync(CancellationToken ct = default)
    {
        AdaptXLogger.Log(LogCategory.Bootstrap, "Starting MQTT bootstrap (BitTorrent and LAN discovery disabled)...", _tag);
        await _node.BootstrapAsync(ct);
        AdaptXLogger.Log(LogCategory.Bootstrap, "Bootstrap complete", _tag);
    }

    public void JoinVnet(uint vnetId)
    {
        _node.JoinVnet(vnetId);
        AdaptXLogger.Log(LogCategory.Vnet, $"Joined VNET 0x{vnetId:X}", _tag);
    }

    public void Broadcast(uint vnetId, string text)
    {
        byte[] payload = System.Text.Encoding.UTF8.GetBytes(text);
        _node.Broadcast(vnetId, payload);
        Interlocked.Increment(ref _messagesSent);
        AdaptXLogger.Log(LogCategory.Vnet,
            $"Broadcast → VNET 0x{vnetId:X} | \"{text}\"", _tag);
    }

    public async Task SendAsync((ulong Lo, ulong Hi) destHolo, string text)
    {
        byte[] payload = System.Text.Encoding.UTF8.GetBytes(text);
        bool ok = await _node.SendAsync(destHolo, payload);
        if (ok) Interlocked.Increment(ref _messagesSent);
        AdaptXLogger.Log(LogCategory.Message,
            $"→ To 0x{destHolo.Hi:X16}{destHolo.Lo:X16} | {(ok ? "queued" : "rejected")} | \"{text}\"", _tag);
    }

    public async Task SendToNodeAsync(ulong targetNodeId, string text)
    {
        byte[] payload = Encoding.UTF8.GetBytes(text);
        bool ok = await _node.SendToNodeAsync(targetNodeId, payload);
        if (ok) Interlocked.Increment(ref _messagesSent);
        AdaptXLogger.Log(LogCategory.Message,
            $"→ To NodeID 0x{targetNodeId:X16} | {(ok ? "queued" : "rejected")} | \"{text}\"", _tag);
    }

    public void AddSeed(IPEndPoint ep)
    {
        if (_node.AddSeed(ep))
            AdaptXLogger.Log(LogCategory.Bootstrap, $"Seed added: {ep}", _tag);
    }

    public void PrintStatus()
    {
        var stats = _node.GetStats();
        AdaptXLogger.Log(LogCategory.Stats,
            $"HoloID={_node.HoloIdString} | Local={LocalEndpoint} | Public={_node.GetDisplayPublic()} | " +
            $"Neighbors={stats.NeighborCount} | State={stats.StateName} | Uptime={stats.UptimeSec}s | " +
            $"PktRx={stats.PacketsReceived} PktTx={stats.PacketsSent} | " +
            $"VNetJoinSent={stats.VnetJoinSent} RspRecv={stats.VnetRspReceived} AnchorsReached={stats.VnetAnchorsReached} | " +
            $"Sent={_messagesSent} | Recv={_messagesReceived}", _tag);
    }

    public async ValueTask DisposeAsync()
    {
        AdaptXLogger.Log(LogCategory.System, "Node shutting down...", _tag);
        await _node.DisposeAsync();
    }

    private static string TryDecodeText(byte[] payload)
    {
        try { return Encoding.UTF8.GetString(payload); }
        catch { return $"[binary {payload.Length}B]"; }
    }
}
