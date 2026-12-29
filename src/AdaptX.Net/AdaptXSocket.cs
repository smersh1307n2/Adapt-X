/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AdaptX.Net;

public class AdaptXSocket : IAsyncDisposable
{
    private readonly AdaptXNode _node;
    private readonly int _fd;
    private bool _disposed;

    public event Action<byte[]>? OnData;
    public event Action? OnClose;
    public event Action<string>? OnError;

    public int Fd => _fd;
    public bool IsConnected => !_disposed && _node.SockGetState(_fd) == 3;
    public int State => _node.SockGetState(_fd);

    internal AdaptXSocket(AdaptXNode node, int fd)
    {
        _node = node;
        _fd = fd;
    }

    public static AdaptXSocket? Connect(AdaptXNode node, (ulong lo, ulong hi) peerHolo, ushort destPort = 0)
    {
        int fd = node.SockSocket();
        if (fd < 0) return null;
        int rc = node.SockConnect(fd, peerHolo, destPort);
        if (rc < 0) { node.SockClose(fd); return null; }
        return new AdaptXSocket(node, fd);
    }

    public static AdaptXSocket? Listen(AdaptXNode node, ushort port)
    {
        int fd = node.SockSocket();
        if (fd < 0) return null;
        int rc = node.SockListen(fd, port);
        if (rc < 0) { node.SockClose(fd); return null; }
        return new AdaptXSocket(node, fd);
    }

    public AdaptXSocket? Accept()
    {
        int fd = _node.SockAccept(_fd);
        if (fd < 0) return null;
        return new AdaptXSocket(_node, fd);
    }

    public async Task SendAsync(byte[] data, CancellationToken ct = default)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(AdaptXSocket));
        if (data == null || data.Length == 0) return;
        int sent = _node.SockWrite(_fd, data);
        if (sent < 0) OnError?.Invoke("Write failed");
        await Task.CompletedTask;
    }

    public async Task SendAsync(string text, CancellationToken ct = default)
    {
        await SendAsync(Encoding.UTF8.GetBytes(text), ct);
    }

    public async Task<byte[]?> ReceiveAsync(CancellationToken ct = default)
    {
        if (_disposed) return null;
        while (!ct.IsCancellationRequested)
        {
            byte[]? data = _node.SockRead(_fd);
            if (data != null && data.Length > 0)
            {
                OnData?.Invoke(data);
                return data;
            }
            await Task.Delay(50, ct).ConfigureAwait(false);
        }
        return null;
    }

    public async Task<string?> ReceiveStringAsync(CancellationToken ct = default)
    {
        byte[]? data = await ReceiveAsync(ct);
        return data != null ? Encoding.UTF8.GetString(data) : null;
    }

    public void Close()
    {
        if (!_disposed)
        {
            _node.SockClose(_fd);
            _disposed = true;
            OnClose?.Invoke();
        }
    }

    public async ValueTask DisposeAsync()
    {
        Close();
        await Task.CompletedTask;
    }
}
