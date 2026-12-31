/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * Direct-neighbor Noise IK transport. The outer envelope is hop-by-hop so
 * ROUTE packets remain forwardable: each relay decrypts on ingress and
 * encrypts for its next hop on egress.
 */
using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;

namespace AdaptX.Net;

public sealed partial class AdaptXNode
{
    private readonly byte[] _noiseStaticPrivate = Array.Empty<byte>();
    private readonly byte[] _noiseStaticPublic = Array.Empty<byte>();
    private readonly ulong _noiseBootNonce;
    private readonly object _noiseSync = new();
    private readonly Dictionary<string, NoisePeerSession> _noisePeers = new(StringComparer.Ordinal);

    private sealed class NoisePeerSession
    {
        public ulong RemoteNodeId;
        public ulong RemoteBootNonce;
        public DateTime LastHelloSentUtc;
        public byte[] RemoteStaticPublic = Array.Empty<byte>();
        public bool HelloSent;
        public bool InitiatorPending;
        public byte[] HandshakeState = new byte[256];
        public byte[]? TxKey;
        public byte[]? RxKey;
        public ulong TxSequence = 1;
        public ulong RxHighest;
        public ulong RxBitmap;
        public bool RxInitialized;
    }

    public int NoiseSessionCount
    {
        get { lock (_noiseSync) return _noisePeers.Values.Count(p => p.TxKey is { Length: 32 } && p.RxKey is { Length: 32 }); }
    }

    private static string NoiseEndpointKey(IPEndPoint ep) => $"{ep.Address.MapToIPv6()}:{ep.Port}";

    private static bool HasMagic(byte[] packet, string magic) =>
        packet.Length >= 4 && packet[0] == (byte)magic[0] &&
        packet[1] == (byte)magic[1] && packet[2] == (byte)magic[2] &&
        packet[3] == (byte)magic[3];

    private NoisePeerSession GetNoisePeerLocked(IPEndPoint ep)
    {
        string key = NoiseEndpointKey(ep);
        if (!_noisePeers.TryGetValue(key, out var peer))
        {
            peer = new NoisePeerSession();
            _noisePeers.Add(key, peer);
        }
        return peer;
    }

    private void SendNoiseHelloLocked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null || (peer.TxKey != null && peer.RxKey != null)) return;
        DateTime now = DateTime.UtcNow;
        if (peer.HelloSent && now - peer.LastHelloSentUtc < TimeSpan.FromSeconds(1)) return;
        byte[] hello = new byte[52];
        hello[0] = (byte)'A'; hello[1] = (byte)'X'; hello[2] = (byte)'H'; hello[3] = (byte)'1';
        BinaryPrimitives.WriteUInt64LittleEndian(hello.AsSpan(4, 8), _nodeId);
        BinaryPrimitives.WriteUInt64LittleEndian(hello.AsSpan(12, 8), _noiseBootNonce);
        _noiseStaticPublic.CopyTo(hello, 20);
        _udp.Send(hello, hello.Length, ep);
        peer.HelloSent = true;
        peer.LastHelloSentUtc = now;
    }

    private static ulong CreateNoiseBootNonce()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(8);
        ulong value = BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return value == 0 ? 1UL : value;
    }

    private static void ResetNoisePeerSession(NoisePeerSession peer)
    {
        CryptographicOperations.ZeroMemory(peer.HandshakeState);
        if (peer.TxKey != null) CryptographicOperations.ZeroMemory(peer.TxKey);
        if (peer.RxKey != null) CryptographicOperations.ZeroMemory(peer.RxKey);
        peer.TxKey = null;
        peer.RxKey = null;
        peer.InitiatorPending = false;
        peer.TxSequence = 1;
        peer.RxHighest = 0;
        peer.RxBitmap = 0;
        peer.RxInitialized = false;
        peer.HelloSent = false;
        peer.LastHelloSentUtc = DateTime.MinValue;
    }

    private void EnsureNoiseHello(IPEndPoint ep)
    {
        if (_udp == null || IsStunEndpoint(ep)) return;
        lock (_noiseSync)
            SendNoiseHelloLocked(ep, GetNoisePeerLocked(ep));
    }

    private bool IsStunEndpoint(IPEndPoint ep) =>
        _stunEndpoint != null && _stunEndpoint.Equals(ep);

    private int NoiseScratch => _wireBuf + _wireBufSize - 2048;

    private bool TryHandleNoiseControlPacket(byte[] packet, IPEndPoint ep)
    {
        if (HasMagic(packet, "AXH1"))
        {
            if (packet.Length != 52) return true;
            ulong remoteId = BinaryPrimitives.ReadUInt64LittleEndian(packet.AsSpan(4, 8));
            ulong remoteBootNonce = BinaryPrimitives.ReadUInt64LittleEndian(packet.AsSpan(12, 8));
            if (remoteId == 0 || remoteId == _nodeId || remoteBootNonce == 0) return true;
            byte[] remotePublic = packet.AsSpan(20, 32).ToArray();
            lock (_noiseSync)
            {
                var peer = GetNoisePeerLocked(ep);
                bool remoteRestarted = peer.RemoteBootNonce != 0 &&
                    peer.RemoteBootNonce != remoteBootNonce;
                bool identityChanged = peer.RemoteNodeId != 0 &&
                    (peer.RemoteNodeId != remoteId ||
                     (peer.RemoteStaticPublic.Length == 32 &&
                      !CryptographicOperations.FixedTimeEquals(peer.RemoteStaticPublic, remotePublic)));
                if (remoteRestarted || identityChanged)
                    ResetNoisePeerSession(peer);
                peer.RemoteNodeId = remoteId;
                peer.RemoteBootNonce = remoteBootNonce;
                peer.RemoteStaticPublic = remotePublic;
                SendNoiseHelloLocked(ep, peer);
                if (_nodeId < remoteId && peer.TxKey == null && !peer.InitiatorPending)
                    StartNoiseInitiatorLocked(ep, peer);
            }
            return true;
        }

        if (HasMagic(packet, "AXM1"))
        {
            if (packet.Length < 12 + 96 || packet.Length > 12 + 512) return true;
            ulong remoteId = BinaryPrimitives.ReadUInt64LittleEndian(packet.AsSpan(4, 8));
            lock (_noiseSync)
            {
                var peer = GetNoisePeerLocked(ep);
                if (peer.RemoteNodeId != remoteId || peer.RemoteStaticPublic.Length != 32) return true;
                if (RespondNoiseLocked(ep, peer, packet.AsSpan(12).ToArray()))
                    return true;
            }
            return true;
        }

        if (HasMagic(packet, "AXM2"))
        {
            if (packet.Length < 12 + 48 || packet.Length > 12 + 512) return true;
            ulong remoteId = BinaryPrimitives.ReadUInt64LittleEndian(packet.AsSpan(4, 8));
            lock (_noiseSync)
            {
                var peer = GetNoisePeerLocked(ep);
                if (peer.RemoteNodeId == remoteId && peer.InitiatorPending)
                    FinishNoiseInitiatorLocked(peer, packet.AsSpan(12).ToArray());
            }
            return true;
        }
        return false;
    }

    private void StartNoiseInitiatorLocked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null || peer.RemoteStaticPublic.Length != 32) return;
        lock (_coreLock)
        {
            int b = NoiseScratch;
            int state = b, localPriv = b + 256, localPub = b + 288, remotePub = b + 320;
            int ephemeral = b + 352, emptyPayload = b + 384, message1 = b + 512;
            byte[] eph = RandomNumberGenerator.GetBytes(32);
            _core.WriteBytes(state, new byte[256]);
            _core.WriteBytes(localPriv, _noiseStaticPrivate);
            _core.WriteBytes(localPub, _noiseStaticPublic);
            _core.WriteBytes(remotePub, peer.RemoteStaticPublic);
            _core.WriteBytes(ephemeral, eph);
            int len = _core.NoiseIkInitiatorStart(state, localPriv, localPub, remotePub,
                ephemeral, emptyPayload, 0, message1, 512);
            CryptographicOperations.ZeroMemory(eph);
            if (len < 96 || len > 512) return;
            peer.HandshakeState = _core.ReadBytes(state, 256);
            peer.InitiatorPending = true;
            byte[] frame = new byte[12 + len];
            frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'M'; frame[3] = (byte)'1';
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
            _core.ReadBytes(message1, len).CopyTo(frame, 12);
            _udp.Send(frame, frame.Length, ep);
        }
    }

    private bool RespondNoiseLocked(IPEndPoint ep, NoisePeerSession peer, byte[] message1)
    {
        if (_udp == null) return false;
        lock (_coreLock)
        {
            int b = NoiseScratch;
            int state = b, localPriv = b + 256, localPub = b + 288, ephemeral = b + 320;
            int msg1 = b + 512, emptyPayload = b + 384, msg2 = b + 1024;
            int peerStatic = b + 1536, peerPayload = b + 1568, peerPayloadLen = b + 1824;
            int tx = b + 1832, rx = b + 1864, hash = b + 1896;
            byte[] eph = RandomNumberGenerator.GetBytes(32);
            _core.WriteBytes(state, new byte[256]);
            _core.WriteBytes(localPriv, _noiseStaticPrivate);
            _core.WriteBytes(localPub, _noiseStaticPublic);
            _core.WriteBytes(ephemeral, eph);
            _core.WriteBytes(msg1, message1);
            int len = _core.NoiseIkResponderRespond(state, localPriv, localPub, ephemeral,
                msg1, (ushort)message1.Length, emptyPayload, 0, msg2, 512,
                peerStatic, peerPayload, 256, peerPayloadLen, tx, rx, hash);
            CryptographicOperations.ZeroMemory(eph);
            if (len < 48 || len > 512) return false;
            byte[] authenticatedStatic = _core.ReadBytes(peerStatic, 32);
            if (!CryptographicOperations.FixedTimeEquals(authenticatedStatic, peer.RemoteStaticPublic))
                return false;
            peer.TxKey = _core.ReadBytes(tx, 32);
            peer.RxKey = _core.ReadBytes(rx, 32);
            peer.InitiatorPending = false;
            Console.WriteLine($"[NOISE IK] established responder peer={peer.RemoteNodeId:X16}");
            byte[] frame = new byte[12 + len];
            frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'M'; frame[3] = (byte)'2';
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
            _core.ReadBytes(msg2, len).CopyTo(frame, 12);
            _udp.Send(frame, frame.Length, ep);
            return true;
        }
    }

    private void FinishNoiseInitiatorLocked(NoisePeerSession peer, byte[] message2)
    {
        lock (_coreLock)
        {
            int b = NoiseScratch;
            int state = b, msg2 = b + 1024, peerPayload = b + 1568;
            int peerPayloadLen = b + 1824, tx = b + 1832, rx = b + 1864, hash = b + 1896;
            _core.WriteBytes(state, peer.HandshakeState);
            _core.WriteBytes(msg2, message2);
            int len = _core.NoiseIkInitiatorFinish(state, msg2, (ushort)message2.Length,
                peerPayload, 256, peerPayloadLen, tx, rx, hash);
            if (len < 0) return;
            peer.TxKey = _core.ReadBytes(tx, 32);
            peer.RxKey = _core.ReadBytes(rx, 32);
            peer.InitiatorPending = false;
            Console.WriteLine($"[NOISE IK] established initiator peer={peer.RemoteNodeId:X16}");
            CryptographicOperations.ZeroMemory(peer.HandshakeState);
        }
    }

    private bool TryEncryptNoisePacket(byte[] packet, int packetLen, IPEndPoint ep, out byte[] wire)
    {
        wire = Array.Empty<byte>();
        if (packetLen <= 0 || IsStunPacket(packet)) return false;
        lock (_noiseSync)
        {
            if (!_noisePeers.TryGetValue(NoiseEndpointKey(ep), out var peer) ||
                peer.TxKey is not { Length: 32 } || peer.RxKey is not { Length: 32 } ||
                peer.TxSequence == ulong.MaxValue) return false;
            ulong sequence = peer.TxSequence++;
            byte[] frame = new byte[20 + packetLen + 16];
            frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'D'; frame[3] = (byte)'1';
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(12, 8), sequence);
            Span<byte> nonce = stackalloc byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce[..4], (uint)_nodeId);
            BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], sequence);
            using var aead = new ChaCha20Poly1305(peer.TxKey);
            aead.Encrypt(nonce, packet.AsSpan(0, packetLen), frame.AsSpan(20, packetLen),
                frame.AsSpan(20 + packetLen, 16), frame.AsSpan(0, 20));
            wire = frame;
            return true;
        }
    }

    private bool TryDecryptNoisePacket(byte[] frame, IPEndPoint ep, out byte[] plaintext)
    {
        plaintext = Array.Empty<byte>();
        if (!HasMagic(frame, "AXD1") || frame.Length < 36) return false;
        ulong senderId = BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(4, 8));
        ulong sequence = BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(12, 8));
        int cipherLen = frame.Length - 36;
        lock (_noiseSync)
        {
            if (!_noisePeers.TryGetValue(NoiseEndpointKey(ep), out var peer) ||
                peer.RemoteNodeId != senderId || peer.RxKey is not { Length: 32 }) return false;
            if (peer.RxInitialized)
            {
                if (sequence <= peer.RxHighest)
                {
                    ulong delta = peer.RxHighest - sequence;
                    if (delta >= 64 || (peer.RxBitmap & (1UL << (int)delta)) != 0) return false;
                }
            }
            Span<byte> nonce = stackalloc byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce[..4], (uint)senderId);
            BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], sequence);
            byte[] plain = new byte[cipherLen];
            try
            {
                using var aead = new ChaCha20Poly1305(peer.RxKey);
                aead.Decrypt(nonce, frame.AsSpan(20, cipherLen),
                    frame.AsSpan(20 + cipherLen, 16), plain, frame.AsSpan(0, 20));
            }
            catch (CryptographicException) { return false; }

            if (!peer.RxInitialized)
            {
                peer.RxInitialized = true;
                peer.RxHighest = sequence;
                peer.RxBitmap = 1;
            }
            else if (sequence > peer.RxHighest)
            {
                ulong shift = sequence - peer.RxHighest;
                peer.RxBitmap = shift >= 64 ? 1UL : (peer.RxBitmap << (int)shift) | 1UL;
                peer.RxHighest = sequence;
            }
            else peer.RxBitmap |= 1UL << (int)(peer.RxHighest - sequence);
            plaintext = plain;
            return true;
        }
    }

    private bool IsNoiseSessionEstablished(IPEndPoint ep)
    {
        lock (_noiseSync)
            return _noisePeers.TryGetValue(NoiseEndpointKey(ep), out var peer) &&
                   peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 };
    }

    private static bool IsNoiseDataFrame(byte[] packet) => HasMagic(packet, "AXD1");
}
