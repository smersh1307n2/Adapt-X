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
using System.Net.Sockets;
using System.Security.Cryptography;

namespace AdaptX.Net;

public sealed partial class AdaptXNode
{
    private readonly byte[] _noiseStaticPrivate = Array.Empty<byte>();
    private readonly byte[] _noiseStaticPublic = Array.Empty<byte>();
    private readonly ulong _noiseBootNonce;
    private readonly object _noiseSync = new();
    private readonly Dictionary<string, NoisePeerSession> _noisePeers = new(StringComparer.Ordinal);
    private const int MaxNoiseTrustedPeers = 32;
    private const int NoiseTrustRecordSize = 40;
    private readonly Dictionary<ulong, byte[]> _noiseTrustedKeys = new();

    private string NoiseTrustStorePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "AdaptX", "identity", $"{_nodeId:X16}.peers");

    private void LoadNoiseTrustStore()
    {
        string path = NoiseTrustStorePath;
        if (!File.Exists(path)) return;
        byte[] blob = File.ReadAllBytes(path);
        if (blob.Length != MaxNoiseTrustedPeers * NoiseTrustRecordSize)
            throw new InvalidDataException("AdaptX Noise peer trust store has an invalid size.");
        for (int i = 0; i < MaxNoiseTrustedPeers; i++)
        {
            int offset = i * NoiseTrustRecordSize;
            ulong nodeId = BinaryPrimitives.ReadUInt64LittleEndian(blob.AsSpan(offset, 8));
            ReadOnlySpan<byte> key = blob.AsSpan(offset + 8, 32);
            if (nodeId == 0)
            {
                if (key.IndexOfAnyExcept((byte)0) >= 0)
                    throw new InvalidDataException("AdaptX Noise peer trust store contains an invalid empty record.");
                continue;
            }
            if (!_noiseTrustedKeys.TryAdd(nodeId, key.ToArray()))
                throw new InvalidDataException("AdaptX Noise peer trust store contains duplicate NodeIDs.");
        }
    }

    private bool TrustNoiseIdentity(ulong remoteNodeId, byte[] remotePublic, bool pin)
    {
        if (_noiseTrustedKeys.TryGetValue(remoteNodeId, out var pinned))
            return CryptographicOperations.FixedTimeEquals(pinned, remotePublic);
        if (_noiseTrustedKeys.Count >= MaxNoiseTrustedPeers) return false;
        if (!pin) return true; // HELLO is unauthenticated; reserve no persistent slot.

        _noiseTrustedKeys.Add(remoteNodeId, remotePublic.ToArray());
        byte[] blob = new byte[MaxNoiseTrustedPeers * NoiseTrustRecordSize];
        int slot = 0;
        foreach (var pair in _noiseTrustedKeys.OrderBy(x => x.Key))
        {
            int offset = slot++ * NoiseTrustRecordSize;
            BinaryPrimitives.WriteUInt64LittleEndian(blob.AsSpan(offset, 8), pair.Key);
            pair.Value.CopyTo(blob, offset + 8);
        }

        string path = NoiseTrustStorePath;
        string directory = Path.GetDirectoryName(path)!;
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(directory);
            File.WriteAllBytes(temporary, blob);
            File.Move(temporary, path, overwrite: true);
            Console.WriteLine($"[NOISE TOFU] pinned peer={remoteNodeId:X16}");
            return true;
        }
        catch
        {
            _noiseTrustedKeys.Remove(remoteNodeId);
            return false; // Fail closed: do not establish a session without durable pinning.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
            try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
        }
    }

    private sealed class NoisePeerSession
    {
        public IPEndPoint Endpoint = new(IPAddress.Any, 0);
        public DateTime LastSeenUtc = DateTime.UtcNow;
        public ulong RemoteNodeId;
        public ulong RemoteBootNonce;
        public ulong PendingRemoteBootNonce;
        public DateTime LastActiveRekeyStartUtc;
        public DateTime LastActiveResponderAttemptUtc;
        public DateTime LastHelloSentUtc;
        public DateTime LastMessage1SentUtc;
        public int HandshakeRetries;
        public byte[]? PendingMessage1;
        public byte[]? LastResponderMessage1;
        public byte[]? LastResponderMessage2;
        public readonly Queue<(byte[] Data, long EnqueuedAt)> PendingPackets = new();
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

    private const int MaxNoisePeers = 8;
    private const int MaxActiveRekeyRetries = 10;
    private static readonly TimeSpan ActiveRekeyStartCooldown = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan ActiveRekeyResponderTtl = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ActiveResponderAttemptCooldown = TimeSpan.FromSeconds(1);

    private NoisePeerSession? GetNoisePeerLocked(IPEndPoint ep)
    {
        string key = NoiseEndpointKey(ep);
        if (_noisePeers.TryGetValue(key, out var peer))
        {
            peer.LastSeenUtc = DateTime.UtcNow;
            return peer;
        }

        if (_noisePeers.Count >= MaxNoisePeers)
        {
            var idle = _noisePeers
                .Where(x => !x.Value.InitiatorPending &&
                            x.Value.TxKey is not { Length: 32 } &&
                            x.Value.RxKey is not { Length: 32 } &&
                            x.Value.PendingPackets.Count == 0)
                .OrderBy(x => x.Value.LastSeenUtc)
                .FirstOrDefault();
            if (idle.Value == null) return null; // Never evict an active/in-flight peer.
            ResetNoisePeerSession(idle.Value);
            idle.Value.RemoteNodeId = 0;
            idle.Value.RemoteBootNonce = 0;
            idle.Value.RemoteStaticPublic = Array.Empty<byte>();
            _noisePeers.Remove(idle.Key);
        }

        peer = new NoisePeerSession
        {
            Endpoint = new IPEndPoint(ep.Address, ep.Port),
            LastSeenUtc = DateTime.UtcNow
        };
        _noisePeers.Add(key, peer);
        return peer;
    }

    private void SendNoiseHelloLocked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null ||
            (peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 } &&
             peer.PendingRemoteBootNonce == 0)) return;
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
        if (peer.PendingMessage1 != null) CryptographicOperations.ZeroMemory(peer.PendingMessage1);
        peer.PendingMessage1 = null;
        if (peer.LastResponderMessage1 != null) CryptographicOperations.ZeroMemory(peer.LastResponderMessage1);
        if (peer.LastResponderMessage2 != null) CryptographicOperations.ZeroMemory(peer.LastResponderMessage2);
        peer.LastResponderMessage1 = null;
        peer.LastResponderMessage2 = null;
        peer.HandshakeRetries = 0;
        peer.LastMessage1SentUtc = DateTime.MinValue;
        peer.TxSequence = 1;
        peer.RxHighest = 0;
        peer.RxBitmap = 0;
        peer.RxInitialized = false;
        peer.HelloSent = false;
        peer.LastHelloSentUtc = DateTime.MinValue;
        peer.PendingRemoteBootNonce = 0;
        peer.LastActiveRekeyStartUtc = DateTime.MinValue;
        peer.LastActiveResponderAttemptUtc = DateTime.MinValue;
    }

    private static void CancelNoiseInitiator(NoisePeerSession peer)
    {
        CryptographicOperations.ZeroMemory(peer.HandshakeState);
        if (peer.PendingMessage1 != null)
            CryptographicOperations.ZeroMemory(peer.PendingMessage1);
        peer.PendingMessage1 = null;
        peer.InitiatorPending = false;
        peer.HandshakeRetries = 0;
        peer.LastMessage1SentUtc = DateTime.MinValue;
    }

    private static void CommitNoiseRekey(NoisePeerSession peer, byte[] txKey, byte[] rxKey)
    {
        if (peer.TxKey != null) CryptographicOperations.ZeroMemory(peer.TxKey);
        if (peer.RxKey != null) CryptographicOperations.ZeroMemory(peer.RxKey);
        CryptographicOperations.ZeroMemory(peer.HandshakeState);
        if (peer.PendingMessage1 != null)
            CryptographicOperations.ZeroMemory(peer.PendingMessage1);
        peer.TxKey = txKey;
        peer.RxKey = rxKey;
        peer.PendingMessage1 = null;
        peer.InitiatorPending = false;
        peer.HandshakeRetries = 0;
        peer.LastMessage1SentUtc = DateTime.MinValue;
        peer.TxSequence = 1;
        peer.RxHighest = 0;
        peer.RxBitmap = 0;
        peer.RxInitialized = false;
        if (peer.PendingRemoteBootNonce != 0)
        {
            peer.RemoteBootNonce = peer.PendingRemoteBootNonce;
            peer.PendingRemoteBootNonce = 0;
        }
        peer.LastActiveRekeyStartUtc = DateTime.MinValue;
        peer.LastActiveResponderAttemptUtc = DateTime.MinValue;
        if (peer.LastResponderMessage1 != null)
            CryptographicOperations.ZeroMemory(peer.LastResponderMessage1);
        if (peer.LastResponderMessage2 != null)
            CryptographicOperations.ZeroMemory(peer.LastResponderMessage2);
        peer.LastResponderMessage1 = null;
        peer.LastResponderMessage2 = null;
    }

    private void EnsureNoiseHello(IPEndPoint ep)
    {
        if (_udp == null || IsStunEndpoint(ep)) return;
        lock (_noiseSync)
        {
            var peer = GetNoisePeerLocked(ep);
            if (peer != null) SendNoiseHelloLocked(ep, peer);
        }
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
                if (!TrustNoiseIdentity(remoteId, remotePublic, pin: false))
                {
                    Console.WriteLine($"[NOISE IK] HELLO rejected: pinned key mismatch or trust store full peer={remoteId:X16}");
                    return true;
                }
                var peer = GetNoisePeerLocked(ep);
                if (peer == null) return true;
                bool hasActiveSession = peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 };
                bool identityChanged = peer.RemoteNodeId != 0 &&
                    (peer.RemoteNodeId != remoteId ||
                     (peer.RemoteStaticPublic.Length == 32 &&
                      !CryptographicOperations.FixedTimeEquals(peer.RemoteStaticPublic, remotePublic)));
                if (identityChanged)
                {
                    // An unauthenticated HELLO must never reset or replace an established peer.
                    if (peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 }) return true;
                    ResetNoisePeerSession(peer);
                    peer.RemoteNodeId = 0;
                    peer.RemoteBootNonce = 0;
                    if (peer.RemoteStaticPublic.Length > 0)
                        CryptographicOperations.ZeroMemory(peer.RemoteStaticPublic);
                    peer.RemoteStaticPublic = Array.Empty<byte>();
                    return true;
                }
                bool remoteRestarted = peer.RemoteBootNonce != 0 &&
                    remoteBootNonce != peer.RemoteBootNonce &&
                    remoteBootNonce != peer.PendingRemoteBootNonce;
                if (remoteRestarted)
                {
                    if (hasActiveSession)
                    {
                        DateTime now = DateTime.UtcNow;
                        // Unauthenticated HELLO must not abort an in-flight rekey or
                        // trigger unbounded X25519 work on rotating boot nonces.
                        if (peer.InitiatorPending)
                            return true;
                        if (peer.LastActiveRekeyStartUtc != DateTime.MinValue &&
                            now - peer.LastActiveRekeyStartUtc < ActiveRekeyStartCooldown)
                            return true;
                        peer.PendingRemoteBootNonce = remoteBootNonce;
                        peer.LastActiveRekeyStartUtc = now;
                        CancelNoiseInitiator(peer);
                    }
                    else
                    {
                        ResetNoisePeerSession(peer);
                        peer.RemoteBootNonce = remoteBootNonce;
                        peer.RemoteStaticPublic = remotePublic;
                    }
                }
                peer.RemoteNodeId = remoteId;
                if (!hasActiveSession)
                {
                    peer.RemoteBootNonce = remoteBootNonce;
                    peer.RemoteStaticPublic = remotePublic;
                }
                SendNoiseHelloLocked(ep, peer);
                if (_nodeId < remoteId && !peer.InitiatorPending &&
                    (!hasActiveSession || peer.PendingRemoteBootNonce != 0))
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
                if (!_noisePeers.TryGetValue(NoiseEndpointKey(ep), out var peer) ||
                    peer.RemoteNodeId != remoteId || peer.RemoteStaticPublic.Length != 32) return true;
                peer.LastSeenUtc = DateTime.UtcNow;
                byte[] message1 = packet.AsSpan(12).ToArray();
                if (peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 } &&
                    peer.LastResponderMessage1 != null && peer.LastResponderMessage2 != null &&
                    CryptographicOperations.FixedTimeEquals(peer.LastResponderMessage1, message1))
                {
                    _udp?.Send(peer.LastResponderMessage2, peer.LastResponderMessage2.Length, ep);
                    return true; // Exact retransmission only; resend the cached M2.
                }
                // A fresh M1 on an active session is accepted only after HELLO
                // advertised a new boot nonce; expire stale pending nonces and
                // rate-limit responder DH work against spoofed M1 floods.
                if (peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 })
                {
                    if (peer.PendingRemoteBootNonce == 0)
                        return true;
                    DateTime now = DateTime.UtcNow;
                    if (peer.LastActiveRekeyStartUtc != DateTime.MinValue &&
                        now - peer.LastActiveRekeyStartUtc >= ActiveRekeyResponderTtl)
                    {
                        peer.PendingRemoteBootNonce = 0;
                        peer.LastActiveRekeyStartUtc = DateTime.MinValue;
                        peer.LastActiveResponderAttemptUtc = DateTime.MinValue;
                        return true;
                    }
                    if (peer.LastActiveResponderAttemptUtc != DateTime.MinValue &&
                        now - peer.LastActiveResponderAttemptUtc < ActiveResponderAttemptCooldown)
                        return true;
                    peer.LastActiveResponderAttemptUtc = now;
                }
                if (RespondNoiseLocked(ep, peer, message1))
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
                if (_noisePeers.TryGetValue(NoiseEndpointKey(ep), out var peer) &&
                    peer.RemoteNodeId == remoteId && peer.InitiatorPending)
                {
                    peer.LastSeenUtc = DateTime.UtcNow;
                    FinishNoiseInitiatorLocked(peer, packet.AsSpan(12).ToArray());
                }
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
            peer.PendingMessage1 = _core.ReadBytes(message1, len);
            peer.InitiatorPending = true;
            SendNoiseMessage1Locked(ep, peer);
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
            if (!CryptographicOperations.FixedTimeEquals(authenticatedStatic, peer.RemoteStaticPublic) ||
                !TrustNoiseIdentity(peer.RemoteNodeId, authenticatedStatic, pin: true))
                return false;
            CommitNoiseRekey(peer, _core.ReadBytes(tx, 32), _core.ReadBytes(rx, 32));
            Console.WriteLine($"[NOISE IK] established responder peer={peer.RemoteNodeId:X16}");
            byte[] frame = new byte[12 + len];
            frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'M'; frame[3] = (byte)'2';
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
            _core.ReadBytes(msg2, len).CopyTo(frame, 12);
            peer.LastResponderMessage1 = message1.ToArray();
            peer.LastResponderMessage2 = frame.ToArray();
            _udp.Send(frame, frame.Length, ep);
            FlushPendingNoisePacketsLocked(ep, peer);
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
            if (!TrustNoiseIdentity(peer.RemoteNodeId, peer.RemoteStaticPublic, pin: true))
            {
                CancelNoiseInitiator(peer);
                return;
            }
            CommitNoiseRekey(peer, _core.ReadBytes(tx, 32), _core.ReadBytes(rx, 32));
            Console.WriteLine($"[NOISE IK] established initiator peer={peer.RemoteNodeId:X16}");
            FlushPendingNoisePacketsLocked(peer.Endpoint, peer);
        }
    }

    private void SendNoiseMessage1Locked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null || peer.PendingMessage1 is not { Length: > 0 } message1) return;
        byte[] frame = new byte[12 + message1.Length];
        frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'M'; frame[3] = (byte)'1';
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
        message1.CopyTo(frame, 12);
        _udp.Send(frame, frame.Length, ep);
        peer.LastMessage1SentUtc = DateTime.UtcNow;
        peer.HandshakeRetries++;
    }

    private bool QueueNoisePacket(IPEndPoint ep, byte[] data, int dataLen)
    {
        if (_udp == null || dataLen <= 0 || dataLen > data.Length) return false;
        lock (_noiseSync)
        {
            var peer = GetNoisePeerLocked(ep);
            if (peer == null ||
                (peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 })) return false;
            SendNoiseHelloLocked(ep, peer);
            long now = Environment.TickCount64;
            while (peer.PendingPackets.Count > 0 &&
                   now - peer.PendingPackets.Peek().EnqueuedAt > 5000)
            {
                CryptographicOperations.ZeroMemory(peer.PendingPackets.Dequeue().Data);
            }
            if (peer.PendingPackets.Count >= 8) return false;
            peer.PendingPackets.Enqueue((data.AsSpan(0, dataLen).ToArray(), now));
            return true;
        }
    }

    private void FlushPendingNoisePacketsLocked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null || peer.TxKey is not { Length: 32 } ||
            peer.RxKey is not { Length: 32 }) return;
        long now = Environment.TickCount64;
        while (peer.PendingPackets.Count > 0)
        {
            var pending = peer.PendingPackets.Peek();
            if (now - pending.EnqueuedAt > 5000)
            {
                CryptographicOperations.ZeroMemory(peer.PendingPackets.Dequeue().Data);
                continue;
            }
            if (!TryEncryptNoisePacket(pending.Data, pending.Data.Length, ep, out var encrypted))
                break;
            try
            {
                _udp.Send(encrypted, encrypted.Length, ep);
                CryptographicOperations.ZeroMemory(peer.PendingPackets.Dequeue().Data);
            }
            catch (SocketException)
            {
                break; // Keep the plaintext in the bounded queue; retry on next maintenance pass.
            }
        }
    }

    private void MaintainNoiseHandshakes()
    {
        if (_udp == null) return;
        DateTime now = DateTime.UtcNow;
        lock (_noiseSync)
        {
            foreach (var peer in _noisePeers.Values)
            {
                bool hasActiveSession = peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 };
                if (peer.InitiatorPending && peer.PendingMessage1 is { Length: > 0 })
                {
                    bool isActiveRekey = hasActiveSession && peer.PendingRemoteBootNonce != 0;
                    TimeSpan retryInterval = isActiveRekey && peer.HandshakeRetries > 5
                        ? TimeSpan.FromSeconds(2)
                        : TimeSpan.FromSeconds(1);
                    if (now - peer.LastMessage1SentUtc < retryInterval) continue;
                    if (peer.HandshakeRetries >= 5 && !hasActiveSession)
                    {
                        ResetNoisePeerSession(peer);
                        SendNoiseHelloLocked(peer.Endpoint, peer);
                    }
                    else if (isActiveRekey && peer.HandshakeRetries >= MaxActiveRekeyRetries)
                    {
                        // Stop retrying an unconfirmed rekey while preserving the live
                        // session; a truly restarted peer can retrigger on its next HELLO.
                        CancelNoiseInitiator(peer);
                        peer.PendingRemoteBootNonce = 0;
                        peer.LastActiveRekeyStartUtc = DateTime.MinValue;
                    }
                    else
                    {
                        // Repeat HELLO as well as the exact M1: the first HELLO may
                        // be lost, and an active responder needs the new boot nonce
                        // before it will accept a fresh M1.
                        if (isActiveRekey)
                            SendNoiseHelloLocked(peer.Endpoint, peer);
                        SendNoiseMessage1Locked(peer.Endpoint, peer);
                    }
                    continue;
                }
                if (hasActiveSession)
                {
                    if (peer.PendingRemoteBootNonce != 0 &&
                        peer.LastActiveRekeyStartUtc != DateTime.MinValue &&
                        now - peer.LastActiveRekeyStartUtc >= ActiveRekeyResponderTtl)
                    {
                        peer.PendingRemoteBootNonce = 0;
                        peer.LastActiveRekeyStartUtc = DateTime.MinValue;
                        peer.LastActiveResponderAttemptUtc = DateTime.MinValue;
                    }
                    continue;
                }
                if (peer.RemoteStaticPublic.Length == 32 &&
                    (!peer.HelloSent || now - peer.LastHelloSentUtc >= TimeSpan.FromSeconds(2)))
                {
                    peer.HelloSent = false;
                    SendNoiseHelloLocked(peer.Endpoint, peer);
                }
            }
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
            peer.LastSeenUtc = DateTime.UtcNow;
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

    private bool IsNoiseSessionEstablished(IPEndPoint ep)
    {
        lock (_noiseSync)
            return _noisePeers.TryGetValue(NoiseEndpointKey(ep), out var peer) &&
                   peer.TxKey is { Length: 32 } && peer.RxKey is { Length: 32 };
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
            peer.LastSeenUtc = DateTime.UtcNow;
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

    private static bool IsNoiseDataFrame(byte[] packet) => HasMagic(packet, "AXD1");
}
