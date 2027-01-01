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
    private bool _noisePeerTableInitialized;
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
        public readonly Queue<(byte[] Data, long EnqueuedAt)> PendingPackets = new();
        public int SessionSlot;
    }

    public int NoiseSessionCount
    {
        get { lock (_noiseSync) return _noisePeers.Values.Count(p => NoiseSessionHasKeysCore(p.SessionSlot)); }
    }

    // Wasmtime Store is not thread-safe. Keep every session-slot call under the
    // same core lock used by the Noise IK crypto calls.
    private void NoisePeerTableInitCore() { lock (_coreLock) _core.NoisePeerTableInit(); }
    private int NoisePeerTableAcquireCore(ulong nowMs, uint protectedMask) { lock (_coreLock) return _core.NoisePeerTableAcquire(nowMs, protectedMask); }
    private void NoisePeerTableTouchCore(int slot, ulong nowMs) { lock (_coreLock) _core.NoisePeerTableTouch(slot, nowMs); }
    private void NoiseSessionInitCore(int slot) { lock (_coreLock) _core.NoiseSessionInit(slot); }
    private void NoiseSessionDeactivateCore(int slot) { lock (_coreLock) _core.NoiseSessionDeactivate(slot); }
    private void NoiseSessionCommitCore(int slot) { lock (_coreLock) _core.NoiseSessionCommit(slot); }
    private void NoiseSessionStageKeysCore(int slot, byte[] tx, byte[] rx) { lock (_coreLock) { if (!_core.NoiseSessionStageKeys(slot, tx, rx)) throw new InvalidOperationException("Unable to stage Noise traffic keys"); } }
    private byte[]? NoiseSessionGetTxKeyCore(int slot) { lock (_coreLock) return _core.NoiseSessionGetTxKey(slot); }
    private byte[]? NoiseSessionGetRxKeyCore(int slot) { lock (_coreLock) return _core.NoiseSessionGetRxKey(slot); }
    private bool NoiseSessionHasKeysCore(int slot) { var tx = NoiseSessionGetTxKeyCore(slot); var rx = NoiseSessionGetRxKeyCore(slot); bool ok = tx is { Length: 32 } && rx is { Length: 32 }; if (tx != null) CryptographicOperations.ZeroMemory(tx); if (rx != null) CryptographicOperations.ZeroMemory(rx); return ok; }
    private bool NoiseSessionSetRemoteIdentityCore(int slot, ulong nodeId, byte[] key) { lock (_coreLock) return _core.NoiseSessionSetRemoteIdentity(slot, nodeId, key); }
    private void NoiseSessionClearRemoteIdentityCore(int slot) { lock (_coreLock) _core.NoiseSessionClearRemoteIdentity(slot); }
    private ulong NoiseSessionRemoteNodeIdCore(int slot) { lock (_coreLock) return _core.NoiseSessionRemoteNodeId(slot); }
    private ulong NoiseSessionRemoteBootNonceCore(int slot) { lock (_coreLock) return _core.NoiseSessionRemoteBootNonce(slot); }
    private void NoiseSessionSetRemoteBootNonceCore(int slot, ulong nonce) { lock (_coreLock) _core.NoiseSessionSetRemoteBootNonce(slot, nonce); }
    private ulong NoiseSessionPendingRemoteBootNonceCore(int slot) { lock (_coreLock) return _core.NoiseSessionPendingRemoteBootNonce(slot); }
    private void NoiseSessionSetPendingRemoteBootNonceCore(int slot, ulong nonce) { lock (_coreLock) _core.NoiseSessionSetPendingRemoteBootNonce(slot, nonce); }
    private byte[]? NoiseSessionGetRemoteStaticPublicCore(int slot) { lock (_coreLock) return _core.NoiseSessionGetRemoteStaticPublic(slot); }
    private ulong NoiseSessionNextTxCore(int slot) { lock (_coreLock) return _core.NoiseSessionNextTx(slot); }
    private bool NoiseSessionReplayAllowedCore(int slot, ulong sequence) { lock (_coreLock) return _core.NoiseSessionReplayAllowed(slot, sequence); }
    private bool NoiseSessionReplayCommitCore(int slot, ulong sequence) { lock (_coreLock) return _core.NoiseSessionReplayCommit(slot, sequence); }
    private bool NoiseSessionHelloDueCore(int slot, ulong nowMs, ulong intervalMs) { lock (_coreLock) return _core.NoiseSessionHelloDue(slot, nowMs, intervalMs); }
    private void NoiseSessionMarkHelloSentCore(int slot, ulong nowMs) { lock (_coreLock) _core.NoiseSessionMarkHelloSent(slot, nowMs); }
    private void NoiseSessionBeginInitiatorCore(int slot) { lock (_coreLock) _core.NoiseSessionBeginInitiator(slot); }
    private void NoiseSessionCancelInitiatorCore(int slot) { lock (_coreLock) _core.NoiseSessionCancelInitiator(slot); }
    private void NoiseSessionMarkMessage1SentCore(int slot, ulong nowMs) { lock (_coreLock) _core.NoiseSessionMarkMessage1Sent(slot, nowMs); }
    private bool NoiseSessionNoteRemoteRestartCore(int slot, ulong nowMs, ulong cooldownMs) { lock (_coreLock) return _core.NoiseSessionNoteRemoteRestart(slot, nowMs, cooldownMs); }
    private bool NoiseSessionResponderAllowedCore(int slot, ulong nowMs, ulong ttlMs, ulong cooldownMs) { lock (_coreLock) return _core.NoiseSessionResponderAllowed(slot, nowMs, ttlMs, cooldownMs); }
    private uint NoiseSessionMaintenanceCore(int slot, ulong nowMs, bool remoteKeyKnown) { lock (_coreLock) return _core.NoiseSessionMaintenance(slot, nowMs, remoteKeyKnown); }
    private bool NoiseSessionIsInitiatorPendingCore(int slot) { lock (_coreLock) return _core.NoiseSessionIsInitiatorPending(slot); }
    private bool NoiseSessionIsRestartPendingCore(int slot) { lock (_coreLock) return _core.NoiseSessionIsRestartPending(slot); }
    private void NoiseSessionClearRestartCore(int slot) { lock (_coreLock) _core.NoiseSessionClearRestart(slot); }
    private int NoiseSessionHandshakeStatePtrCore(int slot) { lock (_coreLock) return _core.NoiseSessionHandshakeStatePtr(slot); }
    private void NoiseSessionClearHandshakeStateCore(int slot) { lock (_coreLock) _core.NoiseSessionClearHandshakeState(slot); }
    private void NoiseSessionSetPendingMessage1Core(int slot, byte[] m1) { lock (_coreLock) _core.NoiseSessionSetPendingMessage1(slot, m1); }
    private byte[]? NoiseSessionGetPendingMessage1Core(int slot) { lock (_coreLock) return _core.NoiseSessionGetPendingMessage1(slot); }
    private void NoiseSessionCacheResponderMessagesCore(int slot, byte[] m1, byte[] m2) { lock (_coreLock) _core.NoiseSessionCacheResponderMessages(slot, m1, m2); }
    private byte[]? NoiseSessionGetCachedResponderMessage2Core(int slot, byte[] m1) { lock (_coreLock) return _core.NoiseSessionGetCachedResponderMessage2(slot, m1); }

    private static string NoiseEndpointKey(IPEndPoint ep) => $"{ep.Address.MapToIPv6()}:{ep.Port}";

    private static bool HasMagic(byte[] packet, string magic) =>
        packet.Length >= 4 && packet[0] == (byte)magic[0] &&
        packet[1] == (byte)magic[1] && packet[2] == (byte)magic[2] &&
        packet[3] == (byte)magic[3];

    private NoisePeerSession? GetNoisePeerLocked(IPEndPoint ep)
    {
        string key = NoiseEndpointKey(ep);
        ulong nowMs = (ulong)Environment.TickCount64;
        if (!_noisePeerTableInitialized)
        {
            NoisePeerTableInitCore();
            _noisePeerTableInitialized = true;
        }
        if (_noisePeers.TryGetValue(key, out var peer))
        {
            peer.LastSeenUtc = DateTime.UtcNow;
                NoisePeerTableTouchCore(peer.SessionSlot, nowMs);
            return peer;
        }

        uint protectedMask = 0;
        foreach (var existing in _noisePeers.Values)
        {
            if (NoiseSessionIsInitiatorPendingCore(existing.SessionSlot) ||
                NoiseSessionHasKeysCore(existing.SessionSlot) ||
                existing.PendingPackets.Count != 0)
                protectedMask |= 1u << existing.SessionSlot;
        }

        int sessionSlot = NoisePeerTableAcquireCore(nowMs, protectedMask);
        if (sessionSlot < 0) return null; // Every existing peer is active, handshaking, or has queued plaintext.

        var evicted = _noisePeers.FirstOrDefault(x => x.Value.SessionSlot == sessionSlot);
        if (evicted.Value != null)
        {
            ResetNoisePeerSession(evicted.Value);
            NoiseSessionClearRemoteIdentityCore(evicted.Value.SessionSlot);
            _noisePeers.Remove(evicted.Key);
        }

        NoiseSessionInitCore(sessionSlot);
        peer = new NoisePeerSession
        {
            Endpoint = new IPEndPoint(ep.Address, ep.Port),
            LastSeenUtc = DateTime.UtcNow,
            SessionSlot = sessionSlot
        };
        _noisePeers.Add(key, peer);
        return peer;
    }
    private void SendNoiseHelloLocked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null ||
            (NoiseSessionHasKeysCore(peer.SessionSlot) &&
             NoiseSessionPendingRemoteBootNonceCore(peer.SessionSlot) == 0)) return;
        ulong nowMs = (ulong)Environment.TickCount64;
        if (!NoiseSessionHelloDueCore(peer.SessionSlot, nowMs, 1000)) return;
        byte[] hello = new byte[52];
        hello[0] = (byte)'A'; hello[1] = (byte)'X'; hello[2] = (byte)'H'; hello[3] = (byte)'1';
        BinaryPrimitives.WriteUInt64LittleEndian(hello.AsSpan(4, 8), _nodeId);
        BinaryPrimitives.WriteUInt64LittleEndian(hello.AsSpan(12, 8), _noiseBootNonce);
        _noiseStaticPublic.CopyTo(hello, 20);
        _udp.Send(hello, hello.Length, ep);
        NoiseSessionMarkHelloSentCore(peer.SessionSlot, nowMs);
    }

    private static ulong CreateNoiseBootNonce()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(8);
        ulong value = BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return value == 0 ? 1UL : value;
    }

    private void ResetNoisePeerSession(NoisePeerSession peer)
    {
        NoiseSessionDeactivateCore(peer.SessionSlot);
    }

    private void CancelNoiseInitiator(NoisePeerSession peer)
    {
        NoiseSessionCancelInitiatorCore(peer.SessionSlot);
    }

    private void CommitNoiseRekey(NoisePeerSession peer, byte[] txKey, byte[] rxKey)
    {
        try
        {
            NoiseSessionStageKeysCore(peer.SessionSlot, txKey, rxKey);
            NoiseSessionCommitCore(peer.SessionSlot);
            // Shared C commit promotes the pending remote boot nonce atomically.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(txKey);
            CryptographicOperations.ZeroMemory(rxKey);
        }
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
                bool hasActiveSession = NoiseSessionHasKeysCore(peer.SessionSlot);
                ulong knownRemoteId = NoiseSessionRemoteNodeIdCore(peer.SessionSlot);
                byte[]? knownRemotePublic = NoiseSessionGetRemoteStaticPublicCore(peer.SessionSlot);
                bool identityChanged = knownRemoteId != 0 &&
                    (knownRemoteId != remoteId ||
                     (knownRemotePublic is { Length: 32 } &&
                      !CryptographicOperations.FixedTimeEquals(knownRemotePublic, remotePublic)));
                if (identityChanged)
                {
                    // Match ESP32: unauthenticated HELLO cannot replace or reset a known identity.
                    Console.WriteLine($"[NOISE IK] HELLO identity change ignored peer={remoteId:X16}");
                    return true;
                }
                ulong knownBootNonce = NoiseSessionRemoteBootNonceCore(peer.SessionSlot);
                ulong pendingBootNonce = NoiseSessionPendingRemoteBootNonceCore(peer.SessionSlot);
                bool remoteRestarted = knownBootNonce != 0 &&
                    remoteBootNonce != knownBootNonce &&
                    remoteBootNonce != pendingBootNonce;
                if (remoteRestarted)
                {
                    if (hasActiveSession)
                    {
                        // Unauthenticated HELLO must not abort an in-flight rekey or
                        // trigger unbounded X25519 work on rotating boot nonces.
                        ulong nowMs = (ulong)Environment.TickCount64;
                        if (!NoiseSessionNoteRemoteRestartCore(peer.SessionSlot, nowMs, 2000))
                            return true;
                        NoiseSessionSetPendingRemoteBootNonceCore(peer.SessionSlot, remoteBootNonce);
                        CancelNoiseInitiator(peer);
                    }
                    else
                    {
                        ResetNoisePeerSession(peer);
                        NoiseSessionSetRemoteBootNonceCore(peer.SessionSlot, remoteBootNonce);
                    }
                }
                if (!NoiseSessionSetRemoteIdentityCore(peer.SessionSlot, remoteId, remotePublic))
                    return true;
                if (!hasActiveSession)
                    NoiseSessionSetRemoteBootNonceCore(peer.SessionSlot, remoteBootNonce);
                SendNoiseHelloLocked(ep, peer);
                if (_nodeId < remoteId && !NoiseSessionIsInitiatorPendingCore(peer.SessionSlot) &&
                    (!hasActiveSession || NoiseSessionPendingRemoteBootNonceCore(peer.SessionSlot) != 0))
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
                    NoiseSessionRemoteNodeIdCore(peer.SessionSlot) != remoteId || NoiseSessionGetRemoteStaticPublicCore(peer.SessionSlot) is not { Length: 32 }) return true;
                peer.LastSeenUtc = DateTime.UtcNow;
                NoisePeerTableTouchCore(peer.SessionSlot, (ulong)Environment.TickCount64);
                byte[] message1 = packet.AsSpan(12).ToArray();
                if (NoiseSessionHasKeysCore(peer.SessionSlot) &&
                    NoiseSessionGetCachedResponderMessage2Core(peer.SessionSlot, message1) is { } cachedMessage2)
                {
                    _udp?.Send(cachedMessage2, cachedMessage2.Length, ep);
                    CryptographicOperations.ZeroMemory(cachedMessage2);
                    return true; // Exact retransmission only; resend the shared C-core cached M2.
                }
                // A fresh M1 on an active session is accepted only after HELLO
                // advertised a new boot nonce; expire stale pending nonces and
                // rate-limit responder DH work against spoofed M1 floods.
                if (NoiseSessionHasKeysCore(peer.SessionSlot))
                {
                    if (NoiseSessionPendingRemoteBootNonceCore(peer.SessionSlot) == 0)
                        return true;
                    ulong nowMs = (ulong)Environment.TickCount64;
                    if (!NoiseSessionResponderAllowedCore(peer.SessionSlot, nowMs, 10000, 1000))
                    {
                        return true;
                    }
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
                    NoiseSessionRemoteNodeIdCore(peer.SessionSlot) == remoteId && NoiseSessionIsInitiatorPendingCore(peer.SessionSlot))
                {
                    peer.LastSeenUtc = DateTime.UtcNow;
                NoisePeerTableTouchCore(peer.SessionSlot, (ulong)Environment.TickCount64);
                    FinishNoiseInitiatorLocked(peer, packet.AsSpan(12).ToArray());
                }
            }
            return true;
        }
        return false;
    }

    private void StartNoiseInitiatorLocked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null || NoiseSessionGetRemoteStaticPublicCore(peer.SessionSlot) is not { Length: 32 } ||
            NoiseSessionIsInitiatorPendingCore(peer.SessionSlot)) return;
        lock (_coreLock)
        {
            int b = NoiseScratch;
            int state = _core.NoiseSessionHandshakeStatePtr(peer.SessionSlot);
            int localPriv = b + 256, localPub = b + 288, remotePub = b + 320;
            int ephemeral = b + 352, emptyPayload = b + 384, message1 = b + 512;
            byte[] eph = RandomNumberGenerator.GetBytes(32);
            _core.NoiseSessionClearHandshakeState(peer.SessionSlot);
            _core.WriteBytes(localPriv, _noiseStaticPrivate);
            _core.WriteBytes(localPub, _noiseStaticPublic);
            _core.WriteBytes(remotePub, (NoiseSessionGetRemoteStaticPublicCore(peer.SessionSlot) ?? Array.Empty<byte>()));
            _core.WriteBytes(ephemeral, eph);
            int len = _core.NoiseIkInitiatorStart(state, localPriv, localPub, remotePub,
                ephemeral, emptyPayload, 0, message1, 512);
            CryptographicOperations.ZeroMemory(eph);
            if (len < 96 || len > 512)
            {
                _core.NoiseSessionClearHandshakeState(peer.SessionSlot);
                return;
            }
            byte[] pendingM1 = _core.ReadBytes(message1, len);
            try { _core.NoiseSessionSetPendingMessage1(peer.SessionSlot, pendingM1); }
            finally { CryptographicOperations.ZeroMemory(pendingM1); }
            NoiseSessionBeginInitiatorCore(peer.SessionSlot);
            SendNoiseMessage1Locked(ep, peer);
        }
    }

    private bool RespondNoiseLocked(IPEndPoint ep, NoisePeerSession peer, byte[] message1)
    {
        if (_udp == null) return false;
        lock (_coreLock)
        {
            int b = NoiseScratch;
            int state = _core.NoiseSessionHandshakeStatePtr(peer.SessionSlot);
            int localPriv = b + 256, localPub = b + 288, ephemeral = b + 320;
            int msg1 = b + 512, emptyPayload = b + 384, msg2 = b + 1024;
            int peerStatic = b + 1536, peerPayload = b + 1568, peerPayloadLen = b + 1824;
            int tx = b + 1832, rx = b + 1864, hash = b + 1896;
            byte[] eph = RandomNumberGenerator.GetBytes(32);
            _core.NoiseSessionClearHandshakeState(peer.SessionSlot);
            _core.WriteBytes(localPriv, _noiseStaticPrivate);
            _core.WriteBytes(localPub, _noiseStaticPublic);
            _core.WriteBytes(ephemeral, eph);
            _core.WriteBytes(msg1, message1);
            int len = _core.NoiseIkResponderRespond(state, localPriv, localPub, ephemeral,
                msg1, (ushort)message1.Length, emptyPayload, 0, msg2, 512,
                peerStatic, peerPayload, 256, peerPayloadLen, tx, rx, hash);
            CryptographicOperations.ZeroMemory(eph);
            if (len < 48 || len > 512)
            {
                _core.NoiseSessionClearHandshakeState(peer.SessionSlot);
                return false;
            }
            byte[] authenticatedStatic = _core.ReadBytes(peerStatic, 32);
            if (!CryptographicOperations.FixedTimeEquals(authenticatedStatic, (NoiseSessionGetRemoteStaticPublicCore(peer.SessionSlot) ?? Array.Empty<byte>())) ||
                !TrustNoiseIdentity(NoiseSessionRemoteNodeIdCore(peer.SessionSlot), authenticatedStatic, pin: true))
            {
                _core.NoiseSessionClearHandshakeState(peer.SessionSlot);
                return false;
            }
            CommitNoiseRekey(peer, _core.ReadBytes(tx, 32), _core.ReadBytes(rx, 32));
            Console.WriteLine($"[NOISE IK] established responder peer={NoiseSessionRemoteNodeIdCore(peer.SessionSlot):X16}");
            byte[] frame = new byte[12 + len];
            frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'M'; frame[3] = (byte)'2';
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
            _core.ReadBytes(msg2, len).CopyTo(frame, 12);
            NoiseSessionCacheResponderMessagesCore(peer.SessionSlot, message1, frame);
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
            int state = _core.NoiseSessionHandshakeStatePtr(peer.SessionSlot);
            int msg2 = b + 1024, peerPayload = b + 1568;
            int peerPayloadLen = b + 1824, tx = b + 1832, rx = b + 1864, hash = b + 1896;
            _core.WriteBytes(msg2, message2);
            int len = _core.NoiseIkInitiatorFinish(state, msg2, (ushort)message2.Length,
                peerPayload, 256, peerPayloadLen, tx, rx, hash);
            if (len < 0) return;
            if (!TrustNoiseIdentity(NoiseSessionRemoteNodeIdCore(peer.SessionSlot), (NoiseSessionGetRemoteStaticPublicCore(peer.SessionSlot) ?? Array.Empty<byte>()), pin: true))
            {
                CancelNoiseInitiator(peer);
                return;
            }
            CommitNoiseRekey(peer, _core.ReadBytes(tx, 32), _core.ReadBytes(rx, 32));
            Console.WriteLine($"[NOISE IK] established initiator peer={NoiseSessionRemoteNodeIdCore(peer.SessionSlot):X16}");
            FlushPendingNoisePacketsLocked(peer.Endpoint, peer);
        }
    }

    private void SendNoiseMessage1Locked(IPEndPoint ep, NoisePeerSession peer)
    {
        if (_udp == null) return;
        byte[]? message1 = NoiseSessionGetPendingMessage1Core(peer.SessionSlot);
        if (message1 is not { Length: > 0 }) return;
        try
        {
            byte[] frame = new byte[12 + message1.Length];
            frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'M'; frame[3] = (byte)'1';
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
            message1.CopyTo(frame, 12);
            _udp.Send(frame, frame.Length, ep);
            NoiseSessionMarkMessage1SentCore(peer.SessionSlot, (ulong)Environment.TickCount64);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(message1);
        }
    }

    private bool QueueNoisePacket(IPEndPoint ep, byte[] data, int dataLen)
    {
        if (_udp == null || dataLen <= 0 || dataLen > data.Length) return false;
        lock (_noiseSync)
        {
            var peer = GetNoisePeerLocked(ep);
            if (peer == null ||
                (NoiseSessionHasKeysCore(peer.SessionSlot))) return false;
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
        if (_udp == null || !NoiseSessionHasKeysCore(peer.SessionSlot)) return;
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
        ulong nowMs = (ulong)Environment.TickCount64;
        lock (_noiseSync)
        {
            foreach (var peer in _noisePeers.Values)
            {
                uint actions = NoiseSessionMaintenanceCore(
                    peer.SessionSlot, nowMs, NoiseSessionGetRemoteStaticPublicCore(peer.SessionSlot) is { Length: 32 });
                if ((actions & 0x04u) != 0)
                {
                    ResetNoisePeerSession(peer);
                    SendNoiseHelloLocked(peer.Endpoint, peer);
                    continue;
                }
                if ((actions & 0x08u) != 0)
                {
                    CancelNoiseInitiator(peer);
                    NoiseSessionClearRestartCore(peer.SessionSlot);
                    continue;
                }
                if ((actions & 0x10u) != 0)
                {
                    NoiseSessionClearRestartCore(peer.SessionSlot);
                    continue;
                }
                if ((actions & 0x02u) != 0)
                    SendNoiseHelloLocked(peer.Endpoint, peer);
                if ((actions & 0x01u) != 0)
                    SendNoiseMessage1Locked(peer.Endpoint, peer);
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
                !NoiseSessionHasKeysCore(peer.SessionSlot)) return false;
            peer.LastSeenUtc = DateTime.UtcNow;
                NoisePeerTableTouchCore(peer.SessionSlot, (ulong)Environment.TickCount64);
            ulong sequence = NoiseSessionNextTxCore(peer.SessionSlot);
            if (sequence == 0) return false;
            byte[] frame = new byte[20 + packetLen + 16];
            frame[0] = (byte)'A'; frame[1] = (byte)'X'; frame[2] = (byte)'D'; frame[3] = (byte)'1';
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(4, 8), _nodeId);
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(12, 8), sequence);
            Span<byte> nonce = stackalloc byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce[..4], (uint)_nodeId);
            BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], sequence);
            byte[] txKey = NoiseSessionGetTxKeyCore(peer.SessionSlot) ?? Array.Empty<byte>();
            if (txKey.Length != 32) return false;
            try
            {
                using var aead = new ChaCha20Poly1305(txKey);
                aead.Encrypt(nonce, packet.AsSpan(0, packetLen), frame.AsSpan(20, packetLen),
                    frame.AsSpan(20 + packetLen, 16), frame.AsSpan(0, 20));
            }
            finally { CryptographicOperations.ZeroMemory(txKey); }
            wire = frame;
            return true;
        }
    }

    private bool IsNoiseSessionEstablished(IPEndPoint ep)
    {
        lock (_noiseSync)
            return _noisePeers.TryGetValue(NoiseEndpointKey(ep), out var peer) &&
                   NoiseSessionHasKeysCore(peer.SessionSlot);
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
                NoiseSessionRemoteNodeIdCore(peer.SessionSlot) != senderId || !NoiseSessionHasKeysCore(peer.SessionSlot)) return false;
            peer.LastSeenUtc = DateTime.UtcNow;
                NoisePeerTableTouchCore(peer.SessionSlot, (ulong)Environment.TickCount64);
            if (!NoiseSessionReplayAllowedCore(peer.SessionSlot, sequence)) return false;
            Span<byte> nonce = stackalloc byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce[..4], (uint)senderId);
            BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], sequence);
            byte[] plain = new byte[cipherLen];
            try
            {
                byte[] rxKey = NoiseSessionGetRxKeyCore(peer.SessionSlot) ?? Array.Empty<byte>();
                if (rxKey.Length != 32) return false;
                try
                {
                    using var aead = new ChaCha20Poly1305(rxKey);
                    aead.Decrypt(nonce, frame.AsSpan(20, cipherLen),
                        frame.AsSpan(20 + cipherLen, 16), plain, frame.AsSpan(0, 20));
                }
                finally { CryptographicOperations.ZeroMemory(rxKey); }
            }
            catch (CryptographicException) { return false; }

            if (!NoiseSessionReplayCommitCore(peer.SessionSlot, sequence))
            {
                CryptographicOperations.ZeroMemory(plain);
                return false;
            }
            plaintext = plain;
            return true;
        }
    }

    private static bool IsNoiseDataFrame(byte[] packet) => HasMagic(packet, "AXD1");
}
