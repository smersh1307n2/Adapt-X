/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using Wasmtime;

namespace AdaptX.Core;

/// <summary>
/// C# wrapper around the WASM-compiled ADAPT-X core.
/// Provides typed access to all core functions via Wasmtime.
/// </summary>
public sealed class WasmCore : IDisposable
{
    // Shared Engine and Module — thread-safe for concurrent instantiation.
    // Each WasmCore instance gets its own Store + Instance (isolated memory).
    private static readonly Engine   _sharedEngine;
    private static readonly Module   _sharedModule;
    private static readonly Linker   _sharedLinker;

    static WasmCore()
    {
        _sharedEngine = new Engine();

        using var stream = typeof(WasmCore).Assembly.GetManifestResourceStream("adapt_x_core.wasm")
            ?? throw new InvalidOperationException(
                "adapt_x_core.wasm not found as embedded resource. Run 'dotnet build' first.");

        using var ms = new MemoryStream();
        stream.CopyTo(ms);

        _sharedModule = Module.FromBytes(_sharedEngine, "adapt_x_core", ms.ToArray());
        _sharedLinker = new Linker(_sharedEngine);
    }

    private readonly Store    _store;
    private readonly Instance _instance;

    public WasmCore()
    {
        _store    = new Store(_sharedEngine);
        _instance = _sharedLinker.Instantiate(_store, _sharedModule);
    }

    internal Function Fn(string name) =>
        _instance.GetFunction(name)
        ?? throw new InvalidOperationException($"Function '{name}' not found in WASM module");

    /// <summary>Get profile-dependent MISC_OFFSET (where crypto/scratch buffers start).</summary>
    public int GetMiscOffset()
        => (int)Fn("adaptx_get_misc_offset").Invoke()!;

    /// <summary>Get profile-dependent MAX_PACKET size in bytes.</summary>
    public int GetMaxPacket()
        => (int)Fn("adaptx_get_max_packet").Invoke()!;

    /// <summary>Get the fixed address-field size used by C/WASM packet structs (6 for IPv4-only, 18 for dual-stack).</summary>
    public int GetAddrSize()
        => (int)Fn("adaptx_get_addr_size").Invoke()!;

    /// <summary>Get profile-dependent total OUTBOX_SIZE (ctrl + data combined).</summary>
    public int GetOutboxSize()
        => (int)Fn("adaptx_get_outbox_size").Invoke()!;

    /// <summary>Get profile-dependent DATA_OUTBOX_SIZE (large slots for ROUTE/VNET/APP).</summary>
    public int GetDataOutboxSize()
        => (int)Fn("adaptx_get_data_outbox_size").Invoke()!;

    /// <summary>
    /// Pre-populate node_id_lo in the neighbor entry matching addr so
    /// adaptx_chord_closest can use it immediately as a chord shortcut.
    /// </summary>
    public void NodeSetNeighborNodeId(int nodePtr, int addrPtr, byte addrLen, ulong nodeIdLo)
        => Fn("adaptx_set_neighbor_node_id").Invoke(nodePtr, addrPtr, (int)addrLen, (long)nodeIdLo);

    // ════════════════════════════════════════════
    // Scoring
    // ════════════════════════════════════════════

    // ════════════════════════════════════════════
    // 128-bit holo helpers: write/read via WASM memory
    // WASM ABI for structs > 8 bytes uses sret (pointer as first arg).
    // For value params (not sret), structs are passed as consecutive i32/i64 pairs.
    // adaptx_holo_t (16 bytes) is passed as two i64 (lo, hi) when by-value.
    // ════════════════════════════════════════════

    private int AllocScratch(int size, int slot = 0) => WireGetBuf() + 1024 + slot * size;

    // Write 128-bit holo to WASM memory, return pointer
    private int WriteHolo(int ptr, ulong lo, ulong hi = 0)
    {
        var mem = WasmMemory;
        WriteU64LE(mem, ptr,     lo);
        WriteU64LE(mem, ptr + 8, hi);
        return ptr;
    }

    // Read 128-bit holo from WASM memory
    private (ulong lo, ulong hi) ReadHolo(int ptr)
    {
        var mem = WasmMemory;
        return (ReadU64LE(mem, ptr), ReadU64LE(mem, ptr + 8));
    }

    // WASM ABI: structs > 8 bytes are passed BY POINTER (byref/sret).
    // adaptx_holo_t (16B) and adaptx_bloom_t (16B) are passed as i32 pointer.
    // We write the struct to WASM scratch memory and pass the pointer.
    // Scratch layout (relative to WireGetBuf() + 1024):
    //   slot 0: 16B (holo/bloom A)
    //   slot 1: 16B (holo/bloom B)
    //   slot 2: 16B (holo/bloom C)
    //   slot 3: 16B (return value)
    // Scratch area for sret struct passing.
    // Uses adaptx_get_scratch_buf() which returns a pointer to a static 256-byte buffer
    // in WASM data segment — guaranteed valid heap address, never used by C stack.
    // 8 slots × 32 bytes = 256 bytes total.
    private int? _cachedScratchBuf;
    private int ScratchBufBase => _cachedScratchBuf ??= (int)Fn("adaptx_get_scratch_buf").Invoke()!;
    private int ScratchPtr(int slot = 0) => ScratchBufBase + slot * 32;

    private int PutHolo(int slot, ulong lo, ulong hi = 0)
    {
        int ptr = ScratchPtr(slot);
        WriteU64LE(WasmMemory, ptr,     lo);
        WriteU64LE(WasmMemory, ptr + 8, hi);
        return ptr;
    }

    private (ulong lo, ulong hi) GetHolo(int slot)
    {
        int ptr = ScratchPtr(slot);
        return (ReadU64LE(WasmMemory, ptr), ReadU64LE(WasmMemory, ptr + 8));
    }

    // adaptx_lcp(adaptx_holo_t a, adaptx_holo_t b) → WASM: (i32 a_ptr, i32 b_ptr)
    public int Lcp(ulong aLo, ulong aHi, ulong bLo, ulong bHi)
        => (int)Fn("adaptx_lcp").Invoke(PutHolo(0, aLo, aHi), PutHolo(1, bLo, bHi))!;

    public int Lcp(ulong a, ulong b) => Lcp(a, 0, b, 0);

    // adaptx_score(holo_t cur, holo_t nb, holo_t tgt, uint8_t load, int8_t curv)
    // → WASM: (i32 cur_ptr, i32 nb_ptr, i32 tgt_ptr, i32 load, i32 curv)
    public int Score(ulong curLo, ulong curHi, ulong nbLo, ulong nbHi,
                     ulong tgtLo, ulong tgtHi, byte load, sbyte curvature)
        => (int)Fn("adaptx_score").Invoke(
                PutHolo(0, curLo, curHi), PutHolo(1, nbLo, nbHi), PutHolo(2, tgtLo, tgtHi),
                (int)load, (int)curvature)!;

    public int Score(ulong currentHolo, ulong neighborHolo, ulong targetHolo, byte load, sbyte curvature)
        => Score(currentHolo, 0, neighborHolo, 0, targetHolo, 0, load, curvature);

    // ════════════════════════════════════════════
    // Bloom Filter
    // ════════════════════════════════════════════

    // adaptx_bloom_overlap(bloom_t a, bloom_t b) → WASM: (i32 a_ptr, i32 b_ptr) → i32
    public int BloomOverlap(ulong aLo, ulong aHi, ulong bLo, ulong bHi)
        => (int)Fn("adaptx_bloom_overlap").Invoke(PutHolo(0, aLo, aHi), PutHolo(1, bLo, bHi))!;

    public int BloomOverlap(ulong bloomA, ulong bloomB) => BloomOverlap(bloomA, 0, bloomB, 0);

    // adaptx_bloom_add(bloom_t bloom, holo_t id) → bloom_t
    // WASM sret: (i32 ret_ptr, i32 bloom_ptr, i32 id_ptr)
    public (ulong lo, ulong hi) BloomAdd(ulong bloomLo, ulong bloomHi, ulong idLo, ulong idHi)
    {
        int retPtr  = ScratchPtr(3);
        int blmPtr  = PutHolo(0, bloomLo, bloomHi);
        int idPtr   = PutHolo(1, idLo, idHi);
        Fn("adaptx_bloom_add").Invoke(retPtr, blmPtr, idPtr);
        return GetHolo(3);
    }

    public ulong BloomAdd(ulong bloom, ulong nodeId) => BloomAdd(bloom, 0, nodeId, 0).lo;

    // ════════════════════════════════════════════
    // Chord Ring
    // ════════════════════════════════════════════

    // adaptx_ring_position(adaptx_holo_t h) → WASM: (i32 h_ptr) → i32 (returns uint32_t directly, no sret)
    public uint RingPosition(ulong lo, ulong hi = 0)
        => (uint)(int)Fn("adaptx_ring_position").Invoke(PutHolo(0, lo, hi))!;
    // Note: ring_position returns uint32_t (scalar), not struct — no sret needed ✓

    public uint RingDistance(uint from, uint to)
        => (uint)(int)Fn("adaptx_ring_distance").Invoke((int)from, (int)to)!;

    // ════════════════════════════════════════════
    // Neighbor Table
    // ════════════════════════════════════════════

    public int GetTablePtr()
        => (int)Fn("adaptx_nb_get_table_ptr").Invoke()!;

    public void NbInit(int tablePtr, uint ringPos)
        => Fn("adaptx_nb_init").Invoke(tablePtr, (int)ringPos);

    // adaptx_nb_add(table*, holo_t h, node_id_lo, rtt, load, curv, flags, subnet) → WASM: (i32 table, i32 h_ptr, i64 nodeIdLo, ...)
    public int NbAdd(int tablePtr, ulong holoLo, ulong holoHi, ulong nodeIdLo, ushort rttEma, byte load, sbyte curvature, byte flags, byte subnetId)
        => (int)Fn("adaptx_nb_add").Invoke(tablePtr, PutHolo(0, holoLo, holoHi),
                (long)nodeIdLo, (int)rttEma, (int)load, (int)curvature, (int)flags, (int)subnetId)!;

    public int NbAdd(int tablePtr, ulong holoLo, ulong holoHi, ushort rttEma, byte load, sbyte curvature, byte flags, byte subnetId)
        => NbAdd(tablePtr, holoLo, holoHi, 0, rttEma, load, curvature, flags, subnetId);

    public int NbAdd(int tablePtr, ulong holoId, ushort rttEma, byte load, sbyte curvature, byte flags, byte subnetId)
        => NbAdd(tablePtr, holoId, 0, 0, rttEma, load, curvature, flags, subnetId);

    public void NbRemove(int tablePtr, byte idx)
        => Fn("adaptx_nb_remove").Invoke(tablePtr, (int)idx);

    // adaptx_nb_find(table*, holo_t h) → WASM: (i32 table, i32 h_ptr) → i32
    public int NbFind(int tablePtr, ulong holoLo, ulong holoHi = 0)
        => (int)Fn("adaptx_nb_find").Invoke(tablePtr, PutHolo(0, holoLo, holoHi))!;

    public int NbCount(int tablePtr)
        => (int)Fn("adaptx_nb_count").Invoke(tablePtr)!;

    public int NbFindWorst(int tablePtr)
        => (int)Fn("adaptx_nb_find_worst").Invoke(tablePtr)!;

    public int NbExpire(int tablePtr, ushort nowSec, ushort timeoutSec)
        => (int)Fn("adaptx_nb_expire").Invoke(tablePtr, (int)nowSec, (int)timeoutSec)!;

    public void NbTouch(int tablePtr, byte idx, ushort nowSec)
        => Fn("adaptx_nb_touch").Invoke(tablePtr, (int)idx, (int)nowSec);

    public void NbUpdateRtt(int tablePtr, byte idx, ushort newRtt)
        => Fn("adaptx_nb_update_rtt").Invoke(tablePtr, (int)idx, (int)newRtt);

    public void ChordUpdateSuccessor(int tablePtr)
        => Fn("adaptx_chord_update_successor").Invoke(tablePtr);

    // ════════════════════════════════════════════
    // Routing
    // ════════════════════════════════════════════

    // adaptx_find_next_hop(table*, holo_t my, holo_t target, uint32 ring, bloom_t visited, uint8 hops)
    // WASM: (i32 table, i32 my_ptr, i32 tgt_ptr, i32 ring, i32 bloom_ptr, i32 hops) → i32
    public int FindNextHop(int tablePtr,
                           ulong myHoloLo, ulong myHoloHi,
                           ulong targetHoloLo, ulong targetHoloHi,
                           uint targetRingPos,
                           ulong visitedBloomLo, ulong visitedBloomHi,
                           byte hopsSoFar)
        => (int)Fn("adaptx_find_next_hop").Invoke(
                    tablePtr,
                    PutHolo(0, myHoloLo, myHoloHi),
                    PutHolo(1, targetHoloLo, targetHoloHi),
                    (int)targetRingPos,
                    PutHolo(2, visitedBloomLo, visitedBloomHi),
                    (int)hopsSoFar)!;

    public int FindNextHop(int tablePtr, long myHolo, long targetHolo,
                           uint targetRingPos, long visitedBloom, byte hopsSoFar)
        => FindNextHop(tablePtr, (ulong)myHolo, 0, (ulong)targetHolo, 0,
                       targetRingPos, (ulong)visitedBloom, 0, hopsSoFar);

    public static int RouteIndex(int packed) => packed & 0xFF;
    public static int RouteStrategy(int packed) => (packed >> 8) & 0xFF;

    // ════════════════════════════════════════════
    // Wire Format
    // ════════════════════════════════════════════

    /// <summary>Get pointer to static wire buffer in WASM linear memory.</summary>
    public int WireGetBuf()
        => (int)Fn("adaptx_wire_get_buf").Invoke()!;

    public int WireGetBufSize()
        => (int)Fn("adaptx_wire_get_buf_size").Invoke()!;

    /// <summary>Access WASM linear memory for reading/writing buffers.</summary>
    public Memory WasmMemory
        => _instance.GetMemory("memory")
           ?? throw new InvalidOperationException("WASM memory not found");

    public int WireWritePing(int bufPtr, int bufLen, uint srcId, uint timestamp, ulong nodeIdLo = 0)
        => (int)Fn("adaptx_wire_write_ping").Invoke(bufPtr, (int)bufLen, (int)srcId, (int)timestamp, (long)nodeIdLo)!;

    public int WireReadPing(int bufPtr, int bufLen, int timestampOutPtr, int nodeIdLoOutPtr = 0)
        => (int)Fn("adaptx_wire_read_ping").Invoke(bufPtr, (int)bufLen, timestampOutPtr, nodeIdLoOutPtr)!;

    // WireWritePong: (buf, bufLen, srcId, timestamp, nodeIdLo, holo_t, load) → pass holo as pointer
    public int WireWritePong(int bufPtr, int bufLen, uint srcId, uint timestamp,
                              ulong nodeIdLo, ulong holoLo, ulong holoHi, byte load)
        => (int)Fn("adaptx_wire_write_pong").Invoke(bufPtr, (int)bufLen, (int)srcId,
                    (int)timestamp, (long)nodeIdLo, PutHolo(0, holoLo, holoHi), (int)load)!;

    // Compat overload without nodeIdLo (defaults to 0)
    public int WireWritePong(int bufPtr, int bufLen, uint srcId, uint timestamp,
                              ulong holoLo, ulong holoHi, byte load)
        => WireWritePong(bufPtr, bufLen, srcId, timestamp, 0UL, holoLo, holoHi, load);

    // Compat overload for 64-bit tests
    public int WireWritePong(int bufPtr, int bufLen, uint srcId, uint timestamp, long holoId, byte load)
        => WireWritePong(bufPtr, bufLen, srcId, timestamp, 0UL, (ulong)holoId, 0, load);

    public int WireReadPong(int bufPtr, int bufLen, int timestampOutPtr, int nodeIdLoOutPtr, int holoIdOutPtr, int loadOutPtr)
        => (int)Fn("adaptx_wire_read_pong").Invoke(bufPtr, (int)bufLen, timestampOutPtr, nodeIdLoOutPtr, holoIdOutPtr, loadOutPtr)!;

    // Compat overload without nodeIdLoOutPtr
    public int WireReadPong(int bufPtr, int bufLen, int timestampOutPtr, int holoIdOutPtr, int loadOutPtr)
        => WireReadPong(bufPtr, bufLen, timestampOutPtr, 0, holoIdOutPtr, loadOutPtr)!;

    // WireWriteJoin: nodeId (id_t 16B) and holoId (holo_t 16B) → pointers
    public int WireWriteJoin(int bufPtr, int bufLen, uint srcId,
                              ulong nodeIdLo, ulong nodeIdHi,
                              ulong holoLo, ulong holoHi, byte deviceClass)
        => (int)Fn("adaptx_wire_write_join").Invoke(bufPtr, (int)bufLen, (int)srcId,
                    PutHolo(0, nodeIdLo, nodeIdHi), PutHolo(1, holoLo, holoHi), (int)deviceClass)!;

    // Compat overload for 64-bit tests
    public int WireWriteJoin(int bufPtr, int bufLen, uint srcId, long nodeId, long holoId, byte deviceClass)
        => WireWriteJoin(bufPtr, bufLen, srcId, (ulong)nodeId, 0, (ulong)holoId, 0, deviceClass);

    public int WireReadJoin(int bufPtr, int bufLen, int nodeIdOutPtr, int holoIdOutPtr, int devClassOutPtr)
        => (int)Fn("adaptx_wire_read_join").Invoke(bufPtr, (int)bufLen, nodeIdOutPtr, holoIdOutPtr, devClassOutPtr)!;

    public int WireWriteNeighbors(int bufPtr, int bufLen, uint srcId, int entriesPtr, byte count)
        => (int)Fn("adaptx_wire_write_neighbors").Invoke(bufPtr, (int)bufLen, (int)srcId, entriesPtr, (int)count)!;

    public int WireReadNeighbors(int bufPtr, int bufLen, int entriesOutPtr, byte maxCount, int countOutPtr)
        => (int)Fn("adaptx_wire_read_neighbors").Invoke(bufPtr, (int)bufLen, entriesOutPtr, (int)maxCount, countOutPtr)!;

    // WireWriteRoute: finalDstHolo is holo_t (16B) → pointer
    public int WireWriteRoute(int bufPtr, int bufLen, uint srcId, uint dstId,
                              byte ttl, byte hopCount,
                              ulong finalDstHoloLo, ulong finalDstHoloHi,
                              int payloadPtr, ushort payloadLen)
        => (int)Fn("adaptx_wire_write_route").Invoke(bufPtr, (int)bufLen, (int)srcId, (int)dstId,
                    (int)ttl, (int)hopCount, PutHolo(0, finalDstHoloLo, finalDstHoloHi),
                    payloadPtr, (int)payloadLen)!;

    // Compat overload for 64-bit tests
    public int WireWriteRoute(int bufPtr, int bufLen, uint srcId, uint dstId,
                              byte ttl, byte hopCount, long finalDstHolo, int payloadPtr, ushort payloadLen)
        => WireWriteRoute(bufPtr, bufLen, srcId, dstId, ttl, hopCount,
                          (ulong)finalDstHolo, 0, payloadPtr, payloadLen);

    public int WireWriteAnchorRsp(int bufPtr, int bufLen, uint srcId,
                                  int anchorIdsPtr, int anchorRttsPtr, byte k)
        => (int)Fn("adaptx_wire_write_anchor_rsp").Invoke(bufPtr, (int)bufLen, (int)srcId,
                    anchorIdsPtr, anchorRttsPtr, (int)k)!;

    // ════════════════════════════════════════════
    // Hilbert Mapping
    // ════════════════════════════════════════════

    /// <summary>
    /// Full pipeline: write RTT vector to WASM memory, call rtt_to_holoid, return 64-bit HoloID.
    /// </summary>
    public ulong RttToHoloId(ushort[] rttVec)
    {
        var mem = WasmMemory;
        int bufPtr = WireGetBuf(); // reuse wire buffer area for temp storage
        var span = mem.GetSpan<byte>(bufPtr, rttVec.Length * 2);
        for (int i = 0; i < rttVec.Length; i++)
        {
            // Write as little-endian u16 (WASM is little-endian)
            span[i * 2]     = (byte)(rttVec[i] & 0xFF);
            span[i * 2 + 1] = (byte)(rttVec[i] >> 8);
        }
        // adaptx_rtt_to_holoid returns holo_t via sret → WASM: (i32 ret_ptr, i32 rtt_ptr, i32 len)
        int retPtr = ScratchPtr(3);
        Fn("adaptx_rtt_to_holoid").Invoke(retPtr, bufPtr, (int)rttVec.Length);
        return GetHolo(3).lo; // return lo for compat; callers wanting full 128-bit use GetHolo
    }

    /// <summary>
    /// Quantize RTT vector and return coords array.
    /// </summary>
    public byte[] QuantizeRtt(ushort[] rttVec)
    {
        var mem = WasmMemory;
        int bufPtr = WireGetBuf();
        int rttOffset = bufPtr;
        int coordsOffset = bufPtr + rttVec.Length * 2;

        // Write RTT values (little-endian u16)
        var span = mem.GetSpan<byte>(rttOffset, rttVec.Length * 2 + rttVec.Length);
        for (int i = 0; i < rttVec.Length; i++)
        {
            span[i * 2]     = (byte)(rttVec[i] & 0xFF);
            span[i * 2 + 1] = (byte)(rttVec[i] >> 8);
        }

        Fn("adaptx_quantize_rtt").Invoke(rttOffset, (int)rttVec.Length, coordsOffset);

        // Read coords
        var coordSpan = mem.GetSpan<byte>(coordsOffset, rttVec.Length);
        byte[] coords = new byte[rttVec.Length];
        coordSpan.CopyTo(coords);
        return coords;
    }

    /// <summary>
    /// Convert K-dimensional coords to Hilbert index (HoloID).
    /// </summary>
    public ulong CoordsToHilbert(byte[] coords)
    {
        var mem = WasmMemory;
        int bufPtr = WireGetBuf();
        var span = mem.GetSpan<byte>(bufPtr, coords.Length);
        coords.CopyTo(span);

        // adaptx_coords_to_hilbert returns holo_t via sret → WASM: (i32 ret_ptr, i32 coords_ptr, i32 len)
        // For K=1: result.hi = coord<<56, result.lo = 0 → we return hi for nonzero signal.
        // For K>=2: both lo and hi may be nonzero.
        int retPtr = ScratchPtr(3);
        Fn("adaptx_coords_to_hilbert").Invoke(retPtr, bufPtr, (int)coords.Length);
        var (lo, hi) = GetHolo(3);
        return lo != 0 ? lo : hi;  // return lo if set, else hi (K=1 case)
    }

    // ════════════════════════════════════════════
    // Node Orchestrator
    // ════════════════════════════════════════════

    /// <summary>Create a node. Returns pointer to node struct in WASM memory.</summary>
    // adaptx_create(adaptx_id_t id, uint8_t class) → WASM: (i32 id_ptr, i32 class) → i32
    public int NodeCreate(ulong nodeIdLo, ulong nodeIdHi, byte deviceClass)
        => (int)Fn("adaptx_create_parts").Invoke((long)nodeIdLo, (long)nodeIdHi, (int)deviceClass)!;

    public int NodeCreate(ulong nodeId, byte deviceClass)
        => NodeCreate(nodeId, 0, deviceClass);

    public void NodeDestroy(int nodePtr)
        => Fn("adaptx_destroy").Invoke(nodePtr);

    public int NodeAddSeed(int nodePtr, int addrPtr, byte addrLen)
        => (int)Fn("adaptx_add_seed").Invoke(nodePtr, addrPtr, (int)addrLen)!;

    public void NodeOnReceive(int nodePtr, int dataPtr, ushort dataLen,
                              int fromAddrPtr, byte addrLen, uint nowMs)
        => Fn("adaptx_on_receive").Invoke(nodePtr, dataPtr, (int)dataLen,
                    fromAddrPtr, (int)addrLen, (int)nowMs);

    public void NodeTick(int nodePtr, uint nowMs)
        => Fn("adaptx_tick").Invoke(nodePtr, (int)nowMs);

    // adaptx_send(node*, holo_t dest, payload*, len, now) → WASM: (i32 node, i32 dest_ptr, i32 pay, i32 len, i32 now)
    public int NodeSend(int nodePtr, ulong destLo, ulong destHi, int payloadPtr, ushort payloadLen, uint nowMs)
        => (int)Fn("adaptx_send").Invoke(nodePtr, PutHolo(0, destLo, destHi), payloadPtr, (int)payloadLen, (int)nowMs)!;

    // Compat overload for 64-bit tests
    public int NodeSend(int nodePtr, long destId, int payloadPtr, ushort payloadLen, uint nowMs)
        => NodeSend(nodePtr, (ulong)destId, 0, payloadPtr, payloadLen, nowMs);

    public int NodePollOutgoing(int nodePtr, int outPtr)
        => (int)Fn("adaptx_poll_outgoing").Invoke(nodePtr, outPtr)!;

    // adaptx_delivered_t layout is profile-dependent and uses the fixed address field.
    public const int AddressSizeV4 = 6;
    public int DeliveredSize => (GetAddrSize() + GetMaxPacket() + 4) & ~1;
    public int DeliveredDataOffset => GetAddrSize();
    public int DeliveredDataLenOffset => GetAddrSize() + GetMaxPacket();
    public int DeliveredAddressLengthOffset => GetAddrSize() + GetMaxPacket() + 2;

    public int NodePollDelivered(int nodePtr, int outPtr)
        => (int)Fn("adaptx_poll_delivered").Invoke(nodePtr, outPtr)!;

    public void NodeGetStats(int nodePtr, int statsOutPtr)
        => Fn("adaptx_get_stats").Invoke(nodePtr, statsOutPtr);

    public int NodeInboxCount(int nodePtr)
        => (int)Fn("adaptx_node_inbox_count").Invoke(nodePtr)!;

    // adaptx_stats_t layout (offsets in bytes, little-endian):
    //   0  packets_sent        uint32
    //   4  packets_received    uint32
    //   8  packets_forwarded   uint32
    //  12  routes_success      uint32
    //  16  routes_failed       uint32
    //  20  neighbor_count      uint8
    //  21  state               uint8
    //  22  uptime_sec          uint16
    //  24  vnet_join_sent      uint32
    //  28  vnet_join_failed    uint32
    //  32  vnet_join_recv      uint32
    //  36  vnet_rsp_sent       uint32
    //  40  vnet_rsp_received   uint32
    //  44  vnet_anchors_reached uint32
    //  48  vnet_broadcast_sent uint32
    //  52  vnet_broadcast_fallback uint32
    //  56  holoid_computed     uint8
    //  57  anchors_discovered  uint8
    //  58  anchor_rtt[0]       uint16
    //  60  anchor_rtt[1]       uint16
    //  62  anchor_rtt[2]       uint16
    //  64  outbox_blocked      uint32
    //  68  retransmit_sent     uint32
    //  72  retransmit_failed   uint32
    //  76  congestion_signal   uint32
    //  80  vnet_flood_sent     uint32
    //  84  vnet_flood_failed   uint32
    //  88  vnet_tick_count     uint32
    //  92  vnet_tick_state     uint32
    //  96  vnet_new_join       uint32
    // 100  vnet_new_rsp        uint32
    // 104  vnet_new_fnrsp      uint32
    // 108  vnet_new_store      uint32
    // 112  vnet_new_req        uint32
    // 116  vnet_new_bc         uint32
    // 120  vnet_new_findreq    uint32
    // 124  vnet_tx_queued      uint32 (phase 1)
    // 128  vnet_tx_flushed     uint32 (phase 1)
    // 132  vnet_tx_expired     uint32 (phase 1)
    // 136  vnet_tx_evicted     uint32 (phase 1)
    // 140  vnet_gather_sent    uint32 (phase 1)
    // 144  vnet_gather_recv    uint32 (phase 1)
    // 148  vnet_gather_rsp_sent uint32 (phase 1)
    // 152  vnet_gather_rsp_recv uint32 (phase 1)
    // 156  vnet_new_gather     uint32 (phase 1)
    // 160  vnet_replicated     uint32 (phase 1)
    //  Total: 164 bytes
    public AdaptXStats NodeReadStats(int nodePtr)
    {
        int buf = WireGetBuf() + 1100; // safe scratch area
        NodeGetStats(nodePtr, buf);
        byte[] raw = ReadBytes(buf, 164);
        return new AdaptXStats
        {
            PacketsSent        = BitConverter.ToUInt32(raw,  0),
            PacketsReceived    = BitConverter.ToUInt32(raw,  4),
            PacketsForwarded   = BitConverter.ToUInt32(raw,  8),
            RoutesSuccess      = BitConverter.ToUInt32(raw, 12),
            RoutesFailed       = BitConverter.ToUInt32(raw, 16),
            NeighborCount      = raw[20],
            State              = raw[21],
            UptimeSec          = BitConverter.ToUInt16(raw, 22),
            VnetJoinSent       = BitConverter.ToUInt32(raw, 24),
            VnetJoinFailed     = BitConverter.ToUInt32(raw, 28),
            VnetJoinRecv       = BitConverter.ToUInt32(raw, 32),
            VnetRspSent        = BitConverter.ToUInt32(raw, 36),
            VnetRspReceived    = BitConverter.ToUInt32(raw, 40),
            VnetBroadcastSent  = BitConverter.ToUInt32(raw, 48),
            OutboxBlocked      = BitConverter.ToUInt32(raw, 64),
            HoloidComputed     = raw[56],
            AnchorsDiscovered  = raw[57],
            VnetFloodSent      = BitConverter.ToUInt32(raw, 80),
            VnetFloodFailed    = BitConverter.ToUInt32(raw, 84),
            VnetTickCount      = BitConverter.ToUInt32(raw, 88),
            VnetTickState      = BitConverter.ToUInt32(raw, 92),
            VnetNewJoin        = BitConverter.ToUInt32(raw, 96),
            VnetNewRsp         = BitConverter.ToUInt32(raw,100),
            VnetNewFnRsp       = BitConverter.ToUInt32(raw,104),
            VnetNewStore       = BitConverter.ToUInt32(raw,108),
            VnetNewReq         = BitConverter.ToUInt32(raw,112),
            VnetNewBc          = BitConverter.ToUInt32(raw,116),
            VnetNewFindReq     = BitConverter.ToUInt32(raw,120),
            VnetTxQueued       = BitConverter.ToUInt32(raw,124),
            VnetTxFlushed      = BitConverter.ToUInt32(raw,128),
            VnetTxExpired      = BitConverter.ToUInt32(raw,132),
            VnetTxEvicted      = BitConverter.ToUInt32(raw,136),
            VnetGatherSent     = BitConverter.ToUInt32(raw,140),
            VnetGatherRecv     = BitConverter.ToUInt32(raw,144),
            VnetGatherRspSent  = BitConverter.ToUInt32(raw,148),
            VnetGatherRspRecv  = BitConverter.ToUInt32(raw,152),
            VnetNewGather      = BitConverter.ToUInt32(raw,156),
            VnetReplicated     = BitConverter.ToUInt32(raw,160),
        };
    }

    // ════════════════════════════════════════════
    // FIND_NODE wire helpers
    // ════════════════════════════════════════════

    public int WireWriteFindNodeReq(int bufPtr, int bufLen, uint srcId, ulong targetLo, ulong targetHi = 0)
        => (int)Fn("adaptx_wire_write_find_node_req").Invoke(bufPtr, bufLen, (int)srcId, PutHolo(0, targetLo, targetHi))!;

    // Compat overload
    public int WireWriteFindNodeReq(int bufPtr, int bufLen, uint srcId, long targetHolo)
        => WireWriteFindNodeReq(bufPtr, bufLen, srcId, (ulong)targetHolo);

    public int WireReadFindNodeReq(int bufPtr, int bufLen, int targetHoloOutPtr)
        => (int)Fn("adaptx_wire_read_find_node_req").Invoke(bufPtr, bufLen, targetHoloOutPtr)!;

    public int WireWriteFindNodeReqVnet(int bufPtr, int bufLen, uint srcId,
                                        ulong targetLo, ulong targetHi, uint vnetId,
                                        ulong senderLo, ulong senderHi)
        => (int)Fn("adaptx_wire_write_find_node_req_vnet").Invoke(bufPtr, bufLen, (int)srcId,
                    PutHolo(0, targetLo, targetHi), (int)vnetId, PutHolo(1, senderLo, senderHi))!;

    // Compat overload for 64-bit tests
    public int WireWriteFindNodeReqVnet(int bufPtr, int bufLen, uint srcId,
                                        long targetHolo, uint vnetId, long senderHolo)
        => WireWriteFindNodeReqVnet(bufPtr, bufLen, srcId, (ulong)targetHolo, 0, vnetId, (ulong)senderHolo, 0);

    public int WireWriteVnetMembersReq(int bufPtr, int bufLen, uint srcId,
                                       uint vnetId, ulong requesterLo, ulong requesterHi = 0)
        => (int)Fn("adaptx_wire_write_vnet_members_req").Invoke(bufPtr, bufLen, (int)srcId,
                    (int)vnetId, PutHolo(0, requesterLo, requesterHi))!;

    public int WireReadVnetMembersReq(int bufPtr, int bufLen, int vnetIdOutPtr, int requesterHoloOutPtr)
        => (int)Fn("adaptx_wire_read_vnet_members_req").Invoke(bufPtr, bufLen,
                    vnetIdOutPtr, requesterHoloOutPtr)!;

    // ════════════════════════════════════════════
    // RELAY_REQ wire helpers
    // ════════════════════════════════════════════

    public int WireWriteRelayReq(int bufPtr, int bufLen, uint srcId, ulong targetLo, ulong targetHi,
                                  int payloadPtr, ushort payloadLen)
        => (int)Fn("adaptx_wire_write_relay_req").Invoke(bufPtr, bufLen, (int)srcId,
                    PutHolo(0, targetLo, targetHi), payloadPtr, (int)payloadLen)!;

    // Compat overload
    public int WireWriteRelayReq(int bufPtr, int bufLen, uint srcId, long targetHolo,
                                  int payloadPtr, ushort payloadLen)
        => WireWriteRelayReq(bufPtr, bufLen, srcId, (ulong)targetHolo, 0, payloadPtr, payloadLen);

    public int WireReadRelayReq(int bufPtr, int bufLen, int targetOutPtr,
                                 int payloadPtrOutPtr, int payloadLenOutPtr)
        => (int)Fn("adaptx_wire_read_relay_req").Invoke(bufPtr, bufLen,
                    targetOutPtr, payloadPtrOutPtr, payloadLenOutPtr)!;

    public int WireWriteRelayOffer(int bufPtr, int bufLen, uint srcId, int addrPtr, byte addrLen)
        => (int)Fn("adaptx_wire_write_relay_offer").Invoke(bufPtr, bufLen, (int)srcId, addrPtr, addrLen)!;
    public int WireReadRelayOffer(int bufPtr, int bufLen, int addrOutPtr, int addrLenOutPtr)
        => (int)Fn("adaptx_wire_read_relay_offer").Invoke(bufPtr, bufLen, addrOutPtr, addrLenOutPtr)!;

    public int WireWriteRelayPunch(int bufPtr, int bufLen, uint srcId, int addrPtr, byte addrLen)
        => (int)Fn("adaptx_wire_write_relay_punch").Invoke(bufPtr, bufLen, (int)srcId, addrPtr, addrLen)!;
    public int WireReadRelayPunch(int bufPtr, int bufLen, int addrOutPtr, int addrLenOutPtr)
        => (int)Fn("adaptx_wire_read_relay_punch").Invoke(bufPtr, bufLen, addrOutPtr, addrLenOutPtr)!;

    // ════════════════════════════════════════════
    // Extended scoring
    // ════════════════════════════════════════════

    public int ScoreExt(ulong curLo, ulong curHi, ulong nbLo, ulong nbHi,
                        ulong tgtLo, ulong tgtHi, int load, int curvature, byte flags)
        => (int)Fn("adaptx_score_ext").Invoke(
                PutHolo(0, curLo, curHi), PutHolo(1, nbLo, nbHi), PutHolo(2, tgtLo, tgtHi),
                load, curvature, (int)flags)!;

    // Compat overload
    public int ScoreExt(long currentHolo, long neighborHolo, long targetHolo,
                        int load, int curvature, byte flags)
        => ScoreExt((ulong)currentHolo, 0, (ulong)neighborHolo, 0, (ulong)targetHolo, 0,
                    load, curvature, flags);

    // adaptx_get_holo_id returns adaptx_holo_t via sret → WASM: (i32 ret_ptr, i32 node_ptr)
    public (ulong lo, ulong hi) NodeGetHoloId(int nodePtr)
    {
        int loPtr = ScratchPtr(0);
        int hiPtr = ScratchPtr(0) + 8;
        Fn("adaptx_get_holo_id_parts").Invoke(nodePtr, loPtr, hiPtr);
        ulong lo = ReadU64LE(WasmMemory, loPtr);
        ulong hi = ReadU64LE(WasmMemory, hiPtr);
        return (lo, hi);
    }

    public ulong NodeGetHoloIdLo(int nodePtr) => NodeGetHoloId(nodePtr).lo;

    public ulong NodeDebugHoloidInfo(int nodePtr)
        => (ulong)(long)Fn("adaptx_debug_holoid_info").Invoke(nodePtr)!;

    public int NodeDebugCanRoute(int nodePtr, ulong targetLo, ulong targetHi = 0) {
        var result = Fn("adaptx_debug_can_route").Invoke(nodePtr, PutHolo(0, targetLo, targetHi));
        return result is int ri ? ri : (int)(long)result!;
    }

    public int NodeDebugRouteStage(int nodePtr, ulong targetLo, ulong targetHi = 0) {
        var result = Fn("adaptx_debug_route_stage").Invoke(nodePtr, PutHolo(0, targetLo, targetHi));
        return result is int ri ? ri : (int)(long)result!;
    }

    // ════════════════════════════════════════════
    // Memory helpers for 128-bit values
    // ════════════════════════════════════════════

    private static void WriteU64LE(Memory mem, int offset, ulong value)
    {
        var span = mem.GetSpan<byte>(offset, 8);
        for (int i = 0; i < 8; i++) span[i] = (byte)(value >> (i * 8));
    }

    /// <summary>Public helper: read u64 little-endian from WASM memory at given offset.</summary>
    public ulong ReadU64LE(int offset) => ReadU64LE(WasmMemory, offset);

    /// <summary>Build a JOIN packet for testing. Returns bytes written or -1.</summary>
    public int BootstrapBuildJoin(int nodePtr, int bufPtr, int bufLen, uint nowMs)
    {
        // Get node's current state
        int scratchPtr = ScratchPtr(0);
        // Call adaptx_wire_write_join with node's id and holo_id
        // We need to get node_id and holo_id from WASM
        var (holoLo, holoHi) = NodeGetHoloId(nodePtr);
        // Read node_id via get_node_id_parts if available, or use stored value
        // Use the wire_write_join function directly
        // adaptx_wire_write_join(buf, buf_len, src_id_trunc, node_id_ptr, holo_id_ptr, device_class)
        // Write node_id (16B) and holo_id (16B) to scratch
        int nodeIdPtr = scratchPtr;
        int holoIdPtr = scratchPtr + 16;
        // Write holo_id to scratch
        byte[] holoBuf = new byte[16];
        for (int i = 0; i < 8; i++) holoBuf[i]     = (byte)(holoLo >> (i * 8));
        for (int i = 0; i < 8; i++) holoBuf[i + 8] = (byte)(holoHi >> (i * 8));
        WriteBytes(holoIdPtr, holoBuf);
        // node_id: use holo as proxy (we don't have direct access to node_id here)
        // This is just for testing — in real code bootstrap uses internal node_id
        WriteBytes(nodeIdPtr, holoBuf); // placeholder
        return (int)Fn("adaptx_wire_write_join").Invoke(bufPtr, bufLen, (int)(holoLo & 0xFFFFFFFF),
                    nodeIdPtr, holoIdPtr, (int)1)!;
    }

    private static ulong ReadU64LE(Memory mem, int offset)
    {
        var span = mem.GetSpan<byte>(offset, 8);
        ulong v = 0;
        for (int i = 0; i < 8; i++) v |= (ulong)span[i] << (i * 8);
        return v;
    }

    /// <summary>
    /// Helper: write a byte array to WASM memory at specified offset.
    /// Returns number of bytes written.
    /// </summary>
    public int WriteBytes(int wasmPtr, byte[] data)
    {
        var span = WasmMemory.GetSpan<byte>(wasmPtr, data.Length);
        data.CopyTo(span);
        return data.Length;
    }

    // ════════════════════════════════════════════
    // Virtual Networks (VNET)
    // ════════════════════════════════════════════

    /// <summary>Join a VNET. Returns slot index or -1.</summary>
    public int NodeVnetJoin(int nodePtr, uint vnetId)
        => (int)Fn("adaptx_node_vnet_join").Invoke(nodePtr, (int)vnetId)!;

    /// <summary>Leave a VNET. Returns 0 or -1.</summary>
    public int NodeVnetLeave(int nodePtr, uint vnetId)
        => (int)Fn("adaptx_node_vnet_leave").Invoke(nodePtr, (int)vnetId)!;

    /// <summary>Send NAT probe to seeds. Returns count of probes queued.</summary>
    public int NodeSendNatProbe(int nodePtr, uint nowMs)
        => (int)Fn("adaptx_node_send_nat_probe").Invoke(nodePtr, (int)nowMs)!;

    /// <summary>Get public address discovered by NAT probe.</summary>
    public byte[] NodeGetPublicAddr(int nodePtr)
    {
        int buf = WireGetBuf();
        int len = (int)Fn("adaptx_node_get_public_addr").Invoke(nodePtr, buf, 6)!;
        if (len <= 0) return Array.Empty<byte>();
        return ReadBytes(buf, len);
    }

    public int NodeSetPublicAddr(int nodePtr, byte[] addr)
    {
        int buf = WireGetBuf();
        WriteBytes(buf, addr);
        return (int)Fn("adaptx_node_set_public_addr").Invoke(nodePtr, buf, (int)addr.Length)!;
    }

    // ════════════════════════════════════════════
    // ICE / STUN helpers (platform sends packets)
    // ════════════════════════════════════════════

    public int IceEnable(int nodePtr, byte enabled)
        => (int)Fn("adaptx_ice_enable").Invoke(nodePtr, (int)enabled)!;

    public int IceSetStunServer(int nodePtr, byte[] addr)
    {
        int buf = WireGetBuf();
        WriteBytes(buf, addr);
        return (int)Fn("adaptx_ice_set_stun_server").Invoke(nodePtr, buf, (int)addr.Length)!;
    }

    public int IceGetStunServer(int nodePtr, int outPtr, byte maxLen)
        => (int)Fn("adaptx_ice_get_stun_server").Invoke(nodePtr, outPtr, (int)maxLen)!;

    public int IcePrepareRequest(int nodePtr, uint nowMs, int outPtr, ushort maxLen)
        => (int)Fn("adaptx_ice_prepare_request").Invoke(nodePtr, (int)nowMs, outPtr, (int)maxLen)!;

    public int IceOnPacket(int nodePtr, int dataPtr, ushort len, uint nowMs)
        => (int)Fn("adaptx_ice_on_packet").Invoke(nodePtr, dataPtr, (int)len, (int)nowMs)!;

    public int IceGetSrflx(int nodePtr, int outPtr, byte maxLen)
        => (int)Fn("adaptx_ice_get_srflx").Invoke(nodePtr, outPtr, (int)maxLen)!;

    public int IceKeepalive(int nodePtr, uint nowMs)
        => (int)Fn("adaptx_ice_keepalive").Invoke(nodePtr, (int)nowMs)!;

    // ════════════════════════════════════════════
    // Bootstrap step + seed keepalive
    // ════════════════════════════════════════════

    public int BootstrapStep(int nodePtr, uint nowMs)
        => (int)Fn("adaptx_bootstrap_step").Invoke(nodePtr, (int)nowMs)!;

    public int BootstrapSeedKeepalive(int nodePtr, uint nowMs)
        => (int)Fn("adaptx_bootstrap_seed_keepalive").Invoke(nodePtr, (int)nowMs)!;

    // ════════════════════════════════════════════
    // LAN Beacon (zeroconf multicast)
    // ════════════════════════════════════════════

    // LAN beacon uses compact node_id (64-bit truncated) for lightweight multicast discovery
    public int WireWriteLanBeacon(int bufPtr, ushort bufLen, ulong nodeId, int ipPtr, ushort listenPort)
        => (int)Fn("adaptx_wire_write_lan_beacon").Invoke(bufPtr, (int)bufLen, (long)nodeId, ipPtr, (int)listenPort)!;

    // Full 128-bit overload
    public int WireWriteLanBeacon(int bufPtr, ushort bufLen, ulong nodeIdLo, ulong nodeIdHi, int ipPtr, ushort listenPort)
        => (int)Fn("adaptx_wire_write_lan_beacon").Invoke(bufPtr, (int)bufLen, (long)nodeIdLo, ipPtr, (int)listenPort)!;

    public int WireReadLanBeacon(int bufPtr, ushort len, int outIpPtr, int outNodeIdPtr, int outPortPtr)
        => (int)Fn("adaptx_wire_read_lan_beacon").Invoke(bufPtr, (int)len, outIpPtr, outNodeIdPtr, outPortPtr)!;

    public int WireWriteApp(int bufPtr, ushort bufLen, uint srcId, int payloadPtr, ushort payloadLen)
        => (int)Fn("adaptx_wire_write_app").Invoke(bufPtr, (int)bufLen, (int)srcId, payloadPtr, (int)payloadLen)!;

    // ════════════════════════════════════════════
    // Punch / Relay
    // ════════════════════════════════════════════

    public int PunchStart(int nodePtr, int peerAddrPtr, byte addrLen, ulong peerHoloLo, ulong peerHoloHi, uint nowMs)
        => (int)Fn("adaptx_punch_start").Invoke(nodePtr, peerAddrPtr, (int)addrLen, PutHolo(0, peerHoloLo, peerHoloHi), (int)nowMs)!;

    // Compat overload for 64-bit
    public int PunchStart(int nodePtr, int peerAddrPtr, byte addrLen, long peerHolo, uint nowMs)
        => PunchStart(nodePtr, peerAddrPtr, addrLen, (ulong)peerHolo, 0, nowMs);

    public int PunchStep(int nodePtr, uint nowMs)
        => (int)Fn("adaptx_punch_step").Invoke(nodePtr, (int)nowMs)!;

    public int PunchGetState(int nodePtr, ulong peerHoloLo, ulong peerHoloHi = 0)
        => (int)Fn("adaptx_punch_get_state").Invoke(nodePtr, PutHolo(0, peerHoloLo, peerHoloHi))!;

    public int PunchOnProbe(int nodePtr, int fromAddrPtr, byte addrLen, ulong peerHoloLo, ulong peerHoloHi, uint nowMs)
        => (int)Fn("adaptx_punch_on_probe").Invoke(nodePtr, fromAddrPtr, (int)addrLen, PutHolo(0, peerHoloLo, peerHoloHi), (int)nowMs)!;

    // Compat overload for 64-bit
    public int PunchOnProbe(int nodePtr, int fromAddrPtr, byte addrLen, long peerHolo, uint nowMs)
        => PunchOnProbe(nodePtr, fromAddrPtr, addrLen, (ulong)peerHolo, 0, nowMs);

    public int RelayEstablish(int nodePtr, ulong peerHoloLo, ulong peerHoloHi, uint nowMs)
        => (int)Fn("adaptx_relay_establish").Invoke(nodePtr, PutHolo(0, peerHoloLo, peerHoloHi), (int)nowMs)!;

    // Compat overload
    public int RelayEstablish(int nodePtr, long peerHolo, uint nowMs)
        => RelayEstablish(nodePtr, (ulong)peerHolo, 0, nowMs);

    public int RelaySend(int nodePtr, ulong peerHoloLo, ulong peerHoloHi, int dataPtr, ushort len, uint nowMs)
        => (int)Fn("adaptx_relay_send").Invoke(nodePtr, PutHolo(0, peerHoloLo, peerHoloHi), dataPtr, (int)len, (int)nowMs)!;

    // Compat overload
    public int RelaySend(int nodePtr, long peerHolo, int dataPtr, ushort len, uint nowMs)
        => RelaySend(nodePtr, (ulong)peerHolo, 0, dataPtr, len, nowMs);

    public int RelayGetSession(int nodePtr, ulong peerHoloLo, ulong peerHoloHi = 0)
        => (int)Fn("adaptx_relay_get_session").Invoke(nodePtr, PutHolo(0, peerHoloLo, peerHoloHi))!;

    // ════════════════════════════════════════════
    // NodeID → HoloID Resolve Cache (v8.1)
    // ════════════════════════════════════════════

    /// <summary>
    /// Update or insert NodeID→HoloID entry in the node's resolve cache.
    /// Uses _parts variant to avoid WASM sret convention for struct args.
    /// Returns slot index or -1 on error.
    /// </summary>
    public int NodeMapUpdate(int nodePtr, ulong nodeId, ulong holoLo, ulong holoHi, ushort nowSec)
        => (int)Fn("adaptx_node_map_update_parts").Invoke(nodePtr, (long)nodeId,
                (long)holoLo, (long)holoHi, (int)nowSec)!;

    /// <summary>
    /// Look up current HoloID for a given NodeID in the resolve cache.
    /// Returns (found=true, lo, hi) or (false, 0, 0).
    /// </summary>
    public (bool found, ulong lo, ulong hi) NodeMapLookup(int nodePtr, ulong nodeId)
    {
        int loPtr = ScratchPtr(0);
        int hiPtr = ScratchPtr(0) + 8;
        int found = (int)Fn("adaptx_node_map_lookup_parts").Invoke(nodePtr, (long)nodeId, loPtr, hiPtr)!;
        if (found == 0) return (false, 0, 0);
        ulong lo = ReadU64LE(WasmMemory, loPtr);
        ulong hi = ReadU64LE(WasmMemory, hiPtr);
        return (true, lo, hi);
    }

    /// <summary>
    /// Broadcast RESOLVE_REQ to all neighbors: "Who has NodeID=X?"
    /// Returns 1 if sent, 0 if not.
    /// </summary>
    public int NodeResolveReq(int nodePtr, ulong targetNodeId, uint nowMs)
        => (int)Fn("adaptx_node_resolve_req").Invoke(nodePtr, (long)targetNodeId, (int)nowMs)!;

    /// <summary>
    /// Compute deterministic HoloID from NodeID (splitmix64 hash).
    /// Works without network. For LAN devices this IS the permanent HoloID.
    /// </summary>
    public (ulong lo, ulong hi) HoloFromNodeId(ulong nodeIdLo, ulong nodeIdHi = 0)
    {
        int loPtr = ScratchPtr(0);
        int hiPtr = ScratchPtr(0) + 8;
        Fn("adaptx_holo_from_node_id_parts").Invoke((long)nodeIdLo, (long)nodeIdHi, loPtr, hiPtr);
        ulong lo = ReadU64LE(WasmMemory, loPtr);
        ulong hi = ReadU64LE(WasmMemory, hiPtr);
        return (lo, hi);
    }

    /// <summary>
    /// Send by stable NodeID. Computes HoloID deterministically, checks node_map,
    /// embeds dst_node_id in ROUTE packet for on-the-fly correction by intermediate nodes.
    /// Returns 1 if queued, 0 if no route.
    /// </summary>
    public int NodeSendByNodeId(int nodePtr, ulong dstNodeIdLo, ulong dstNodeIdHi,
                                 int payloadPtr, ushort payloadLen, uint nowMs)
        => (int)Fn("adaptx_send_by_node_id").Invoke(nodePtr,
                (long)dstNodeIdLo, (long)dstNodeIdHi,
                payloadPtr, (int)payloadLen, (int)nowMs)!;

    /// <summary>Build RESOLVE_RSP wire packet. Returns bytes written or -1.</summary>
    public int WireWriteResolveRsp(int bufPtr, int bufLen, ulong srcNodeId, ulong holoLo, ulong holoHi)
        => (int)Fn("adaptx_wire_write_resolve_rsp").Invoke(bufPtr, (int)bufLen,
                (long)srcNodeId, PutHolo(0, holoLo, holoHi))!;

    /// <summary>Build HOLO_UPDATE wire packet. Returns bytes written or -1.</summary>
    public int WireWriteHoloUpdate(int bufPtr, int bufLen, ulong srcNodeId, ulong holoLo, ulong holoHi)
        => (int)Fn("adaptx_wire_write_holo_update").Invoke(bufPtr, (int)bufLen,
                (long)srcNodeId, PutHolo(0, holoLo, holoHi))!;

    /// <summary>
    /// Read all valid node_map entries from WASM.
    /// Returns list of (nodeId, holoLo, holoHi) tuples.
    /// Each entry is 24 bytes: nodeId(8B LE) + holo_lo(8B LE) + holo_hi(8B LE).
    /// </summary>
    /// <param name="outBufPtr">WASM linear memory pointer to output buffer (must be >= NODE_MAP_SIZE*24 bytes)</param>
    public List<(ulong nodeId, ulong holoLo, ulong holoHi)> NodeMapGetAll(int nodePtr, int outBufPtr, int maxEntries = 64)
    {
        int count = (int)Fn("adaptx_node_map_get_all").Invoke(nodePtr, outBufPtr, maxEntries)!;
        var result = new List<(ulong, ulong, ulong)>(count);
        for (int i = 0; i < count; i++)
        {
            int off = outBufPtr + i * 24;
            ulong nodeId = ReadU64LE(WasmMemory, off);
            ulong holoLo = ReadU64LE(WasmMemory, off + 8);
            ulong holoHi = ReadU64LE(WasmMemory, off + 16);
            result.Add((nodeId, holoLo, holoHi));
        }
        return result;
    }

    public int NodeX25519SetIdentity(int nodePtr, int privateKeyPtr)
        => (int)Fn("adaptx_node_x25519_set_identity").Invoke(nodePtr, privateKeyPtr)!;

    public int X25519Public(int privateKeyPtr, int publicKeyPtr)
        => (int)Fn("adaptx_x25519_public").Invoke(publicKeyPtr, privateKeyPtr)!;

    public void NoiseSessionInit(int slot) => Fn("adaptx_noise_session_slot_init").Invoke(slot);
    public void NoisePeerTableInit() => Fn("adaptx_noise_peer_table_default_init").Invoke();
    public int NoisePeerTableAcquire(ulong nowMs, uint protectedMask)
        => (int)Fn("adaptx_noise_peer_table_default_acquire").Invoke(unchecked((long)nowMs), (int)protectedMask)!;
    public bool NoisePeerTableTouch(int slot, ulong nowMs)
        => (int)Fn("adaptx_noise_peer_table_default_touch").Invoke(slot, unchecked((long)nowMs))! != 0;
    public void NoiseSessionDeactivate(int slot) => Fn("adaptx_noise_session_slot_deactivate").Invoke(slot);
    public bool NoiseSessionSetRemoteIdentity(int slot, ulong remoteNodeId, byte[] remoteStaticPublic)
    {
        if (remoteNodeId == 0 || remoteStaticPublic.Length != 32)
            throw new ArgumentOutOfRangeException(nameof(remoteStaticPublic));
        int buffer = WireGetBuf() + 1024;
        WriteBytes(buffer, remoteStaticPublic);
        return (int)Fn("adaptx_noise_session_slot_set_remote_identity").Invoke(
            slot, unchecked((long)remoteNodeId), buffer)! != 0;
    }
    public void NoiseSessionClearRemoteIdentity(int slot)
        => Fn("adaptx_noise_session_slot_clear_remote_identity").Invoke(slot);
    public ulong NoiseSessionRemoteNodeId(int slot)
        => unchecked((ulong)(long)Fn("adaptx_noise_session_slot_remote_node_id").Invoke(slot)!);
    public ulong NoiseSessionRemoteBootNonce(int slot)
        => unchecked((ulong)(long)Fn("adaptx_noise_session_slot_remote_boot_nonce").Invoke(slot)!);
    public void NoiseSessionSetRemoteBootNonce(int slot, ulong nonce)
        => Fn("adaptx_noise_session_slot_set_remote_boot_nonce").Invoke(slot, unchecked((long)nonce));
    public ulong NoiseSessionPendingRemoteBootNonce(int slot)
        => unchecked((ulong)(long)Fn("adaptx_noise_session_slot_pending_remote_boot_nonce").Invoke(slot)!);
    public void NoiseSessionSetPendingRemoteBootNonce(int slot, ulong nonce)
        => Fn("adaptx_noise_session_slot_set_pending_remote_boot_nonce").Invoke(slot, unchecked((long)nonce));
    public byte[]? NoiseSessionGetRemoteStaticPublic(int slot)
    {
        int buffer = WireGetBuf() + 1024;
        int result = (int)Fn("adaptx_noise_session_slot_copy_remote_static_public").Invoke(slot, buffer)!;
        return result != 0 ? ReadBytes(buffer, 32) : null;
    }
    public bool NoiseSessionStageKeys(int slot, byte[] tx, byte[] rx)
    {
        if (tx.Length != 32 || rx.Length != 32) throw new ArgumentOutOfRangeException(nameof(tx));
        int txPtr = WireGetBuf() + 1024;
        int rxPtr = txPtr + 32;
        WriteBytes(txPtr, tx); WriteBytes(rxPtr, rx);
        return (int)Fn("adaptx_noise_session_slot_stage_keys").Invoke(slot, txPtr, rxPtr)! != 0;
    }
    public byte[]? NoiseSessionGetTxKey(int slot)
    {
        int ptr = WireGetBuf() + 1024;
        return (int)Fn("adaptx_noise_session_slot_copy_tx_key").Invoke(slot, ptr)! != 0 ? ReadBytes(ptr, 32) : null;
    }
    public byte[]? NoiseSessionGetRxKey(int slot)
    {
        int ptr = WireGetBuf() + 1024;
        return (int)Fn("adaptx_noise_session_slot_copy_rx_key").Invoke(slot, ptr)! != 0 ? ReadBytes(ptr, 32) : null;
    }
    public void NoiseSessionCommit(int slot) => Fn("adaptx_noise_session_slot_commit").Invoke(slot);
    public ulong NoiseSessionNextTx(int slot)
        => unchecked((ulong)(long)Fn("adaptx_noise_session_slot_next_tx").Invoke(slot)!);
    public bool NoiseSessionReplayAllowed(int slot, ulong sequence)
        => (int)Fn("adaptx_noise_session_slot_replay_allowed").Invoke(slot, unchecked((long)sequence))! != 0;
    public bool NoiseSessionReplayCommit(int slot, ulong sequence)
        => (int)Fn("adaptx_noise_session_slot_replay_commit").Invoke(slot, unchecked((long)sequence))! != 0;
    public bool NoiseSessionHelloDue(int slot, ulong nowMs, ulong intervalMs)
        => (int)Fn("adaptx_noise_session_slot_hello_due").Invoke(slot, unchecked((long)nowMs), unchecked((long)intervalMs))! != 0;
    public void NoiseSessionMarkHelloSent(int slot, ulong nowMs)
        => Fn("adaptx_noise_session_slot_mark_hello_sent").Invoke(slot, unchecked((long)nowMs));
    public void NoiseSessionBeginInitiator(int slot)
        => Fn("adaptx_noise_session_slot_begin_initiator").Invoke(slot);
    public void NoiseSessionCancelInitiator(int slot)
        => Fn("adaptx_noise_session_slot_cancel_initiator").Invoke(slot);
    public void NoiseSessionMarkMessage1Sent(int slot, ulong nowMs)
        => Fn("adaptx_noise_session_slot_mark_message1_sent").Invoke(slot, unchecked((long)nowMs));
    public bool NoiseSessionNoteRemoteRestart(int slot, ulong nowMs, ulong cooldownMs)
        => (int)Fn("adaptx_noise_session_slot_note_remote_restart").Invoke(slot, unchecked((long)nowMs), unchecked((long)cooldownMs))! != 0;
    public bool NoiseSessionResponderAllowed(int slot, ulong nowMs, ulong ttlMs, ulong cooldownMs)
        => (int)Fn("adaptx_noise_session_slot_responder_allowed").Invoke(slot, unchecked((long)nowMs), unchecked((long)ttlMs), unchecked((long)cooldownMs))! != 0;
    public uint NoiseSessionMaintenance(int slot, ulong nowMs, bool remoteKeyKnown)
        => unchecked((uint)(int)Fn("adaptx_noise_session_slot_maintenance").Invoke(slot, unchecked((long)nowMs), remoteKeyKnown ? 1 : 0)!);
    public bool NoiseSessionIsInitiatorPending(int slot)
        => (int)Fn("adaptx_noise_session_slot_is_initiator_pending").Invoke(slot)! != 0;
    public bool NoiseSessionIsRestartPending(int slot)
        => (int)Fn("adaptx_noise_session_slot_is_restart_pending").Invoke(slot)! != 0;
    public void NoiseSessionClearRestart(int slot)
        => Fn("adaptx_noise_session_slot_clear_restart").Invoke(slot);
    public uint NoiseSessionRetryCount(int slot)
        => unchecked((uint)(int)Fn("adaptx_noise_session_slot_retry_count").Invoke(slot)!);
    public int NoiseSessionHandshakeStatePtr(int slot)
        => (int)Fn("adaptx_noise_session_slot_handshake_state_ptr").Invoke(slot)!;
    public void NoiseSessionClearHandshakeState(int slot)
        => Fn("adaptx_noise_session_slot_clear_handshake_state").Invoke(slot);
    public void NoiseSessionSetPendingMessage1(int slot, byte[] message1)
    {
        if (message1.Length is 0 or > 128)
            throw new ArgumentOutOfRangeException(nameof(message1), "Noise M1 length is invalid.");
        int buffer = WireGetBuf() + 1024;
        if (buffer + 128 > WireGetBuf() + WireGetBufSize())
            throw new InvalidOperationException("WASM wire buffer is too small for pending Noise M1.");
        WriteBytes(buffer, message1);
        int result = (int)Fn("adaptx_noise_session_slot_set_pending_message1").Invoke(
            slot, buffer, message1.Length)!;
        if (result == 0) throw new InvalidOperationException("Shared C session rejected pending Noise M1.");
    }
    public byte[]? NoiseSessionGetPendingMessage1(int slot)
    {
        int buffer = WireGetBuf() + 1024;
        if (buffer + 128 > WireGetBuf() + WireGetBufSize())
            throw new InvalidOperationException("WASM wire buffer is too small for pending Noise M1.");
        int length = (int)Fn("adaptx_noise_session_slot_copy_pending_message1").Invoke(
            slot, buffer, 128)!;
        return length is > 0 and <= 128 ? ReadBytes(buffer, length) : null;
    }

    public void NoiseSessionCacheResponderMessages(int slot, byte[] message1, byte[] message2)
    {
        if (message1.Length is 0 or > 128 || message2.Length is 0 or > 524)
            throw new ArgumentOutOfRangeException(nameof(message1), "Noise responder cache packet length is invalid.");
        int buffer = WireGetBuf() + 1024;
        if (buffer + 128 + 524 > WireGetBuf() + WireGetBufSize())
            throw new InvalidOperationException("WASM wire buffer is too small for Noise responder cache.");
        WriteBytes(buffer, message1);
        WriteBytes(buffer + 128, message2);
        int result = (int)Fn("adaptx_noise_session_slot_cache_responder_messages").Invoke(
            slot, buffer, message1.Length, buffer + 128, message2.Length)!;
        if (result == 0) throw new InvalidOperationException("Noise responder cache rejected the packet pair.");
    }

    public byte[]? NoiseSessionGetCachedResponderMessage2(int slot, byte[] message1)
    {
        if (message1.Length is 0 or > 128) return null;
        int buffer = WireGetBuf() + 1024;
        if (buffer + 128 + 524 > WireGetBuf() + WireGetBufSize())
            throw new InvalidOperationException("WASM wire buffer is too small for Noise responder cache.");
        WriteBytes(buffer, message1);
        int length = (int)Fn("adaptx_noise_session_slot_copy_cached_message2").Invoke(
            slot, buffer, message1.Length, buffer + 128, 524)!;
        return length is > 0 and <= 524 ? ReadBytes(buffer + 128, length) : null;
    }

    public int NoiseIkInitiatorStart(int statePtr,
        int localStaticPrivatePtr, int localStaticPublicPtr,
        int responderStaticPublicPtr, int ephemeralPrivatePtr,
        int payloadPtr, ushort payloadLen, int message1Ptr, ushort message1Max)
        => (int)Fn("adaptx_noise_ik_initiator_start").Invoke(statePtr,
            localStaticPrivatePtr, localStaticPublicPtr, responderStaticPublicPtr,
            ephemeralPrivatePtr, payloadPtr, (int)payloadLen, message1Ptr, (int)message1Max)!;

    public int NoiseIkResponderRespond(int statePtr,
        int responderStaticPrivatePtr, int responderStaticPublicPtr, int ephemeralPrivatePtr,
        int message1Ptr, ushort message1Len, int payloadPtr, ushort payloadLen,
        int message2Ptr, ushort message2Max, int peerStaticPublicPtr,
        int peerPayloadPtr, ushort peerPayloadMax, int peerPayloadLenPtr,
        int txKeyPtr, int rxKeyPtr, int handshakeHashPtr)
        => (int)Fn("adaptx_noise_ik_responder_respond").Invoke(statePtr,
            responderStaticPrivatePtr, responderStaticPublicPtr, ephemeralPrivatePtr,
            message1Ptr, (int)message1Len, payloadPtr, (int)payloadLen,
            message2Ptr, (int)message2Max, peerStaticPublicPtr,
            peerPayloadPtr, (int)peerPayloadMax, peerPayloadLenPtr,
            txKeyPtr, rxKeyPtr, handshakeHashPtr)!;

    public int NoiseIkInitiatorFinish(int statePtr,
        int message2Ptr, ushort message2Len, int peerPayloadPtr,
        ushort peerPayloadMax, int peerPayloadLenPtr,
        int txKeyPtr, int rxKeyPtr, int handshakeHashPtr)
        => (int)Fn("adaptx_noise_ik_initiator_finish").Invoke(statePtr,
            message2Ptr, (int)message2Len, peerPayloadPtr, (int)peerPayloadMax,
            peerPayloadLenPtr, txKeyPtr, rxKeyPtr, handshakeHashPtr)!;
    /// <summary>Broadcast payload to all VNET members. Returns count sent or -1.</summary>
    public int NodeVnetBroadcast(int nodePtr, uint vnetId, int payloadPtr, ushort payloadLen, uint nowMs)
        => (int)Fn("adaptx_node_vnet_broadcast").Invoke(nodePtr, (int)vnetId,
                    payloadPtr, (int)payloadLen, (int)nowMs)!;

    /// <summary>Get VNET member list. Returns count or -1.</summary>
    public int NodeVnetGetMembers(int nodePtr, uint vnetId, int outPtr, byte maxCount)
        => (int)Fn("adaptx_node_vnet_get_members").Invoke(nodePtr, (int)vnetId,
                    outPtr, (int)maxCount)!;

    /// <summary>Debug: dump neighbor table (12B/entry). Returns entries written.</summary>
    public int DebugNbDump(int nodePtr, int outPtr, ushort outLen, ushort nowSec)
        => (int)Fn("adaptx_debug_nb_dump").Invoke(nodePtr, outPtr, (int)outLen, (int)nowSec)!;

    /// <summary>
    /// Helper: read bytes from WASM memory.
    /// </summary>
    public byte[] ReadBytes(int wasmPtr, int length)
    {
        var span = WasmMemory.GetSpan<byte>(wasmPtr, length);
        byte[] result = new byte[length];
        span.CopyTo(result);
        return result;
    }

    // ════════════════════════════════════════════
    // Zero-Config: Discovery Cascade
    // ════════════════════════════════════════════

    public void ZcCascadeInit(int cascadePtr)
        => Fn("adaptx_zc_cascade_init").Invoke(cascadePtr);

    public int ZcCascadeStep(int nodePtr, int cascadePtr, uint nowMs)
        => (int)Fn("adaptx_zc_cascade_step").Invoke(nodePtr, cascadePtr, (int)nowMs)!;

    public void ZcCascadeOnPeerFound(int cascadePtr)
        => Fn("adaptx_zc_cascade_on_peer_found").Invoke(cascadePtr);

    // ════════════════════════════════════════════
    // Zero-Config: NAT Classification
    // ════════════════════════════════════════════

    public void NatClassifyInit(int ncPtr)
        => Fn("adaptx_nat_classify_init").Invoke(ncPtr);

    public int NatClassifyProbe(int nodePtr, int ncPtr, uint nowMs)
        => (int)Fn("adaptx_nat_classify_probe").Invoke(nodePtr, ncPtr, (int)nowMs)!;

    public int NatGetNATType(int ncPtr)
        => (int)Fn("adaptx_nat_get_type").Invoke(ncPtr)!;

    // ════════════════════════════════════════════
    // Zero-Config: Fast Rejoin
    // ════════════════════════════════════════════

    public void ZcFastRejoinInit(int frPtr)
        => Fn("adaptx_zc_fast_rejoin_init").Invoke(frPtr);

    public int ZcFastRejoinCheck(int frPtr, uint nowMs)
        => (int)Fn("adaptx_zc_fast_rejoin_check").Invoke(frPtr, (int)nowMs)!;

    // ════════════════════════════════════════════
    // Mesh Relay Protocol
    // ════════════════════════════════════════════

    public int MeshRelayBind(int nodePtr, ulong peerHoloLo, ulong peerHoloHi, uint nowMs)
        => (int)Fn("adaptx_mesh_relay_bind").Invoke(nodePtr,
                PutHolo(0, peerHoloLo, peerHoloHi), (int)nowMs)!;

    public int MeshRelayForward(int nodePtr, ulong peerHoloLo, ulong peerHoloHi,
                                 int innerDataPtr, ushort innerLen, uint nowMs)
        => (int)Fn("adaptx_mesh_relay_forward").Invoke(nodePtr,
                PutHolo(0, peerHoloLo, peerHoloHi),
                innerDataPtr, (int)innerLen, (int)nowMs)!;

    // ════════════════════════════════════════════
    // Socket Layer (BSD-like API)
    // ════════════════════════════════════════════

    public int SockSocket(int nodePtr)
        => (int)Fn("adaptx_sock_socket").Invoke(nodePtr)!;

    public int SockConnect(int nodePtr, int fd, ulong peerHoloLo, ulong peerHoloHi, ushort destPort, uint nowMs)
        => (int)Fn("adaptx_sock_connect").Invoke(nodePtr, fd,
                (long)peerHoloLo, (long)peerHoloHi, (int)destPort, (int)nowMs)!;

    public int SockListen(int nodePtr, int fd, ushort port)
        => (int)Fn("adaptx_sock_listen").Invoke(nodePtr, fd, (int)port)!;

    public int SockAccept(int nodePtr, int listenFd)
        => (int)Fn("adaptx_sock_accept").Invoke(nodePtr, listenFd)!;

    public int SockWrite(int nodePtr, int fd, int dataPtr, ushort len, uint nowMs)
        => (int)Fn("adaptx_sock_write").Invoke(nodePtr, fd,
                dataPtr, (int)len, (int)nowMs)!;

    public int SockRead(int nodePtr, int fd, int bufPtr, ushort maxLen)
        => (int)Fn("adaptx_sock_read").Invoke(nodePtr, fd,
                bufPtr, (int)maxLen)!;

    public void SockClose(int nodePtr, int fd, uint nowMs)
        => Fn("adaptx_sock_close").Invoke(nodePtr, fd, (int)nowMs);

    public void SockTick(int nodePtr, uint nowMs)
        => Fn("adaptx_sock_tick").Invoke(nodePtr, (int)nowMs);

    public int SockGetState(int nodePtr, int fd)
        => (int)Fn("adaptx_sock_get_state").Invoke(nodePtr, fd)!;

    public int SockCount(int nodePtr)
        => (int)Fn("adaptx_sock_count").Invoke(nodePtr)!;

    public void Dispose()
    {
        // Only dispose per-instance resources (Store).
        // Engine, Module, Linker are shared statics — do NOT dispose them here.
        _store?.Dispose();
    }
}

public record struct AdaptXStats
{
    public uint  PacketsSent;
    public uint  PacketsReceived;
    public uint  PacketsForwarded;
    public uint  RoutesSuccess;
    public uint  RoutesFailed;
    public byte  NeighborCount;
    public byte  State;
    public ushort UptimeSec;
    // VNET diagnostics
    public uint  VnetJoinSent;
    public uint  VnetJoinFailed;
    public uint  VnetJoinRecv;
    public uint  VnetRspSent;
    public uint  VnetRspReceived;
    public uint  VnetAnchorsReached;
    public uint  VnetBroadcastSent;
    public uint  OutboxBlocked;
    public byte  HoloidComputed;
    public byte  AnchorsDiscovered;
    // VNET flood diagnostics
    public uint  VnetFloodSent;
    public uint  VnetFloodFailed;
    public uint  VnetTickCount;
    public uint  VnetTickState;
    public uint  VnetNewJoin;
    public uint  VnetNewRsp;
    public uint  VnetNewFnRsp;
    public uint  VnetNewStore;
    public uint  VnetNewReq;
    public uint  VnetNewBc;
    public uint  VnetNewFindReq;
    // Phase-1 pending multicast + gather diagnostics
    public uint  VnetTxQueued;
    public uint  VnetTxFlushed;
    public uint  VnetTxExpired;
    public uint  VnetTxEvicted;
    public uint  VnetGatherSent;
    public uint  VnetGatherRecv;
    public uint  VnetGatherRspSent;
    public uint  VnetGatherRspRecv;
    public uint  VnetNewGather;
    public uint  VnetReplicated;

    public string StateName => State switch {
        0 => "INIT",
        1 => "JOINING",
        2 => "DISCOVERING",
        3 => "COMPUTING",
        4 => "BUILDING",
        5 => "ONLINE",
        6 => "DEGRADED",
        _ => $"?{State}"
    };
}
