<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

> **Статус документа: исторический проектный материал.**
> Он сохранён для контекста, но не является спецификацией текущей реализации. При расхождениях руководствуйтесь [ARCHITECTURE.md](ARCHITECTURE.md), сверенным с исходниками. Гарантии и численные оценки ниже не следует считать подтверждёнными без актуальных тестов.


# ADAPT-X Core — Архитектура ядра

## 1. Принцип: Core делает ВСЁ кроме I/O

Ядро — это **чистый автомат** (state machine). Оно не знает про UDP, Wi-Fi, таймеры, файлы.
Platform предоставляет ровно 3 вещи: отправку байт, приём байт, текущее время.

```
┌─────────────────────────────────────────────────────────────┐
│                      APPLICATION                             │
│   (Console App / ESP32 App / Web / Unit Tests)               │
├─────────────────────────────────────────────────────────────┤
│                    PLATFORM LAYER                            │
│   Минимум кода (~30 строк):                                 │
│   - UDP send/recv                                           │
│   - Таймер (вызов tick каждые ~100ms)                       │
│   - Текущее время (now_ms)                                  │
├────────────┬────────────────────────────┬───────────────────┤
│  on_receive │        tick(now_ms)       │  poll_outgoing    │
│  (входящие) │    (тик таймера)          │  (исходящие)      │
│      ↓      │           ↓               │       ↑           │
├────────────┴────────────────────────────┴───────────────────┤
│                     ADAPT-X CORE                             │
│   Весь протокол внутри:                                     │
│   - Bootstrap (JOIN, ANCHOR discovery)                      │
│   - Neighbor management (add/evict/expire)                  │
│   - Routing (greedy LCP + 3 fallback)                       │
│   - Ping/Pong scheduling                                    │
│   - Wire format (serialize/deserialize)                     │
│   - Chord ring (guaranteed delivery)                        │
│   - Bloom filter (Ricci curvature)                          │
│   - HoloID (RTT → Hilbert coordinate)                      │
├─────────────────────────────────────────────────────────────┤
│                  FIXED MEMORY                                │
│   Нет malloc. Всё в static arrays:                          │
│   - NeighborTable: N × 16 байт                             │
│   - Outbox: 32 × ~270 байт                                 │
│   - Inbox: 4 × ~270 байт                                   │
│   - Node state: ~600 байт                                  │
│   Итого: ~12 KB RAM (MCU_STD, 24 соседа)                   │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Public API (adapt_x.h)

Platform взаимодействует с ядром через **7 функций**:

### Lifecycle (2 функции)

```c
// Создать ноду
adaptx_node_t* adaptx_create(uint64_t node_id, uint8_t device_class);

// Уничтожить ноду (опционально, для тестов)
void adaptx_destroy(adaptx_node_t* node);
```

### Input: Platform → Core (3 функции)

```c
// 1. Входящий UDP пакет
void adaptx_on_receive(adaptx_node_t* node,
                        const uint8_t* data, uint16_t len,
                        const uint8_t* from_addr, uint8_t addr_len,
                        uint32_t now_ms);

// 2. Периодический тик (~каждые 100ms)
//    Внутри: ping scheduling, neighbor expiry, bootstrap FSM
void adaptx_tick(adaptx_node_t* node, uint32_t now_ms);

// 3. Отправить сообщение другой ноде (от приложения)
//    Ядро маршрутизирует, пакет появится в outbox
bool adaptx_send(adaptx_node_t* node,
                  uint64_t dest_id,
                  const uint8_t* payload, uint16_t payload_len,
                  uint32_t now_ms);
```

### Output: Core → Platform (2 функции)

```c
// 4. Забрать исходящий пакет (для UDP send)
bool adaptx_poll_outgoing(adaptx_node_t* node, adaptx_outgoing_t* out);

// 5. Забрать доставленное сообщение (пакет адресован нам)
bool adaptx_poll_delivered(adaptx_node_t* node, adaptx_delivered_t* msg);
```

### Info (2 функции)

```c
// 6. Статистика
void adaptx_get_stats(const adaptx_node_t* node, adaptx_stats_t* stats);

// 7. Добавить seed-ноду для bootstrap
void adaptx_add_seed(adaptx_node_t* node,
                      const uint8_t* addr, uint8_t addr_len);
```

**Итого: 7 функций = весь контракт между Platform и Core.**

---

## 3. Outbox Pattern — как ядро "отправляет" пакеты

Ядро НЕ вызывает send(). Оно кладёт пакеты в outbox (кольцевой буфер).
Platform забирает пакеты из outbox и отправляет по UDP.

```
                Core                         Platform
                  │                              │
  on_receive() ──→│ обработать пакет             │
                  │ решить: переслать             │
                  │ adaptx_outbox_push(packet) ──→│
                  │                              │
  tick() ────────→│ пора слать PING              │
                  │ adaptx_outbox_push(ping) ───→│
                  │                              │
                  │            poll_outgoing() ──→│ sendto(udp, ...)
                  │            poll_outgoing() ──→│ sendto(udp, ...)
                  │            poll_outgoing() ──→│ false (пусто)
```

Преимущества:
- ✅ WASM-совместимо (shared memory, нет callbacks)
- ✅ ESP-IDF-совместимо (main loop)
- ✅ Тестируемо (inject пакеты → проверяй outbox)
- ✅ Нет указателей на функции (проблема для WASM)

---

## 4. Platform Loop — шаблон для всех платформ

```
while (running) {
    1. if (есть входящий UDP пакет)
         → adaptx_on_receive(node, data, len, from, now_ms)

    2. adaptx_tick(node, now_ms)

    3. while (adaptx_poll_outgoing(node, &out))
         → platform_send_udp(out.addr, out.data, out.data_len)

    4. while (adaptx_poll_delivered(node, &msg))
         → app_on_message(msg.data, msg.data_len, msg.from)

    5. sleep(10ms)
}
```

### Platform: ESP-IDF (~30 строк)

```c
void adapt_x_task(void* arg) {
    adaptx_node_t* node = adaptx_create(hw_random64(), ADAPTX_DEVICE_MCU_STD);
    adaptx_add_seed(node, seed_addr, 6);
    int sock = create_udp_socket(ADAPTX_PORT);

    while (true) {
        uint8_t buf[ADAPTX_MAX_PACKET];
        struct sockaddr_in from;
        socklen_t fromlen = sizeof(from);
        int len = recvfrom(sock, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr*)&from, &fromlen);
        if (len > 0) {
            uint8_t addr[6];
            pack_addr(&from, addr);
            adaptx_on_receive(node, buf, len, addr, 6, now_ms());
        }

        adaptx_tick(node, now_ms());

        adaptx_outgoing_t out;
        while (adaptx_poll_outgoing(node, &out)) {
            struct sockaddr_in to;
            unpack_addr(out.addr, &to);
            sendto(sock, out.data, out.data_len, 0, (struct sockaddr*)&to, sizeof(to));
        }

        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
```

### Platform: C# (~30 строк)

```csharp
var node = core.Create(myId, DeviceClass.McuStd);
core.AddSeed(node, seedEndPoint);
using var udp = new UdpClient(8080);

while (true) {
    if (udp.Available > 0) {
        var r = await udp.ReceiveAsync();
        core.OnReceive(node, r.Buffer, r.RemoteEndPoint, NowMs());
    }

    core.Tick(node, NowMs());

    while (core.PollOutgoing(node, out var pkt))
        await udp.SendAsync(pkt.Data, pkt.EndPoint);

    while (core.PollDelivered(node, out var msg))
        OnMessage(msg);

    await Task.Delay(10);
}
```

---

## 5. Модули ядра

### 5.1 adapt_x_scoring.c — Scoring (LCP + XOR + Load + Curvature)

**Ответственность:** вычисление score для выбора next hop.

```
Score = (LCP << 10) + XOR_proximity + curvature_adj - load_penalty
```

**Функции:**
- `adaptx_lcp(a, b)` → 0..64 (CLZ of XOR, 1 такт на ESP32)
- `adaptx_score(current, neighbor, target, load, curvature)` → int32

**Зависимости:** нет (чистая арифметика)

**Размер:** ~200 байт ROM, 0 RAM

### 5.2 adapt_x_scoring.c — Bloom Filter + Ricci Curvature

**Ответственность:** scoring + bloom filter operations. Bloom и κ интегрированы в scoring.c.

**Функции:**
- `adaptx_bloom_add(bloom, id)` → bloom с добавленным id (3 hash positions)
- `adaptx_bloom_overlap(a, b)` → popcount(a & b) = число общих бит
- `adaptx_lcp(a, b)` → 0..64 (CLZ of XOR)
- `adaptx_score(current, neighbor, target, load, curvature)` → int32

**Bloom rebuild + Ricci κ** вычисляются в `adapt_x_node.c` (tick):
- Bloom пересчитывается из neighbor set каждый tick
- κ = `popcount(my_bloom AND peer_bloom) * 100 / popcount(my_bloom OR peer_bloom)`
- Peer bloom получается из FIND_NODE_RSP (строится из их neighbor list)
- κ хранится как int8 в `entries[i].curvature`, используется в scoring

**Зависимости:** нет

**Размер:** ~200 байт ROM, 0 RAM

### 5.3 adapt_x_hilbert.c — RTT → HoloID

**Ответственность:** преобразование вектора RTT к K anchor-нодам в 64-bit Hilbert coordinate.

**Функции:**
- `adaptx_quantize_rtt(rtt_raw, k, coords_out)` → квантование RTT в дискретные координаты
- `adaptx_coords_to_hilbert(coords, k, bits_per_dim)` → 64-bit Hilbert index
- `adaptx_rtt_to_holoid(rtt_vec, k)` → full pipeline RTT → HoloID

**Зависимости:** нет

**Размер:** ~400 байт ROM, ~32 байт стек

### 5.4 adapt_x_neighbor.c — Neighbor Table

**Ответственность:** хранение и управление списком соседей. Fixed-size array, нет malloc.

**Данные:**
```c
typedef struct {
    adaptx_neighbor_t entries[ADAPTX_MAX_NEIGHBORS];
    uint8_t count;
    adaptx_bloom_t my_bloom;
    uint32_t ring_position;
    int8_t ring_successor_idx;
} adaptx_neighbor_table_t;
```

**Функции:**
- `adaptx_nb_find(table, holo_id)` → индекс или -1
- `adaptx_nb_add(table, entry)` → индекс (с eviction если полная)
- `adaptx_nb_remove(table, idx)` → удалить
- `adaptx_nb_find_worst(table)` → кандидат на eviction
- `adaptx_nb_update_rtt(table, idx, new_rtt)` → обновить EMA
- `adaptx_nb_expire(table, now_sec, timeout_sec)` → удалить протухших
- `adaptx_nb_rebuild_bloom(table)` → пересчитать bloom

**Зависимости:** adapt_x_bloom (для rebuild_bloom)

**Размер:** ~600 байт ROM, 16 × MAX_NEIGHBORS + 16 байт RAM

### 5.5 adapt_x_routing.c — Routing Decision

**Ответственность:** выбор следующего хопа. 4 стратегии.

**Стратегии:**
1. **Greedy LCP** — сосед с максимальным score (LCP + XOR + curvature - load)
2. **XOR Fallback** — при LCP stall, ближайший по XOR к target
3. **Ring Successor** — при XOR stall, ring successor из Chord
4. **Chord Ring Walk** — guaranteed delivery, последний resort

**Функции:**
- `adaptx_find_next_hop(table, my_holo, target_holo, target_ring, visited_bloom, hops, strategy)` → route_result
- `adaptx_is_direct_neighbor(table, target_holo)` → индекс или -1

**Зависимости:** adapt_x_scoring, adapt_x_chord, adapt_x_bloom

**Размер:** ~500 байт ROM, ~32 байт стек

### 5.6 adapt_x_chord.c — Chord Ring

**Ответственность:** кольцевая структура для guaranteed delivery.

**Функции:**
- `adaptx_ring_position(node_id)` → uint32 position на кольце
- `adaptx_chord_fingers(my_pos, fingers_out, count)` → ideal finger positions
- `adaptx_chord_closest(table, target_pos)` → ближайший сосед на кольце
- `adaptx_ring_distance(from, to)` → расстояние по кольцу

**Зависимости:** нет

**Размер:** ~200 байт ROM, 0 RAM

### 5.7 adapt_x_wire.c — Wire Format

**Ответственность:** сериализация/десериализация пакетов. Big-endian.

**Packet header (12 байт):**
```
┌──────┬──────┬──────┬──────┬──────────┬──────────┐
│ Type │Flags │ TTL  │ Hops │  Src ID  │  Dst ID  │
│  1B  │  1B  │  1B  │  1B  │   4B     │   4B     │
└──────┴──────┴──────┴──────┴──────────┴──────────┘
```

**Message types:**

| Type | Name | Payload | Описание |
|:----:|------|---------|----------|
| 0x01 | PING | 4B timestamp | Alive check + RTT measurement |
| 0x02 | PONG | 4B timestamp + 8B holo_id + 1B load | Response with RTT echo |
| 0x10 | JOIN | 8B node_id + 8B holo_id + 1B device_class | Вход в сеть |
| 0x11 | NEIGHBORS | 1B count + N × 16B entries | Список соседей (max 15 per packet) |
| 0x12 | ANCHOR_REQ | — | Запрос RTT к anchor'ам |
| 0x13 | ANCHOR_RSP | 1B k + K × (8B anchor_id + 2B rtt) | RTT к anchor-нодам |
| 0x20 | ROUTE | 8B final_dst + payload | Маршрутизируемый пакет |
| 0x21 | ROUTE_ACK | 4B seq | Подтверждение |
| 0x22 | FIND_NODE_REQ | 8B target_holo_id | Kademlia-style: "кто ближе к target?" |
| 0x23 | FIND_NODE_RSP | 8B target + 1B count + N × 16B entries | K ближайших соседей к target |
| 0x30 | RELAY_REQ | 8B target + payload | Relay через эту ноду |

**Функции:**
- `adaptx_wire_write_header(buf, hdr)` → количество записанных байт
- `adaptx_wire_read_header(buf, len, hdr)` → success/fail
- `adaptx_wire_write_neighbors(buf, entries, count)` → количество байт
- `adaptx_wire_read_neighbors(buf, len, entries, max)` → количество записей
- `adaptx_wire_write_pong(buf, timestamp, holo_id, load)` → количество байт
- и т.д. для каждого типа сообщения

**Зависимости:** нет

**Размер:** ~400 байт ROM, 0 RAM (работает с caller's buffer)

### 5.8 adapt_x_bootstrap.c — Bootstrap State Machine

**Ответственность:** вхождение в сеть + обработка входящих JOIN.

```
INIT → JOINING → ONLINE
  │                  │
  │   seed (no seeds)│
  │   → auto ONLINE  │
  │                  │
  └── nb < 4 ← DEGRADED ← nb >= 4 → ONLINE
```

**Текущая реализация (упрощённый bootstrap):**
1. **INIT → JOINING** — отправить JOIN к seed-ноде (retry каждые 3с)
2. **JOINING → ONLINE** — при получении NEIGHBORS от seed + ping всех полученных соседей
3. **ONLINE** — FIND_NODE finger probing (target = `my_holo XOR 2^k`), PING/PONG, bloom/κ
4. **DEGRADED** — nb < 4, продолжает FIND_NODE для восстановления
5. **Seed нода** (без seeds) — сразу ONLINE

**RTT-based HoloID** (автоматически при получении PONG):
- Farthest-point heuristic: выбрать K=3 соседей с наибольшим RTT как anchors
- `adaptx_rtt_to_holoid(anchor_rtt, K)` → пересчитать HoloID через Hilbert mapping
- Пересчёт происходит однократно при первых K PONG ответах с ненулевым RTT

**Обработка входящего JOIN:**
- `adaptx_bootstrap_handle_join()` — добавить joiner как соседа, ответить NEIGHBORS (max 15 entries)
- Сохранить адрес joinera для будущих пингов

**Зависимости:** adapt_x_hilbert, adapt_x_neighbor, adapt_x_wire, adapt_x_chord

### 5.9 adapt_x_node.c — Main Orchestrator

**Ответственность:** координация всех модулей. Реализация public API.

**Содержит:**
- `adaptx_create()` / `adaptx_destroy()` — lifecycle
- `adaptx_on_receive()` — dispatch входящих по типу (PING → pong, ROUTE → forward, etc.)
- `adaptx_tick()` — вызов bootstrap_tick, neighbor_expire, ping scheduling
- `adaptx_send()` — маршрутизация исходящего пакета
- `adaptx_poll_outgoing()` / `adaptx_poll_delivered()` — outbox/inbox
- Outbox/Inbox ring buffers

**Зависимости:** все модули

---

## 6. Типы данных

### NeighborEntry — 16 байт (packed)

```
┌──────────────────┬─────────┬───────────┬──────┬───────────┬───────┬──────────┐
│     HoloID       │ RTT EMA │ Last Seen │ Load │ Curvature │ Flags │ SubnetID │
│     8 bytes      │ 2 bytes │  2 bytes  │  1B  │    1B     │  1B   │    1B    │
└──────────────────┴─────────┴───────────┴──────┴───────────┴───────┴──────────┘
```

### Flags byte

```
Bit 0: via_relay    — соединение через relay-ноду
Bit 1: is_gateway   — нода является gateway (NAT=NONE)
Bit 2: can_relay    — нода может быть relay для других
Bit 4-5: nat_type   — 00=none, 01=full_cone, 10=restricted, 11=symmetric
Bit 6-7: reserved
```

### Outgoing packet — ~270 байт max

```c
typedef struct {
    uint8_t  addr[6];           // IP(4) + Port(2)
    uint8_t  data[256];         // Packet data
    uint16_t data_len;          // Actual length
    uint8_t  addr_len;          // 6 for IPv4
} adaptx_outgoing_t;
```

### Node state — ~12 KB (MCU_STD, 24 соседа)

```c
typedef struct adaptx_node {
    // Identity
    uint64_t            node_id;
    uint64_t            holo_id;
    uint8_t             device_class;
    uint8_t             state;          // INIT/JOINING/ONLINE/DEGRADED
    uint8_t             my_load;

    // Neighbors
    adaptx_neighbor_table_t neighbors;  // 16 × MAX_NEIGHBORS + overhead

    // Address map (parallel to entries[])
    uint8_t             nb_addrs[MAX_NEIGHBORS][6];   // network address per neighbor
    uint8_t             nb_addr_lens[MAX_NEIGHBORS];
    int64_t             nb_blooms[MAX_NEIGHBORS];     // peer bloom filters (from FIND_NODE_RSP)

    // Anchors (for RTT-based HoloID computation)
    uint64_t            anchor_ids[3];
    uint16_t            anchor_rtt[3];
    uint8_t             anchors_discovered;
    uint8_t             holoid_computed;    // 1 = HoloID from RTT anchors

    // Bloom filter (64-bit, rebuilt from neighbor set each tick)
    int64_t             bloom;

    // Seeds (for bootstrap)
    uint8_t             seed_addrs[4][6];
    uint8_t             seed_count;

    // Timing
    uint32_t            last_tick_ms;
    uint32_t            last_ping_ms;
    uint32_t            last_expire_ms;
    uint32_t            last_finger_ms;
    uint8_t             finger_probe_idx;  // round-robin 0..63
    uint32_t            boot_ms;
    uint32_t            bootstrap_start_ms;

    // Outbox (ring buffer, 32 slots)
    adaptx_outgoing_t   outbox[32];
    uint8_t             outbox_head, outbox_tail, outbox_count;

    // Inbox — delivered messages (ring buffer, 4 slots)
    adaptx_delivered_t  inbox[4];
    uint8_t             inbox_head, inbox_tail, inbox_count;

    // Stats
    adaptx_stats_t      stats;
} adaptx_node_t;
```

---

## 7. Memory Budget по классам устройств

| Класс | MAX_NEIGHBORS | Neighbor RAM | Total RAM | ROM |
|-------|:------------:|:------------:|:---------:|:---:|
| MCU_MIN | 16 | 256 B | ~2.5 KB | ~3 KB |
| MCU_STD | 24 | 384 B | ~3.0 KB | ~3 KB |
| MOBILE | 32 | 512 B | ~3.5 KB | ~3 KB |
| DESKTOP | 128 | 2048 B | ~5.5 KB | ~3 KB |
| SERVER | 256 | 4096 B | ~8.0 KB | ~3 KB |

ESP32 (520 KB RAM, 4 MB Flash): комфортно даже для SERVER класса.

---

## 8. Compile-time конфигурация

Размер ядра настраивается через define при компиляции:

```c
// Для MCU_STD (по умолчанию):
#define ADAPTX_MAX_NEIGHBORS 24

// Для DESKTOP (при компиляции C# версии):
// clang -DADAPTX_MAX_NEIGHBORS=128 ...

// Для SERVER:
// clang -DADAPTX_MAX_NEIGHBORS=256 ...
```

В C# прототипе MAX_NEIGHBORS задаётся при компиляции WASM.
Для тестирования разных классов — компилировать несколько .wasm файлов.

---

## 9. Порядок реализации

```
Фаза 1 — Ядро (scoring + neighbor table):               ✅ DONE
  [x] adapt_x.h              — все типы + export declarations
  [x] adapt_x_scoring.c      — LCP, Score, Bloom, bloom_add, bloom_overlap
  [x] adapt_x_neighbor.c     — neighbor table (fixed array, eviction)
  [x] adapt_x_chord.c        — ring position, successor, update
  [x] adapt_x_routing.c      — find_next_hop (Greedy LCP + XOR + Ring fallback)
  [x] C# WasmCore.cs         — типизированные обёртки
  [x] CoreTests.cs            — 49 unit tests

Фаза 2 — Wire + Node:                                   ✅ DONE
  [x] adapt_x_wire.c         — сериализация (PING/PONG/JOIN/NEIGHBORS/ROUTE/
                                ANCHOR_RSP/FIND_NODE_REQ/FIND_NODE_RSP)
  [x] adapt_x_node.c         — orchestrator + outbox/inbox + tick FSM
  [x] adapt_x_hilbert.c      — RTT quantize → K-dim Hilbert curve → 64-bit HoloID
  [x] C# тесты: wire roundtrip, hilbert locality, node orchestrator

Фаза 3 — Bootstrap + Protocol:                          ✅ DONE
  [x] adapt_x_bootstrap.c    — handle JOIN → NEIGHBORS response
  [x] adapt_x_node.c         — RTT-based HoloID (farthest-point anchors from PONG)
  [x] adapt_x_node.c         — Bloom rebuild + Ricci κ computation in tick
  [x] adapt_x_node.c         — FIND_NODE finger probing (Kademlia-style, target=holo XOR 2^k)
  [x] adapt_x_node.c         — routing via real neighbor addresses
  [x] AdaptX.Cli              — N нод на localhost, реальный UDP, staggered bootstrap
  [x] Tested: 5, 10, 20 нод — все ONLINE, full convergence

Фаза 4 — Расширение:                                    ◐ IN PROGRESS
  [ ] End-to-end routing test — ROUTE от Node A к Node B через multi-hop
  [ ] Масштабируемость 50-100 нод
  [ ] Anchor discovery protocol (ANCHOR_REQ/RSP instead of farthest-point)
  [ ] Full 6-phase bootstrap (angular coverage, bidirectional, hub connect)
  [ ] Periodic HoloID re-computation (drift handling)

Фаза 5 — ESP32:                                         ◐ IN PROGRESS
  [x] esp32/components/adapt_x_core/   — CMake component → core/ source files
  [x] esp32/main/app_main.c            — WiFi STA + UDP platform layer
  [x] esp32/main/adaptx_tracker.c      — STUN endpoint announce + compact peer queue
  [x] ESP32 + ESP32-C3 full firmware builds; tracker uses common CA bundle
  [x] adapt_x.h: ADAPTX_EXPORT macro   — cross-platform (WASM/ESP32)
  [ ] Тест на реальном железе (flash + STUN announce + peer discovery)
```

---

## 10. Ограничения ядра

1. **Нет malloc** — все буферы fixed-size, задаются при компиляции
2. **Нет float/double** — только integer арифметика (ESP32 без FPU быстрее)
3. **Нет stdio** — нет printf, fprintf, scanf
4. **Нет строк** — ID и адреса только в бинарном виде
5. **Нет потоков** — ядро однопоточное, thread-safety обеспечивает platform
6. **Нет global state** — всё состояние в adaptx_node_t, можно запускать несколько нод в одном процессе
7. **Big-endian wire format** — network byte order, совместимо с htons/htonl
