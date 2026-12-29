<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

> **Статус документа: исторический проектный материал.**
> Он сохранён для контекста, но не является спецификацией текущей реализации. При расхождениях руководствуйтесь [ARCHITECTURE.md](ARCHITECTURE.md), сверенным с исходниками. Гарантии и численные оценки ниже не следует считать подтверждёнными без актуальных тестов.


# ADAPT-X Zero-Config Architecture

**Версия:** 8.0.2-zc  
**Дата:** 2026-06-28  
**Статус:** Implemented & Tested (69/69 unit + 5/5 integration)

---

## 1. Обзор

Zero-Config — расширение ядра ADAPT-X v8.0, обеспечивающее автоматическое обнаружение пиров, классификацию NAT и mesh-relay без ручной конфигурации. Узел запускается и самостоятельно находит сеть через каскад discovery-механизмов.

### Ключевые принципы

1. **Core не знает про транспорты** — transport abstraction layer (vtable) изолирует I/O
2. **Каскадный bootstrap** — LAN_BEACON → MULTICAST → DNS_SRV → HTTPS_RELAY → HARDCODED
3. **NAT-aware routing** — автоматическая классификация NAT типа определяет стратегию подключения
4. **Mesh relay** — любой узел с public IP может быть relay, не только выделенный сервер
5. **Fast rejoin** — после deep sleep/reset восстановление через ping сохранённых соседей

---

## 2. Архитектура слоёв

```
┌─────────────────────────────────────────────────────────────────┐
│                    APPLICATION LAYER                            │
│   AdaptX.Demo / AdaptX.Cli / ESP32 App / AdaptX.Beacon         │
├─────────────────────────────────────────────────────────────────┤
│                  TRANSPORT ABSTRACTION                          │
│   adaptx_transport_vtable_t                                    │
│   UDP │ HTTP Relay │ WebSocket │ BLE                           │
│   Единый API: send(peer_addr, data) / recv(from, buf)          │
├─────────────────────────────────────────────────────────────────┤
│                   NAT TRAVERSAL ENGINE                          │
│   adaptx_nat_classify_t                                        │
│   STUN probe → classify → hole-punch / relay fallback          │
├─────────────────────────────────────────────────────────────────┤
│                 ZERO-CONFIG BOOTSTRAP                           │
│   adaptx_zc_cascade_t + adaptx_zc_fast_rejoin_t                │
│   Cascade FSM + Fast Rejoin from saved state                   │
├─────────────────────────────────────────────────────────────────┤
│                    ADAPT-X CORE (без изменений)                 │
│   Scoring │ Routing │ Neighbor │ Wire │ Chord │ Bloom │ Hilbert │
│   Чистый автомат, не знает про транспорты и bootstrap           │
└─────────────────────────────────────────────────────────────────┘
```

---

## 3. Новые модули ядра

### 3.1 `adapt_x_transport.c` — Transport Abstraction Layer

Vtable-based абстракция транспорта. Core никогда не вызывает сокеты напрямую.

```c
typedef struct {
    uint8_t transport_type;  // ADAPTX_TRANSPORT_UDP/HTTP_RELAY/WEBSOCKET/BLE
    void*   ctx;
    bool (*init)(void* ctx);
    bool (*send)(void* ctx, const adaptx_peer_addr_t* to,
                 const uint8_t* data, uint16_t len);
    bool (*recv)(void* ctx, adaptx_peer_addr_t* from,
                 uint8_t* buf, uint16_t max, uint16_t* out_len);
    void (*tick)(void* ctx, uint32_t now_ms);
    void (*deinit)(void* ctx);
} adaptx_transport_vtable_t;
```

**API:**
- `adaptx_transport_register(node, vt)` — зарегистрировать транспорт
- `adaptx_transport_send(node, to, data, len)` — отправить через нужный транспорт
- `adaptx_transport_recv(node, type, from, buf, max, out_len)` — получить данные
- `adaptx_transport_tick(node, now_ms)` — периодическая обработка

**Нюанс:** Максимум 4 транспорта одновременно (`ADAPTX_MAX_TRANSPORTS`). Дублирование по типу запрещено.

### 3.2 `adapt_x_discovery.c` — Discovery Cascade FSM

Конечный автомат каскадного обнаружения пиров.

```
IDLE → LAN_BEACON (2s) → MULTICAST (3s) → DNS_SRV (5s) → HTTPS_RELAY (10s) → HARDCODED (backoff)
                                                                                      ↓
                                                                              RETRY (1s→60s)
                                                                                      ↓
                                                                              LAN_BEACON (loop)
```

**Состояния:**
| Константа | Значение | Таймаут |
|-----------|----------|---------|
| `ADAPTX_ZC_CASCADE_IDLE` | 0 | — |
| `ADAPTX_ZC_CASCADE_LAN_BEACON` | 1 | 2000ms |
| `ADAPTX_ZC_CASCADE_MULTICAST` | 2 | 3000ms |
| `ADAPTX_ZC_CASCADE_DNS_SRV` | 3 | 5000ms |
| `ADAPTX_ZC_CASCADE_HTTPS_RELAY` | 4 | 10000ms |
| `ADAPTX_ZC_CASCADE_HARDCODED` | 5 | 60000ms |
| `ADAPTX_ZC_CASCADE_RETRY` | 6 | backoff |

**API:**
- `adaptx_zc_cascade_init(c)` — инициализация
- `adaptx_zc_cascade_step(node, c, now_ms)` — шаг FSM (вызывается в tick)
- `adaptx_zc_cascade_on_peer_found(c)` — сигнал нахождения пира (останавливает каскад)

**Нюанс:** При нахождении пиров backoff сбрасывается в минимум. Если все уровни провалились, backoff удваивается до максимума 60с.

### 3.3 `adapt_x_nat.c` — NAT Classification + Fast Rejoin

#### NAT Classification

Определяет тип NAT сравнением local vs reflexive адреса из STUN/NAT_ACK ответов.

```c
typedef struct {
    uint8_t  nat_type;           // ADAPTX_NAT_NONE/FULL_CONE/RESTRICTED/SYMMETRIC/UNKNOWN
    uint8_t  local_addr[6];
    uint8_t  reflexive_addr[6];
    uint8_t  addr_len;
    uint32_t last_probe_ms;
    uint32_t last_classify_ms;
    uint8_t  probe_pending;
    uint8_t  classify_count;
} adaptx_nat_classify_t;
```

**Логика классификации:**
| Условие | NAT тип |
|---------|---------|
| IP совпадает + порт совпадает | `NONE` (public IP) |
| IP совпадает + порт отличается | `FULL_CONE` |
| IP отличается, первая проба | `RESTRICTED` |
| IP отличается, вторая+ проба (порт меняется) | `SYMMETRIC` |

**API:**
- `adaptx_nat_classify_init(nc)` — инициализация
- `adaptx_nat_classify_probe(node, nc, now_ms)` — отправить NAT_PROBE к gateway-соседям
- `adaptx_nat_classify_on_ack(nc, reflexive, len, local)` — обработать ответ
- `adaptx_nat_get_type(nc)` — получить текущий тип

**Нюанс:** Probe отправляется только соседям с флагом `ADAPTX_FLAG_IS_GATEWAY`. Интервал между пробами: 30с (`ADAPTX_ZC_NAT_PROBE_INTERVAL_MS`).

#### Fast Rejoin

Восстановление после deep sleep/reset через ping сохранённых соседей.

```c
typedef struct {
    adaptx_zc_saved_neighbor_t neighbors[8]; // ADAPTX_ZC_SAVED_NEIGHBORS_MAX
    uint8_t  count;
    uint8_t  pings_sent;
    uint8_t  pongs_received;
    uint32_t rejoin_start_ms;
    uint8_t  active;
} adaptx_zc_fast_rejoin_t;
```

**API:**
- `adaptx_zc_fast_rejoin_init(fr)` — инициализация
- `adaptx_zc_fast_rejoin_start(node, fr, now_ms)` — отправить ping всем сохранённым
- `adaptx_zc_fast_rejoin_on_pong(fr, peer_holo)` — засчитать ответ
- `adaptx_zc_fast_rejoin_check(fr, now_ms)` — проверить результат: `1`=ONLINE, `-1`=fail, `0`=wait

**Нюанс:** Минимум 2 ответа (`ADAPTX_ZC_FAST_REJOIN_MIN_ALIVE`) для перехода в ONLINE. Таймаут: 3 × PING_INTERVAL (600ms).

### 3.4 Mesh Relay Protocol (в `adapt_x_relay.c`)

Load-aware выбор relay среди соседей с флагом `CAN_RELAY`.

**Алгоритм выбора:**
```
score = (255 - load) × 100 / 255 - rtt_ema
```
- Исключаются relay с load > 80% (`ADAPTX_MESH_RELAY_LOAD_LIMIT = 204`)
- Выбирается сосед с максимальным score

**API:**
- `adaptx_mesh_relay_bind(node, peer_holo, now_ms)` — установить relay-сессию + отправить RELAY_OFFER пиру
- `adaptx_mesh_relay_forward(node, peer_holo, inner_data, inner_len, now_ms)` — переслать данные через relay

**Нюанс:** RELAY_BIND автоматически отправляет RELAY_OFFER целевому пиру, если его адрес известен. Forward инкапсулирует данные в RELAY_REQ.

---

## 4. Интеграция в Node

### 4.1 Структура `adaptx_node`

Добавлены три поля:

```c
struct adaptx_node {
    // ... существующие поля ...
    
    /* Zero-Config state */
    adaptx_zc_cascade_t     zc_cascade;
    adaptx_nat_classify_t   nat_classify;
    adaptx_zc_fast_rejoin_t zc_fast_rejoin;
};
```

### 4.2 Инициализация в `adaptx_create()`

```c
adaptx_zc_cascade_init(&node->zc_cascade);
adaptx_nat_classify_init(&node->nat_classify);
adaptx_zc_fast_rejoin_init(&node->zc_fast_rejoin);
```

### 4.3 Вызовы в `adaptx_tick()`

Перед стандартным bootstrap:

```c
// Zero-Config Discovery Cascade
adaptx_zc_cascade_step(node, &node->zc_cascade, now_ms);

// NAT Classification Probe
adaptx_nat_classify_probe(node, &node->nat_classify, now_ms);

// Fast Rejoin Check
if (node->zc_fast_rejoin.active) {
    int32_t result = adaptx_zc_fast_rejoin_check(&node->zc_fast_rejoin, now_ms);
    if (result > 0) {
        node->state = ADAPTX_STATE_ONLINE;
        node->zc_fast_rejoin.active = 0;
        adaptx_zc_cascade_on_peer_found(&node->zc_cascade);
    } else if (result < 0) {
        node->zc_fast_rejoin.active = 0;
    }
}
```

---

## 5. Конфигурация (`adapt_x_config.h`)

| Константа | Значение | Описание |
|-----------|----------|----------|
| `ADAPTX_ZC_LAN_BEACON_TIMEOUT_MS` | 2000 | Таймаут LAN beacon discovery |
| `ADAPTX_ZC_MULTICAST_TIMEOUT_MS` | 3000 | Таймаут multicast discovery |
| `ADAPTX_ZC_DNS_SRV_TIMEOUT_MS` | 5000 | Таймаут DNS SRV lookup |
| `ADAPTX_ZC_HTTPS_RELAY_TIMEOUT_MS` | 10000 | Таймаут HTTPS relay bootstrap |
| `ADAPTX_ZC_BACKOFF_MIN_MS` | 1000 | Минимальный backoff retry |
| `ADAPTX_ZC_BACKOFF_MAX_MS` | 60000 | Максимальный backoff retry |
| `ADAPTX_ZC_FAST_REJOIN_PING_MS` | 200 | Интервал ping при fast rejoin |
| `ADAPTX_ZC_FAST_REJOIN_MIN_ALIVE` | 2 | Мин. ответов для ONLINE |
| `ADAPTX_ZC_NAT_PROBE_INTERVAL_MS` | 30000 | Интервал NAT probe |
| `ADAPTX_ZC_ANCHOR_CHECK_INTERVAL_MS` | 60000 | Интервал проверки anchors |
| `ADAPTX_ZC_NVS_SAVE_DEBOUNCE_MS` | 5000 | Debounce сохранения в NVS |
| `ADAPTX_ZC_MULTICAST_IP_*` | 239.255.0.1 | Multicast адрес |
| `ADAPTX_ZC_MULTICAST_PORT` | 48000 | Multicast порт |
| `ADAPTX_ZC_LAN_BEACON_INTERVAL_MS` | 5000 | Интервал LAN beacon |
| `ADAPTX_ROLE_*` | 0-3 | LEAF/ROUTER/BOOTSTRAP/RELAY |
| `ADAPTX_TRANSPORT_*` | 0-3 | UDP/HTTP_RELAY/WEBSOCKET/BLE |
| `ADAPTX_DISCOVERY_*` | 0-4 | Типы discovery уровней |
| `ADAPTX_NAT_*` | 0-4 | Типы NAT |

---

## 6. WASM ABI и C# обёртки

### Экспортированные функции

| Функция | Сигнатура WASM | Описание |
|---------|----------------|----------|
| `adaptx_transport_register` | `(i32 node, i32 vt_ptr) → i32` | Регистрация транспорта |
| `adaptx_transport_send` | `(i32 node, i32 to_ptr, i32 data, i32 len) → i32` | Отправка |
| `adaptx_zc_cascade_init` | `(i32 cascade_ptr) → void` | Инициализация каскада |
| `adaptx_zc_cascade_step` | `(i32 node, i32 cascade, i32 now) → i32` | Шаг FSM |
| `adaptx_zc_cascade_on_peer_found` | `(i32 cascade) → void` | Сигнал нахождения пира |
| `adaptx_nat_classify_init` | `(i32 nc_ptr) → void` | Инициализация NAT |
| `adaptx_nat_classify_probe` | `(i32 node, i32 nc, i32 now) → i32` | NAT probe |
| `adaptx_nat_get_type` | `(i32 nc) → i32` | Получить тип NAT |
| `adaptx_zc_fast_rejoin_init` | `(i32 fr_ptr) → void` | Инициализация fast rejoin |
| `adaptx_zc_fast_rejoin_check` | `(i32 fr, i32 now) → i32` | Проверка результата |
| `adaptx_mesh_relay_bind` | `(i32 node, i32 holo_ptr, i32 now) → i32` | Mesh relay bind |
| `adaptx_mesh_relay_forward` | `(i32 node, i32 holo_ptr, i32 data, i32 len, i32 now) → i32` | Mesh relay forward |

### C# WasmCore обёртки

```csharp
// Discovery Cascade
void ZcCascadeInit(int cascadePtr);
int ZcCascadeStep(int nodePtr, int cascadePtr, uint nowMs);
void ZcCascadeOnPeerFound(int cascadePtr);

// NAT Classification
void NatClassifyInit(int ncPtr);
int NatClassifyProbe(int nodePtr, int ncPtr, uint nowMs);
int NatGetNATType(int ncPtr);

// Fast Rejoin
void ZcFastRejoinInit(int frPtr);
int ZcFastRejoinCheck(int frPtr, uint nowMs);

// Mesh Relay
int MeshRelayBind(int nodePtr, ulong peerHoloLo, ulong peerHoloHi, uint nowMs);
int MeshRelayForward(int nodePtr, ulong peerHoloLo, ulong peerHoloHi,
                     int innerDataPtr, ushort innerLen, uint nowMs);
```

---

## 7. Тестирование

### Unit-тесты (69 тестов, xUnit)

| Класс | Тесты | Описание |
|-------|-------|----------|
| `ZeroConfigDiscoveryTests` | 3 | Cascade init, step, peer_found |
| `NatClassifyTests` | 2 | Init sets UNKNOWN, get_type returns correct |
| `FastRejoinTests` | 2 | Init clears state, check no-active returns 0 |
| `MeshRelayTests` | 2 | Bind no-relay returns -1, forward no-session returns -1 |
| Остальные | 60 | Scoring, Bloom, Chord, Routing, Wire, Hilbert, VNET, Crypto, Node |

### Интеграционный тест (AdaptX.Cli)

```
dotnet run --project src/AdaptX.Cli -- zero-config --nodes 5 --base-port 9400
```

Результат: **5/5 узлов ONLINE** за ~3 секунды.

### Demo-тест (AdaptX.Demo)

```
adaptx> zero-config 10
```

Запускает `DemoScenario.RunZeroConfigAsync()`: LAN auto-discovery без seed, проверка конвергенции, тест доставки сообщения, проверка NAT/ICE состояния.

---

## 8. AdaptX.Beacon — HTTP Bridge

Текущая реализация (`src/AdaptX.Beacon/Program.cs`) предоставляет:

| Endpoint | Метод | Описание |
|----------|-------|----------|
| `/api/send` | POST | Принять пакет от HTTP-клиента |
| `/api/poll?nodeId={id}` | GET | Получить входящие пакеты |
| `/seeds.json` | GET | Список seed-адресов для bootstrap |
| `/api/stats` | GET | Статистика beacon-узла |
| `/` | GET | HTML статусная страница |

Beacon является полноценным AdaptXNode (SERVER class) с UDP транспортом к P2P-сети и HTTP интерфейсом для клиентов без UDP (MonsterASP, веб-клиенты).

### Для полной ZC-поддержки требуется добавить:

- `POST /api/bootstrap` — расширенный bootstrap с NAT type, device class
- `GET /api/peers?limit=N` — список активных пиров с нагрузкой
- `POST /api/register` — регистрация узла в реестре
- `POST /api/heartbeat` — keepalive регистрация
- Mesh relay coordination endpoints

Базовая функциональность relay/bootstrap bridge уже работает.

---

## 9. Нюансы реализации

### 9.1 Opaque type ограничение

Новые модули (`adapt_x_discovery.c`, `adapt_x_nat.c`) компилируются отдельно от `adapt_x_node.c` и **не имеют доступа к `struct adaptx_node`**. Поэтому:
- Используют `adaptx_get_stats()` вместо прямого чтения `node->neighbors.count`
- Не вызывают `outbox_push_ctrl()` напрямую
- NAT probe строит пакет через wire API, но отправку делегирует platform layer

### 9.2 Memory layout в WASM

ZC-структуры размещаются в scratch-буфере WASM:
- `cascade_t`: offset 2048 от WireGetBuf()
- `nat_classify_t`: offset 2100
- `fast_rejoin_t`: offset 2200

Эти offsets используются в тестах. В production они хранятся внутри `struct adaptx_node`.

### 9.3 Backward compatibility

Все новые функции экспортируются через `ADAPTX_EXPORT` и доступны в WASM. Существующий код не затронут — ZC state инициализируется в нулевое состояние и не влияет на поведение без вызова cascade_step.

### 9.4 ESP32 RAM budget

Добавление ZC state в `struct adaptx_node`:
- `adaptx_zc_cascade_t`: 12 байт
- `adaptx_nat_classify_t`: 24 байта  
- `adaptx_zc_fast_rejoin_t`: ~160 байт (8 × saved_neighbor)
- **Итого: ~196 байт** дополнительного RAM

При ESP32 профиле (~3.4 KB base): **~3.6 KB total** — в пределах бюджета 5-6 KB.

### 9.5 Thread safety

ZC-модули однопоточные (как и всё ядро). Platform layer обеспечивает thread-safety через FreeRTOS mutexes на ESP32 или `_coreLock` в C# AdaptXNode.


## 10. BitTorrent tracker bootstrap (implemented)

The tracker is an endpoint rendezvous only. It is not a data transport, relay,
TURN server, or replacement for AdaptX's UDP protocol.

### Startup sequence

1. AdaptX binds its normal UDP socket.
2. STUN Binding is sent and received on that same socket.
3. AdaptX reads the STUN-mapped public IPv4 IP:port.
4. The HTTPS BitTorrent announce publishes that exact IP and port.
5. Compact IPv4 peers returned by the tracker are added through the existing
   AddSeed / adaptx_add_seed path.
6. The existing AdaptX JOIN/PONG and UDP hole-punch flow establishes the
   direct connection. No tracker traffic carries application payloads.

The port announce parameter is always the port returned by STUN. It is never
the local socket port and is never substituted with the HTTPS source port.

### Tracker and swarm coordination

Default announce URL:

https://tracker.aburaya.live:443/announce

The shared TrackerSwarmId must match on all nodes. Four deterministic
info-hashes are used, with a NodeId-derived permutation of their announce
order. This reduces the simultaneous-start race where two peers announce to
the same swarm before either is registered. The peer ID is also derived from
the AdaptX NodeId.

Announces request compact IPv4 peers (compact=1, numwant=50) and include
the STUN-derived ip and port. The tracker-provided interval is respected;
the mapping is re-announced sooner only when the STUN endpoint changes.

### Platform integration

- Desktop: AdaptXNode.BootstrapAsync waits up to
  TrackerStunWaitTimeout for the existing STUN result, announces it, and
  feeds returned peers to the existing thread-safe AddSeed. The refresh loop
  runs outside the core and uses _coreLock through AddSeed.
- ESP32 / ESP32-C3: adaptx_tracker.c performs HTTPS announces in a small
  FreeRTOS task. Results are passed to app_main.c through a bounded queue;
  only the main AdaptX task calls adaptx_add_seed. STUN responses are routed
  to adaptx_ice_on_packet, and periodic STUN re-binding uses the same UDP
  socket.
- ESP-IDF uses the smaller common CA bundle. The tracker's current certificate
  chain is issued by Let's Encrypt (YE1); the common bundle is used to keep the
  ESP32-C3 image within its 1 MiB application partition.

### Configuration

Desktop options: TrackerBootstrapEnabled, TrackerAnnounceUrl,
TrackerSwarmId, and TrackerStunWaitTimeout.

ESP32 menuconfig: ADAPTX_TRACKER_ENABLE, ADAPTX_TRACKER_URL,
ADAPTX_TRACKER_SWARM_ID, ADAPTX_STUN_SERVER_IP, and
ADAPTX_STUN_SERVER_PORT.

The current implementation does not add HyperDHT, a relay, TURN, or a second
hole-punch algorithm.
