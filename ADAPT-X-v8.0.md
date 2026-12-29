# ADAPT-X v8.0 — «Wide ID: 128-bit Identity & Fractal Thread»

> Эволюция v7.2: полный переход на 128-bit NodeID / HoloID / BloomFilter.  
> Маршрутизация, крипто-якорь и loop-prevention теперь работают в 128-bit пространстве.  
> Backward-incompatible с v7.x (новый wire-формат, новые WASM экспорты).  
> **v8.0.1**: HENO v1.1 routing improvements — RTT-aware scoring, CLZ-bucket eviction, scalable topology. Tested: 200 nodes, 50/50 pairs, 169ms.

---

## 0. Что нового по сравнению с v7.2

| Аспект | v7.2 | v8.0 |
|--------|------|------|
| NodeID (крипто-якорь) | 64-bit | **128-bit** |
| HoloID (Hilbert-адрес) | 64-bit | **128-bit** |
| Bloom-фильтр (ESP32/MCU) | 64-bit, k=3 | **128-bit, k=4** |
| Bloom-фильтр (Desktop/Server) | 64-bit | **256-bit, k=4** |
| LCP метрика | `clzll(a^b)` → 0..64 | `clzll(hi^hi') + clzll(lo^lo')` → 0..128 |
| Birthday bound коллизий NodeID | 2^32 операций | **2^64 операций** |
| Bloom FPR при n=12 (ESP32) | ~48% (64-bit, k=3) | **~10% (128-bit, k=4)** |
| Bloom FPR при n=64 (Desktop) | ~72% (64-bit) | **~16% (256-bit, k=4)** |
| Wire-формат пакета | 64-bit holo в payload | **128-bit holo в payload** |
| WASM ABI для struct | inline i64 | **sret pointer (i32)** |
| Совместимость | — | ❌ breaking change |

---

## 1. Архитектура идентификаторов

### 1.1 Дуальная ID-модель (сохраняется, расширяется)

```
┌─────────────────────────────────────────────┐
│  NodeID (128-bit) — Immutable Crypto Anchor │
│  SHA-256(Ed25519_pubkey)[0:16]              │
│  Назначение: подписи, сессии, Chord ring    │
│  Никогда не меняется                        │
└─────────────────────────────────────────────┘

┌─────────────────────────────────────────────┐
│  HoloID (128-bit) — Dynamic Fractal Address │
│  K-dim Hilbert curve index (K=3 anchors)    │
│  Вычисляется из RTT к 3 anchor-узлам        │
│  Обновляется при изменении RTT > 12.5%      │
│  Назначение: маршрутизация, LCP scoring     │
└─────────────────────────────────────────────┘
```

### 1.2 Адресное пространство

| Параметр | v7.2 | v8.0 |
|----------|------|------|
| NodeID bits | 64 | **128** |
| HoloID bits | 64 | **128** |
| Hilbert позиций | 2^63 (~9.2×10^18) | **2^127 (~1.7×10^38)** |
| Chord ring size | 2^64 | **2^128** |
| Max уникальных узлов | ~4 млрд (Birthday) | **~1.8×10^19 (Birthday)** |

### 1.3 Типы C (adapt_x.h)

```c
/* 128-bit базовые типы */
typedef struct { uint64_t lo; uint64_t hi; } adaptx_id128_t;
typedef struct { uint64_t lo; uint64_t hi; } adaptx_holo128_t;

typedef adaptx_id128_t    adaptx_id_t;    /* NodeID — 128-bit */
typedef adaptx_holo128_t  adaptx_holo_t;  /* HoloID — 128-bit */

/* Bloom-фильтр: платформозависимый размер */
typedef struct { uint64_t w0; uint64_t w1; uint64_t w2; uint64_t w3; }
    adaptx_bloom256_t;

#if defined(ADAPTX_PROFILE_ESP32) || defined(ADAPTX_PROFILE_MCU_STD)
    typedef struct { uint64_t lo; uint64_t hi; } adaptx_bloom_t;  /* 128-bit */
    #define ADAPTX_BLOOM_BITS 128
#else
    typedef adaptx_bloom256_t adaptx_bloom_t;  /* 256-bit Desktop */
    #define ADAPTX_BLOOM_BITS 256
#endif

/* Вспомогательные макросы */
#define ADAPTX_HOLO_ZERO    ((adaptx_holo_t){0, 0})
#define ADAPTX_HOLO_EQ(a,b) ((a).lo == (b).lo && (a).hi == (b).hi)
#define ADAPTX_HOLO_XOR(a,b) ((adaptx_holo_t){(a).lo^(b).lo, (a).hi^(b).hi})

#if ADAPTX_BLOOM_BITS == 256
#define ADAPTX_BLOOM_EMPTY(b) ((b).w0==0 && (b).w1==0 && (b).w2==0 && (b).w3==0)
#else
#define ADAPTX_BLOOM_EMPTY(b) ((b).lo==0 && (b).hi==0)
#endif
```

---

## 2. LCP — Longest Common Prefix (128-bit)

### 2.1 Алгоритм

В v7.2 LCP = `clzll(a ^ b)` → диапазон 0..64.  
В v8.0 LCP = 128-bit расширение:

```c
static inline int adaptx_lcp(adaptx_holo_t a, adaptx_holo_t b) {
    if (a.hi != b.hi) {
        return __builtin_clzll(a.hi ^ b.hi);          /* 0..63 */
    }
    if (a.lo != b.lo) {
        return 64 + __builtin_clzll(a.lo ^ b.lo);     /* 64..127 */
    }
    return 128;  /* идентичные HoloID */
}
```

**Особенности:**
- Один CLZ на ESP32 = 1 такт → 128-bit LCP = 2-3 такта (проверка hi + clzll)
- LCP=128 означает идентичные HoloID (доставлено назначению)
- Routing dominance: `score = neighbor_lcp << 10` — диапазон расширяется до 0..131072

### 2.2 Scoring формула (v8.0)

```c
/* LCP доминирует через << 10 */
int32_t score = neighbor_lcp << 10;   /* 0..131072 */

/* XOR proximity tiebreaker (0..255) */
adaptx_holo_t xor128 = ADAPTX_HOLO_XOR(nb->holo_id, target_holo);
int xor_bits = adaptx_holo_bitlen(xor128);  /* popcount эффективного XOR */
int xor_prox = (xor_bits == 0) ? 255 : min(255, (128 - xor_bits) * 2);
score += xor_prox;

/* Ricci curvature bonus (0..50, через Bloom overlap) */
score += (node->neighbors.entries[i].curvature + 128) * 50 / 256;

/* Secondary: latency + load + reliability (0..63) */
score += (latency_score + (255 - load) + reliability) / 3 >> 2;
```

---

## 3. Bloom-фильтр: 128-bit (ESP32) / 256-bit (Desktop)

### 3.1 Мотивация расширения

| Конфигурация | FPR @ n=12 | FPR @ n=24 | FPR @ n=64 |
|:------------|:----------:|:----------:|:----------:|
| 64-bit, k=3 (v7.2) | ~48% | ~72% | ~99% |
| 128-bit, k=4 (v8.0 ESP32) | **~10%** | **~28%** | ~72% |
| 256-bit, k=4 (v8.0 Desktop) | **~2%** | **~10%** | **~16%** |

Формула FPR: `(1 - e^(-kn/m))^k`

### 3.2 Hash-функция (k=4, Knuth multiplicative)

```c
/* Вычисляет 4 независимые позиции бит для HoloID.
 * Каждый хеш смешивает lo и hi через разные константы. */
static inline void adaptx_bloom_hash_positions(
    adaptx_holo_t id,
    uint8_t* p0, uint8_t* p1, uint8_t* p2, uint8_t* p3)
{
    uint64_t h0 = id.lo ^ id.hi;
    uint64_t h1 = id.lo ^ (id.hi >> 17) ^ (id.hi << 47);
    uint64_t h2 = (id.lo >> 13) ^ id.hi;
    uint64_t h3 = (id.lo << 7)  ^ (id.hi >> 31);

    /* Финализация через константы Кнута */
    h0 = (h0 ^ (h0 >> 30)) * 0xBF58476D1CE4E5B9ULL; h0 ^= h0 >> 27;
    h1 = (h1 ^ (h1 >> 30)) * 0x94D049BB133111EBULL; h1 ^= h1 >> 27;
    h2 = (h2 ^ (h2 >> 30)) * 0xBF58476D1CE4E5B9ULL; h2 ^= h2 >> 27;
    h3 = (h3 ^ (h3 >> 30)) * 0x94D049BB133111EBULL; h3 ^= h3 >> 27;

#if ADAPTX_BLOOM_BITS == 256
    *p0 = (uint8_t)(h0 & 0xFF);   /* позиция 0..255 */
    *p1 = (uint8_t)(h1 & 0xFF);
    *p2 = (uint8_t)(h2 & 0xFF);
    *p3 = (uint8_t)(h3 & 0xFF);
#else
    *p0 = (uint8_t)(h0 & 0x7F);   /* позиция 0..127 */
    *p1 = (uint8_t)(h1 & 0x7F);
    *p2 = (uint8_t)(h2 & 0x7F);
    *p3 = (uint8_t)(h3 & 0x7F);
#endif
}
```

### 3.3 Ricci Curvature через Bloom (исправленный FP_est)

```c
/* kappa_adj = max(0, kappa_raw - FP_est), scaled by 128 */
int32_t adaptx_bloom_overlap(adaptx_bloom_t a, adaptx_bloom_t b) {
    /* pop_and, pop_or, pop_a, pop_b — через __builtin_popcountll */
    int m = ADAPTX_BLOOM_BITS;
    int32_t kappa_raw_128 = (pop_and * 128) / pop_or;
    int32_t fp_est_128    = (pop_a * pop_b * 128) / (m * m);
    int32_t kappa_adj     = kappa_raw_128 - fp_est_128;
    return kappa_adj < 0 ? 0 : kappa_adj;  /* 0..128 */
}
```

---

## 4. Wire-формат v8.0

### 4.1 Общий заголовок пакета (без изменений)

```
Offset  Size  Field
0       1     msg_type
1       1     flags
2       1     ttl
3       1     hop_count
4       4     src_id   (uint32_t — truncated NodeID для routing)
8       4     dst_id   (uint32_t — truncated NodeID)
```

> **Примечание:** `src_id`/`dst_id` в заголовке остаются 32-bit для компактности.  
> Полный 128-bit NodeID передаётся только в JOIN и при необходимости верификации.

### 4.2 Поля содержащие holo_t (теперь 16 байт вместо 8)

| Пакет | Поле | v7.2 | v8.0 |
|-------|------|------|------|
| PONG | holo_id | 8B (uint64) | **16B (holo_t)** |
| JOIN | node_id | 8B | **16B (id_t)** |
| JOIN | holo_id | 8B | **16B (holo_t)** |
| FIND_NODE_REQ | target_holo | 8B | **16B** |
| FIND_NODE_RSP | holo_id × N | 8B × N | **16B × N** |
| ROUTE | final_dst_holo | 8B | **16B** |
| RELAY_REQ | target_holo | 8B | **16B** |
| VNET_BROADCAST | src_holo | 8B | **16B** |

### 4.3 Изменение размеров пакетов

| Пакет | v7.2 | v8.0 | Δ |
|-------|------|------|---|
| PING | 16B | 16B | 0 |
| PONG | 25B | 33B | +8 |
| JOIN | 29B | 45B | +16 |
| FIND_NODE_REQ | 20B | 28B | +8 |
| NEIGHBOR_ENTRY | 16B | **24B** | +8 |
| FIND_NODE_RSP (12 соседей) | 204B | 300B | +96 |
| ROUTE (0 payload) | 32B | 40B | +8 |

> `ADAPTX_MAX_PACKET` увеличен с 256 до **512 байт** для FIND_NODE_RSP с 12 соседями.

---

## 5. Память: расчёт по профилям

### 5.1 `adaptx_neighbor_t` (24 байта, packed)

```c
typedef struct __attribute__((packed)) {
    adaptx_holo_t holo_id;   /* 16B — 128-bit Hilbert address */
    uint16_t      rtt_ema;   /* 2B  — EMA RTT в 0.1ms */
    uint16_t      last_seen; /* 2B  — секунды с загрузки */
    uint8_t       load;      /* 1B  — нагрузка 0..255 */
    int8_t        curvature; /* 1B  — Ricci κ_adj × 128 */
    uint8_t       flags;     /* 1B  — relay/gw/bidir/vnet */
    uint8_t       subnet_id; /* 1B  — подсеть */
} adaptx_neighbor_t;         /* итого: 24 байта */
```

### 5.2 RAM по профилям

| Профиль | Соседей | Bloom | RAM (v7.2) | RAM (v8.0) | Δ |
|---------|---------|-------|-----------|-----------|---|
| ESP32 | 12 | 128-bit | ~428B | **~700B** | +272B |
| MCU_STD | 24 | 128-bit | ~702B | ~1200B | +498B |
| Desktop | 64 | 256-bit | ~1500B | ~2700B | +1200B |

**ESP32 (детально, v8.0):**
```
entries[12]:         12 × 24B = 288B
nb_blooms[12]:       12 × 16B = 192B  (128-bit bloom × 12)
my_bloom:            16B
ring_position:       4B
ring_successor:      1B
overhead:            ~200B (node state, anchors, vnet)
─────────────────────────────
ИТОГО:               ~701B  (из 2KB свободного RAM ESP32)
```

### 5.3 nb_blooms — память соседей Bloom

В v8.0 `nb_blooms[N]` хранит 128-bit bloom каждого соседа для Ricci curvature:

```c
adaptx_bloom_t nb_blooms[ADAPTX_MAX_NEIGHBORS];  /* 12 × 16B = 192B на ESP32 */
```

---

## 6. Bootstrap: HoloID (без изменений алгоритма)

```c
/* HoloID = RTT-вектор → log-квантизация → 3D Hilbert → 128-bit индекс */

/* RTT квантизация */
q[i] = floor(log2(max(1, rtt_ms)) × 2^ORDER / log2(RTT_MAX));
q[i] += hash(node_id ^ axis_salt[i]) % JITTER_MAX;  /* jitter для уникальности */

/* 2D Hilbert (K=3 anchors → 2 плоскости) */
holo.hi = hilbert_2d(q[0], q[1]);   /* старшие 64 бит */
holo.lo = hilbert_2d(q[0], q[2]);   /* младшие 64 бит */
```

**В v8.0 jitter-механизм критичен**: при 128-bit пространстве коллизии почти невозможны, но для LAN-узлов с RTT=0 jitter гарантирует уникальность HoloID.

---

## 7. Security: расширение NodeID до 128-bit

### 7.1 Улучшение безопасности

| Атака | v7.2 (64-bit) | v8.0 (128-bit) |
|-------|--------------|----------------|
| Birthday collision | 2^32 ≈ 4×10^9 операций | **2^64 ≈ 1.8×10^19** |
| Sybil attack | Moderate | **Significantly harder** |
| Eclipse attack | Moderate | **Significantly harder** |
| NodeID forge | SHA-256 truncated 64-bit | **SHA-256 truncated 128-bit** |

### 7.2 NodeID генерация (v8.0)

```c
/* NodeID = первые 16 байт SHA-256(Ed25519_pubkey) */
uint8_t hash[32];
sha256(ed25519_pubkey, 32, hash);
node_id.lo = read_u64_le(hash + 0);
node_id.hi = read_u64_le(hash + 8);
```

### 7.3 Crypto: nonce (обновлён)

```c
/* Nonce 12B = [NodeID_lo_truncated(4B, BE)] || [counter(8B, LE)] */
/* В v8.0 добавляем hi xor lo для лучшего mixing: */
uint32_t id_mixed = (uint32_t)(node_id.lo ^ node_id.hi ^ (node_id.lo >> 32));
write_u32_be(nonce, id_mixed);
write_u64_le(nonce + 4, counter);
```

---

## 8. Routing: Fractal Sliding (без изменений логики)

### 8.1 Каскад стратегий (те же 6 уровней, расширенный LCP)

| Приоритет | Стратегия | Триггер | Изменения v8.0 |
|:---------:|:---------|:--------|:---------------|
| 1 | **Fractal Sliding** | Нормальный | LCP 0..128 вместо 0..64 |
| 2 | **XOR Fallback** | LCP stall 3+ хопа | 128-bit XOR |
| 3 | **Ring Successor** | XOR fails | 128-bit ring position |
| 4 | **Any Unvisited** | Нет прогресса | Bloom FPR улучшен |
| 5 | **Chord Mode** | 15+ хопов без LCP-прогресса | Та же логика |
| 6 | **Backtracking** | stuck_count < max | Без изменений |

### 8.2 Ожидаемые характеристики маршрутизации

Расширение до 128-bit не изменяет топологию сети — RTT-якоря остаются теми же. **Hop count не меняется.** Преимущества косвенные:

- **Меньше коллизий HoloID** → меньше ложных петель при routing
- **Лучший Bloom FPR** → visited_bloom точнее блокирует посещённые узлы
- **Более равномерный Hilbert** → лучшая балансировка нагрузки при 10K+ узлах

---

## 9. WASM ABI: struct через указатель

### 9.1 Правило WASM ABI для struct > 8 байт

Clang/wasm32 передаёт структуры размером > 8 байт **через указатель** (sret/byref):
- Вызывающий выделяет место в памяти
- Передаёт указатель как `i32` параметр
- Для возвращаемых struct — первый аргумент это `i32 ret_ptr`

```c
/* C сигнатура: */
adaptx_holo_t adaptx_get_holo_id(adaptx_node_t* node);

/* WASM сигнатура (фактическая): */
/* (i32 ret_ptr, i32 node_ptr) → void */
/* результат записывается по ret_ptr */
```

### 9.2 C# WasmCore (паттерн для всех struct функций)

```csharp
// Scratch buffer — статический буфер в WASM heap
// (объявлен как g_scratch_buf[256] в adapt_x_wire.c)
private int ScratchBufBase => _cachedScratchBuf ??=
    (int)Fn("adaptx_get_scratch_buf").Invoke()!;
private int ScratchPtr(int slot = 0) => ScratchBufBase + slot * 32;

// Запись 128-bit holo в WASM память
private int PutHolo(int slot, ulong lo, ulong hi = 0) {
    int ptr = ScratchPtr(slot);
    WriteU64LE(WasmMemory, ptr,     lo);
    WriteU64LE(WasmMemory, ptr + 8, hi);
    return ptr;
}

// Пример вызова adaptx_lcp:
public int Lcp(ulong aLo, ulong aHi, ulong bLo, ulong bHi)
    => (int)Fn("adaptx_lcp").Invoke(PutHolo(0, aLo, aHi), PutHolo(1, bLo, bHi))!;

// Пример вызова с sret (возвращает struct):
public (ulong lo, ulong hi) NodeGetHoloId(int nodePtr) {
    int retPtr = ScratchPtr(3);
    Fn("adaptx_get_holo_id").Invoke(retPtr, nodePtr);
    return GetHolo(3);  // читаем lo+hi из scratch
}
```

---

## 10. Совместимость и миграция

### 10.1 Breaking changes

- ❌ Wire-формат несовместим с v7.x (размеры пакетов увеличены)
- ❌ WASM экспорты изменили сигнатуры (struct → pointer)
- ❌ `adaptx_send(node, dest)` теперь принимает `adaptx_holo_t` вместо `uint64_t`
- ❌ `adaptx_get_holo_id()` возвращает `adaptx_holo_t` (struct), не `uint64_t`

### 10.2 Миграционный путь

```c
/* v7.2 код: */
uint64_t holo = 0xDEADBEEFCAFEBABE;
adaptx_send(node, holo, payload, len, now);

/* v8.0 код: */
adaptx_holo_t holo = { .lo = 0xDEADBEEFCAFEBABE, .hi = 0 };
adaptx_send(node, holo, payload, len, now);

/* Или для совместимости: */
adaptx_holo_t holo = ADAPTX_HOLO_FROM64(0xDEADBEEFCAFEBABE);
```

### 10.3 Профили компиляции

```makefile
# ESP32 (128-bit bloom):
CFLAGS += -DADAPTX_PROFILE_ESP32

# Desktop/Server (256-bit bloom):
CFLAGS += -DADAPTX_PROFILE_DESKTOP

# WASM (Desktop bloom по умолчанию):
# нет флага → ADAPTX_BLOOM_BITS=256
```

---

## 11. Сравнение v7.2 → v8.0

| Метрика | v7.2 | v8.0 |
|---------|------|------|
| NodeID collision resistance | 2^32 | **2^64** |
| HoloID space | 2^63 | **2^127** |
| LCP range | 0..64 | **0..128** |
| Bloom FPR (ESP32, n=12) | ~48% | **~10%** |
| Bloom FPR (Desktop, n=64) | ~72% | **~16%** |
| RAM (ESP32) | ~428B | **~700B** (+64%) |
| RAM (MCU_STD) | ~702B | **~1200B** (+71%) |
| CPU/hop | ~60 тактов | **~65 тактов** (+8%) |
| Max packet size | 256B | **512B** |
| Hop count (500 nodes) | 2.9 | **~2.9** (без изменений) |
| Hop count (50K nodes) | 13.5 | **~13.5** (без изменений) |
| Delivery success | 100% | **100%** |

---

## 12. Реализация: ключевые файлы

| Файл | Изменения v8.0 |
|------|----------------|
| `adapt_x.h` | 128-bit типы, `ADAPTX_BLOOM_BITS`, bloom inline-хелперы, `ADAPTX_HOLO_EQ`, `adaptx_holo_truncate32` |
| `adapt_x_scoring.c` | `adaptx_bloom_add` (k=4, Knuth hash), `adaptx_bloom_overlap` (128/256-bit) |
| `adapt_x_routing.c` | `bloom_might_contain` через хелперы из `.h`, `ADAPTX_BLOOM_EMPTY` |
| `adapt_x_neighbor.c` | `adaptx_nb_rebuild_bloom` через `adaptx_bloom_add` |
| `adapt_x_node.c` | `adaptx_send(holo_t)`, `adaptx_get_holo_id()`, finger probing через `holo.hi` |
| `adapt_x_wire.c` | Все wire функции принимают `adaptx_holo_t`, `adaptx_get_scratch_buf()` |
| `adapt_x_hilbert.c` | `adaptx_rtt_to_holoid` → 128-bit result |
| `WasmCore.cs` | sret pattern, `ScratchPtr`, `PutHolo`, `GetHolo`, все методы обновлены |

---

## Итог

ADAPT-X v8.0 — это **одно breaking-change обновление** которое одновременно:

1. Устраняет ограничение 64-bit NodeID (birthday bound 2^32 → 2^64)
2. Удваивает точность Bloom-фильтра для loop prevention
3. Расширяет Hilbert-пространство с 2^63 до 2^127 позиций
4. Сохраняет все алгоритмические преимущества v7.2 (sub-log routing, Ricci curvature, RTT-anchored HoloID)

**Накладные расходы**: +64% RAM на ESP32 (+272 байта), +8% CPU на хоп. Оба показателя в пределах допустимого при 2KB свободного RAM ESP32.

---

## 13. v8.0.1 — HENO v1.1 Routing Improvements

> Практические улучшения на основе нагрузочного тестирования при N=200 нодов.  
> Вдохновлены спецификацией HENO v1.1 (Leviathan) — Zone R/L/K/T, Q-Score, CLZ-Bucket.

### 13.1 Проблема масштабируемости (до v8.0.1)

При N=200 нодов старый алгоритм давал:
- `Fwd=147` forwards на 30 пар → избыточный forwarding из-за flood chord-шагов
- `RouteFail` при ESP32-профиле → eviction вытеснял нужных соседей
- Задержки до 732ms при 100 нодах

**Причины:**
1. Fibonacci + степени 2 + N/2 + N/3 = ~13 chord-шагов → ~5200 `AddSeed` вызовов до bootstrap → flooding OUTBOX
2. Тестовые ноды `nodes[0]` и `nodes[^1]` — случайный порядок вставки, могли быть соседями в HoloID-кольце → тест не проверял реальную маршрутизацию
3. Eviction по top-4-bits quadrant → при MAX_NEIGHBORS=8 оставлял дыры в distance-bucket coverage → RouteFail

### 13.2 Kleinberg-style Chord Topology (Zone K)

**Новый алгоритм построения топологии** (`DemoScenario.cs`):

```
Старый: Fibonacci + powers-of-2 + N/2 + N/3  → ~13 steps
Новый:  powers-of-2 only + antipodal(N/2)     → ~9 steps (log₂N)
```

**Теоретическое обоснование** (HENO §3.2):
- Zone K: P(u) ∝ 1/d(self,u) — один слот на каждый distance-bucket 2^k
- Единственная связь на расстоянии 2^k гарантирует O(log N) хопов
- Антиподальная связь N/2 = максимальный shortcut через кольцо

**Результат**: Fwd 147 → 75 (−49%), задержки 732ms → 168ms (−77%)

### 13.3 RTT-Aware Scoring — Zone R/L/K/T (adapt_x_scoring.c)

**Новая функция** `adaptx_score_with_rtt()`:

```c
int32_t adaptx_score_with_rtt(
    adaptx_holo_t current_holo, adaptx_holo_t neighbor_holo,
    adaptx_holo_t target_holo,  int32_t load, int32_t curvature,
    uint16_t rtt_ema)
{
    int32_t score = adaptx_score(...);  // базовый LCP + XOR + curvature + load

    // HENO v1.1 §2.2 Zone classification по RTT:
    if      (rtt_ema == 0)    { /* unknown — neutral */           }
    else if (rtt_ema < 20)    { score += 32;  /* Zone L — LAN  */ }
    else if (rtt_ema < 50)    { /* Zone K — Kleinberg, no penalty */ }
    else if (rtt_ema < 200)   { score -= 32;  /* Zone T — Transit */ }
    else                      { score -= 128; /* Zone R / poor  */ }

    return score;
}
```

**Используется в** `adapt_x_routing.c` Strategy 1 (Greedy LCP) вместо `adaptx_score()`.

**Эффект**: предотвращает накопление пакетов на перегруженных хопах при конкурентной нагрузке. `RouteFail=0` при N=200, 50 парах.

### 13.4 CLZ Distance-Bucket Eviction (adapt_x_neighbor.c)

**Проблема старого eviction**: top-4-bits quadrant (16 регионов) не коррелирует с XOR routing distance → при MAX_NEIGHBORS=8 и N=200 оставались дыры.

**Новый алгоритм** `adaptx_nb_find_worst()`:

```c
// Для каждого соседа вычисляем CLZ-bucket:
//   bucket = clz(XOR(self_holo, neighbor_holo))
//   bucket 0  → очень далёкий сосед (distance ≈ 2^127)
//   bucket 63 → средняя дистанция
//   bucket 127→ близкий сосед

// Защита: не выселять последнего представителя bucket
if (bucket_count[bkt] <= 1) continue;

// Eviction score: переполненный bucket + высокий RTT + высокая нагрузка
ev_score = (bucket_count[bkt] - 1) * 64 + rtt_ema + load * 16;
```

**Свойство**: каждый из 8 слотов (ESP32) покрывает уникальный CLZ-bucket → гарантированное O(log N) routing при любом N.

**Это прямая реализация HENO v1.1 §2.2 Zone K**: P(u) ∝ 1/d(self,u).

### 13.5 Масштабируемая топология (DemoScenario.cs)

**Антиподальные тестовые ноды:**
```
Старый: nodes[0] ↔ nodes[^1]  — случайный порядок, могут быть соседями
Новый:  sortedIdx[0] ↔ sortedIdx[N/2]  — максимальная XOR-дистанция в кольце
```

**Адаптивные таймауты:**
```csharp
postBootstrapMs = 5000 + (int)(Math.Log2(N) * 200)   // N=200 → ~6.5s
convergenceSec  = Math.Min(90, 15 + N / 10)           // N=200 → 35s
settleMs        = 2000 + N * 5                        // N=200 → 3s (Desktop)
```

**Параметрический тест:**
```
adaptx> multihop           → 200 нодов, 50 пар (по умолчанию)
adaptx> multihop 300       → 300 нодов, 50 пар
adaptx> multihop 300 100   → 300 нодов, 100 пар
```

### 13.6 Профили для сетей 200+ нодов

| Профиль | MAX_NEIGHBORS | OUTBOX | RAM/нод | Подходит для |
|---------|:---:|:---:|:---:|---|
| `ESP32` | 12 | 4 | **~7 KB** | до 50 нодов |
| `MCU_STD` | 24 | 16 | **~16 KB** | **50–500 нодов** ✅ |
| Desktop (WASM) | 32 | 32 | ~120 KB | симуляция |

> **Рекомендация для 200+ ESP32 в production**: профиль `MCU_STD`.  
> RAM 16 KB из 180 KB свободного heap = **8.9%** — очень комфортно.

**Точный расчёт RAM для MCU_STD (побайтово):**

```
adaptx_neighbor_t × 24:    24 × 32B  =   768 B
nb_addrs[24][6]:            24 × 6B   =   144 B
nb_addr_lens[24]:           24 × 1B   =    24 B
nb_blooms[24] (128-bit):    24 × 16B  =   384 B
neighbor_table overhead:               =    23 B
outgoing_t × 16:            16 × 521B = 8 336 B
delivered_t × 8:             8 × 520B = 4 160 B
vnet_t × 2:                            =   820 B
node_map × 32:              32 × 28B  =   896 B
punch + relay + crypto + ICE + NAT:    =   373 B
stats + identity + seeds + misc:       =   198 B
wire_buf (входящий пакет):             =   512 B
─────────────────────────────────────────────────
ИТОГО:                                 ≈ 16 638 B ≈ 16.2 KB
```

### 13.7 Результаты тестирования v8.0.1

**PC-профиль (WASM, MAX_NEIGHBORS=32):**

| Метрика | N=100 (v8.0) | N=200 (v8.0.1) |
|---------|:---:|:---:|
| Test-3 time | 733ms | **169ms** |
| Max latency | 732ms | **168ms** |
| Fwd | 147 | **75** |
| RouteFail | 0 | **0** |
| Test-3 result | 30/30 | **50/50** ✅ |

**MCU_STD профиль (MAX_NEIGHBORS=24, OUTBOX=16):**

| Метрика | N=200 |
|---------|:---:|
| Test-1 (antipodal) | ✅ PASS |
| Test-2 (bidirectional) | ✅ PASS |
| Test-3 (50 pairs) | **49–50/50** |
| RouteFail | **0** |
| Fwd | **68** |
| Max latency | **202ms** |
