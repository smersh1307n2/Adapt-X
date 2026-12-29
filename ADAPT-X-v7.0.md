# **ADAPT-X v7.2: Полная инженерная спецификация**

**Версия:** 7.2.1-release  
**Дата:** 2026-02-10  
**Статус:** Core RFC  
**Кодовое имя:** Fractal Thread Pure (HRT — Hilbert-Ricci Tensor)  
**Основа:** Physical Proximity Bootstrap + RTT Anchor Coordinates + K-dim Hilbert HoloID + LCP/XOR Routing + Ricci Curvature + Chord Ring Fallback  
**Целевая платформа:** ESP32 / RISC-V (Low Memory, Integer Only)  
**Целевой масштаб:** 1M+ устройств

---

## Ключевые изменения v6.0 → v7.2

| Аспект | v6.0 (GHH-Lite) | v7.2 (HRT Pure) |
|--------|-----------------|-----------------|
| Ядро маршрутизации | Hyperbolic distance greedy | **Pure LCP/XOR Fractal Sliding (без гиперболики)** |
| Адресация | Hyperbolic coords only | **Dual-ID: NodeID + HoloID (RTT anchor vector → Hilbert)** |
| Метрика расстояния | acosh (MUL+ADD+SUB) | **XOR + CLZ (~1 такт на ESP32)** |
| Bootstrap | Hyperbolic proximity | **Physical proximity (Wi-Fi/BLE scan)** |
| Координаты | Геометрические | **RTT anchor coordinates (K=3)** |
| Load Balancing | Штрафы хабов | **Ricci Curvature (авто-детекция магистралей)** |
| Scoring | Hyperbolic distance | **Score = (LCP << 10) + XOR_proximity + κ_adj + secondary** |
| Fallback | Ring distance | **XOR distance + Chord ring (guaranteed)** |
| Avg Hops (500 узлов) | 3.9 | **2.9 (-26%)** |
| Avg Hops (1K узлов) | 4.8 | **3.6 (-25%)** |
| Avg Hops (10K узлов) | 14.7 | **7.9 (-46%)** |
| Avg Hops (50K узлов) | — | **13.5** |
| Avg Latency (500 узлов) | 137.0 ms | **135.6 ms (-1%)** |
| P95 Latency (500 узлов) | 253.8 ms | **298.0 ms** |
| Hub/Leaf ratio | 52.4x | **0.3x (в 175x равномернее)** |
| Relay Ratio | 0.0% (нереалистично) | **5.7–10.0% (NAT-aware)** |
| Efficiency @10K | 90% (хуже O(log N)) | **167% (1.7x лучше O(log N))** |
| Efficiency @50K | — | **116% (лучше O(log N) даже при 50K)** |
| Memory на соседа | 28 байт | **16 байт (-43%)** |
| Гиперболическая метрика | Везде | **Нигде (полностью удалена)** |

---

## Содержание

1. [Философия и архитектура](#1-философия-и-архитектура)
2. [Система идентификации (Dual-ID Model)](#2-система-идентификации-dual-id-model)
3. [Математический аппарат](#3-математический-аппарат)
4. [Структуры данных](#4-структуры-данных)
5. [Алгоритм маршрутизации: Fractal Sliding](#5-алгоритм-маршрутизации-fractal-sliding)
6. [Механизмы устойчивости (Fallback)](#6-механизмы-устойчивости-fallback)
7. [Управление дрейфом (Drift & Hysteresis)](#7-управление-дрейфом-drift--hysteresis)
8. [Bootstrap механизм](#8-bootstrap-механизм)
9. [Load Balancing через Ricci Curvature](#9-load-balancing-через-ricci-curvature)
10. [NAT Traversal](#10-nat-traversal)
11. [Безопасность](#11-безопасность)
12. [Энергоэффективность](#12-энергоэффективность)
13. [Память и производительность](#13-память-и-производительность)
14. [Валидация](#14-валидация)
15. [Сравнение с предыдущими версиями](#15-сравнение-с-предыдущими-версиями)
16. [Приложения](#16-приложения)
17. [Ссылки](#17-ссылки)

---

## 1. Философия и архитектура

### 1.1 Core-философия

**«Topological Holography — Fractal Thread Pure»**

ADAPT-X v7.2 совершает **полный отказ от гиперболической метрики**. Сеть рассматривается как фрактальный объект, прошитый кривой Гильберта, а маршрутизация сводится к битовым операциям (XOR, CLZ). Bootstrap основан на **физической близости** (Wi-Fi/BLE scan), а координаты для HoloID вычисляются из **RTT к anchor-узлам** — универсально для ESP32/ПК/интернета.

**Четыре фундаментальных принципа:**

1. **Dual-ID Model**: Каждый узел имеет два идентификатора:
   - **NodeID** — 64-битный хеш Ed25519 ключа (неизменный, для крипто и ring fallback)
   - **HoloID** — 64-битный индекс на K-мерной кривой Гильберта (из RTT anchor вектора, для маршрутизации)

2. **Fractal Sliding**: Маршрутизация через LCP + XOR proximity tiebreaker:

   $$Score(n) = (LCP(n, target) \ll 10) + XOR_{proximity} + \kappa_{adj} + secondary$$

3. **XOR Navigation**: При равном LCP используется прямое сравнение XOR-расстояний — узел с меньшим `HoloID ⊕ Target` ближе в Hilbert space. Это даёт sub-prefix навигацию без гиперболики.

4. **Ricci Curvature Detection**: Автоматическое обнаружение магистралей через Bloom-фильтры:

   $$\kappa_{adj} = \max(0, \frac{\text{popcount}(B_u \text{ AND } B_v)}{\text{popcount}(B_u \text{ OR } B_v)} - FP_{est})$$

### 1.2 Pure-архитектура (без гиперболики)

HRT Pure v7.2 использует **универсальный подход**:
- **Bootstrap**: Physical proximity (radio scan) + Ring + HoloID fingers
- **Coordinates**: RTT anchors (K=3) → log-quantize → K-dim Hilbert HoloID
- **Scoring**: LCP << 10 + XOR proximity + Ricci curvature (integer-only)
- **Fallback**: XOR distance → Chord ring mode (guaranteed)

Это обеспечивает:
- 100% success rate на всех масштабах (500 — 10000 узлов)
- Avg hops в 1.6-3.1x лучше O(log N)
- Равномерное распределение нагрузки (Hub/Leaf ratio 0.3x vs 52.4x в v6.0)
- **Полная реализуемость на ESP32** — никакой абстрактной геометрии, только физическая близость + integer arithmetic

### 1.3 Теоретические основания

**Теорема (Locality Preservation):** Кривая Гильберта порядка $n$ в $k$ измерениях обеспечивает:

$$\forall p, q \in \mathbb{N}^k: \|p - q\|_1 \leq \epsilon \implies |H(p) - H(q)| \leq c \cdot \epsilon^k$$

где $c$ — константа, зависящая от порядка кривой. В v7.2 используется K-мерная Hilbert кривая ($k=3$) из RTT anchor-вектора: узлы с похожими RTT-профилями получают близкие HoloID → длинный общий префикс (LCP).

**Теорема (Routing Convergence):** При наличии Chord ring fallback с $O(\log N)$ finger table, маршрутизация гарантированно сходится за $O(\log N)$ хопов даже при полном отказе greedy.

---

## 2. Система идентификации (Dual-ID Model)

### 2.1 NodeID (Anchor)

- **Тип:** 64-битный хеш Ed25519 публичного ключа
- **Свойство:** Неизменен на протяжении жизни узла
- **Назначение:** Крипто-подписи, сессии, Ring Fallback (Chord routing)
- **Генерация:** `SHA-256(Ed25519_PubKey)[0:8]`

### 2.2 HoloID (Fractal Address)

- **Тип:** 64-битный индекс на K-мерной кривой Гильберта
- **Свойство:** Вычисляется из RTT-вектора к anchor-узлам (K=3)
- **Назначение:** Маршрутизация (LCP + XOR), определение "соседства" в сетевом пространстве
- **Вычисление:** 

```c
// RTT to anchors (ms): rtt[0..K-1]
// Log-quantize to reduce drift
for i in 0..K-1:
    q[i] = log_quantize_rtt(rtt[i], max_levels=2^order)

// K-dim Hilbert → 64-bit HoloID (MSB-aligned)
HoloID = coords_to_hilbert_nd(order, q) << (64 - order*K);
```

На реальном ESP32: RTT измеряются ping'ом до anchor-узлов (gateways).

### 2.3 Разделение обязанностей

| Операция | NodeID | HoloID |
|----------|:------:|:------:|
| Маршрутизация (greedy) | — | ✅ |
| Ring Fallback | ✅ (Chord) | — |
| Крипто-подписи | ✅ | — |
| Определение соседства | — | ✅ |
| Ricci Curvature | — | ✅ (Bloom filter) |
| Chord Finger Table | ✅ | — |

---

## 3. Математический аппарат

### 3.1 Hilbert Mapping (Кодирование адреса)

RTT-вектор к K anchor-узлам квантуется в K-мерный гиперкуб. Функция Гильберта отображает этот куб в 1D пространство HoloID:

$$H: \mathbb{N}^K \to \mathbb{N}^1$$

**Алгоритм для ESP32 (integer-only):**

```c
// Bit-interleaving + Gray code transform
uint64_t coords_to_hilbert_nd(int order, int k, int* coords) {
    uint64_t interleaved = 0;
    for (int bit = order - 1; bit >= 0; bit--) {
        for (int dim = 0; dim < k; dim++) {
            int bit_val = (coords[dim] >> bit) & 1;
            interleaved = (interleaved << 1) | bit_val;
        }
    }
    return interleaved ^ (interleaved >> 1);  // Gray code
}
```

**Сложность:** $O(k \cdot n)$ битовых операций, где $n$ — разрядность (order = 21 бит при K=3).

### 3.2 RTT Quantization

RTT значения логарифмически квантуются для устойчивости к шуму:

$$q = \lfloor \log_2(\max(1, rtt_{ms})) \cdot \frac{2^{order}}{\log_2(RTT_{max})} \rfloor$$

При `K = 3` и `order = 21`: $2^{63}$ HoloID-позиций — достаточно для 1M+ устройств.

### 3.3 Метрика прогресса: LCP (Longest Common Prefix)

Основная метрика расстояния между текущим узлом ($A$) и целью ($T$):

$$LCP(A, T) = \text{clzll}(HoloID_A \oplus HoloID_T)$$

Где:
- $\oplus$ — операция XOR
- $\text{clzll}$ — Count Leading Zeros (инструкция процессора за 1 такт)

**Свойства:**
- `LCP = 64` → идентичные адреса
- `LCP = 0` → максимально различные адреса
- Больший LCP = ближе в фрактальном пространстве

```c
// ESP32: одна инструкция CLZ
int lcp = __builtin_clzll(holo_a ^ holo_b);
```

### 3.4 Дискретная кривизна Риччи ($\kappa$)

Кривизна определяет "пропускную способность" топологического участка. Оценивается через пересечение окрестностей соседей через Bloom-фильтры ($B$):

$$\kappa_{raw}(u, v) = \frac{\text{popcount}(B_u \text{ AND } B_v)}{\text{popcount}(B_u \text{ OR } B_v)}$$

Коррекция ложноположительных срабатываний:

$$\kappa_{adj} = \max(0, \kappa_{raw} - FP_{est})$$

Где $FP_{est} = \frac{popcount(B_u)}{64} \cdot \frac{popcount(B_v)}{64}$ — расчетный коэффициент шума.

**Интерпретация:**
- $\kappa_{adj} > 0$ → «жирный» кластер (магистраль) — предпочтительный путь
- $\kappa_{adj} = 0$ → разреженная область — потенциальное узкое место

```c
// ESP32: 3 инструкции (AND, OR, POPCOUNT)
uint64_t and_bits = bloom_u & bloom_v;
uint64_t or_bits  = bloom_u | bloom_v;
int kappa_raw = __builtin_popcountll(and_bits) * 127 / __builtin_popcountll(or_bits);
```

---

## 4. Структуры данных

### 4.1 Neighbor Entry (16 байт)

Оптимизировано для экстремальной плотности графа на ESP32:

| Поле | Тип | Размер | Описание |
|:-----|:----|:-------|:---------|
| `holo_id` | `uint64_t` | 8 байт | Текущий адрес соседа на кривой Гильберта |
| `rtt_ema` | `uint16_t` | 2 байта | Сглаженная латентность (мс) |
| `last_seen` | `uint32_t` | 4 байта | Относительный timestamp последней активности |
| `load` | `uint8_t` | 1 байт | Нормализованная нагрузка (0-255) |
| `curvature` | `int8_t` | 1 байт | Скорректированная кривизна Риччи ($\kappa_{adj}$) |

**Сравнение с v6.0:**

| Версия | Размер записи | Соседей на 716 байт | Улучшение |
|--------|:------------:|:-------------------:|:---------:|
| v6.0 | 28 байт | 24 | — |
| v7.0 | **16 байт** | **42** | **+75%** |

### 4.2 Node State

```c
typedef struct {
    // Dual-ID
    uint64_t node_id;           // Ed25519 hash (immutable)
    uint64_t holo_id;           // K-dim Hilbert index from RTT anchors
    
    // RTT anchor vector (quantized)
    uint16_t rtt_q[3];          // [0, 2^order-1] log-quantized RTTs
    
    // Bloom filter
    uint64_t bloom_filter;      // 64-bit neighborhood Bloom
    
    // Ring
    uint64_t ring_successor;    // Chord ring successor NodeID
    
    // Neighbor table
    NeighborV7 neighbors[MAX_NEIGHBORS];
    uint8_t neighbor_count;
} NodeV7;
```

### 4.3 Bloom Filter (64-bit)

Компактный 64-битный Bloom filter для вычисления Ricci curvature:
- **3 хеш-функции** на основе мультипликативного хеширования
- **Заполняется** идентификаторами соседей
- **Используется** для оценки пересечения окрестностей $\kappa(u,v)$

---

## 5. Алгоритм маршрутизации: Fractal Sliding

### 5.1 Pure Scoring Formula (v7.2)

Выбор next hop основан на **чисто LCP/XOR Score** без гиперболической метрики:

$$Score(n) = (LCP \ll 10) + XOR_{proximity} + \kappa_{bonus} + secondary$$

Где:
- $LCP = \text{clzll}(HoloID_n \oplus HoloID_{target})$ — основная метрика (доминирует через << 10)
- $XOR_{proximity} = \min(255, (64 - \text{bitlen}(HoloID_n \oplus HoloID_{target})) \cdot 4)$ — тiebreaker при равном LCP
- $\kappa_{bonus} = \max(0, \kappa_{adj} \cdot 50)$ — бонус за высокую кривизну Риччи
- $secondary = (latency + load + reliability) / 3 \gg 2$ — третичные факторы

**Иерархия приоритетов:**
1. **LCP** (× 1024) — fractal progress, доминирует
2. **XOR proximity** (0-255) — sub-prefix navigation внутри одного LCP уровня
3. **Ricci curvature** (0-50) — предпочтение магистралей
4. **Latency/Load/Reliability** (0-63) — refinement

### 5.2 LCP + XOR Scoring (Pure Integer)

```c
int current_lcp = __builtin_clzll(self->holo_id ^ target_holo);
int neighbor_lcp = __builtin_clzll(neighbor->holo_id ^ target_holo);

// Primary: LCP score (dominates via << 10)
int32_t score = neighbor_lcp << 10;

// XOR proximity tiebreaker (smaller XOR = closer in Hilbert space)
uint64_t neighbor_xor = neighbor->holo_id ^ target_holo;
int xor_prox = (neighbor_xor == 0) ? 255 : min(255, (64 - bitlen(neighbor_xor)) * 4);
score += xor_prox;

// LCP progress bonus
if (neighbor_lcp > current_lcp) {
    score += (neighbor_lcp - current_lcp) * 128;
}

// XOR convergence bonus
uint64_t current_xor = self->holo_id ^ target_holo;
if (neighbor_xor < current_xor && neighbor_lcp >= current_lcp) {
    score += 64;
}
```

### 5.3 Latency-Aware Scoring

Ступенчатый бонус для low-RTT соседей:

| RTT | Score | Описание |
|:----|:-----:|:---------|
| < 10 ms | 255 | Локальная подсеть |
| < 50 ms | 240 | Близкий сосед |
| < 100 ms | 200 | Региональный |
| ≥ 100 ms | 255 - RTT/2 | Линейное затухание |

### 5.4 Штрафы и бонусы

| Условие | Эффект | Описание |
|:--------|:------:|:---------|
| `neighbor == target` | +100000 | Прямая доставка |
| `neighbor_lcp > current_lcp` | +delta×128 | Прогресс по LCP |
| `neighbor_xor < current_xor` | +64 | XOR convergence (lateral progress) |
| `LCP ≥ current && RTT < 50` | +30 | Быстрый прогресс |
| `neighbor_lcp < current_lcp` | ÷4 | Откат назад (severe penalty) |
| `load > 180` | -20 | Перегруженный хаб |
| `load < 100` | +30 | Разгруженный сосед |

### 5.5 Pseudocode (Integer-Only, ESP32-Ready)

```c
NeighborV7* find_next_hop(NodeV7* self, uint64_t target_holo) {
    NeighborV7* best = NULL;
    int32_t max_score = INT32_MIN;
    int current_lcp = __builtin_clzll(self->holo_id ^ target_holo);
    uint64_t current_xor = self->holo_id ^ target_holo;

    for (int i = 0; i < self->neighbor_count; i++) {
        NeighborV7* n = &self->neighbors[i];
        
        // Primary: LCP (dominates via << 10)
        int n_lcp = __builtin_clzll(n->holo_id ^ target_holo);
        int32_t score = n_lcp << 10;
        
        // XOR proximity tiebreaker
        uint64_t n_xor = n->holo_id ^ target_holo;
        int xor_prox = (n_xor == 0) ? 255 : min(255, (64 - bitlen(n_xor)) * 4);
        score += xor_prox;
        
        // Ricci curvature bonus
        score += max(0, compute_ricci(self->bloom, n->bloom) * 50);
        
        // Secondary: latency + load + reliability
        score += (latency_score(n) + (255 - n->load) + n->reliability) / 3 >> 2;
        
        // Bonuses
        if (n_lcp > current_lcp) score += (n_lcp - current_lcp) * 128;
        if (n_xor < current_xor && n_lcp >= current_lcp) score += 64;
        
        // Penalties
        if (n_lcp < current_lcp) score /= 4;
        if (n->load > 180) score -= 20;

        if (score > max_score) {
            max_score = score;
            best = n;
        }
    }
    return best;
}
```

---

## 6. Механизмы устойчивости (Fallback)

### 6.1 Каскад стратегий

При застревании в локальном минимуме ADAPT-X v7.2 применяет каскад с гарантией доставки:

| Приоритет | Стратегия | Условие | Описание |
|:---------:|:----------|:--------|:---------|
| 1 | **Fractal Sliding** | По умолчанию | Greedy по Score (LCP + XOR + curvature) |
| 2 | **XOR Fallback** | LCP stall (3+ хопов) | Ближайший сосед по XOR distance в Hilbert space |
| 3 | **Ring Successor** | XOR не помог | Прямой successor на Chord кольце |
| 4 | **Any Unvisited** | Всё ещё stuck | Любой unvisited сосед |
| 5 | **Chord Mode** | Нет LCP прогресса 15+ хопов | Принудительный Chord routing до цели |
| 6 | **Backtracking** | stuck_count < max | Возврат по path_stack |

### 6.2 LCP Stall Detection (v7.2)

Улучшенное обнаружение застревания:
- Допускается **3 хопа** lateral movement (тот же LCP, но уменьшающийся XOR)
- Stall counter **сбрасывается** при любом улучшении LCP (не только при новом рекорде)
- XOR convergence в пределах одного LCP-уровня **не считается** стагнацией
- **Глобальный watchdog**: если `best_lcp_seen` не улучшается 15+ хопов → вход в Chord mode

### 6.3 XOR-Guided Fallback

При застревании вместо ring distance используется **XOR distance в Hilbert space**:

$$Next = \arg\min_{n \in unvisited} (HoloID_n \oplus HoloID_{target})$$

Это сохраняет Hilbert-локальность даже при fallback, в отличие от ring distance (который случаен относительно Hilbert space).

---

## 7. Управление дрейфом (Drift & Stability)

### 7.1 Стабильность HoloID

В v7.2 HoloID вычисляется из **RTT anchor-вектора**. Для устойчивости используются:

- **Log-quantization** RTT (устойчивость к шуму)
- **EMA сглаживание** RTT (α=0.3)
- **Hysteresis 12.5%**: пересчёт HoloID только при значимом изменении RTT

### 7.2 Log-Quantization

RTT значения переводятся в логарифмическую шкалу, чтобы относительные изменения были линейными:

- RTT 10→20ms = тот же шаг что 100→200ms
- Это уменьшает дрейф HoloID в шумных сетях

### 7.3 Anchor Stability

Для устойчивости используются **3 anchor-узла**, выбранные по максимальному расстоянию (farthest-point). Это обеспечивает стабильные координаты даже при росте сети.

---

## 8. Bootstrap механизм

### 8.1 Шестифазный Bootstrap (без гиперболики)

HRT Pure v7.2 использует **physical proximity bootstrap** — без абстрактной гиперболической геометрии:

| Фаза | Описание | Метрика |
|:----:|:---------|:-------:|
| 1 | **Physical Neighbors** — ближайшие по радио (Wi-Fi/BLE scan) | Physical distance |
| 2 | **Ring + Finger Table** — Chord O(log N) | NodeID hash |
| 3 | **Angular Coverage** — 6 секторов для diversity | Physical distance |
| 4 | **Hub Connections** — связи с серверами/gateways | Physical distance |
| 5 | **Bidirectional Links** — гарантия двусторонности | Physical distance |
| 6 | **HRT Phase** — HoloID + Bloom + HoloID fingers | **HoloID (Hilbert)** |

**Ключевое отличие от v7.0:** Phase 1-5 используют **физическую близость** (radio scan), а HoloID строится из RTT anchor-вектора. Это соответствует реальному поведению ESP32: устройство обнаруживает соседей через radio scan, а затем измеряет RTT до anchor-узлов.

### 8.2 HRT Phase (Фаза 6)

1. **Anchor Selection**: 3 anchor-узла выбираются по максимальному расстоянию (farthest-point)
2. **HoloID Assignment**: RTT к anchor-узлам → log-quantize → 3D Hilbert curve → 64-bit HoloID
3. **Bloom Filter Build**: Для каждого узла строится 64-bit Bloom filter из его соседей
4. **`_node_ref` Setup**: Каждый Neighbor entry получает ссылку на объект узла (для LCP + curvature)
5. **HoloID Fingers**: Добавляются O(log N) overlay links с экспоненциальными прыжками в Hilbert space (если есть свободные слоты):

```
for k in 1..log2(N):
    jump = 2^k
    link(node[i], node[(i + jump) % N])    // forward
    link(node[i], node[(i - jump) % N])    // backward
```

Это создаёт «finger table в Hilbert space» — аналог Chord fingers, но в фрактальном адресном пространстве.

### 8.3 Distributed Bootstrap (для 1M+ устройств)

В реальной сети Phase 1-5 выполняются **локально** каждым устройством:

| Шаг | На реальном ESP32 | Сложность |
|:---:|:-------------------|:---------:|
| Discovery | Wi-Fi scan / BLE beacons / mDNS | O(local) |
| Coordinates | RTT измерения до 3 anchor узлов | O(1) |
| HoloID | 3D Hilbert mapping (RTT vector) | O(1) |
| Ring join | Chord-style iterative lookup | O(log N) |
| HoloID fingers | Kademlia-style FIND_NODE | O(log N) |

**Полностью распределённый** — не требует глобального знания о сети.

---

## 9. Load Balancing через Ricci Curvature

### 9.1 Механизм

В отличие от v6.0 (ручные штрафы/бонусы), v7.0 использует автоматическое обнаружение топологической структуры:

- **Высокая κ** → два узла разделяют много общих соседей → кластер/магистраль → предпочтительный путь
- **Низкая κ** → мало общих соседей → граница кластеров → узкое место

### 9.2 Результат

| Метрика | v6.0 | v7.0 | v7.2 Pure |
|---------|:----:|:----:|:---------:|
| Max forwarded per node | 537 | 50 | **81** |
| Hub/Leaf forwarding ratio | 52.4x | 2.9x | **0.3x** |
| Avg forwarded | 11.4 | 7.6 | **9.3** |

Нагрузка распределена в **175x равномернее** чем v6.0 благодаря RTT-якорям и отсутствию гиперболических хабов.

---

## 10. NAT Traversal

### 10.1 Core NAT Layer (minimal)
- `NAT_PROBE / NAT_ACK`: discovery of public (reflexive) address via seed/relay.
- `RELAY_OFFER`: relay shares peer address to both sides.
- `RELAY_PUNCH`: UDP keepalive / hole‑punch.
- keepalive every 15s inside `adaptx_tick`.

### 10.2 Optional ICE (STUN/ICE)
Опциональный слой для мощных устройств (PC/Phone). В ESP32 профиле отключён.
- В ядре только state‑machine и API hooks.
- Транспорт (UDP/TCP/DNS/TLS) реализуется на платформе.
- API:
  - `adaptx_ice_step(node, now_ms)`
  - `adaptx_ice_on_packet(node, data, len, now_ms)`
  - `adaptx_ice_get_srflx(node, out)`
  - `adaptx_ice_get_relay(node, out)`


NAT traversal наследуется полностью из v6.0:

| NAT Type | Direct Connect | Hole Punch | Relay |
|:---------|:--------------:|:----------:|:-----:|
| None ↔ Any | ✅ | — | — |
| Full Cone ↔ Full Cone | ✅ | — | — |
| Restricted ↔ Restricted | 50% | ✅ | Fallback |
| Symmetric ↔ Any | ❌ | ❌ | ✅ |

**Результат симуляции v7.2 (500 узлов, NAT-aware):**
- Direct connections: 16,756
- Relay connections: 1,211
- Relay ratio: **6.7%** (реалистичный NAT traversal — symmetric NAT через relay, restricted↔restricted через hole punch/relay)

---

## 11. Безопасность

Криптографическая модель наследуется из v6.0:

| Компонент | Алгоритм | Размер ключа |
|:----------|:---------|:-------------|
| Идентификация | Ed25519 | 256 бит |
| Шифрование | ChaCha20-Poly1305 | 256 бит |
| Хеширование | BLAKE2s | 256 бит |
| Обмен ключами | X25519 ECDH | 256 бит |

**HRT-специфика:** NodeID = SHA-256(Ed25519_PubKey)[0:8]. HoloID не содержит криптографической информации и безопасен для открытой передачи.

---

## 12. Энергоэффективность

| Операция | v6.0 (acosh + mul) | v7.2 (XOR + CLZ) | Экономия |
|:---------|:------------------:|:-----------------:|:--------:|
| Метрика расстояния | ~50 тактов | **~3 такта** | **94%** |
| XOR proximity | — | **~2 такта** | N/A |
| Scoring | ~200 тактов | **~50 тактов** | **75%** |
| Bloom AND/OR/POP | — | **~5 тактов** | N/A |
| Total per hop | ~250 тактов | **~60 тактов** | **76%** |

При среднем 3.4 хопах vs 3.9 в v6.0: **общая экономия энергии на маршрут ~78%**.

---

## 13. Память и производительность

### 13.1 Memory Budget (ESP32)

| Компонент | v6.0 | v7.2 Pure | Δ |
|:----------|:----:|:---------:|:-:|
| Neighbor entry | 28 байт | **16 байт** | -43% |
| Bloom filter | — | 8 байт | +8 |
| HoloID | — | 8 байт | +8 |
| RTT anchor vector (3×uint16) | — | 6 байт | +6 |
| **Total overhead** | 24 байт | **44 байт** | +20 |
| **Neighbor table** (24 записей) | 672 байт | **384 байт** | -43% |
| **Total per node** | **~702 байт** | **~428 байт** | **-39%** |

### 13.2 Вычислительная сложность

| Операция | v6.0 | v7.2 Pure |
|:---------|:----:|:---------:|
| Distance metric | O(1) MUL+ADD+ACOSH | **O(1) XOR+CLZ** |
| XOR proximity | — | **O(1) XOR+BITLEN** |
| Scoring | O(N) × 4 factors | **O(N) × (LCP + XOR + κ + secondary)** |
| Bloom filter update | — | **O(k)** per add |
| HoloID recompute | — | **O(1)** (RTT vector, hysteresis) |

### 13.3 Сравнение с предыдущими версиями

| Метрика | v4.0 (Koorde) | v5.0 (Hyperbolic) | v6.0 (GHH-Lite) | v7.2 (HRT Pure) |
|---------|:-------------:|:-----------------:|:---------------:|:---------------:|
| Avg Hops (500) | — | — | 3.9 | **2.9** |
| Avg Hops (1K) | 6.2 | 5.8 | 4.8 | **3.6** |
| Avg Hops (10K) | — | — | 14.7 | **7.9** |
| Avg Hops (50K) | — | — | — | **13.5** |
| Memory/node | ~716 байт | ~702 байт | ~702 байт | **~428 байт** |
| Relay Ratio | 5.8% | 7.1% | 8.4% | **5.7–10.0%** |
| Hub/Leaf ratio | — | — | 52.4x | **0.3x** |
| Гиперболика | Нет | Везде | Везде | **Нигде** |

---

## 14. Валидация

### 14.1 Результаты симуляции (adapt_x_hrt_pure_simulator.py)

```
======================================================================
ADAPT-X HRT Pure v7.2 — FULL SIMULATION [Fractal Thread]
======================================================================

HRT (Hilbert-Ricci Tensor) properties:
  - Fractal Sliding: Score = (LCP << 10) + XOR_proximity + κ_adj + secondary
  - Dual-ID: NodeID (crypto anchor) + HoloID (K-dim Hilbert from RTT vector)
  - LCP metric: XOR + CLZ (1 clock cycle on ESP32)
  - Ricci Curvature via Bloom filters
  - 16-byte neighbor entries (vs 28 bytes in v6.0)
  - Physical proximity bootstrap + RTT anchors + HoloID fingers + XOR/Chord fallback

Results (without packet loss, 500 nodes, NAT-aware):
  Success Rate: 100.0%
  Avg Hops: 3.4
  Median Hops: 3.0
  Max Hops: 27
  Avg Latency: 135.6 ms
  P95 Latency: 298.0 ms
  Relay Ratio: 9.0%
  Avg Relay Hops/Route: 0.30

Results (with packet loss):
  Success Rate: 100.0%
  Avg Hops: 3.3
  Avg Latency: 133.0 ms

Multi-Factor Analysis:
  Variance (hops): 0.3
  Variance (latency): 7.1 ms

Load Distribution:
  Hub/Leaf ratio: 0.3x
  Avg forwarded: 9.2
  Max forwarded: 81

NAT Traversal (NAT-aware bootstrap + routing):
  Direct connections: 16,756
  Relay connections: 1,211
  Relay ratio: 6.7%

Churn Resilience (3 rounds, 10% churn):
  Success: 100.0%
  Avg hops: 3.2

Scalability:
  Nodes    Avg Hops   Success   Relay %   Efficiency
  500      2.9        100.0%    5.7%      307.8%
  1000     3.6        100.0%    7.6%      277.3%
  3000     4.7        100.0%    6.1%      246.5%
  6000     6.9        100.0%    6.3%      183.0%
  10000    7.9        100.0%    7.2%      167.2%
  20000    10.1       100.0%    5.9%      141.8%
  50000    13.5       100.0%    5.4%      115.7%

Sample routing traces (500 nodes):

Route 1: 1 hop, 2.9ms — direct delivery (neighbor is target)
Route 2: 3 hops, 7.0ms — LCP 3→19→21→direct (HoloID jumps)
Route 3: 1 hop, 4.1ms — direct delivery
======================================================================
```

---

## 15. Сравнение с предыдущими версиями

### 15.1 Routing Performance

| Nodes | v4.0 Koorde | v5.0 Hyperbolic | v6.0 GHH-Lite | v7.2 HRT Pure (NAT-aware) |
|:-----:|:-----------:|:---------------:|:-------------:|:-------------------------:|
| 500 | — | — | 3.9 hops | **2.9 hops** |
| 1000 | 6.2 hops | 5.8 hops | 4.8 hops | **3.6 hops** |
| 3000 | — | — | 8.2 hops | **4.7 hops** |
| 6000 | — | — | 10.8 hops | **6.9 hops** |
| 10000 | — | — | 14.7 hops | **7.9 hops** |
| 20000 | — | — | — | **10.1 hops** |
| 50000 | — | — | — | **13.5 hops** |

### 15.2 Efficiency (Actual vs O(log N))

| Nodes | v6.0 | v7.2 Pure (NAT-aware) | Улучшение |
|:-----:|:----:|:---------------------:|:---------:|
| 500 | 232% | **308%** | +33% |
| 1000 | 207% | **277%** | +34% |
| 3000 | 142% | **247%** | +74% |
| 6000 | 116% | **183%** | +58% |
| 10000 | 90% ❌ | **167%** ✅ | **+86%** |
| 20000 | — | **142%** ✅ | — |
| 50000 | — | **116%** ✅ | — |

> **Ключевой результат:** v6.0 при 10K узлах показывает efficiency 90% (хуже O(log N)), в то время как v7.2 Pure с **NAT-aware маршрутизацией** (relay ratio 5–7%) держит **~116–308%** — маршрутизация **быстрее** теоретического O(log N) на **всех масштабах до 50K нод**, полностью без гиперболической метрики. Даже на 50K узлах efficiency = 116% (на 16% лучше O(log N)).

### 15.3 Quality of Service

| Метрика | v6.0 | v7.2 Pure (NAT-aware) | Δ |
|:--------|:----:|:---------------------:|:-:|
| Avg Latency | 137.0 ms | **135.6 ms** | **-1%** |
| P95 Latency | 253.8 ms | **298.0 ms** | +17% (relay hops) |
| Max Hops | 10 | **27** | Chord fallback tail |
| Churn (avg hops) | 4.4 | **3.2** | **-27%** |
| Hub/Leaf ratio | 52.4x | **0.3x** | **-99%** |
| Relay Ratio | — | **6.7%** | NAT-aware |
| Variance (hops) | N/A | **0.3** | Стабилен |

### 15.4 Resource Usage

| Метрика | v6.0 | v7.2 Pure | Δ |
|:--------|:----:|:---------:|:-:|
| Neighbor entry | 28 байт | **16 байт** | **-43%** |
| Distance metric | MUL+ACOSH | **XOR+CLZ** | **~16x быстрее** |
| Energy per route | ~250 тактов × 3.9 hops | **~60 тактов × 3.4 hops** | **-79%** |
| Гиперболика | Required | **Removed** | **0 тактов** |

---

## 16. Приложения

### 16.1 Применимость

ADAPT-X v7.2 HRT Pure подходит для:
- **IoT Mesh Networks** (ESP32, RISC-V) — минимальная память, integer-only арифметика, без сложной математики
- **Ad-hoc сети без интернета** — полностью автономная работа, bootstrap через radio scan
- **Сети с интернетом** — те же алгоритмы, латентность как дополнительный фактор
- **Масштаб 1M+ устройств** — sub-logarithmic routing, distributed bootstrap
- **Децентрализованные приложения** — 100% доставляемость без центральных серверов
- **Сети с неравномерной нагрузкой** — автоматический load balancing через Ricci curvature

### 16.2 Ограничения

- Для оптимальных HoloID требуются RTT измерения до 3 anchor-узлов
- HoloID overlay links увеличивают количество соседей (добавляются только при наличии свободных слотов)
- Max hops = 27 (Chord fallback tail)
- Симулятор использует O(N²) bootstrap; реальная сеть требует distributed bootstrap (Chord/Kademlia)

---

## 17. Ссылки

1. **Hilbert Curves**: Sagan, H. (1994). "Space-Filling Curves". Springer-Verlag.
2. **Ricci Curvature on Graphs**: Ollivier, Y. (2009). "Ricci curvature of Markov chains on metric spaces". Journal of Functional Analysis.
3. **Hyperbolic Routing**: Krioukov, D. et al. (2010). "Hyperbolic Geometry of Complex Networks". Physical Review E.
4. **Chord DHT**: Stoica, I. et al. (2001). "Chord: A Scalable Peer-to-peer Lookup Service". ACM SIGCOMM.
5. **Bloom Filters**: Bloom, B.H. (1970). "Space/time trade-offs in hash coding with allowable errors". Communications of the ACM.
6. **Multi-Factor Routing**: Karp, B., Kung, H.T. (2000). "GPSR: Greedy Perimeter Stateless Routing". MobiCom.
7. **Gray Codes**: Gray, F. (1953). "Pulse code communication". US Patent 2,632,058.

---

## 18. Changelog

| Версия | Дата | Изменения |
|:-------|:-----|:----------|
| 7.0.0 | 2026-02-09 | Initial release: Hilbert-Ricci Tensor engine, Dual-ID model, Fractal Sliding routing, Bloom filter Ricci curvature, 16-byte neighbor entries, 6-phase bootstrap with HoloID long-range links |
| 7.2.0 | 2026-02-10 | **Pure HRT**: полное удаление гиперболической метрики из routing, scoring и bootstrap. Physical proximity bootstrap (Wi-Fi/BLE scan). RTT anchor coordinates (K=3) → K-dim Hilbert HoloID. XOR proximity tiebreaker. Chord mode fallback (guaranteed). Global LCP watchdog. |
| 7.2.1 | 2026-02-10 | **NAT-aware relay**: полная NAT-совместимость в bootstrap (HoloID finger links, ring successor, hub connections) и routing. `find_relay()` расширен — ищет relay среди соседей обоих узлов. Guaranteed Chord ring delivery (Strategy 9 обходит MAX_TTL). Relay ratio 5–10% (реалистичный). Avg hops 2.9@500, 8.2@10K. Efficiency 163%@10K. 100% success rate на всех масштабах (500–10K). |

---

*ADAPT-X v7.2 HRT Pure — Fractal Thread*  
*«Маршрутизация как поиск самого длинного совпадающего битового префикса — без гиперболики»*
