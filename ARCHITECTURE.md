<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# Adapt-X — актуальное описание архитектуры

**Статус документа:** обзор фактической кодовой базы на 2026-12-29.  
**Назначение:** заменить две исторические концептуальные спецификации v7/v8 единым описанием текущей реализации.  
**Важно:** это инженерный снимок реализации, а не обещание всех задуманных свойств.

## 1. Кратко о системе

Adapt-X — распределённая P2P-система с собственным протоколом и прямым UDP-транспортом. Система разделяет:

- **Core** — состояние узла, протокол, bootstrap state machine, таблицы соседей, маршрутизацию и очереди пакетов;
- **Platform layer** — UDP sockets, Wi-Fi, системное время, STUN/HTTPS запросы и платформенные задачи;
- **Discovery / rendezvous** — получение адресов потенциальных соседей;
- **Beacon** — дополнительный HTTP bridge и сервисные endpoints; не основной UDP data plane.

Bootstrap/discovery не должен становиться транспортом пользовательских данных. Внешний tracker или Beacon используется для rendezvous/обнаружения; после получения адресов узлы пытаются установить прямой путь через собственные механизмы Adapt-X.

## 2. Компоненты репозитория

### 2.1 C core — `core/`

Основные исходники:

| Модуль | Ответственность |
|---|---|
| `adapt_x.h` | публичные типы, структуры состояния, API и общие helpers |
| `adapt_x_config.h` | compile-time профили, размеры таблиц/очередей/буферов |
| `adapt_x_node.c` | жизненный цикл узла, tick, обработка входящих данных и API |
| `adapt_x_node_bootstrap.c`, `adapt_x_bootstrap.c` | JOIN/bootstrap и обработка discovery |
| `adapt_x_neighbor.c` | таблица соседей, обновление, expiry и eviction |
| `adapt_x_scoring.c` | LCP/XOR scoring, Bloom operations и RTT-aware score |
| `adapt_x_routing.c` | выбор следующего hop |
| `adapt_x_chord.c` | ring/chord fallback |
| `adapt_x_hilbert.c` | вычисление HoloID из RTT anchor vector |
| `adapt_x_wire.c` | сериализация/десериализация wire-пакетов |
| `adapt_x_stun.c`, `adapt_x_nat.c`, `adapt_x_punch.c` | STUN/NAT state и UDP hole punching |
| `adapt_x_discovery.c` | discovery helpers |
| `adapt_x_crypto.c` | криптографические операции |
| `adapt_x_relay.c` | relay-related state/operations |
| `adapt_x_vnet.c` | Virtual Networks |

Ядро не должно напрямую открывать сокеты или выполнять platform I/O. Платформенный код передаёт входящие datagrams и время в core, затем извлекает сформированные core пакеты из очередей и отправляет их.

### 2.2 Платформенные компоненты

- `src/AdaptX.Core` — C#-обвязка/загрузка C core через WASM.
- `src/AdaptX.Net` — desktop networking, UDP socket, STUN/tracker integration и orchestration.
- `src/AdaptX.Cli`, `src/AdaptX.Demo` — запуск узлов и тестовые сценарии.
- `src/AdaptX.Beacon` — HTTP bridge/service.
- `esp32/` — ESP-IDF приложение и platform integration для ESP32-платформ.
- `tests/` — тесты ядра, интеграционные проверки и вспомогательные сетевые probes.

## 3. Идентификаторы и координаты

### 3.1 HoloID

Текущий код использует 128-битный HoloID:

`adaptx_holo_t = { uint64_t lo; uint64_t hi; }`

HoloID используется как динамический routing coordinate. Код содержит 128-битные XOR, сравнение и LCP:

- если старшие 64 бита XOR ненулевые, LCP считается по ним;
- иначе LCP считается по младшим 64 битам с добавлением 64;
- равные значения дают LCP 128.

В проекте сохраняется идея v7/v8: RTT к anchor-узлам преобразуется в координату через quantization/Hilbert mapping. Наличие реализации не доказывает, что Hilbert coordinate сохраняет глобальную сетевую близость во всех топологиях. Anchor discovery, RTT quality, churn и coordinate drift остаются предметом измерений.

### 3.2 NodeID

В типах C объявлен 128-битный `adaptx_id_t`. Однако текущие структуры и wire-поля не везде используют полную ширину: например, neighbor entry хранит `node_id_lo` (64 бита), а общий wire header содержит два 64-битных идентификатора. Поэтому нельзя описывать текущий протокол как end-to-end 128-bit NodeID во всех сообщениях. Полнота NodeID и его криптографическая привязка требуют отдельного аудита.

## 4. Routing

В текущем `adapt_x_routing.c` видны четыре стратегии:

1. **Greedy LCP + lateral XOR** — принимать соседа с улучшением LCP либо с тем же LCP и меньшим XOR-distance.
2. **XOR fallback** — если greedy-прогресс недоступен, искать соседа, строго уменьшающего XOR-distance.
3. **Ring successor** — переход к successor в ring.
4. **Chord closest** — последний fallback на основе ring position.

Score дополнительно учитывает RTT zone, load и curvature. Neighbor eviction пытается сохранять разнообразие CLZ distance buckets, но код использует приближённую опорную координату из таблицы соседей, а не фактический HoloID самого узла. Следовательно, это эвристика, а не математическая гарантия покрытия пространства.

**Не заявляется:** гарантированная доставка, гарантированное O(log N) число hops или sub-log routing на произвольной сети. Для таких утверждений нужны воспроизводимые тесты на разных топологиях и независимая проверка алгоритма.

## 5. Bloom filter и curvature

Текущий профиль выбирает Bloom filter по платформе:

| Профиль | Bloom | Max neighbors | Max packet |
|---|---:|---:|---:|
| ESP32 | 128 бит | 12 | 256 байт |
| MCU_STD | 128 бит | 24 | 512 байт |
| Desktop/default | 256 бит | 32 | 512 байт |

Bloom helper использует четыре hash positions. Bloom применяется для приближённой проверки уже посещённых узлов и вычисления overlap/curvature. Bloom filter допускает false positives; это может приводить к пропуску допустимого next hop. Его нельзя считать точным журналом посещённых узлов.

В исторических спецификациях встречаются другие размеры и оценки FPR. Для текущей конфигурации источником истины является `core/adapt_x_config.h` и фактический тип в `core/adapt_x.h`.

## 6. Wire protocol

Текущий общий wire header задаётся `ADAPTX_HEADER_SIZE = 20`:

- 1 байт message type;
- 1 байт flags;
- 1 байт TTL;
- 1 байт hop count;
- 8 байт src id;
- 8 байт dst id.

Таким образом, header не соответствует 8-байтовой схеме из исторического описания v8. Поля HoloID в payload используют 16 байт. Neighbor entry в C содержит 128-bit HoloID и 64-bit `node_id_lo`; размер структуры — 32 байта. On-wire entry также записывается как 32 байта. Предел UDP payload зависит от compile-time профиля: 256 байт на ESP32, 512 байт на MCU_STD и desktop.

Изменение wire layout является потенциальным breaking change. Узлы разных ревизий нельзя считать совместимыми без явного version negotiation или теста совместимости.

## 7. Bootstrap, STUN и NAT traversal

### 7.1 Общая последовательность

1. Платформа открывает UDP socket.
2. STUN Binding выполняется через тот же socket, чтобы получить mapped public endpoint.
3. Rendezvous service/tracker получает именно STUN-mapped IP:port.
4. Tracker возвращает compact peer endpoints.
5. Core получает адреса через seed path и выполняет собственный JOIN/PING/PONG.
6. При необходимости запускается coordinated UDP hole punching.
7. После успешного прямого соединения данные идут по собственному Adapt-X UDP protocol.

Tracker не является relay, TURN-сервером или data transport. STUN mapping сам по себе не доказывает входящую доступность. NAT hairpin self-check — лишь локальная диагностика loopback-поведения NAT; PASS не доказывает доступность узла извне, а FAIL не доказывает недоступность для внешних peers.

### 7.2 BitTorrent tracker integration

В кодовой базе реализована интеграция BitTorrent UDP/HTTPS tracker rendezvous для desktop и ESP32. Документация и конфигурация должны оставаться согласованными с фактическими параметрами `TrackerBootstrapEnabled`, `TrackerAnnounceUrl`, `TrackerSwarmId` и ESP-IDF menuconfig. Текущий проверенный endpoint и детали реализации следует брать из платформенного кода и актуальных deployment notes, а не из старых RFC.

### 7.3 Beacon

Beacon предоставляет HTTP интерфейс/bridge и seed-related функции. Он не заменяет основной UDP transport. Список endpoints и возможности могут изменяться; сверяйте `src/AdaptX.Beacon` и `BEACON_DEPLOYMENT.md`.

### 7.4 Ограничения проверки

В проведённых экспериментах Python STUN/tracker harness на двух ПК подтвердил двусторонний UDP hole punching между двумя сетями. В desktop production node был добавлен и проверен hairpin self-check на том же UDP socket. Это **не эквивалентно** полноценному end-to-end тесту двух production Adapt-X nodes. До такого теста не следует заявлять, что production bootstrap + NAT traversal полностью подтверждены на разных типах NAT.

## 8. Relay и VNET

В core присутствуют relay-related структуры/модули и Virtual Networks. Наличие этих компонентов в исходниках не означает, что relay fallback или VNET прошли полный interoperability, security и scale audit. Отдельно фиксируйте состояние каждой функции: implemented, unit-tested, integration-tested, hardware-tested или experimental.

## 9. Платформенные профили и память

Размеры очередей, таблиц, packet buffers и node-map задаются централизованно в `core/adapt_x_config.h`. Не переносите цифры из v7/v8 документов без повторного расчёта: исторические оценки RAM расходятся с текущими размерами структур и профилей.

Для ESP32 особенно важно измерять реальный peak heap/stack, а не только размер C structs. Профиль ESP32 ограничивает packet size до 256 байт; MCU_STD и desktop используют 512 байт.

## 10. Безопасность — незакрытые вопросы

Перед production использованием необходим отдельный security audit как минимум следующих областей:

- генерация, хранение и привязка NodeID к публичному ключу;
- handshake и взаимная аутентификация peers;
- управление ключами и ротация;
- nonce uniqueness и replay protection;
- защита от spoofed JOIN/PONG и подмены endpoint;
- Sybil/eclipse resistance и доверие к bootstrap;
- relay authorization, quotas и abuse controls;
- ограничения размеров/частоты пакетов и DoS resistance.

В комментариях текущего кода есть явные ограничения, включая отключённую retransmission до реализации end-to-end ACK routing и crypto state, который нельзя считать полноценной PKI без проверки handshake/key lifecycle. Поэтому документ не заявляет о production-grade security.

## 11. Исторические спецификации v7 и v8

`ADAPT-X-v7.0.md` и `ADAPT-X-v8.0.md` сохраняются как исторические материалы проектирования. Из них в текущую реализацию вошли 128-bit HoloID, LCP/XOR routing, Bloom filters, RTT-aware scoring и CLZ-bucket eviction. Но численные claims, гарантии, размеры структур и описания wire ABI из старых документов не считаются актуальными, если расходятся с кодом.

## 12. Правило актуализации

При изменении архитектуры обновляйте этот файл вместе с кодом. Для каждого заявленного свойства указывайте уровень подтверждения:

- **Implemented** — код существует;
- **Unit-tested** — проверено модульными тестами;
- **Integration-tested** — проверено взаимодействие компонентов;
- **Network-tested** — проверено на реальной сети между независимыми узлами;
- **Hardware-tested** — проверено на целевом физическом устройстве;
- **Audited** — проверено независимым аудитом.

Не повышайте статус функции только потому, что она присутствует в коде или проходит локальную симуляцию.
