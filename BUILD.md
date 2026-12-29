<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# ADAPT-X — Сборка и запуск

## Требования

### Обязательно
- **.NET SDK 9.0+** — [https://dotnet.microsoft.com/download](https://dotnet.microsoft.com/download)
- **WASI SDK 29+** — Clang для компиляции C → WASM
  - Задайте переменную окружения `WASI_SDK_PATH`, указывающую на корень установленного WASI SDK.
  - Содержит: `bin/clang.exe`, `share/wasi-sysroot`
  - Скачать: [https://github.com/aspect-build/gcc-toolchain/releases](https://github.com/aspect-build/gcc-toolchain/releases)

### Опционально (для ESP32)
- **ESP-IDF v5.x** — [https://docs.espressif.com/projects/esp-idf/](https://docs.espressif.com/projects/esp-idf/)
- **WABT** (WebAssembly Binary Toolkit) — для инспекции .wasm файлов
  - Установлен в: `C:\Andrey\Programs\wasi-sdk\wabt`

### Проверка установки

```powershell
# Проверить WASI SDK
& "$env:WASI_SDK_PATH\bin\clang.exe" --version
# Ожидается: clang version 21.x.x, Target: wasm32-unknown-wasi

# Проверить .NET
dotnet --version
# Ожидается: 9.0.x или 10.x.x

# Проверить WABT (опционально)
& "$env:WASI_SDK_PATH\wabt\wasm-objdump.exe" --version
```

---

## Структура проекта

```
AdaptX/
├── core/                           # C ядро (компилируется в WASM и Native ESP32)
│   ├── adapt_x.h                   # Единственный public header (ADAPTX_EXPORT macro)
│   ├── adapt_x_node.c              # Главный модуль: create/tick/send/poll + bootstrap FSM
│   ├── adapt_x_scoring.c           # LCP, Score, Bloom filter, bloom_overlap
│   ├── adapt_x_hilbert.c           # RTT quantize → K-dim Hilbert → 64-bit HoloID
│   ├── adapt_x_neighbor.c          # Neighbor table (fixed array, eviction, expire)
│   ├── adapt_x_routing.c           # find_next_hop (Greedy LCP + XOR + Ring fallback)
│   ├── adapt_x_chord.c             # Ring position, successor, update
│   ├── adapt_x_wire.c              # Wire format: PING/PONG/JOIN/NEIGHBORS/ROUTE/
│   │                               #   ANCHOR_RSP/FIND_NODE_REQ/FIND_NODE_RSP
│   └── adapt_x_bootstrap.c         # Handle incoming JOIN → NEIGHBORS response
│
├── src/
│   ├── AdaptX.Core/                # C# обёртка WASM ядра
│   │   ├── AdaptX.Core.csproj      # Auto-build: .c → .wasm при dotnet build
│   │   ├── WasmCore.cs             # Типизированный C# API (wire, hilbert, node)
│   │   └── adapt_x_core.wasm       # Генерируется автоматически
│   │
│   └── AdaptX.Cli/                 # Console app — запуск N нод на localhost
│       ├── AdaptX.Cli.csproj       # References AdaptX.Core
│       └── Program.cs              # UDP transport, staggered bootstrap, routing test
│
├── tests/
│   └── AdaptX.Tests/               # xUnit тесты (49 tests)
│       ├── AdaptX.Tests.csproj
│       └── CoreTests.cs            # Scoring, Neighbor, Chord, Routing,
│                                   #   WireFormat, Hilbert, NodeOrchestrator
│
├── esp32/                          # ESP-IDF проект для ESP32/C3/S3
│   ├── CMakeLists.txt              # Проект ESP-IDF
│   ├── components/
│   │   └── adapt_x_core/           # ESP-IDF component (ссылается на ../../core/)
│   │       └── CMakeLists.txt      # ADAPTX_NATIVE=1 для native compilation
│   └── main/
│       ├── CMakeLists.txt           # Depends on: adapt_x_core, esp_wifi, lwip
│       ├── app_main.c              # WiFi STA + UDP platform layer
│       └── Kconfig.projbuild       # menuconfig: SSID, port, seed IP
│
├── AdaptX.sln                      # Solution файл (Core + Cli + Tests)
├── BUILD.md                        # ← Этот файл
└── CORE_ARCHITECTURE.md            # Архитектура ядра
```

---

## Команды сборки

### 1. Компиляция C → WASM (отдельно, для проверки)

```powershell
# Одиночная компиляция ядра в WASM
& "$env:WASI_SDK_PATH\bin\clang.exe" `
    --target=wasm32-wasip1 -O2 `
    -nostdlib -Wl,--no-entry -Wl,--export-all `
    -o AdaptX/src/AdaptX.Core/adapt_x_core.wasm `
    AdaptX/core/adapt_x_core.c

# Проверить размер
(Get-Item AdaptX/src/AdaptX.Core/adapt_x_core.wasm).Length
# Ожидается: ~1-5 KB
```

### 2. Компиляция нескольких .c файлов в один .wasm

```powershell
# Когда ядро состоит из нескольких файлов:
& "$env:WASI_SDK_PATH\bin\clang.exe" `
    --target=wasm32-wasip1 -O2 `
    -nostdlib -Wl,--no-entry -Wl,--export-all `
    -I AdaptX/core `
    -o AdaptX/src/AdaptX.Core/adapt_x_core.wasm `
    AdaptX/core/adapt_x_scoring.c `
    AdaptX/core/adapt_x_neighbor.c `
    AdaptX/core/adapt_x_chord.c `
    AdaptX/core/adapt_x_routing.c `
    AdaptX/core/adapt_x_wire.c `
    AdaptX/core/adapt_x_hilbert.c `
    AdaptX/core/adapt_x_node.c `
    AdaptX/core/adapt_x_bootstrap.c
```

### 3. Сборка C# проекта (автоматически компилирует WASM)

```powershell
cd AdaptX
dotnet build
# MSBuild автоматически:
#   1. Вызовет clang → .wasm
#   2. Встроит .wasm как embedded resource
#   3. Соберёт C# обёртку
```

### 4. Запуск тестов

```powershell
cd AdaptX
dotnet test
# или с подробным выводом:
dotnet test --verbosity normal
# или конкретный тест:
dotnet test --filter "CoreTests.Add_HelloWorld_ReturnsSum"
```

### 5. Запуск CLI приложения

```powershell
cd AdaptX

# 5 нод (по умолчанию), 30 секунд
dotnet run --project src/AdaptX.Cli

# 20 нод на портах 9000-9019, 60 секунд
dotnet run --project src/AdaptX.Cli -- --nodes 20 --base-port 9000 --time 60

# Параметры:
#   --nodes, -n <count>      Количество нод (default: 5)
#   --base-port, -p <port>   Базовый UDP порт (default: 9000)
#   --time, -t <seconds>     Длительность (default: 30)
#
# Node 0 = seed (auto-ONLINE), остальные bootstrap через JOIN
# Статистика выводится каждые 3 секунды:
#   state, nb (neighbors), sent/recv, fwd, route success/total
# После завершения — end-to-end routing test (Node 1 → Node N-1)
```

### 6. Сборка для ESP32

Требования: ESP-IDF v5.x

```powershell
cd AdaptX/esp32

# Конфигурация (выбрать target, настроить WiFi и seed)
idf.py set-target esp32c3   # или esp32, esp32s3
idf.py menuconfig
# → ADAPT-X Configuration → WiFi SSID/Password, Seed IP/Port

# Сборка
idf.py build

# Прошивка
idf.py flash monitor
```

**Развёртывание сети из 2+ ESP32:**
1. Первый ESP32 — seed: `Seed IP = ""` (пустая строка)
2. Остальные ESP32: `Seed IP = "192.168.1.xxx"` (IP seed'а), `Seed Port = 9000`
3. Все на одном WiFi, порт 9000

Код ядра (`core/`) общий для WASM и ESP32 — одна кодовая база.

### 7. Инспекция WASM файла (отладка)

```powershell
# Показать экспортированные функции
& "$env:WASI_SDK_PATH\wabt\wasm-objdump.exe" -x AdaptX/src/AdaptX.Core/adapt_x_core.wasm

# Дизассемблировать в текстовый WAT формат
& "$env:WASI_SDK_PATH\wabt\wasm2wat.exe" AdaptX/src/AdaptX.Core/adapt_x_core.wasm -o temp.wat
Get-Content temp.wat
Remove-Item temp.wat
```

---

## Workflow разработки

```
┌──────────────────────────────────────────────────────────┐
│  1. Редактируй core/*.c                                  │
│  2. dotnet build       → auto: .c → .wasm → C# DLL      │
│  3. dotnet test        → тесты ядра через WASM           │
│  4. Повтори с шага 1                                     │
│                                                          │
│  Когда ядро готово:                                      │
│  5. dotnet run --project src/AdaptX.Cli                  │
│     → N нод на localhost, реальный UDP                   │
│                                                          │
│  Когда протестировано:                                   │
│  6. idf.py build (в esp32/)                              │
│     → тот же core/*.c, нативная компиляция               │
└──────────────────────────────────────────────────────────┘
```

---

## Конфигурация MSBuild (в AdaptX.Core.csproj)

```xml
<!-- Путь к WASI SDK -->
<WASI_SDK_PATH>Путь к корню установленного WASI SDK</WASI_SDK_PATH>

<!-- Авто-компиляция .c → .wasm перед сборкой C# -->
<Target Name="CompileWasm" BeforeTargets="BeforeBuild"
        Inputs="../../core/*.c;../../core/*.h"
        Outputs="adapt_x_core.wasm">
  <Exec Command="clang --target=wasm32-wasip1 ... -o adapt_x_core.wasm core/*.c" />
</Target>
```

Ключевые параметры clang:
- `--target=wasm32-wasip1` — целевая платформа WASM
- `-O2` — оптимизация (важно для размера и скорости)
- `-nostdlib` — без стандартной библиотеки (ядро не использует stdio/malloc)
- `-Wl,--no-entry` — нет main() функции
- `-Wl,--export-all` — экспортировать все public функции

---

## Решение типичных проблем

### WASM не компилируется

```
error: unable to find library -lc
```
→ Убедись что `--sysroot` указывает на `wasi-sdk/share/wasi-sysroot`  
→ Или используй `-nostdlib` (ядро не использует libc)

### Function not found in WASM module

```
Function 'xxx' not found in WASM module
```
→ Проверь что функция экспортирована: `__attribute__((export_name("xxx")))`  
→ Проверь экспорты: `wasm-objdump -x adapt_x_core.wasm`

### Тесты падают с InvalidOperationException

```
adapt_x_core.wasm not found as embedded resource
```
→ Сначала скомпилируй WASM: `dotnet build` (не `dotnet test` напрямую)

### Размер WASM слишком большой

→ Убедись что `-O2` включён  
→ Проверь что нет лишних `#include` из libc  
→ Используй `wasm-opt` для дополнительной минификации


---

## 8. QEMU: реальный HTTPS Beacon и relay

Для сетевой проверки ESP32 без Wi-Fi radio используется Espressif QEMU с OpenETH:
DHCP, DNS, SNTP, проверка TLS-сертификата и реальные HTTPS-запросы к
`https://adaptx.bsite.net`.

Тест проверяет регистрацию, heartbeat и реальный AdaptX PING/PONG через
`POST /api/send` и `GET /api/poll`. In-memory core smoke test остаётся отдельной
проверкой и не считается сетевым тестом.

Инструкции по сборке, запуску ESP32 Xtensa и ESP32-C3 RISC-V:
[`esp32/qemu/README.md`](esp32/qemu/README.md).

Для обновления опубликованного Beacon-сайта см.:
[`BEACON_DEPLOYMENT.md`](BEACON_DEPLOYMENT.md).
