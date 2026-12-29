<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# AdaptX Beacon — обновление сайта

## Исходники и адрес

- ASP.NET Core проект: \`src/AdaptX.Beacon/AdaptX.Beacon.csproj\`
- Основная реализация HTTP API и BeaconNode: \`src/AdaptX.Beacon/Program.cs\`
- Сетевой клиент/ядро .NET: \`src/AdaptX.Net/\`
- Скрипт подготовки публикации: \`deploy-beacon.ps1\`
- Каталог результата публикации: \`beacon-deploy/\`
- ZIP публикации: \`beacon-deploy.zip\`
- Рабочий HTTPS адрес: https://adaptx.bsite.net

Проект собирается под .NET 9 (\`net9.0\`). Текущий \`web.config\` использует
\`AspNetCoreModuleV2\`, запускает \`dotnet .\AdaptX.Beacon.dll\` и задаёт
\`hostingModel="inprocess"\`. Это конфигурация для Windows IIS/ASP.NET Core hosting.

## Подготовка новой публикации

Из корня репозитория в PowerShell:

\`\`\`powershell
.\deploy-beacon.ps1 -CreateZip
\`\`\`

Скрипт:

1. Выполняет \`dotnet publish\` в Release в каталог \`beacon-deploy\`.
2. Копирует доступные VC++ runtime DLL из системного каталога Windows.
3. Копирует \`wasmtime.dll\` из \`runtimes/win-x64/native\` в корень публикации,
   если DLL присутствует.
4. Удаляет PDB, старые publish-подкаталоги и не-Windows runtime-папки.
5. При \`-CreateZip\` пересоздаёт \`beacon-deploy.zip\` в корне проекта.

Скрипт **только готовит файлы**. Автоматической загрузки на хостинг, FTP/FTPS
учётных данных или команды удалённого деплоя в нём нет.

## Загрузка на хостинг

Перед обновлением сохрани текущий каталог сайта как резервную копию.

Затем:

1. Выполни подготовку публикации.
2. Открой каталог \`beacon-deploy\`.
3. Загрузи **содержимое** этого каталога в корневой каталог приложения на хостинге,
   заменив соответствующие старые файлы. Не загружай сам каталог как вложенную
   папку: \`web.config\` должен остаться в корне приложения.
4. Убедись, что в корне размещены как минимум \`web.config\`, \`AdaptX.Beacon.dll\`,
   \`AdaptX.Beacon.deps.json\`, \`AdaptX.Beacon.runtimeconfig.json\`, зависимости
   \`AdaptX.Core.dll\`, \`AdaptX.Net.dll\`, \`adapt_x_core.wasm\` и \`wasmtime.dll\`,
   если он присутствует в publish output.
5. Если панель хостинга предоставляет команду перезапуска ASP.NET Core приложения,
   выполни её после загрузки. Иначе проверь, что хостинг перезапустил приложение
   после обновления файлов.

На хостинге должны быть доступны .NET 9 Runtime/Hosting Bundle и ASP.NET Core
Module V2. Текущий скрипт подготовки ориентирован на Windows-хостинг: он копирует
Windows VC++ runtime и удаляет Linux/macOS runtime-папки. Для Linux-хостинга этот
publish-профиль применять нельзя без отдельной настройки.

## Проверка после обновления

Проверь HTTPS endpoints:

| URL | Ожидаемый результат |
|---|---|
| \`https://adaptx.bsite.net/api/stats\` | HTTP 200, JSON со статистикой Beacon |
| \`https://adaptx.bsite.net/seeds.json\` | HTTP 200, JSON-массив seed-адресов |
| \`https://adaptx.bsite.net/api/peers?limit=5\` | HTTP 200, JSON со списком peer |
| \`https://adaptx.bsite.net/\` | Страница статуса Beacon |

Для проверки не только доступности API, но и реального обмена AdaptX-пакетом через
HTTPS relay используй QEMU интеграционный тест из
\`esp32/qemu/README.md\`. Он выполняет регистрацию, heartbeat и PING/PONG через
\`/api/send\` и \`/api/poll\`.

## Откат

Если после загрузки API не проходит проверку, восстанови резервную копию каталога
сайта. Не удаляй резервную копию до успешного завершения проверки.

## API, используемый ESP32/QEMU и .NET-клиентом

- \`GET /seeds.json\` — bootstrap seed list.
- \`GET /api/stats\` — состояние Beacon.
- \`GET /api/peers?limit=N\` — активные peer.
- \`POST /api/register\` — регистрация peer.
- \`POST /api/heartbeat\` — keepalive регистрации.
- \`POST /api/send\` — передача Base64 AdaptX-пакета в Beacon.
- \`GET /api/poll?nodeId=...\` — получение пакетов, ожидающих клиента.
- \`POST /api/bootstrap\` — расширенный bootstrap.

Не редактируй файлы в \`beacon-deploy/\` вручную как исходники: это генерируемый
publish output. Изменения API вносятся в \`src/AdaptX.Beacon/Program.cs\`, после
чего нужно заново собрать и подготовить публикацию.


## Пересборка после обновления ядра — 28.12.2026

После последних изменений общего C-ядра AdaptX выполнена новая Release-публикация
Beacon. Она содержит пересобранные `AdaptX.Core.dll`, `AdaptX.Net.dll`,
`AdaptX.Beacon.dll` и новый `adapt_x_core.wasm`.

Проверенные артефакты:

- Новый `adapt_x_core.wasm`: 109 601 байт.
- Старый WASM из предыдущей публикации: 88 548 байт.
- SHA-256 нового WASM совпадает с файлом внутри каталога публикации.
- Новый пакет: `beacon-deploy.zip` (около 11 MB).
- Активный локальный каталог для загрузки: `beacon-deploy/`.
- Предыдущая локальная публикация сохранена в `beacon-deploy-backup-20260711/`.

Проверки новой сборки:

- Release-публикация `AdaptX.Beacon` завершилась успешно.
- Локальный запуск новой публикации прошёл.
- `GET /api/stats`, `GET /seeds.json`, `GET /api/peers` вернули HTTP 200.
- Локальный wire-level AdaptX PING через `POST /api/send` получил корректный PONG
  через `GET /api/poll`: NodeID Beacon `4200000000000000`, исходная метка времени
  совпала.
- Полный набор .NET-тестов: 69/69 passed.

**Статус сайта:** эта публикация подготовлена локально, но ещё не загружена на
`https://adaptx.bsite.net`. Для выкладки необходим подтверждённый доступ к
файлам приложения на хостинге и точный корневой каталог сайта. До этого момента
предыдущая серверная версия остаётся рабочей; новый пакет не считается
развёрнутым.
