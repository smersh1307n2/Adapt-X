<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
-->

# Third-party components and notices

Adapt-X uses external development/runtime components. They remain governed by their own licenses; the Adapt-X AGPL license does not replace or relicense those components.

## .NET / NuGet

The project files currently declare these packages:

- **Wasmtime 34.0.2** — WebAssembly runtime. Consult the package's upstream license and notices before redistributing binaries.
- **Microsoft.NET.Test.Sdk 17.12.0** — test infrastructure.
- **xunit 2.9.3** — test framework.
- **xunit.runner.visualstudio 2.8.2** — Visual Studio test adapter.

These are build/test/runtime dependencies, not copied source code in this repository. Their transitive dependencies may carry additional licenses. Generate and review a complete dependency/SBOM report for each release.

## ESP-IDF

The ESP32 build uses components supplied by Espressif ESP-IDF, including mbedTLS, lwIP, FreeRTOS and ESP-IDF platform libraries. Their licenses and copyright notices are supplied by the ESP-IDF distribution and must be retained when redistributing firmware or SDK-derived binaries.

## Release checklist

Before publishing a binary or firmware release:

1. Generate a complete dependency inventory, including transitive NuGet and ESP-IDF components.
2. Verify the exact license and notice obligations for the versions actually shipped.
3. Include all required third-party notices with the distributed binary/firmware.
4. Keep third-party source files, copyright notices and license headers intact; do not replace them with Adapt-X SPDX headers.
5. Re-run this audit whenever package versions or ESP-IDF components change.
