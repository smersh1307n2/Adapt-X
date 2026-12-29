#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

"""Run the AdaptX OpenETH QEMU integration test against the deployed HTTPS Beacon."""

import argparse
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parent
PASS_MARKER = "ADAPTX_QEMU_TESTS_PASSED"
FAIL_MARKER = "ADAPTX_QEMU_TESTS_FAILED"


def resolve_qemu(target: str, override: str | None) -> str:
    if override:
        candidate = override
    else:
        env_name = "ADAPTX_QEMU_XTENSA" if target == "esp32" else "ADAPTX_QEMU_RISCV32"
        candidate = os.environ.get(env_name, "")
        if not candidate:
            candidate = "qemu-system-xtensa" if target == "esp32" else "qemu-system-riscv32"

    path = Path(candidate)
    if path.is_file():
        return str(path.resolve())

    found = shutil.which(candidate)
    if found:
        return found

    raise FileNotFoundError(
        f"QEMU executable not found: {candidate}. Pass --qemu or set "
        f"{'ADAPTX_QEMU_XTENSA' if target == 'esp32' else 'ADAPTX_QEMU_RISCV32'}."
    )


def merge_flash(target: str, build_dir: Path) -> Path:
    required = [
        build_dir / "bootloader" / "bootloader.bin",
        build_dir / "partition_table" / "partition-table.bin",
        build_dir / "adaptx_qemu.bin",
    ]
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError(
            "Missing QEMU build artifacts. Build the selected target first:\n  "
            + "\n  ".join(missing)
        )

    chip = "esp32" if target == "esp32" else "esp32c3"
    bootloader_offset = "0x1000" if target == "esp32" else "0x0"
    flash_freq = "40m" if target == "esp32" else "80m"
    flash_path = build_dir / "qemu_flash.bin"

    command = [
        sys.executable,
        "-m",
        "esptool",
        "--chip",
        chip,
        "merge_bin",
        f"--output={flash_path}",
        "--fill-flash-size=4MB",
        "--flash_mode",
        "dio",
        "--flash_freq",
        flash_freq,
        "--flash_size",
        "4MB",
        bootloader_offset,
        "bootloader/bootloader.bin",
        "0x10000",
        "adaptx_qemu.bin",
        "0x8000",
        "partition_table/partition-table.bin",
    ]
    print("Merging QEMU flash image:", " ".join(command), flush=True)
    subprocess.run(command, cwd=str(build_dir), check=True)
    return flash_path


def make_qemu_command(target: str, qemu: str, build_dir: Path, flash_path: Path) -> list[str]:
    command = [
        qemu,
        "-M",
        "esp32" if target == "esp32" else "esp32c3",
        "-m",
        "4M",
        "-drive",
        f"file={flash_path},if=mtd,format=raw",
        "-nic",
        "user,model=open_eth",
        "-nographic",
        "-serial",
        "mon:stdio",
    ]

    if target == "esp32":
        efuse_path = build_dir / "qemu_efuse.bin"
        if efuse_path.is_file():
            command.extend(
                [
                    "-drive",
                    f"file={efuse_path},if=none,format=raw,id=efuse",
                    "-global",
                    "driver=nvram.esp32.efuse,property=drive,value=efuse",
                ]
            )
        command.extend(
            [
                "-global",
                "driver=timer.esp32.timg,property=wdt_disable,value=true",
            ]
        )
    else:
        command.extend(
            [
                "-icount",
                "3",
                "-global",
                "driver=timer.esp32c3.timg,property=wdt_disable,value=true",
            ]
        )

    return command


def run_until_marker(command: list[str], cwd: Path, timeout_seconds: int, offline_core_only: bool = False) -> bool:
    print("Starting QEMU:", " ".join(command), flush=True)
    process = subprocess.Popen(
        command,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    lines: queue.Queue[str | None] = queue.Queue()

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            lines.put(line)
        lines.put(None)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    passed = False
    deadline = time.monotonic() + timeout_seconds
    try:
        while time.monotonic() < deadline:
            try:
                line = lines.get(timeout=0.25)
            except queue.Empty:
                if process.poll() is not None:
                    break
                continue

            if line is None:
                break

            sys.stdout.write(line)
            sys.stdout.flush()

            if FAIL_MARKER in line:
                break
            if PASS_MARKER in line:
                passed = True
                break
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        thread.join(timeout=1)

    if passed and offline_core_only:
        print("PASS: QEMU completed the offline AdaptX core/wire regression tests.", flush=True)
    elif passed:
        print("PASS: QEMU completed the real HTTPS Beacon + AdaptX relay test.", flush=True)
    elif time.monotonic() >= deadline:
        print(f"FAIL: QEMU test timed out after {timeout_seconds}s.", file=sys.stderr, flush=True)
    else:
        print("FAIL: QEMU exited or reported a test failure before the pass marker.", file=sys.stderr, flush=True)
    return passed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("esp32", "esp32c3"), required=True)
    parser.add_argument("--build-dir", help="Build directory; defaults to build or build-c3.")
    parser.add_argument("--qemu", help="QEMU executable path; otherwise PATH/environment is used.")
    parser.add_argument("--offline-core-only", action="store_true", help="Expect the deterministic offline core smoke test, not the live HTTPS Beacon test.")
    parser.add_argument("--timeout", type=int, default=90, help="Seconds to wait for the pass marker.")
    args = parser.parse_args()

    default_build = "build" if args.target == "esp32" else "build-c3"
    build_dir = Path(args.build_dir) if args.build_dir else Path(default_build)
    if not build_dir.is_absolute():
        build_dir = (PROJECT_DIR / build_dir).resolve()

    try:
        qemu = resolve_qemu(args.target, args.qemu)
        flash_path = merge_flash(args.target, build_dir)
        command = make_qemu_command(args.target, qemu, build_dir, flash_path)
        return 0 if run_until_marker(command, build_dir, args.timeout, args.offline_core_only) else 1
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
