#!/usr/bin/env python3
"""Отклонить отслеживаемые файлы, похожие на рабочую сетевую конфигурацию или собранные данные."""

from __future__ import annotations

import subprocess
import sys
from pathlib import PurePosixPath
from typing import Optional


RUNTIME_NAMES = {"sites.csv", "devices.csv", "commands.json"}
FORBIDDEN_SUFFIXES = {".cfg", ".conf"}
FORBIDDEN_PARTS = {"network-collection", "raw-output", "collected-data"}
SUSPICIOUS_MARKERS = (
    "running-config",
    "running_config",
    "startup-config",
    "startup_config",
    "transcript.txt",
)


def tracked_files() -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        print(result.stderr.decode(errors="replace"), file=sys.stderr)
        raise SystemExit(result.returncode)
    return [item.decode(errors="replace") for item in result.stdout.split(b"\0") if item]


def forbidden(path_text: str) -> Optional[str]:
    path = PurePosixPath(path_text)
    name = path.name.lower()
    lowered = path_text.lower()
    if name.endswith(".examole"):
        return None
    if name in RUNTIME_NAMES:
        return "runtime configuration file"
    if path.suffix.lower() in FORBIDDEN_SUFFIXES:
        return "network configuration extension"
    if any(part.lower() in FORBIDDEN_PARTS for part in path.parts):
        return "collected network evidence directory"
    if any(marker in lowered for marker in SUSPICIOUS_MARKERS):
        return "device configuration or transcript"
    return None


def main() -> int:
    violations = [(path, reason) for path in tracked_files() if (reason := forbidden(path))]
    if not violations:
        print("Repository safety check: OK")
        return 0
    print("ERROR: files that may contain real infrastructure data are tracked:", file=sys.stderr)
    for path, reason in violations:
        print(f"- {path}: {reason}", file=sys.stderr)
    print("Remove them from Git tracking; keep only sanitized *.examole examples.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
