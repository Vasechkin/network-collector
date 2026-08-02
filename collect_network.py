#!/usr/bin/env python3
"""Read-only network inventory collector over Teleport (tsh).

The script opens non-interactive SSH exec sessions through the Teleport proxy,
runs a configurable set of show commands, and stores raw evidence per device.
It uses only the Python standard library and never changes device configuration.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
PRINT_LOCK = threading.Lock()
SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")
PLACEHOLDER = re.compile(r"(^<.*>$|CHANGE_ME|EXAMPLE|\$\{?[A-Z0-9_]+\}?)", re.I)
CLI_ERROR = re.compile(
    r"(^|\n)\s*(%\s*)?(invalid input|invalid command|unknown command|incomplete command|ambiguous command|error\s*:)",
    re.I,
)


@dataclass(frozen=True)
class Site:
    name: str
    proxy: str
    teleport_user: str
    device_login: str
    cluster: str = ""


@dataclass(frozen=True)
class Device:
    site: str
    host: str
    profile: str
    enabled: bool


def eprint(message: str) -> None:
    with PRINT_LOCK:
        print(message, file=sys.stderr, flush=True)


def expand(value: str) -> str:
    return os.path.expandvars(value.strip())


def is_true(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def safe_name(value: str) -> str:
    return SAFE_NAME.sub("_", value).strip("._") or "unknown"


def load_sites(path: Path) -> dict[str, Site]:
    result: dict[str, Site] = {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            if not row.get("site") or row["site"].lstrip().startswith("#"):
                continue
            site = Site(
                name=row["site"].strip(),
                proxy=expand(row.get("proxy", "")),
                teleport_user=expand(row.get("teleport_user", "")),
                device_login=expand(row.get("device_login", "")),
                cluster=expand(row.get("cluster", "")),
            )
            result[site.name] = site
    return result


def load_devices(path: Path) -> list[Device]:
    result: list[Device] = []
    with path.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            if not row.get("host") or row["host"].lstrip().startswith("#"):
                continue
            result.append(
                Device(
                    site=row["site"].strip(),
                    host=row["host"].strip(),
                    profile=(row.get("profile") or "qtech").strip(),
                    enabled=is_true(row.get("enabled", "true")),
                )
            )
    return result


def load_commands(path: Path, profile: str, level: str) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if profile not in data["profiles"]:
        raise ValueError(f"Unknown command profile: {profile}")
    allowed_levels = {"core"} if level == "core" else {"core", "full"}
    common = data.get("common", [])
    selected = common + data["profiles"][profile]
    return [item for item in selected if item.get("level", "core") in allowed_levels]


def tsh_prefix(site: Site) -> list[str]:
    args = ["tsh"]
    if site.proxy:
        args.append(f"--proxy={site.proxy}")
    if site.teleport_user:
        args.append(f"--user={site.teleport_user}")
    return args


def ssh_command(site: Site, host: str, command: str) -> list[str]:
    args = tsh_prefix(site) + ["ssh", "--no-relogin", "-o", "ConnectTimeout=15"]
    if site.cluster:
        args.append(f"--cluster={site.cluster}")
    args.extend([f"{site.device_login}@{host}", command])
    return args


def run_process(args: list[str], timeout: int) -> tuple[int, str, str, float, bool]:
    started = time.monotonic()
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env={**os.environ, "NO_COLOR": "1", "TERM": "dumb"},
        )
        return proc.returncode, proc.stdout, proc.stderr, time.monotonic() - started, False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, stdout, stderr + "\nCOMMAND TIMEOUT\n", time.monotonic() - started, True


def collect_device(
    device: Device,
    site: Site,
    commands_file: Path,
    level: str,
    run_dir: Path,
    command_timeout: int,
) -> dict[str, Any]:
    device_dir = run_dir / safe_name(device.site) / safe_name(device.host)
    device_dir.mkdir(parents=True, exist_ok=True)
    commands = load_commands(commands_file, device.profile, level)
    results: list[dict[str, Any]] = []
    eprint(f"[{device.site}] {device.host}: start ({len(commands)} commands)")

    transcript = device_dir / "transcript.txt"
    with transcript.open("w", encoding="utf-8") as log:
        log.write(f"# Site: {device.site}\n# Host: {device.host}\n# Profile: {device.profile}\n")
        log.write(f"# Started UTC: {dt.datetime.now(dt.timezone.utc).isoformat()}\n\n")
        for index, item in enumerate(commands, start=1):
            command = item["command"]
            section = item["name"]
            optional = bool(item.get("optional", False))
            started_utc = dt.datetime.now(dt.timezone.utc).isoformat()
            code, stdout, stderr, elapsed, timed_out = run_process(
                ssh_command(site, device.host, command), command_timeout
            )
            cli_error = bool(CLI_ERROR.search(stdout) or CLI_ERROR.search(stderr))
            log.write("=" * 88 + "\n")
            log.write(f"[{index:02d}] {section}\n$ {command}\n")
            log.write(f"started_utc={started_utc} exit_code={code} elapsed_sec={elapsed:.2f}\n")
            log.write("-" * 88 + "\n")
            log.write(stdout)
            if stdout and not stdout.endswith("\n"):
                log.write("\n")
            if stderr:
                log.write("--- STDERR ---\n")
                log.write(stderr)
                if not stderr.endswith("\n"):
                    log.write("\n")
            log.flush()
            results.append(
                {
                    "name": section,
                    "command": command,
                    "exit_code": code,
                    "elapsed_sec": round(elapsed, 3),
                    "timed_out": timed_out,
                    "cli_error": cli_error,
                    "optional": optional,
                    "stdout_bytes": len(stdout.encode("utf-8")),
                    "stderr_bytes": len(stderr.encode("utf-8")),
                }
            )

    failed = sum(
        1
        for item in results
        if not item["optional"] and (item["exit_code"] != 0 or item["cli_error"])
    )
    optional_errors = sum(
        1
        for item in results
        if item["optional"] and (item["exit_code"] != 0 or item["cli_error"])
    )
    summary = {
        "site": device.site,
        "host": device.host,
        "profile": device.profile,
        "commands": len(results),
        "failed_commands": failed,
        "optional_command_errors": optional_errors,
        "success": failed == 0,
        "transcript": str(transcript.relative_to(run_dir)),
        "sha256": hashlib.sha256(transcript.read_bytes()).hexdigest(),
        "results": results,
    }
    (device_dir / "metadata.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    eprint(
        f"[{device.site}] {device.host}: done, required errors={failed}, "
        f"optional/unsupported={optional_errors}"
    )
    return summary


def validate(sites: dict[str, Site], devices: list[Device], profiles_file: Path) -> None:
    problems: list[str] = []
    profiles = json.loads(profiles_file.read_text(encoding="utf-8"))["profiles"]
    for device in devices:
        if device.site not in sites:
            problems.append(f"Device {device.host}: unknown site {device.site!r}")
        if device.profile not in profiles:
            problems.append(f"Device {device.host}: unknown profile {device.profile!r}")
    for site in sites.values():
        for field_name, value in (("proxy", site.proxy), ("device_login", site.device_login)):
            if not value or PLACEHOLDER.search(value):
                problems.append(f"Site {site.name}: fill {field_name} in sites.csv or export its environment variable")
    if problems:
        raise ValueError("Configuration errors:\n- " + "\n- ".join(problems))


def login_sites(sites: dict[str, Site]) -> int:
    result = 0
    for site in sites.values():
        args = tsh_prefix(site) + ["login"]
        eprint(f"[{site.name}] Teleport login: {site.proxy}")
        result |= subprocess.run(args, check=False).returncode
    return result


def check_sessions(sites: dict[str, Site]) -> None:
    for site in sites.values():
        args = tsh_prefix(site) + ["status", "--format=json"]
        code, stdout, stderr, _, _ = run_process(args, 20)
        if code != 0:
            raise RuntimeError(
                f"No valid Teleport session for {site.name} ({site.proxy}). "
                f"Run: tsh login --proxy={site.proxy} --user={site.teleport_user}\n{stderr}"
            )
        try:
            json.loads(stdout)
        except json.JSONDecodeError:
            raise RuntimeError(f"Unexpected tsh status output for {site.name}: {stdout[:300]}")


def write_run_summary(run_dir: Path, summaries: list[dict[str, Any]], args: argparse.Namespace) -> None:
    totals = {
        "devices": len(summaries),
        "devices_with_command_errors": sum(1 for item in summaries if item["failed_commands"]),
        "commands": sum(item["commands"] for item in summaries),
        "failed_commands": sum(item["failed_commands"] for item in summaries),
        "optional_command_errors": sum(item.get("optional_command_errors", 0) for item in summaries),
    }
    report = {
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "collector": "network-collector",
        "python": platform.python_version(),
        "tsh": shutil.which("tsh"),
        "level": args.level,
        "totals": totals,
        "devices": sorted(summaries, key=lambda x: (x["site"], x["host"])),
    }
    (run_dir / "summary.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with (run_dir / "summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["site", "host", "profile", "commands", "failed_commands", "optional_command_errors", "success", "transcript", "sha256"],
        )
        writer.writeheader()
        for item in report["devices"]:
            writer.writerow({key: item[key] for key in writer.fieldnames})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect read-only network state through Teleport")
    parser.add_argument("action", choices=["validate", "login", "collect"], nargs="?", default="collect")
    parser.add_argument("--sites", type=Path, default=SCRIPT_DIR / "sites.csv")
    parser.add_argument("--devices", type=Path, default=SCRIPT_DIR / "devices.csv")
    parser.add_argument("--commands", type=Path, default=SCRIPT_DIR / "commands.json")
    parser.add_argument("--output", type=Path, default=Path.cwd() / "network-collection")
    parser.add_argument("--level", choices=["core", "full"], default="full")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--command-timeout", type=int, default=90)
    parser.add_argument("--site", action="append", help="Collect only named site; repeatable")
    parser.add_argument("--host", action="append", help="Collect only named host; repeatable")
    parser.add_argument("--skip-session-check", action="store_true")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if not shutil.which("tsh"):
        eprint("ERROR: tsh was not found in PATH")
        return 2
    try:
        sites = load_sites(args.sites)
        devices = load_devices(args.devices)
        validate(sites, devices, args.commands)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        eprint(f"ERROR: {exc}")
        if isinstance(exc, FileNotFoundError):
            eprint(
                "Create private runtime files from the sanitized examples:\n"
                "  cp sites.csv.examole sites.csv\n"
                "  cp devices.csv.examole devices.csv\n"
                "  cp commands.json.examole commands.json"
            )
        return 2

    if args.action == "validate":
        print(f"OK: {len(sites)} sites, {len(devices)} devices")
        return 0
    if args.action == "login":
        return login_sites(sites)

    selected = [device for device in devices if device.enabled]
    if args.site:
        allowed = set(args.site)
        selected = [device for device in selected if device.site in allowed]
    if args.host:
        allowed = set(args.host)
        selected = [device for device in selected if device.host in allowed]
    if not selected:
        eprint("ERROR: no enabled devices matched the filters")
        return 2
    selected_sites = {device.site: sites[device.site] for device in selected}
    if not args.skip_session_check:
        try:
            check_sessions(selected_sites)
        except RuntimeError as exc:
            eprint(f"ERROR: {exc}")
            return 3

    timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = args.output.expanduser().resolve() / timestamp
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "run-config.json").write_text(
        json.dumps(
            {
                "created_local": dt.datetime.now().astimezone().isoformat(),
                "sites": sorted(selected_sites),
                "devices": [device.host for device in selected],
                "level": args.level,
                "workers": args.workers,
                "command_timeout": args.command_timeout,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    summaries: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {
            pool.submit(
                collect_device,
                device,
                sites[device.site],
                args.commands,
                args.level,
                run_dir,
                args.command_timeout,
            ): device
            for device in selected
        }
        for future in concurrent.futures.as_completed(futures):
            device = futures[future]
            try:
                summaries.append(future.result())
            except Exception as exc:  # keep collecting other devices
                eprint(f"[{device.site}] {device.host}: FATAL: {exc}")
                summaries.append(
                    {
                        "site": device.site,
                        "host": device.host,
                        "profile": device.profile,
                        "commands": 0,
                        "failed_commands": 1,
                        "optional_command_errors": 0,
                        "success": False,
                        "transcript": "",
                        "sha256": "",
                        "fatal_error": str(exc),
                    }
                )
    write_run_summary(run_dir, summaries, args)
    failures = sum(1 for item in summaries if not item["success"])
    print(run_dir)
    print(f"Devices: {len(summaries)}, devices with errors: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
