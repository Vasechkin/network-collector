#!/usr/bin/env python3
"""Сборщик сведений о сети через Teleport (tsh) без изменения конфигурации.

Скрипт сопоставляет имена устройств с UUID ресурсов Teleport, открывает по одной
PTY-сессии на устройство, выполняет команды show и сохраняет исходные данные.
Используется стандартная библиотека Python; режим конфигурации не включается.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
import platform
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import termios
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from secure_output import (
    SecurityPolicy,
    encrypt_run_directory,
    load_security_policy,
    private_directory,
    redact_text,
    secure_text_writer,
    write_secure_text,
)


SCRIPT_DIR = Path(__file__).resolve().parent
PRINT_LOCK = threading.Lock()
SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")
PLACEHOLDER = re.compile(r"(^<.*>$|CHANGE_ME|EXAMPLE|\$\{?[A-Z0-9_]+\}?)", re.I)
CLI_ERROR = re.compile(
    r"(^|\n)\s*(%\s*)?(invalid input|invalid command|unknown command|unrecognized command|incomplete command|ambiguous command|error\s*:)",
    re.I,
)
ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
PROMPT = re.compile(r"(?m)^([^\r\n]*[A-Za-z0-9_.()/:\-][>#])\s*$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
LLDP_PORT = re.compile(r"(?mi)^\s*((?:gi|te|twe|hu)\d+/\d+/\d+|oob)\s+")
PORT_CHANNEL = re.compile(r"(?mi)^\s*(po\d+)\s+")


@dataclass(frozen=True)
class Site:
    name: str
    proxy: str
    teleport_user: str
    device_login: str
    cluster: str = ""
    insecure: bool = False


@dataclass(frozen=True)
class Device:
    site: str
    host: str
    profile: str
    enabled: bool
    teleport_resource: str = ""

@dataclass(frozen=True)
class PtyReadResult:
    output: str
    prompt: Optional[str]
    timed_out: bool
    process_exited: bool
    returncode: Optional[int]


class CollectorError(RuntimeError):
    """Ожидаемая ошибка сбора с постоянной категорией для машинной обработки."""

    def __init__(
        self,
        message: str,
        *,
        kind: str,
        output: str = "",
        returncode: Optional[int] = None,
        retryable: bool = False,
        attempts: int = 1,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.output = output
        self.returncode = returncode
        self.retryable = retryable
        self.attempts = attempts


class DiscoveryError(CollectorError):
    pass


class ConnectionError(CollectorError):
    pass


TRANSIENT_CONNECTION_MARKERS = (
    "connection refused",
    "connection reset",
    "connection timed out",
    "connection timeout",
    "i/o timeout",
    "temporary failure",
    "temporarily unavailable",
    "no route to host",
    "network is unreachable",
    "proxy is not available",
    "node is offline",
    "node is not available",
)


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
                insecure=is_true(row.get("insecure", "false")),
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
                    teleport_resource=(row.get("teleport_resource") or "").strip(),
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


def load_session_init(path: Path, profile: str) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("session_init", {}).get(profile, []))


def tsh_prefix(site: Site) -> list[str]:
    args = ["tsh"]
    if site.insecure:
        args.append("--insecure")
    if site.proxy:
        args.append(f"--proxy={site.proxy}")
    if site.teleport_user:
        args.append(f"--user={site.teleport_user}")
    return args


def interactive_ssh_command(site: Site, target: str) -> list[str]:
    args = tsh_prefix(site) + ["ssh", "--tty", "--no-relogin"]
    if site.cluster:
        args.append(f"--cluster={site.cluster}")
    args.append(f"{site.device_login}@{target}")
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

def classify_connection_failure(
    output: str,
    *,
    returncode: Optional[int],
    timed_out: bool,
) -> tuple[str, bool]:
    """Классифицировать только ошибки подключения; исходный вывод сохранять в закрытом журнале."""
    normalized = output.casefold()
    if timed_out:
        return "connect_timeout", True
    if any(marker in normalized for marker in TRANSIENT_CONNECTION_MARKERS):
        return "transport_unavailable", True
    if any(marker in normalized for marker in ("access denied", "permission denied", "not allowed")):
        return "teleport_access_denied", False
    if any(marker in normalized for marker in ("session has expired", "please login", "not logged in")):
        return "teleport_session_expired", False
    if any(marker in normalized for marker in ("no credentials", "key is empty", "failed to fetch tls key")):
        return "teleport_credentials_missing", False
    if any(marker in normalized for marker in ("certificate", "x509", "tls", "unknown authority")):
        return "tls_validation_failed", False
    if any(marker in normalized for marker in ("authentication failed", "login incorrect", "invalid credentials")):
        return "device_auth_failed", False
    if returncode is not None:
        return "ssh_exited_before_prompt", returncode == 255
    return "cli_prompt_not_detected", False


def clean_terminal(text: str) -> str:
    return ANSI_ESCAPE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def node_resources(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("items", "resources", "nodes"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return [payload]
    return []


def node_identity(node: dict[str, Any]) -> tuple[str, set[str]]:
    metadata = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
    spec = node.get("spec") if isinstance(node.get("spec"), dict) else {}
    labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
    target = str(metadata.get("name") or node.get("name") or spec.get("hostname") or "").strip()
    candidates = {
        str(value).strip().casefold()
        for value in (
            target,
            node.get("hostname"),
            spec.get("hostname"),
            spec.get("addr"),
            *labels.values(),
        )
        if value is not None and str(value).strip()
    }
    return target, candidates


def discover_targets(site: Site, devices: list[Device]) -> tuple[dict[str, str], dict[str, DiscoveryError]]:
    args = tsh_prefix(site) + ["ls", "--format=json"]
    if site.cluster:
        args.append(f"--cluster={site.cluster}")
    code, stdout, stderr, _, _ = run_process(args, 30)
    if code != 0:
        output = stderr or stdout
        kind, retryable = classify_connection_failure(output, returncode=code, timed_out=code == 124)
        error = DiscoveryError(
            f"Unable to list Teleport nodes for {site.name}: {output.strip()}",
            kind=kind,
            output=output,
            returncode=code,
            retryable=retryable,
        )
        return {}, {device.host: error for device in devices}
    try:
        nodes = node_resources(json.loads(stdout))
    except json.JSONDecodeError as exc:
        error = DiscoveryError(
            f"Invalid tsh ls JSON for {site.name}: {exc}",
            kind="invalid_discovery_response",
            output=stdout,
            returncode=code,
        )
        return {}, {device.host: error for device in devices}

    indexed = [(node_identity(node), node) for node in nodes]
    resolved: dict[str, str] = {}
    errors: dict[str, DiscoveryError] = {}
    for device in devices:
        resource_name = device.teleport_resource or device.host
        wanted = resource_name.casefold()
        matches = [identity[0] for identity, _ in indexed if wanted in identity[1] and identity[0]]
        unique = sorted(set(matches))
        if len(unique) == 1:
            resolved[device.host] = unique[0]
        elif len(unique) > 1:
            errors[device.host] = DiscoveryError(
                f"Multiple Teleport resources match {device.host} "
                f"(lookup: {resource_name}): {', '.join(unique)}",
                kind="ambiguous_teleport_resource",
            )
        else:
            errors[device.host] = DiscoveryError(
                f"No Teleport resource matches {device.host} "
                f"(lookup: {resource_name}) on {site.proxy}",
                kind="teleport_resource_not_found",
            )
    return resolved, errors


def read_pty(
    master_fd: int,
    process: subprocess.Popen[bytes],
    timeout: int,
    prompt: Optional[str] = None,
) -> PtyReadResult:
    deadline = time.monotonic() + timeout
    chunks: list[bytes] = []
    found_prompt: Optional[str] = None
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master_fd], [], [], 0.25)
        if ready:
            try:
                chunk = os.read(master_fd, 65536)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            chunks.append(chunk)
            text = clean_terminal(b"".join(chunks).decode(errors="replace"))
            if prompt:
                if re.search(re.escape(prompt) + r"\s*$", text):
                    return PtyReadResult(text, prompt, False, False, None)
            else:
                match = PROMPT.search(text)
                if match:
                    found_prompt = match.group(1).strip()
                    return PtyReadResult(text, found_prompt, False, False, None)
        elif process.poll() is not None:
            break
    text = clean_terminal(b"".join(chunks).decode(errors="replace"))
    return PtyReadResult(
        text,
        found_prompt,
        time.monotonic() >= deadline,
        process.poll() is not None,
        process.poll(),
    )


def send_line(master_fd: int, value: str) -> None:
    os.write(master_fd, (value + "\r").encode())


def expanded_commands(kind: str, output: str) -> list[str]:
    if kind == "lldp_interfaces":
        result = []
        prefixes = {
            "gi": "gigabitethernet ",
            "te": "tengigabitethernet ",
            "twe": "twentyfivegigabitethernet ",
            "hu": "hundredgigabitethernet ",
        }
        for port in sorted(set(LLDP_PORT.findall(output)), key=str.casefold):
            lowered = port.lower()
            if lowered == "oob":
                result.append("show lldp neighbors oob")
                continue
            match = re.match(r"^(twe|gi|te|hu)(.+)$", lowered)
            if match:
                result.append(f"show lldp neighbors {prefixes[match.group(1)]}{match.group(2)}")
        return result
    if kind == "port_channels":
        ports = set()
        for line in output.splitlines():
            match = PORT_CHANNEL.match(line)
            if match and not re.search(r"\bNot Present\b", line, re.I):
                ports.add(match.group(1))
        return [
            f"show interfaces {port}"
            for port in sorted(ports, key=lambda value: int(value[2:]))
        ]
    return []


def close_cli(process: subprocess.Popen[bytes], master_fd: Optional[int]) -> Optional[int]:
    """Закрыть PTY и всю группу процессов tsh без оставшихся дочерних процессов."""
    if master_fd is not None:
        try:
            os.close(master_fd)
        except OSError:
            pass
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            process.wait(timeout=5)
    return process.poll()


def open_cli(site: Site, target: str, timeout: int) -> tuple[subprocess.Popen[bytes], int, str, str]:
    master_fd, slave_fd = pty.openpty()
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 60, 200, 0, 0))
    try:
        process = subprocess.Popen(
            interactive_ssh_command(site, target),
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            start_new_session=True,
            env={**os.environ, "NO_COLOR": "1", "TERM": "xterm"},
        )
    except OSError as exc:
        os.close(master_fd)
        os.close(slave_fd)
        raise ConnectionError(
            f"Unable to start tsh SSH for {target}: {exc}",
            kind="ssh_process_start_failed",
            output=str(exc),
            retryable=exc.errno in {errno.EAGAIN, errno.ENETUNREACH, errno.ETIMEDOUT},
        ) from exc
    os.close(slave_fd)
    startup = read_pty(master_fd, process, timeout)
    if startup.timed_out or startup.process_exited or not startup.prompt:
        returncode = close_cli(process, master_fd)
        kind, retryable = classify_connection_failure(
            startup.output,
            returncode=returncode if returncode is not None else startup.returncode,
            timed_out=startup.timed_out,
        )
        raise ConnectionError(
            f"Connection failed for Teleport target {target} ({kind})",
            kind=kind,
            output=startup.output,
            returncode=returncode,
            retryable=retryable,
        )
    return process, master_fd, startup.prompt, startup.output

def open_cli_with_retries(
    site: Site,
    target: str,
    timeout: int,
    retries: int,
    backoff: float,
) -> tuple[subprocess.Popen[bytes], int, str, str, int]:
    for attempt in range(1, retries + 2):
        try:
            process, master_fd, prompt, startup = open_cli(site, target, timeout)
            return process, master_fd, prompt, startup, attempt
        except ConnectionError as exc:
            exc.attempts = attempt
            if not exc.retryable or attempt > retries:
                raise
            time.sleep(backoff * (2 ** (attempt - 1)))
    raise AssertionError("unreachable")


def collect_device(
    device: Device,
    site: Site,
    target: str,
    commands_file: Path,
    level: str,
    run_dir: Path,
    command_timeout: int,
    security: SecurityPolicy,
    connect_timeout: int,
    connect_retries: int,
    retry_backoff: float,
    recovery_timeout: int,
) -> dict[str, Any]:
    device_dir = run_dir / safe_name(device.site) / safe_name(device.host)
    private_directory(device_dir, exist_ok=True)
    commands = load_commands(commands_file, device.profile, level)
    session_init = load_session_init(commands_file, device.profile)
    results: list[dict[str, Any]] = []
    eprint(f"[{device.site}] {device.host}: start ({len(commands)} commands)")

    transcript = device_dir / "transcript.txt"
    with secure_text_writer(transcript) as log:
        log.write(
            f"# Site: {device.site}\n# Host: {device.host}\n# Teleport target: {target}\n"
            f"# Profile: {device.profile}\n"
        )
        log.write(f"# Started UTC: {dt.datetime.now(dt.timezone.utc).isoformat()}\n\n")
        try:
            process, master_fd, prompt, startup, attempts = open_cli_with_retries(
                site, target, connect_timeout, connect_retries, retry_backoff
            )
        except ConnectionError as exc:
            log.write(
                "# CONNECTION FAILED\n"
                f"kind={exc.kind} attempts={exc.attempts} returncode={exc.returncode}\n"
                + redact_text(exc.output, security.redact_secrets)
                + "\n"
            )
            raise
        log.write("# SESSION STARTUP\n" + redact_text(startup, security.redact_secrets) + "\n")
        try:
            for init_command in session_init:
                send_line(master_fd, init_command)
                init_result = read_pty(master_fd, process, command_timeout, prompt)
                output, timed_out = init_result.output, init_result.timed_out
                if init_result.process_exited:
                    raise ConnectionError(
                        f"Connection lost during session initialization ({init_command})",
                        kind="connection_lost",
                        output=output,
                        returncode=init_result.returncode,
                        retryable=True,
                    )
                log.write(
                    f"# SESSION INIT: {init_command}\n"
                    + redact_text(output, security.redact_secrets)
                    + "\n"
                )
                if timed_out or CLI_ERROR.search(output):
                    raise RuntimeError(f"Session initialization failed: {init_command}\n{output[-1000:]}")

            for index, item in enumerate(commands, start=1):
                command = item["command"]
                section = item["name"]
                optional = bool(item.get("optional", False))
                started_utc = dt.datetime.now(dt.timezone.utc).isoformat()
                started = time.monotonic()
                send_line(master_fd, command)
                command_result = read_pty(master_fd, process, command_timeout, prompt)
                stdout, timed_out = command_result.output, command_result.timed_out
                if command_result.process_exited:
                    raise ConnectionError(
                        f"Connection lost while running {command}",
                        kind="connection_lost",
                        output=stdout,
                        returncode=command_result.returncode,
                        retryable=True,
                    )
                elapsed = time.monotonic() - started
                for detail_command in expanded_commands(str(item.get("expand", "")), stdout):
                    send_line(master_fd, detail_command)
                    detail_result = read_pty(master_fd, process, command_timeout, prompt)
                    detail_output, detail_timeout = detail_result.output, detail_result.timed_out
                    stdout += f"\n--- DETAIL: {detail_command} ---\n{detail_output}"
                    timed_out = timed_out or detail_timeout
                    if detail_timeout:
                        break
                if timed_out:
                    os.write(master_fd, b"\x03")
                    recovery = read_pty(master_fd, process, recovery_timeout, prompt)
                    stdout += "\nCOMMAND TIMEOUT\n" + recovery.output
                cli_error = bool(CLI_ERROR.search(stdout))
                code = 124 if timed_out else (1 if cli_error else 0)
                log.write("=" * 88 + "\n")
                log.write(f"[{index:02d}] {section}\n$ {command}\n")
                log.write(f"started_utc={started_utc} exit_code={code} elapsed_sec={elapsed:.2f}\n")
                log.write("-" * 88 + "\n")
                protected_stdout = redact_text(stdout, security.redact_secrets)
                log.write(protected_stdout)
                if stdout and not stdout.endswith("\n"):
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
                        "stderr_bytes": 0,
                    }
                )
        finally:
            try:
                send_line(master_fd, "exit")
                read_pty(master_fd, process, recovery_timeout)
            except (OSError, ProcessLookupError):
                pass
            close_cli(process, master_fd)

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
        "teleport_target": target,
        "profile": device.profile,
        "commands": len(results),
        "failed_commands": failed,
        "optional_command_errors": optional_errors,
        "success": failed == 0,
        "transcript": str(transcript.relative_to(run_dir)),
        "sha256": hashlib.sha256(transcript.read_bytes()).hexdigest(),
        "connection_attempts": attempts,
        "results": results,
    }
    write_secure_text(
        device_dir / "metadata.json",
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        redact=security.redact_secrets,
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
        for field_name, value in (("proxy", site.proxy), ("teleport_user", site.teleport_user),
                                  ("device_login", site.device_login)):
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


def write_run_summary(
    run_dir: Path,
    summaries: list[dict[str, Any]],
    args: argparse.Namespace,
    security: SecurityPolicy,
) -> None:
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
    write_secure_text(
        run_dir / "summary.json",
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        redact=security.redact_secrets,
    )
    with secure_text_writer(run_dir / "summary.csv") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["site", "host", "teleport_target", "profile", "commands", "failed_commands", "optional_command_errors", "success", "transcript", "sha256", "error_kind", "returncode", "connection_attempts"],
        )
        writer.writeheader()
        for item in report["devices"]:
            writer.writerow({key: item.get(key, "") for key in writer.fieldnames})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect read-only network state through Teleport")
    parser.add_argument("action", choices=["validate", "login", "collect"], nargs="?", default="collect")
    parser.add_argument("--sites", type=Path, default=SCRIPT_DIR / "sites.csv")
    parser.add_argument("--devices", type=Path, default=SCRIPT_DIR / "devices.csv")
    parser.add_argument("--commands", type=Path, default=SCRIPT_DIR / "commands.json")
    parser.add_argument("--security", type=Path, default=SCRIPT_DIR / "security.json")
    parser.add_argument("--output", type=Path, default=Path.cwd() / "network-collection")
    parser.add_argument("--level", choices=["core", "full"], default="full")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--command-timeout", type=int, default=90)
    parser.add_argument("--connect-timeout", type=int, default=30)
    parser.add_argument("--recovery-timeout", type=int, default=10)
    parser.add_argument("--connect-retries", type=int, default=2)
    parser.add_argument("--retry-backoff", type=float, default=1.0)
    parser.add_argument("--site", action="append", help="Collect only named site; repeatable")
    parser.add_argument("--host", action="append", help="Collect only named host; repeatable")
    parser.add_argument("--skip-session-check", action="store_true")
    return parser


def main() -> int:
    os.umask(0o077)
    args = build_parser().parse_args()
    if not shutil.which("tsh"):
        eprint("ERROR: tsh was not found in PATH")
        return 2
    try:
        sites = load_sites(args.sites)
        devices = load_devices(args.devices)
        security = load_security_policy(args.security)
        validate(sites, devices, args.commands)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        eprint(f"ERROR: {exc}")
        if isinstance(exc, FileNotFoundError):
            eprint(
                "Create private runtime files from the sanitized examples:\n"
                "  cp sites.csv.examole sites.csv\n"
                "  cp devices.csv.examole devices.csv\n"
                "  cp commands.json.examole commands.json\n"
                "  cp security.json.examole security.json"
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

    targets: dict[str, str] = {}
    discovery_errors: dict[str, DiscoveryError] = {}
    for site_name, site in selected_sites.items():
        site_devices = [device for device in selected if device.site == site_name]
        site_targets, site_errors = discover_targets(site, site_devices)
        targets.update(site_targets)
        discovery_errors.update(site_errors)
    for device in selected:
        if device.host in targets:
            eprint(f"[{device.site}] {device.host}: Teleport target {targets[device.host]}")
        else:
            eprint(f"[{device.site}] {device.host}: discovery failed ({discovery_errors[device.host].kind})")

    timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    run_dir = args.output.expanduser().resolve() / timestamp
    private_directory(args.output.expanduser().resolve(), exist_ok=True)
    private_directory(run_dir, exist_ok=False)
    write_secure_text(
        run_dir / "run-config.json",
        json.dumps(
            {
                "created_local": dt.datetime.now().astimezone().isoformat(),
                "sites": sorted(selected_sites),
                "devices": [device.host for device in selected],
                "teleport_targets": targets,
                "level": args.level,
                "workers": args.workers,
                "command_timeout": args.command_timeout,
                "connect_timeout": args.connect_timeout,
                "recovery_timeout": args.recovery_timeout,
                "connect_retries": args.connect_retries,
                "retry_backoff": args.retry_backoff,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        redact=security.redact_secrets,
    )

    summaries: list[dict[str, Any]] = []
    for device in selected:
        error = discovery_errors.get(device.host)
        if error is None:
            continue
        summaries.append(
            {
                "site": device.site,
                "host": device.host,
                "teleport_target": "",
                "profile": device.profile,
                "commands": 0,
                "failed_commands": 1,
                "optional_command_errors": 0,
                "success": False,
                "transcript": "",
                "sha256": "",
                "fatal_error": str(error),
                "error_kind": error.kind,
                "returncode": error.returncode,
            }
        )
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {
            pool.submit(
                collect_device,
                device,
                sites[device.site],
                targets[device.host],
                args.commands,
                args.level,
                run_dir,
                args.command_timeout,
                security,
                args.connect_timeout,
                args.connect_retries,
                args.retry_backoff,
                args.recovery_timeout,
            ): device
            for device in selected
            if device.host in targets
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
                        "teleport_target": targets.get(device.host, ""),
                        "profile": device.profile,
                        "commands": 0,
                        "failed_commands": 1,
                        "optional_command_errors": 0,
                        "success": False,
                        "transcript": "",
                        "sha256": "",
                        "fatal_error": str(exc),
                        "error_kind": exc.kind if isinstance(exc, CollectorError) else "unexpected_error",
                        "returncode": exc.returncode if isinstance(exc, CollectorError) else None,
                        "attempts": exc.attempts if isinstance(exc, CollectorError) else 1,
                    }
                )
    write_run_summary(run_dir, summaries, args, security)
    failures = sum(1 for item in summaries if not item["success"])
    try:
        result_path = encrypt_run_directory(run_dir, security)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        eprint(f"ERROR: results remain protected but unarchived in {run_dir}: {exc}")
        return 5
    print(result_path)
    print(f"Devices: {len(summaries)}, devices with errors: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
