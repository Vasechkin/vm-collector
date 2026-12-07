#!/usr/bin/env python3
"""Сборщик сведений об ОС и нагрузках ВМ без изменения систем."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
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
)


SCRIPT_DIR = Path(__file__).resolve().parent
PRINT_LOCK = threading.Lock()
SECURITY_POLICY: Optional[SecurityPolicy] = None
SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")
PLACEHOLDER = re.compile(r"(^<.*>$|CHANGE_ME|EXAMPLE|\.invalid$)", re.I)
MUTATING_COMMAND = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+(?:-n\s+)?)?(?:"
    r"rm\b|mv\b|cp\b|install\b|tee\b|truncate\b|dd\b|mkfs\b|mount\b|umount\b|"
    r"chmod\b|chown\b|useradd\b|userdel\b|usermod\b|groupadd\b|passwd\b|"
    r"reboot\b|shutdown\b|poweroff\b|halt\b|sed\s+-i\b|"
    r"systemctl\s+(?:restart|stop|start|enable|disable|mask|unmask)\b|"
    r"(?:apt|apt-get|dnf|yum|zypper)\s+(?:install|remove|upgrade|update)\b|"
    r"(?:docker|podman)\s+(?:run|exec|stop|start|restart|rm|rmi|pull|push)\b"
    r")",
    re.I,
)
POWERSHELL_MUTATION = re.compile(
    r"\b(?:Set|New|Remove|Restart|Stop|Start|Enable|Disable|Clear|Add|Rename|Move|Copy)-"
    r"(?:Item|Service|LocalUser|LocalGroup|NetFirewall|NetIPAddress|NetRoute|ScheduledTask|Computer|Content)\b|"
    r"\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-Process)\b|\bnet\s+user\b.*\/(?:add|delete)\b",
    re.I,
)
SENSITIVE_READ = re.compile(
    r"(?:/etc/shadow|/etc/gshadow|id_rsa|id_ed25519|\.ssh/|(?:/|\\)private[_-]?key|"
    r"Get-Content\s+[^;|]*(?:\.key|\.pfx|\.p12)|Export-PfxCertificate|Export-Certificate|"
    r"reg\s+(?:save|export)\b|security\s+dump-keychain)",
    re.I,
)
RETRYABLE = re.compile(
    r"(?:i/o timeout|opening proxy stream|connection reset|connection refused|no route to host|"
    r"connection timed out|unexpected eof)",
    re.I,
)
FILESYSTEM_COLUMNS = "TARGET,SOURCE,FSTYPE,OPTIONS"
FILESYSTEM_USAGE_COLUMNS = FILESYSTEM_COLUMNS + ",SIZE,USED,AVAIL,USE%"
LEGACY_FILESYSTEM_COMMAND = f"findmnt -J -b -o {FILESYSTEM_USAGE_COLUMNS}"
DEFAULT_NFS_TIMEOUT = 10


@dataclass(frozen=True)
class Site:
    name: str
    transport: str
    proxy: str
    teleport_user: str
    ssh_login: str
    cluster: str
    insecure: bool
    ssh_options: str
    command_prefix: str


@dataclass(frozen=True)
class Host:
    site: str
    host: str
    organization: str
    system: str
    environment: str
    profile: str
    enabled: bool
    resource: str


def eprint(message: str) -> None:
    with PRINT_LOCK:
        print(message, file=sys.stderr, flush=True)


def expand(value: str) -> str:
    return os.path.expandvars((value or "").strip())


def is_true(value: str) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def safe_name(value: str) -> str:
    return SAFE_NAME.sub("_", value).strip("._") or "unknown"


def protect(content: str) -> str:
    return redact_text(content, SECURITY_POLICY.redact_secrets if SECURITY_POLICY else True)


def write_secure(path: Path, content: str) -> None:
    with secure_text_writer(path) as handle:
        handle.write(protect(content))


def load_sites(path: Path) -> dict[str, Site]:
    required = {"site", "transport", "ssh_login"}
    sites: dict[str, Site] = {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        for row in reader:
            if not row.get("site") or row["site"].lstrip().startswith("#"):
                continue
            site = Site(
                name=row["site"].strip(),
                transport=(row.get("transport") or "teleport").strip().lower(),
                proxy=expand(row.get("proxy", "")),
                teleport_user=expand(row.get("teleport_user", "")),
                ssh_login=expand(row.get("ssh_login", "")),
                cluster=expand(row.get("cluster", "")),
                insecure=is_true(row.get("insecure", "false")),
                ssh_options=expand(row.get("ssh_options", "")),
                command_prefix=expand(row.get("command_prefix", "")),
            )
            if site.name in sites:
                raise ValueError(f"{path}: duplicate site: {site.name}")
            if site.transport not in {"teleport", "ssh"}:
                raise ValueError(f"{path}: unsupported transport for {site.name}: {site.transport}")
            sites[site.name] = site
    return sites


def load_hosts(path: Path) -> list[Host]:
    required = {"site", "host", "organization", "system", "environment", "profile", "enabled"}
    hosts: list[Host] = []
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        for row in reader:
            if not row.get("host") or row["host"].lstrip().startswith("#"):
                continue
            hosts.append(
                Host(
                    site=row["site"].strip(),
                    host=row["host"].strip(),
                    organization=row["organization"].strip(),
                    system=row["system"].strip(),
                    environment=row["environment"].strip(),
                    profile=row["profile"].strip(),
                    enabled=is_true(row.get("enabled", "true")),
                    resource=(row.get("resource") or "").strip(),
                )
            )
    keys = [(item.site, item.host) for item in hosts]
    duplicates = sorted({f"{site}/{host}" for site, host in keys if keys.count((site, host)) > 1})
    if duplicates:
        raise ValueError(f"{path}: duplicate hosts: {', '.join(duplicates)}")
    return hosts


def load_commands(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data.get("profiles"), dict):
        raise ValueError(f"{path}: profiles object is required")
    return data


def profile_commands(data: dict[str, Any], profile: str, stack: Optional[list[str]] = None) -> list[dict[str, Any]]:
    profiles = data["profiles"]
    if profile not in profiles:
        raise ValueError(f"unknown command profile: {profile}")
    stack = list(stack or [])
    if profile in stack:
        raise ValueError(f"profile inheritance loop: {' -> '.join(stack + [profile])}")
    block = profiles[profile]
    if isinstance(block, list):
        return list(block)
    commands: list[dict[str, Any]] = []
    for parent in block.get("extends", []):
        commands.extend(profile_commands(data, parent, stack + [profile]))
    commands.extend(block.get("commands", []))
    return commands


def command_is_unsafe(text: str) -> bool:
    return bool(MUTATING_COMMAND.search(text) or POWERSHELL_MUTATION.search(text) or SENSITIVE_READ.search(text))


def selected_commands(data: dict[str, Any], profile: str, level: str) -> list[dict[str, Any]]:
    allowed = {"core"} if level == "core" else {"core", "full"}
    selected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for command in profile_commands(data, profile):
        name = str(command.get("name", "")).strip()
        text = str(command.get("command", "")).strip()
        category = str(command.get("category", "")).strip()
        if not name or not text or not category:
            raise ValueError(f"profile {profile}: name, command and category are required")
        if name in seen:
            raise ValueError(f"profile {profile}: duplicate command name: {name}")
        if command_is_unsafe(text):
            raise ValueError(f"profile {profile}: unsafe or secret-reading command rejected: {name}")
        seen.add(name)
        if str(command.get("level", "core")) in allowed:
            selected.append(command)
    return selected


def tsh_prefix(site: Site) -> list[str]:
    args = ["tsh", "--add-keys-to-agent=no"]
    if site.insecure:
        args.append("--insecure")
    if site.proxy:
        args.append(f"--proxy={site.proxy}")
    if site.teleport_user:
        args.append(f"--user={site.teleport_user}")
    return args


def run_process(args: list[str], timeout: int) -> tuple[int, str, str, float, bool]:
    started = time.monotonic()
    environment = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "LC_ALL": "C.UTF-8"}
    environment.pop("SSH_AUTH_SOCK", None)
    try:
        result = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=environment,
        )
        return result.returncode, result.stdout, result.stderr, time.monotonic() - started, False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, stdout, stderr + "\nCOMMAND TIMEOUT\n", time.monotonic() - started, True


def node_resources(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("items", "resources", "nodes"):
            if isinstance(payload.get(key), list):
                return [item for item in payload[key] if isinstance(item, dict)]
        return [payload]
    return []


def node_identity(node: dict[str, Any]) -> tuple[str, set[str]]:
    metadata = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
    spec = node.get("spec") if isinstance(node.get("spec"), dict) else {}
    labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
    target = str(metadata.get("name") or node.get("name") or spec.get("hostname") or "").strip()
    candidates = {
        str(value).strip().casefold()
        for value in (target, node.get("hostname"), spec.get("hostname"), spec.get("addr"), *labels.values())
        if value is not None and str(value).strip()
    }
    return target, candidates


def node_hostnames(node: dict[str, Any]) -> set[str]:
    """Вернуть точные имена узлов отдельно от общих меток поиска."""
    spec = node.get("spec") if isinstance(node.get("spec"), dict) else {}
    values = (node.get("hostname"), spec.get("hostname"))
    result: set[str] = set()
    for value in values:
        hostname = str(value or "").strip().casefold().rstrip(".")
        if hostname:
            result.add(hostname)
            result.add(hostname.split(".", 1)[0])
    return result


def discover_targets(site: Site, hosts: list[Host]) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], str]]:
    args = tsh_prefix(site) + ["ls", "--format=json"]
    if site.cluster:
        args.append(f"--cluster={site.cluster}")
    code, stdout, stderr, _, _ = run_process(args, 45)
    targets: dict[tuple[str, str], str] = {}
    errors: dict[tuple[str, str], str] = {}
    if code != 0:
        message = f"unable to list Teleport resources: {(stderr or stdout).strip()}"
        return targets, {(host.site, host.host): message for host in hosts}
    try:
        indexed = [(target, candidates, node_hostnames(node))
                   for node in node_resources(json.loads(stdout))
                   for target, candidates in (node_identity(node),)]
    except json.JSONDecodeError as exc:
        return targets, {(host.site, host.host): f"invalid Teleport JSON: {exc}" for host in hosts}
    for host in hosts:
        key = (host.site, host.host)
        lookup = (host.resource or host.host).casefold()
        matching = [(target, hostnames) for target, candidates, hostnames in indexed
                    if lookup in candidates and target]
        matches = sorted({target for target, _ in matching})
        exact = sorted({target for target, hostnames in matching if lookup in hostnames})
        if len(exact) == 1:
            matches = exact
        if len(matches) == 1:
            targets[key] = matches[0]
        elif not matches:
            errors[key] = f"no Teleport resource matches {host.resource or host.host} on {site.proxy}"
        else:
            errors[key] = f"multiple Teleport resources match: {', '.join(matches)}"
    return targets, errors


def discover_all_vms(site: Site, label_selector: str, default_profile: Optional[str] = None) -> list[Host]:
    key, separator, expected = label_selector.partition("=")
    if not separator or not key.strip() or not expected.strip():
        raise ValueError("--discover-label must be KEY=VALUE")
    if site.transport != "teleport":
        raise ValueError("automatic discovery is supported only for Teleport sites")
    args = tsh_prefix(site) + ["ls", "--format=json"]
    if site.cluster:
        args.append(f"--cluster={site.cluster}")
    code, stdout, stderr, _, _ = run_process(args, 45)
    if code != 0:
        raise ValueError(f"unable to list Teleport resources: {(stderr or stdout).strip()}")
    try:
        resources = node_resources(json.loads(stdout))
    except json.JSONDecodeError as exc:
        raise ValueError("invalid Teleport resource JSON") from exc
    discovered = []
    for node in resources:
        metadata = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
        labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
        if str(labels.get(key.strip(), "")).casefold() != expected.strip().casefold():
            continue
        target, _ = node_identity(node)
        spec = node.get("spec") if isinstance(node.get("spec"), dict) else {}
        hostname = str(spec.get("hostname") or node.get("hostname") or target).strip()
        profile_values = [str(labels.get(label, "")).casefold() for label in ("profile", "os", "operating_system", "platform")]
        profile = None
        if any("windows" in value for value in profile_values):
            profile = "windows-powershell"
        elif any(value and any(token in value for token in ("linux", "debian", "ubuntu", "rhel", "centos", "rocky", "alma"))
                 for value in profile_values):
            profile = "linux"
        profile = profile or default_profile
        if profile not in {"linux", "windows-powershell"}:
            raise ValueError("a discovered VM has no supported OS label; set --discover-default-profile")
        if not target or not hostname:
            continue
        discovered.append(Host(
            site=site.name,
            host=hostname,
            organization=str(labels.get("organization", "Teleport-discovered")),
            system=str(labels.get("system", "Teleport-discovered")),
            environment=str(labels.get("environment", "unspecified")),
            profile=profile,
            enabled=True,
            resource=target,
        ))
    identities = [(host.site, host.host.casefold()) for host in discovered]
    if len(identities) != len(set(identities)):
        raise ValueError("Teleport VM discovery returned duplicate hostnames; refine --discover-label")
    return discovered


def remote_args(site: Site, target: str, command: str) -> list[str]:
    remote_command = f"{site.command_prefix}{command}"
    if site.transport == "teleport":
        args = tsh_prefix(site) + ["ssh", "--no-relogin"]
        if site.cluster:
            args.append(f"--cluster={site.cluster}")
        return args + [f"{site.ssh_login}@{target}", remote_command]
    return ["ssh", *shlex.split(site.ssh_options), f"{site.ssh_login}@{target}", remote_command]


def run_remote(site: Site, target: str, command: str, timeout: int, retries: int) -> tuple[int, str, str, float, bool, int]:
    total = 0.0
    for attempt in range(1, retries + 2):
        code, stdout, stderr, elapsed, timed_out = run_process(remote_args(site, target, command), timeout)
        total += elapsed
        if code == 0 or attempt > retries or not RETRYABLE.search(f"{stdout}\n{stderr}"):
            return code, stdout, stderr, total, timed_out, attempt
        time.sleep(min(attempt, 3))
    raise AssertionError("unreachable")


def parse_output(text: str, parser: str) -> Any:
    if parser == "json":
        return json.loads(text)
    if parser == "json_lines":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if parser == "lines":
        return [line.strip() for line in text.splitlines() if line.strip()]
    return text


def command_plan(commands: list[dict[str, Any]], timeout: int, retries: int, nfs_timeout: int):
    """Разделить штатный Linux-сбор файловых систем и ограничить время запроса NFS."""
    for definition in commands:
        if (definition["name"] != "filesystems" or
                definition["command"].strip() != LEGACY_FILESYSTEM_COMMAND):
            yield definition, timeout, retries
            continue
        yield dict(definition, name="filesystem-mounts", entity="filesystem_mounts",
                   command=f"findmnt -J -o {FILESYSTEM_COLUMNS}"), timeout, retries
        yield dict(definition, command=f"findmnt -J -b -t nonfs,nfs4,autofs -o {FILESYSTEM_USAGE_COLUMNS}"), timeout, retries
        nfs_command = (
            "if findmnt -rn -t nfs,nfs4 -o TARGET >/dev/null; then "
            f"timeout --kill-after=2s {nfs_timeout}s findmnt -J -b -t nfs,nfs4 -o {FILESYSTEM_USAGE_COLUMNS}; "
            "else status=$?; if [ \"$status\" -ne 1 ]; then exit \"$status\"; fi; "
            "printf '%s\\n' '{\"filesystems\":[]}'; fi"
        )
        yield dict(definition, name="filesystems-nfs", entity="filesystems_nfs",
                   command=nfs_command, optional=True), nfs_timeout + 5, 0


def collect_host(site: Site, host: Host, target: str, commands: list[dict[str, Any]],
                 run_dir: Path, timeout: int, retries: int,
                 nfs_timeout: int = DEFAULT_NFS_TIMEOUT) -> dict[str, Any]:
    host_dir = run_dir / safe_name(host.site) / safe_name(host.host)
    raw_dir = host_dir / "raw"
    private_directory(raw_dir, exist_ok=True)
    plan = list(command_plan(commands, timeout, retries, nfs_timeout))
    eprint(f"[{host.site}] {host.host}: start ({len(plan)} commands)")
    records: list[dict[str, Any]] = []
    entities: list[dict[str, Any]] = []
    coverage: dict[str, dict[str, int]] = {}
    required_errors = 0
    optional_errors = 0
    for index, (definition, command_timeout, command_retries) in enumerate(plan, start=1):
        name = str(definition["name"])
        category = str(definition["category"])
        command = str(definition["command"])
        optional = bool(definition.get("optional", False))
        stats = coverage.setdefault(category, {"attempted": 0, "successful": 0, "required_errors": 0, "optional_errors": 0})
        stats["attempted"] += 1
        started = dt.datetime.now(dt.timezone.utc).isoformat()
        code, stdout, stderr, elapsed, timed_out, attempts = run_remote(
            site, target, command, command_timeout, command_retries)
        timed_out = timed_out or (name == "filesystems-nfs" and code in (124, 137))
        content = stdout
        if stderr:
            content += ("\n" if content and not content.endswith("\n") else "") + "--- STDERR ---\n" + stderr
        content = protect(content)
        output_path = raw_dir / f"{index:02d}-{safe_name(name)}.txt"
        write_secure(output_path, content)
        parsed: Any = None
        parse_error = ""
        if code == 0:
            try:
                parsed = parse_output(stdout, str(definition.get("parser", "text")))
            except (json.JSONDecodeError, ValueError) as exc:
                parse_error = str(exc)
                code = 65
        if code == 0:
            stats["successful"] += 1
            if definition.get("entity"):
                entities.append({"entity": definition["entity"], "category": category, "command": name, "items": parsed})
        elif optional:
            optional_errors += 1
            stats["optional_errors"] += 1
        else:
            required_errors += 1
            stats["required_errors"] += 1
        records.append(
            {
                "name": name,
                "category": category,
                "command": command,
                "optional": optional,
                "started_utc": started,
                "elapsed_seconds": round(elapsed, 3),
                "attempts": attempts,
                "exit_code": code,
                "timed_out": timed_out,
                "parse_error": parse_error,
                "output": str(output_path.relative_to(run_dir)),
                "sha256": hashlib.sha256(content.encode()).hexdigest(),
            }
        )
    metadata = {
        "site": host.site,
        "host": host.host,
        "organization": host.organization,
        "system": host.system,
        "environment": host.environment,
        "profile": host.profile,
        "transport": site.transport,
        "target": target,
        "success": required_errors == 0,
        "required_errors": required_errors,
        "optional_errors": optional_errors,
        "coverage": coverage,
        "commands": records,
        "entities": entities,
    }
    write_secure(host_dir / "metadata.json", json.dumps(metadata, ensure_ascii=False, indent=2) + "\n")
    eprint(f"[{host.site}] {host.host}: done, required errors={required_errors}, optional/unsupported={optional_errors}")
    return metadata


def unavailable_result(site: Site, host: Host, message: str) -> dict[str, Any]:
    return {
        "site": host.site,
        "host": host.host,
        "organization": host.organization,
        "system": host.system,
        "environment": host.environment,
        "profile": host.profile,
        "transport": site.transport,
        "target": "",
        "success": False,
        "required_errors": 1,
        "optional_errors": 0,
        "discovery_error": message,
        "coverage": {},
        "commands": [],
        "entities": [],
    }


def create_inventory(results: list[dict[str, Any]], generated: str) -> dict[str, Any]:
    entities: dict[str, list[dict[str, Any]]] = {}
    hosts: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    for result in results:
        base = {key: result.get(key) for key in (
            "site", "host", "organization", "system", "environment", "profile", "transport",
            "target", "success", "required_errors", "optional_errors", "coverage"
        )}
        hosts.append(base)
        for entity in result.get("entities", []):
            record = {"site": result["site"], "collector_host": result["host"], "items": entity["items"]}
            entities.setdefault(str(entity["entity"]), []).append(record)
            if entity["entity"] in {"established_connections", "external_dependencies"}:
                dependencies.append(record)
    return {"generated": generated, "hosts": hosts, "entities": entities, "external_dependencies": dependencies}


def validate_configuration(sites: dict[str, Site], hosts: list[Host], commands: dict[str, Any]) -> None:
    if not sites or not hosts:
        raise ValueError("at least one site and one host are required")
    for host in hosts:
        if host.site not in sites:
            raise ValueError(f"host {host.host}: unknown site {host.site}")
        selected_commands(commands, host.profile, "full")
    for site in sites.values():
        if not site.ssh_login or PLACEHOLDER.search(site.ssh_login):
            raise ValueError(f"site {site.name}: ssh_login is empty or a placeholder")
        if site.transport == "teleport":
            if not site.proxy or PLACEHOLDER.search(site.proxy):
                raise ValueError(f"site {site.name}: proxy is empty or a placeholder")
            if not site.teleport_user or PLACEHOLDER.search(site.teleport_user):
                raise ValueError(f"site {site.name}: teleport_user is empty or a placeholder")


def login(sites: dict[str, Site]) -> int:
    if shutil.which("tsh") is None:
        eprint("ERROR: tsh was not found")
        return 2
    result = 0
    seen: set[tuple[str, str, str]] = set()
    for site in sites.values():
        if site.transport != "teleport":
            continue
        key = (site.proxy, site.teleport_user, site.cluster)
        if key in seen:
            continue
        seen.add(key)
        args = tsh_prefix(site) + ["login"]
        if site.cluster:
            args.append(f"--cluster={site.cluster}")
        print(f"[{site.name}] Teleport login: {site.proxy}")
        result |= subprocess.run(args, check=False).returncode
    return 0 if result == 0 else 1


def unique_run_directory(root: Path) -> Path:
    private_directory(root, exist_ok=True)
    while True:
        candidate = root / dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S-%f")
        try:
            private_directory(candidate, exist_ok=False)
            return candidate
        except FileExistsError:
            time.sleep(0.001)


def main() -> int:
    global SECURITY_POLICY
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sites", type=Path, default=SCRIPT_DIR / "config/sites.csv")
    parser.add_argument("--hosts", type=Path, default=SCRIPT_DIR / "config/hosts.csv")
    parser.add_argument("--commands", type=Path, default=SCRIPT_DIR / "config/commands.json")
    parser.add_argument("--security", type=Path, default=SCRIPT_DIR / "config/security.json")
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("validate")
    actions.add_parser("login")
    collect = actions.add_parser("collect")
    collect.add_argument("--level", choices=("core", "full"), default="full")
    collect.add_argument("--site")
    collect.add_argument("--host")
    collect.add_argument("--organization")
    collect.add_argument("--system")
    collect.add_argument("--environment")
    collect.add_argument("--discover-all", action="store_true",
                         help="discover Teleport VMs matching --discover-label instead of hosts.csv")
    collect.add_argument("--discover-label", help="required Teleport label selector KEY=VALUE for VM discovery")
    collect.add_argument("--discover-default-profile", choices=("linux", "windows-powershell"),
                         help="OS profile used when a discovered VM has no recognized OS label")
    collect.add_argument("--workers", type=int, default=4)
    collect.add_argument("--command-timeout", type=int, default=120)
    collect.add_argument("--nfs-timeout", type=int, default=DEFAULT_NFS_TIMEOUT,
                         help=f"тайм-аут запроса ёмкости NFS в секундах (по умолчанию {DEFAULT_NFS_TIMEOUT})")
    collect.add_argument("--retries", type=int, default=1)
    collect.add_argument("--output", type=Path, default=SCRIPT_DIR / "vm-collection")
    args = parser.parse_args()
    try:
        sites = load_sites(args.sites)
        hosts = load_hosts(args.hosts)
        command_data = load_commands(args.commands)
        SECURITY_POLICY = load_security_policy(args.security)
        validate_configuration(sites, hosts, command_data)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        eprint(f"ERROR: {exc}")
        return 2
    if args.action == "validate":
        print(f"OK: {len(sites)} sites, {len(hosts)} virtual machines")
        return 0
    if args.action == "login":
        return login(sites)

    selected = [host for host in hosts if host.enabled]
    if args.discover_all:
        if not args.site or not args.discover_label:
            eprint("ERROR: --discover-all requires --site and --discover-label KEY=VALUE")
            return 2
        if any(getattr(args, field) for field in ("host", "organization", "system", "environment")):
            eprint("ERROR: host/organization/system/environment filters cannot be combined with --discover-all")
            return 2
        if args.site not in sites:
            eprint(f"ERROR: unknown site: {args.site}")
            return 2
        try:
            selected = discover_all_vms(sites[args.site], args.discover_label, args.discover_default_profile)
        except ValueError as exc:
            eprint(f"ERROR: {exc}")
            return 2
    else:
        for field in ("site", "host", "organization", "system", "environment"):
            value = getattr(args, field)
            if value:
                selected = [host for host in selected if getattr(host, field) == value]
    if not selected:
        eprint("ERROR: no enabled hosts match the filters")
        return 2
    if min(args.workers, args.command_timeout, args.nfs_timeout) < 1 or args.retries < 0:
        eprint("Ошибка: workers, command-timeout и nfs-timeout должны быть положительными, retries - неотрицательным.")
        return 2
    if any(sites[host.site].transport == "teleport" for host in selected) and shutil.which("tsh") is None:
        eprint("ERROR: tsh was not found")
        return 2

    targets: dict[tuple[str, str], str] = {}
    discovery_errors: dict[tuple[str, str], str] = {}
    for site_name in sorted({host.site for host in selected}):
        site = sites[site_name]
        site_hosts = [host for host in selected if host.site == site_name]
        if site.transport == "teleport":
            found, errors = discover_targets(site, site_hosts)
            targets.update(found)
            discovery_errors.update(errors)
        else:
            targets.update({(host.site, host.host): host.resource or host.host for host in site_hosts})

    run_dir = unique_run_directory(args.output.resolve())
    generated = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    write_secure(run_dir / "run-config.json", json.dumps({
        "generated": generated,
        "level": args.level,
        "filters": {key: getattr(args, key) for key in ("site", "host", "organization", "system", "environment")},
        "workers": args.workers,
        "command_timeout": args.command_timeout,
        "nfs_timeout": args.nfs_timeout,
        "retries": args.retries,
    }, ensure_ascii=False, indent=2) + "\n")

    results = [unavailable_result(sites[host.site], host, discovery_errors[(host.site, host.host)])
               for host in selected if (host.site, host.host) in discovery_errors]
    available = [host for host in selected if (host.site, host.host) in targets]
    future_map: dict[concurrent.futures.Future[dict[str, Any]], Host] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(args.workers, max(1, len(available)))) as executor:
        for host in available:
            future = executor.submit(
                collect_host,
                sites[host.site],
                host,
                targets[(host.site, host.host)],
                selected_commands(command_data, host.profile, args.level),
                run_dir,
                args.command_timeout,
                args.retries,
                args.nfs_timeout,
            )
            future_map[future] = host
        for future in concurrent.futures.as_completed(future_map):
            host = future_map[future]
            try:
                results.append(future.result())
            except Exception as exc:
                eprint(f"[{host.site}] {host.host}: FATAL: {exc}")
                results.append(unavailable_result(sites[host.site], host, str(exc)))
    results.sort(key=lambda item: (str(item["site"]), str(item["host"])))
    summary = {
        "generated": generated,
        "virtual_machines_total": len(results),
        "virtual_machines_with_errors": sum(not item["success"] for item in results),
        "virtual_machines": results,
    }
    inventory = create_inventory(results, generated)
    write_secure(run_dir / "summary.json", json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    write_secure(run_dir / "inventory.json", json.dumps(inventory, ensure_ascii=False, indent=2) + "\n")
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    columns = ["site", "host", "organization", "system", "environment", "profile", "transport", "success", "required_errors", "optional_errors"]
    writer.writerow(columns)
    for item in results:
        writer.writerow([item.get(column, "") for column in columns])
    write_secure(run_dir / "summary.csv", buffer.getvalue())
    assert SECURITY_POLICY is not None
    try:
        result_path = encrypt_run_directory(run_dir, SECURITY_POLICY)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        eprint(f"ERROR: results remain protected but unarchived in {run_dir}: {exc}")
        return 5
    print(result_path)
    print(f"Virtual machines: {len(results)}, with errors: {summary['virtual_machines_with_errors']}")
    return 1 if summary["virtual_machines_with_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
