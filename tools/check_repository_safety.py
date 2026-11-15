#!/usr/bin/env python3
"""Отклонить отслеживаемые рабочие настройки, учётные данные и результаты сбора ВМ."""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Optional


RUNTIME_NAMES = {"sites.csv", "hosts.csv", "commands.json", "security.json"}
FORBIDDEN_PARTS = {"vm-collection", "vm-collection-archives", "collected-data", "raw-output"}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".crt", ".cer", ".age"}
SECRET_NAMES = {".env", "known_hosts", "authorized_keys"}
SUSPICIOUS = re.compile(
    r"(?:BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY|"
    r"(?:PASSWORD|PASSWD|TOKEN|SECRET|COMMUNITY|API_KEY)\s*=|"
    r"teleport\.(?!example\.invalid)|\.intranet\.|\.local(?:\b|$))",
    re.I,
)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def git_output(*args: str) -> bytes:
    result = subprocess.run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode != 0:
        print(result.stderr.decode(errors="replace"), file=sys.stderr)
        raise SystemExit(result.returncode)
    return result.stdout


def forbidden_path(path_text: str) -> Optional[str]:
    path = PurePosixPath(path_text)
    name = path.name.lower()
    if name.endswith(".exampl"):
        return None
    if name in RUNTIME_NAMES:
        return "runtime configuration"
    if name in SECRET_NAMES or path.suffix.lower() in SECRET_SUFFIXES:
        return "credential, certificate or encrypted evidence"
    if any(part.lower() in FORBIDDEN_PARTS for part in path.parts):
        return "collected VM evidence"
    if name in {"inventory.json", "summary.json", "summary.csv", "run-config.json"}:
        return "generated inventory"
    return None


def suspicious_example(path_text: str) -> list[str]:
    if not path_text.lower().endswith(".exampl"):
        return []
    text = Path(path_text).read_text(encoding="utf-8", errors="replace")
    reasons: list[str] = []
    if SUSPICIOUS.search(text):
        reasons.append("possible internal endpoint or secret")
    for candidate in IPV4.findall(text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.is_private or address.is_link_local or address.is_loopback:
            reasons.append(f"non-public example IP address: {candidate}")
    return sorted(set(reasons))


def main() -> int:
    tracked = [item.decode(errors="replace") for item in git_output("ls-files", "-z").split(b"\0") if item]
    violations: list[tuple[str, str]] = []
    for path in tracked:
        reason = forbidden_path(path)
        if reason:
            violations.append((path, reason))
        for content_reason in suspicious_example(path):
            violations.append((path, content_reason))
    if not violations:
        print("Repository safety check: OK")
        return 0
    print("ERROR: files or example data must not be published:", file=sys.stderr)
    for path, reason in violations:
        print(f"- {path}: {reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
