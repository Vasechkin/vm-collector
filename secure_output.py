#!/usr/bin/env python3
"""Маскирование, права доступа и проверенное шифрование данных коллектора через age."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Optional


PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
SECRET_KEYS = (
    r"password|passwd|pwd|secret|token|community|api[_-]?key|private[_-]?key|"
    r"client[_-]?secret|access[_-]?key|refresh[_-]?token|credential"
)
JSON_SECRET = re.compile(rf'(?i)("(?:{SECRET_KEYS})"\s*:\s*)("(?:\\.|[^"\\])*")')
ASSIGNMENT_SECRET = re.compile(
    rf"(?im)^(\s*(?:export\s+)?[A-Z0-9_.-]*(?:{SECRET_KEYS})[A-Z0-9_.-]*\s*[=:]\s*)(.*)$"
)
YAML_SECRET = re.compile(rf"(?im)^(\s*(?:{SECRET_KEYS})\s*:\s*)(?!<REDACTED>)(.*)$")
XML_SECRET = re.compile(rf"(?is)(<\s*(?:{SECRET_KEYS})\b[^>]*>)(.*?)(<\s*/\s*[^>]+>)")
AUTH_HEADER = re.compile(r"(?im)^(\s*(?:authorization|proxy-authorization)\s*:\s*)(.*)$")
URL_CREDENTIALS = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@]+)(@)")


@dataclass(frozen=True)
class SecurityPolicy:
    redact_secrets: bool
    encrypt_archive: bool
    delete_plaintext_after_success: bool
    age_recipient: str
    age_identity_file: Optional[Path]


def load_security_policy(path: Path) -> SecurityPolicy:
    data = json.loads(path.read_text(encoding="utf-8"))
    archive = data.get("archive", {})
    identity = os.path.expandvars(str(archive.get("identity_file", "")).strip())
    return SecurityPolicy(
        redact_secrets=bool(data.get("redact_secrets", True)),
        encrypt_archive=bool(archive.get("enabled", True)),
        delete_plaintext_after_success=bool(archive.get("delete_plaintext_after_success", True)),
        age_recipient=str(archive.get("recipient", "")).strip(),
        age_identity_file=Path(identity).expanduser().resolve() if identity else None,
    )


def redact_text(text: str, enabled: bool = True) -> str:
    if not enabled or not text:
        return text
    text = PRIVATE_KEY_BLOCK.sub(
        "-----BEGIN PRIVATE KEY-----\n<REDACTED>\n-----END PRIVATE KEY-----", text
    )
    text = JSON_SECRET.sub(r'\1"<REDACTED>"', text)
    text = ASSIGNMENT_SECRET.sub(r"\1<REDACTED>", text)
    text = YAML_SECRET.sub(r"\1<REDACTED>", text)
    text = XML_SECRET.sub(r"\1<REDACTED>\3", text)
    text = AUTH_HEADER.sub(r"\1<REDACTED>", text)
    return URL_CREDENTIALS.sub(r"\1<REDACTED>\3", text)


def private_directory(path: Path, *, exist_ok: bool) -> None:
    path.mkdir(parents=True, exist_ok=exist_ok, mode=0o700)
    path.chmod(0o700)


def secure_text_writer(path: Path) -> IO[str]:
    private_directory(path.parent, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.chmod(path, 0o600)
    return os.fdopen(descriptor, "w", encoding="utf-8")


def write_secure_text(path: Path, content: str, *, redact: bool = False) -> str:
    protected = redact_text(content, redact)
    with secure_text_writer(path) as handle:
        handle.write(protected)
    return protected


def harden_tree(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to follow symlink: {path}")
    for root, directories, files in os.walk(path, followlinks=False):
        root_path = Path(root)
        root_path.chmod(0o700)
        for name in directories:
            candidate = root_path / name
            if not candidate.is_symlink():
                candidate.chmod(0o700)
        for name in files:
            candidate = root_path / name
            if not candidate.is_symlink():
                candidate.chmod(0o600)


def _tar_filter(info: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
    if info.isdir():
        info.mode = 0o700
        return info
    if info.isfile():
        info.mode = 0o600
        return info
    return None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _verify_age(archive: Path, identity: Path, expected_root: str) -> None:
    process = subprocess.Popen(
        ["age", "--decrypt", "--identity", str(identity), str(archive)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout is not None
    members = 0
    problem: Optional[BaseException] = None
    try:
        with tarfile.open(fileobj=process.stdout, mode="r|gz") as bundle:
            for member in bundle:
                members += 1
                parts = Path(member.name).parts
                if not parts or parts[0] != expected_root:
                    raise RuntimeError(f"unexpected archive member: {member.name}")
    except BaseException as exc:
        problem = exc
    finally:
        process.stdout.close()
    stderr = process.stderr.read().decode(errors="replace") if process.stderr else ""
    code = process.wait()
    if problem is not None:
        raise RuntimeError(f"encrypted archive verification failed: {problem}") from problem
    if code != 0 or members == 0:
        raise RuntimeError(f"encrypted archive verification failed: {stderr.strip()}")


def encrypt_run_directory(run_dir: Path, policy: SecurityPolicy) -> Path:
    harden_tree(run_dir)
    if not policy.encrypt_archive:
        return run_dir
    if shutil.which("age") is None:
        raise RuntimeError("age is required (macOS: brew install age)")
    if not policy.age_recipient.startswith("age1"):
        raise ValueError("archive.recipient must contain an age public recipient")
    if not policy.age_identity_file or not policy.age_identity_file.is_file():
        raise ValueError("archive.identity_file is required to verify encrypted archives")
    if policy.age_identity_file.stat().st_mode & 0o077:
        raise PermissionError(f"age identity file must have mode 0600: {policy.age_identity_file}")

    archive_root = run_dir.parent.parent / f"{run_dir.parent.name}-archives"
    private_directory(archive_root, exist_ok=True)
    final_path = archive_root / f"{run_dir.name}.tar.gz.age"
    temporary = archive_root / f".{run_dir.name}.{os.getpid()}.tmp"
    if final_path.exists() or temporary.exists():
        raise FileExistsError(f"archive already exists: {final_path}")

    process = subprocess.Popen(
        ["age", "--encrypt", "--recipient", policy.age_recipient, "--output", str(temporary)],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert process.stdin is not None
    try:
        with tarfile.open(fileobj=process.stdin, mode="w|gz", format=tarfile.PAX_FORMAT) as bundle:
            bundle.add(run_dir, arcname=run_dir.name, recursive=True, filter=_tar_filter)
        process.stdin.close()
    except BaseException:
        process.terminate()
        process.wait()
        temporary.unlink(missing_ok=True)
        raise
    stderr = process.stderr.read().decode(errors="replace") if process.stderr else ""
    if process.wait() != 0:
        temporary.unlink(missing_ok=True)
        raise RuntimeError(f"age encryption failed: {stderr.strip()}")
    temporary.chmod(0o600)
    _verify_age(temporary, policy.age_identity_file, run_dir.name)
    os.replace(temporary, final_path)
    final_path.chmod(0o600)
    checksum = final_path.with_suffix(final_path.suffix + ".sha256")
    write_secure_text(checksum, f"{_sha256(final_path)}  {final_path.name}\n")
    if policy.delete_plaintext_after_success:
        shutil.rmtree(run_dir)
    return final_path
