#!/usr/bin/env python3
"""Local, reference-only registry for server and release credentials."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import platform
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


VERSION = "0.1.0"
SCHEMA_VERSION = 1
MAX_FILE_SIZE = 32 * 1024 * 1024
DEFAULT_UI_PORT = 8765
SERVICE_LABEL = "com.secureopsmanager.local-ui"
SCAN_CACHE_VERSION = 1
CONNECTION_METHODS = {"ssh", "ssh-config", "tailscale-ssh"}

KNOWN_KINDS = {
    "apple_api_key",
    "apple_notary_profile",
    "apple_signing_identity",
    "certificate",
    "password_ref",
    "pkcs12_bundle",
    "private_key",
    "public_key",
    "provisioning_profile",
    "ssh_config",
    "ssh_private_key",
    "ssh_public_key",
    "tls_certificate",
    "tls_private_key",
    "token_ref",
    "windows_codesign_certificate",
}

SECRET_KINDS = {
    "apple_api_key",
    "apple_notary_profile",
    "apple_signing_identity",
    "password_ref",
    "pkcs12_bundle",
    "private_key",
    "ssh_private_key",
    "tls_private_key",
    "token_ref",
    "windows_codesign_certificate",
}

SUPPORTED_SOURCES = {
    "environment",
    "external",
    "file",
    "macos-keychain",
    "ssh-agent",
    "windows-cert-store",
    "windows-credential-manager",
}

PURPOSE_KINDS = {
    "apple.appstore-api": {"apple_api_key"},
    "apple.developer-id": {"apple_signing_identity", "pkcs12_bundle"},
    "apple.distribution": {"apple_signing_identity", "pkcs12_bundle"},
    "apple.notary-profile": {"apple_api_key", "apple_notary_profile"},
    "apple.provisioning-profile": {"provisioning_profile"},
    "server.password": {"password_ref"},
    "server.ssh": {"ssh_private_key"},
    "tls.certificate": {"certificate", "tls_certificate"},
    "tls.private-key": {"private_key", "tls_private_key"},
    "windows.authenticode": {"pkcs12_bundle", "windows_codesign_certificate"},
    "windows.pfx-password": {"password_ref"},
}

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".venv",
    "Library/Caches",
    "Pods",
    "__pycache__",
    "build",
    "DerivedData",
    "dist",
    "node_modules",
    "target",
    "venv",
}

FORBIDDEN_SECRET_KEYS = {
    "password",
    "passphrase",
    "private_key_content",
    "secret",
    "token",
}

PROJECT_MARKER_NAMES = {
    ".git",
    "Cargo.toml",
    "Dockerfile",
    "Package.swift",
    "Podfile",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "docker-compose.yml",
    "docker-compose.yaml",
    "go.mod",
    "package.json",
    "pom.xml",
    "project.pbxproj",
    "pyproject.toml",
}

PROJECT_MARKER_SUFFIXES = {
    ".csproj",
    ".sln",
    ".swiftpm",
    ".xcworkspace",
    ".xcodeproj",
}

REFERENCE_FILE_NAMES = PROJECT_MARKER_NAMES | {
    "app.json",
    "app.config.js",
    "app.config.ts",
    "electron-builder.json",
    "electron-builder.yml",
    "electron-builder.yaml",
    "exportOptions.plist",
    "fastlane.json",
    "Gemfile",
    "Info.plist",
    "project.yml",
}

REFERENCE_SUFFIXES = {
    ".bat",
    ".cmd",
    ".conf",
    ".config",
    ".entitlements",
    ".gradle",
    ".ini",
    ".js",
    ".json",
    ".mjs",
    ".pbxproj",
    ".plist",
    ".properties",
    ".ps1",
    ".py",
    ".rb",
    ".sh",
    ".toml",
    ".ts",
    ".xcconfig",
    ".xml",
    ".yaml",
    ".yml",
}

REFERENCE_SKIP_NAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
}

CREDENTIAL_ROOT_NAMES = {
    ".ssh",
    "certificates",
    "keys",
    "private_keys",
    "provisioning profiles",
}

NON_BINDING_KINDS = {
    "public_key",
    "ssh_config",
    "ssh_public_key",
}

AGENT_SAFE_METADATA_KEYS = {
    "app_id_name",
    "application_identifier",
    "has_private_key",
    "identity_class",
    "key_id_hint",
    "profile_name",
    "subject",
    "team_identifier",
    "team_identifiers",
    "team_name",
    "uuid",
}


class SecureOpsError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_home() -> Path:
    override = os.environ.get("SECUREOPS_HOME")
    if override:
        return Path(override).expanduser()
    system = platform.system()
    if system == "Darwin":
        return Path.home() / "Library" / "Application Support" / "SecureOpsManager"
    if system == "Windows":
        appdata = os.environ.get("APPDATA")
        return Path(appdata) / "SecureOpsManager" if appdata else Path.home() / "AppData" / "Roaming" / "SecureOpsManager"
    xdg = os.environ.get("XDG_DATA_HOME")
    return Path(xdg) / "secure-ops-manager" if xdg else Path.home() / ".local" / "share" / "secure-ops-manager"


def registry_path(home: Path) -> Path:
    return home / "registry.json"


def audit_path(home: Path) -> Path:
    return home / "audit.jsonl"


def scan_cache_path(home: Path) -> Path:
    return home / "project-scan-cache.json"


def set_owner_only(path: Path, directory: bool = False) -> None:
    if os.name != "nt":
        os.chmod(path, 0o700 if directory else 0o600)


def ensure_home(home: Path) -> None:
    if home.exists() and home.is_symlink():
        raise SecureOpsError(f"registry home must not be a symlink: {home}")
    home.mkdir(parents=True, exist_ok=True)
    set_owner_only(home, directory=True)


def initial_registry(organized_root: Optional[str] = None) -> Dict[str, Any]:
    timestamp = now_iso()
    return {
        "schema_version": SCHEMA_VERSION,
        "created_at": timestamp,
        "updated_at": timestamp,
        "settings": {"organized_root": organized_root},
        "assets": [],
        "projects": [],
        "servers": [],
    }


def validate_registry_shape(registry: Dict[str, Any]) -> None:
    if registry.get("schema_version") != SCHEMA_VERSION:
        raise SecureOpsError(
            f"unsupported registry schema: {registry.get('schema_version')!r}; expected {SCHEMA_VERSION}"
        )
    for key in ("settings", "assets", "projects", "servers"):
        if key not in registry:
            raise SecureOpsError(f"registry is missing required field: {key}")
    for key in ("assets", "projects", "servers"):
        if not isinstance(registry[key], list):
            raise SecureOpsError(f"registry field must be an array: {key}")


def write_registry(home: Path, registry: Dict[str, Any]) -> None:
    ensure_home(home)
    registry["updated_at"] = now_iso()
    target = registry_path(home)
    fd, temporary_name = tempfile.mkstemp(prefix=".registry-", suffix=".json", dir=str(home))
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(registry, handle, indent=2, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        set_owner_only(temporary)
        os.replace(temporary, target)
        set_owner_only(target)
    finally:
        if temporary.exists():
            temporary.unlink()


def write_project_scan_cache(home: Path, scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """Persist only sanitized project metadata, never project contents or secret values."""
    ensure_home(home)
    target = scan_cache_path(home)
    if target.exists() and target.is_symlink():
        raise SecureOpsError(f"project scan cache must not be a symlink: {target}")
    projects = scan_result.get("projects") or []
    if not isinstance(projects, list):
        raise SecureOpsError("project scan cache requires a projects array")
    safe_projects = [
        sanitize_for_output({key: value for key, value in project.items() if not str(key).startswith("_")})
        for project in projects
        if isinstance(project, dict)
    ]
    payload = {
        "schema_version": SCAN_CACHE_VERSION,
        "created_at": now_iso(),
        "project_roots": [str(value) for value in (scan_result.get("project_roots") or [])],
        "projects": safe_projects,
    }
    fd, temporary_name = tempfile.mkstemp(prefix=".project-scan-", suffix=".json", dir=str(home))
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        set_owner_only(temporary)
        os.replace(temporary, target)
        set_owner_only(target)
    finally:
        if temporary.exists():
            temporary.unlink()
    return payload


def load_project_scan_cache(home: Path) -> Optional[Dict[str, Any]]:
    path = scan_cache_path(home)
    if not path.exists():
        return None
    if not path.is_file() or path.is_symlink():
        raise SecureOpsError(f"project scan cache must be a regular non-symlink file: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SecureOpsError(f"cannot read project scan cache: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != SCAN_CACHE_VERSION:
        return None
    if not isinstance(payload.get("projects"), list):
        return None
    return payload


def load_registry(home: Path, create: bool = False) -> Dict[str, Any]:
    path = registry_path(home)
    if not path.exists():
        if not create:
            raise SecureOpsError(f"registry does not exist; run init first: {path}")
        registry = initial_registry()
        write_registry(home, registry)
        return registry
    if path.is_symlink():
        raise SecureOpsError(f"registry must not be a symlink: {path}")
    try:
        registry = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SecureOpsError(f"cannot read registry: {exc}") from exc
    if not isinstance(registry, dict):
        raise SecureOpsError("registry root must be an object")
    validate_registry_shape(registry)
    return registry


def append_audit(home: Path, action: str, target: Optional[str] = None, count: Optional[int] = None) -> None:
    ensure_home(home)
    event: Dict[str, Any] = {"at": now_iso(), "action": action}
    if target:
        event["target"] = target
    if count is not None:
        event["count"] = count
    path = audit_path(home)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
    set_owner_only(path)


def slugify(value: str, fallback: str = "item") -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip()).strip("-._").lower()
    return slug[:64] or fallback


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def parse_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    normalized = value.strip().replace("Z", "+00:00")
    try:
        result = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


def run_metadata_command(argv: Sequence[str], timeout: int = 8, binary: bool = False) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=not binary,
        check=False,
        timeout=timeout,
    )


def ssh_public_fingerprint(path: Path) -> Optional[str]:
    if not shutil.which("ssh-keygen"):
        return None
    try:
        result = run_metadata_command(["ssh-keygen", "-lf", str(path), "-E", "sha256"])
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    fields = result.stdout.strip().split()
    return fields[1] if len(fields) >= 2 and fields[1].startswith("SHA256:") else None


def openssl_certificate_info(path: Path) -> Dict[str, Any]:
    if not shutil.which("openssl"):
        return {}
    for inform in ("PEM", "DER"):
        argv = [
            "openssl",
            "x509",
            "-in",
            str(path),
            "-inform",
            inform,
            "-noout",
            "-fingerprint",
            "-sha256",
            "-enddate",
            "-subject",
        ]
        try:
            result = run_metadata_command(argv)
        except (OSError, subprocess.TimeoutExpired):
            return {}
        if result.returncode != 0:
            continue
        info: Dict[str, Any] = {}
        for line in result.stdout.splitlines():
            if line.startswith("sha256 Fingerprint="):
                info["fingerprint"] = "SHA256:" + line.split("=", 1)[1].replace(":", "").lower()
            elif line.startswith("notAfter="):
                raw = line.split("=", 1)[1].strip()
                try:
                    expires = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    info["expires_at"] = expires.isoformat().replace("+00:00", "Z")
                except ValueError:
                    info["not_after"] = raw
            elif line.startswith("subject="):
                info["subject"] = line.split("=", 1)[1].strip()
        return info
    return {}


def provisioning_profile_info(path: Path) -> Dict[str, Any]:
    if platform.system() != "Darwin":
        return {}
    payload_bytes: Optional[bytes] = None
    if shutil.which("security"):
        try:
            result = run_metadata_command(["security", "cms", "-D", "-i", str(path)], binary=True)
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is not None and result.returncode == 0:
            payload_bytes = result.stdout
    if payload_bytes is None and shutil.which("openssl"):
        try:
            result = run_metadata_command(
                ["openssl", "smime", "-verify", "-inform", "DER", "-noverify", "-in", str(path)],
                binary=True,
            )
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is not None and result.returncode == 0:
            payload_bytes = result.stdout
    if payload_bytes is None:
        return {}
    try:
        payload = plistlib.loads(payload_bytes)
    except (plistlib.InvalidFileException, ValueError):
        return {}
    info: Dict[str, Any] = {}
    for source, target in (
        ("UUID", "uuid"),
        ("Name", "profile_name"),
        ("AppIDName", "app_id_name"),
        ("TeamName", "team_name"),
    ):
        if payload.get(source):
            info[target] = payload[source]
    team_ids = payload.get("TeamIdentifier")
    if isinstance(team_ids, list):
        info["team_identifiers"] = [str(value) for value in team_ids]
    expiration = payload.get("ExpirationDate")
    if isinstance(expiration, datetime):
        if expiration.tzinfo is None:
            expiration = expiration.replace(tzinfo=timezone.utc)
        info["expires_at"] = expiration.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    entitlements = payload.get("Entitlements")
    if isinstance(entitlements, dict):
        application_identifier = entitlements.get("application-identifier") or entitlements.get(
            "com.apple.application-identifier"
        )
        if application_identifier:
            info["application_identifier"] = application_identifier
    return info


def classify_file(path: Path) -> Optional[Dict[str, Any]]:
    try:
        file_stat = path.stat()
    except OSError:
        return None
    if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size > MAX_FILE_SIZE or path.is_symlink():
        return None

    name = path.name
    lower_name = name.lower()
    suffix = path.suffix.lower()
    try:
        with path.open("rb") as handle:
            prefix = handle.read(4096)
    except OSError:
        return None
    header = prefix.decode("utf-8", errors="ignore")
    stripped_header = header.lstrip()

    kind: Optional[str] = None
    if lower_name in {"config", "ssh_config"} and ".ssh" in path.parts:
        kind = "ssh_config"
    elif suffix in {".mobileprovision", ".provisionprofile"}:
        kind = "provisioning_profile"
    elif suffix in {".p12", ".pfx"}:
        kind = "pkcs12_bundle"
    elif suffix == ".p8":
        kind = "apple_api_key" if lower_name.startswith("authkey_") else "private_key"
    elif suffix == ".pub" or stripped_header.startswith("ssh-"):
        kind = "ssh_public_key"
    elif stripped_header.startswith("-----BEGIN OPENSSH PRIVATE KEY-----") or lower_name in {
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_rsa",
    }:
        kind = "ssh_private_key"
    elif stripped_header.startswith("-----BEGIN CERTIFICATE-----") or suffix in {".cer", ".crt"}:
        kind = "tls_certificate"
    elif stripped_header.startswith(
        ("-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----")
    ) or suffix == ".key":
        kind = "tls_private_key"
    elif stripped_header.startswith("-----BEGIN PUBLIC KEY-----"):
        kind = "public_key"
    if not kind:
        return None

    absolute = path.expanduser().resolve(strict=False)
    metadata: Dict[str, Any] = {
        "size": file_stat.st_size,
        "mode": oct(stat.S_IMODE(file_stat.st_mode)),
    }
    fingerprint: Optional[str] = None
    expires_at: Optional[str] = None
    try:
        content_sha256 = sha256_file(path)
        metadata["content_sha256"] = content_sha256
    except OSError:
        content_sha256 = None

    if kind == "ssh_public_key":
        fingerprint = ssh_public_fingerprint(path)
    elif kind == "ssh_private_key":
        public_path = Path(str(path) + ".pub")
        if public_path.exists() and public_path.is_file():
            fingerprint = ssh_public_fingerprint(public_path)
    elif kind in {"certificate", "tls_certificate"}:
        cert_info = openssl_certificate_info(path)
        fingerprint = cert_info.pop("fingerprint", None)
        expires_at = cert_info.pop("expires_at", None)
        metadata.update(cert_info)
    elif kind == "provisioning_profile":
        profile_info = provisioning_profile_info(path)
        expires_at = profile_info.pop("expires_at", None)
        metadata.update(profile_info)

    if not fingerprint:
        fingerprint = content_sha256

    if kind == "apple_api_key":
        match = re.match(r"AuthKey_([A-Za-z0-9]+)\.p8$", name, re.IGNORECASE)
        if match:
            metadata["key_id_hint"] = match.group(1)

    return {
        "kind": kind,
        "label": name,
        "ref": {"source": "file", "provider": "local", "id": str(absolute)},
        "fingerprint": fingerprint,
        "expires_at": expires_at,
        "secret_bearing": kind in SECRET_KINDS,
        "metadata": metadata,
        "tags": [],
    }


def default_scan_roots() -> List[Path]:
    home = Path.home()
    roots = [home / ".ssh"]
    if platform.system() == "Darwin":
        roots.extend(
            [
                home / "Library" / "MobileDevice" / "Provisioning Profiles",
                home / "Library" / "Developer" / "Xcode" / "UserData" / "Provisioning Profiles",
            ]
        )
    return roots


def common_project_roots() -> List[Path]:
    home = Path.home()
    candidates = [
        home / "Documents",
        home / "Developer",
        home / "Projects",
        home / "Code",
        home / "Workspace",
        home / "Desktop",
    ]
    result: List[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        path = candidate.expanduser().resolve(strict=False)
        value = str(path)
        if value in seen or not path.exists() or not path.is_dir() or path.is_symlink():
            continue
        seen.add(value)
        result.append(path)
    return result


def should_ignore_directory(path: Path) -> bool:
    if path.name in IGNORED_DIRS:
        return True
    value = str(path)
    return any(value.endswith(os.sep + ignored) for ignored in IGNORED_DIRS if os.sep in ignored)


def iter_candidate_files(roots: Iterable[Path], max_depth: int) -> Iterable[Path]:
    seen: set[str] = set()
    for raw_root in roots:
        root = raw_root.expanduser().resolve(strict=False)
        if str(root) in seen or not root.exists():
            continue
        seen.add(str(root))
        if root.is_file():
            yield root
            continue
        if root.is_symlink():
            continue
        for current, directories, files in os.walk(root, followlinks=False):
            current_path = Path(current)
            try:
                depth = len(current_path.relative_to(root).parts)
            except ValueError:
                continue
            directories[:] = [
                name
                for name in directories
                if depth < max_depth and not should_ignore_directory(current_path / name) and not (current_path / name).is_symlink()
            ]
            for filename in files:
                yield current_path / filename


def scan_macos_identities() -> List[Dict[str, Any]]:
    if platform.system() != "Darwin" or not shutil.which("security"):
        return []
    try:
        result = run_metadata_command(["security", "find-identity", "-v", "-p", "codesigning"])
    except (OSError, subprocess.TimeoutExpired):
        return []
    candidates: List[Dict[str, Any]] = []
    pattern = re.compile(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.+)"')
    for line in result.stdout.splitlines():
        match = pattern.match(line)
        if not match:
            continue
        fingerprint, label = match.groups()
        metadata: Dict[str, Any] = {}
        team_match = re.search(r"\(([A-Z0-9]{10})\)\s*$", label)
        if team_match:
            metadata["team_identifier"] = team_match.group(1)
        lowered_label = label.lower()
        if "developer id application" in lowered_label:
            metadata["identity_class"] = "developer-id"
        elif "apple distribution" in lowered_label or "iphone distribution" in lowered_label:
            metadata["identity_class"] = "distribution"
        elif "apple development" in lowered_label or "iphone developer" in lowered_label:
            metadata["identity_class"] = "development"
        candidates.append(
            {
                "kind": "apple_signing_identity",
                "label": label,
                "ref": {"source": "macos-keychain", "provider": "codesigning", "id": fingerprint.upper()},
                "fingerprint": fingerprint.upper(),
                "expires_at": None,
                "secret_bearing": True,
                "metadata": metadata,
                "tags": [],
            }
        )
    return candidates


def scan_windows_cert_store() -> List[Dict[str, Any]]:
    if platform.system() != "Windows":
        return []
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if not powershell:
        return []
    script = (
        "$ErrorActionPreference='Stop';"
        "$oid='1.3.6.1.5.5.7.3.3';"
        "@(Get-ChildItem Cert:\\CurrentUser\\My | Where-Object {"
        "$_.EnhancedKeyUsageList.ObjectId.Value -contains $oid} | ForEach-Object {"
        "[pscustomobject]@{Thumbprint=$_.Thumbprint;Subject=$_.Subject;"
        "NotAfter=$_.NotAfter.ToUniversalTime().ToString('o');HasPrivateKey=$_.HasPrivateKey}})"
        "| ConvertTo-Json -Compress"
    )
    try:
        result = run_metadata_command([powershell, "-NoProfile", "-NonInteractive", "-Command", script], timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0 or not result.stdout.strip():
        return []
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []
    if isinstance(payload, dict):
        payload = [payload]
    candidates: List[Dict[str, Any]] = []
    for item in payload if isinstance(payload, list) else []:
        thumbprint = str(item.get("Thumbprint", "")).upper()
        if not thumbprint:
            continue
        candidates.append(
            {
                "kind": "windows_codesign_certificate",
                "label": item.get("Subject") or thumbprint,
                "ref": {"source": "windows-cert-store", "provider": "CurrentUser/My", "id": thumbprint},
                "fingerprint": thumbprint,
                "expires_at": item.get("NotAfter"),
                "secret_bearing": bool(item.get("HasPrivateKey")),
                "metadata": {"has_private_key": bool(item.get("HasPrivateKey"))},
                "tags": [],
            }
        )
    return candidates


def scan_candidates(roots: Iterable[Path], max_depth: int, include_stores: bool) -> List[Dict[str, Any]]:
    candidates: List[Dict[str, Any]] = []
    for path in iter_candidate_files(roots, max_depth):
        candidate = classify_file(path)
        if candidate:
            candidates.append(candidate)
    if include_stores:
        candidates.extend(scan_macos_identities())
        candidates.extend(scan_windows_cert_store())
    unique: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for candidate in candidates:
        ref = candidate["ref"]
        unique[(ref["source"], ref["provider"], ref["id"])] = candidate
    return sorted(unique.values(), key=lambda item: (item["kind"], item["label"], item["ref"]["id"]))


def enrich_ssh_private_candidate(candidate: Dict[str, Any]) -> Dict[str, Any]:
    if candidate.get("kind") != "ssh_private_key":
        return candidate
    ref = candidate.get("ref") or {}
    if ref.get("source") != "file" or not ref.get("id"):
        return candidate
    private_path = Path(str(ref["id"])).expanduser().resolve(strict=False)
    public_path = private_path.with_name(private_path.name + ".pub")
    if not public_path.exists() or not public_path.is_file() or public_path.is_symlink():
        return candidate
    public_candidate = classify_file(public_path)
    if not public_candidate or public_candidate.get("kind") != "ssh_public_key":
        return candidate
    metadata = dict(candidate.get("metadata") or {})
    metadata.update(
        {
            "key_pair_status": "path-paired",
            "public_key_path": str(public_path),
            "public_key_fingerprint": public_candidate.get("fingerprint"),
        }
    )
    candidate["metadata"] = metadata
    return candidate


def build_ssh_key_pairs(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    public_by_path = {
        str(Path(item["ref"]["id"]).expanduser().resolve(strict=False)): item
        for item in candidates
        if item.get("kind") == "ssh_public_key" and (item.get("ref") or {}).get("source") == "file"
    }
    pairs: List[Dict[str, Any]] = []
    for candidate in candidates:
        if candidate.get("kind") != "ssh_private_key" or (candidate.get("ref") or {}).get("source") != "file":
            continue
        enrich_ssh_private_candidate(candidate)
        private_path = Path(candidate["ref"]["id"]).expanduser().resolve(strict=False)
        public_path = private_path.with_name(private_path.name + ".pub")
        public_candidate = public_by_path.get(str(public_path))
        stable = hashlib.sha256(str(private_path).encode("utf-8")).hexdigest()[:12]
        pairs.append(
            {
                "id": f"ssh-pair-{stable}",
                "label": private_path.name,
                "private_candidate": candidate,
                "private_path": str(private_path),
                "public_candidate": public_candidate,
                "public_path": str(public_path) if public_candidate else None,
                "status": "paired" if public_candidate else "private-only",
                "confidence": "high" if public_candidate else "medium",
                "reasons": [
                    "私钥与同名 .pub 公钥按标准 SSH 路径配对"
                    if public_candidate
                    else "发现 SSH 私钥，未找到同名 .pub 公钥"
                ],
            }
        )
    return sorted(pairs, key=lambda item: (item["status"] != "paired", item["label"], item["private_path"]))


def asset_id_for(candidate: Dict[str, Any]) -> str:
    ref = candidate["ref"]
    stable = "\0".join(
        [candidate["kind"], str(ref["source"]), str(ref["provider"]), str(ref["id"]), str(candidate.get("fingerprint") or "")]
    )
    digest = hashlib.sha256(stable.encode("utf-8")).hexdigest()[:12]
    return f"asset-{slugify(candidate['kind'], 'credential')[:28]}-{digest}"


def path_is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except (OSError, ValueError):
        return False


def project_markers(path: Path) -> List[str]:
    try:
        names = [item.name for item in path.iterdir()]
    except OSError:
        return []
    return sorted(
        name
        for name in names
        if name in PROJECT_MARKER_NAMES or any(name.lower().endswith(suffix) for suffix in PROJECT_MARKER_SUFFIXES)
    )


def reference_file(path: Path) -> bool:
    if path.name in REFERENCE_SKIP_NAMES or path.is_symlink():
        return False
    if path.name in REFERENCE_FILE_NAMES:
        return True
    return path.suffix.lower() in REFERENCE_SUFFIXES


def project_reference_corpus(root: Path, max_depth: int) -> str:
    """Read bounded project configuration text for reference matching only."""
    chunks: List[str] = []
    total = 0
    limit = 6 * 1024 * 1024
    per_file = 512 * 1024
    if not root.exists() or not root.is_dir() or root.is_symlink():
        return ""
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        try:
            depth = len(current_path.relative_to(root).parts)
        except ValueError:
            continue
        directories[:] = [
            name
            for name in directories
            if depth < max_depth
            and not should_ignore_directory(current_path / name)
            and not (current_path / name).is_symlink()
        ]
        for filename in files:
            path = current_path / filename
            if not reference_file(path):
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size > per_file or total + size > limit:
                continue
            try:
                payload = path.read_bytes()
            except OSError:
                continue
            if b"\0" in payload:
                continue
            chunks.append(payload.decode("utf-8", errors="ignore").lower())
            total += size
            if total >= limit:
                break
        if total >= limit:
            break
    return "\n".join(chunks)


def infer_project_platforms(markers: Iterable[str], corpus: str) -> List[str]:
    lowered = {value.lower() for value in markers}
    platforms: set[str] = set()
    if any(value.endswith((".xcodeproj", ".xcworkspace")) for value in lowered) or "project.pbxproj" in lowered:
        platforms.add("apple")
    if "iphoneos" in corpus or "ios_deployment_target" in corpus or "sdkroot = iphone" in corpus:
        platforms.update({"apple", "ios"})
    if "macosx_deployment_target" in corpus or "sdkroot = macosx" in corpus:
        platforms.update({"apple", "macos"})
    if any(value.endswith((".sln", ".csproj")) for value in lowered):
        platforms.add("windows")
    if "dockerfile" in lowered or "docker-compose.yml" in lowered or "docker-compose.yaml" in lowered:
        platforms.add("server")
    return sorted(platforms)


def extract_project_identifiers(corpus: str) -> Dict[str, List[str]]:
    patterns = {
        "bundle_ids": [
            r"product_bundle_identifier\s*=\s*[\"']?([a-z0-9][a-z0-9._-]+)",
            r"applicationid\s*[=:]\s*[\"']([a-z0-9][a-z0-9._-]+)",
            r"(?:bundleidentifier|bundle_id|appid)\s*[\"']?\s*[:=]\s*[\"']([a-z0-9][a-z0-9._-]+)",
            r"<key>cfbundleidentifier</key>\s*<string>([a-z0-9][a-z0-9._-]+)</string>",
        ],
        "team_ids": [
            r"development_team\s*=\s*([a-z0-9]{10})",
            r"(?:teamid|team_id|teamidentifier)\s*[\"']?\s*[:=]\s*[\"']([a-z0-9]{10})",
        ],
        "profile_uuids": [
            r"provisioning_profile\s*=\s*([a-f0-9-]{20,})",
            r"(?:profileuuid|profile_uuid)\s*[\"']?\s*[:=]\s*[\"']([a-f0-9-]{20,})",
        ],
        "profile_names": [
            r"provisioning_profile_specifier\s*=\s*[\"']?([^;\n\"']{3,120})",
        ],
        "key_ids": [
            r"authkey_([a-z0-9]{6,32})\.p8",
            r"(?:apikeyid|api_key_id|keyid|key_id)\s*[\"']?\s*[:=]\s*[\"']([a-z0-9]{6,32})",
        ],
        "certificate_thumbprints": [
            r"(?:thumbprint|certificatesha1|certificate_sha1)\s*[\"']?\s*[:=]\s*[\"']([a-f0-9]{20,64})",
        ],
    }
    identifiers: Dict[str, List[str]] = {}
    for category, expressions in patterns.items():
        values: set[str] = set()
        for expression in expressions:
            for match in re.findall(expression, corpus, flags=re.IGNORECASE):
                value = str(match).strip().strip('"\'').rstrip(";")
                if value and "$" not in value and "$(" not in value:
                    values.add(value)
        identifiers[category] = sorted(values)
    return identifiers


def discover_project_contexts(
    roots: Iterable[Path], registry: Dict[str, Any], max_depth: int
) -> List[Dict[str, Any]]:
    contexts: Dict[str, Dict[str, Any]] = {}
    path_owners: Dict[str, str] = {}
    for item in registry.get("projects", []):
        project_id = str(item.get("id") or slugify(str(item.get("name") or "project"), "project"))
        paths = [str(Path(value).expanduser().resolve(strict=False)) for value in item.get("paths", [])]
        context = {
            "id": project_id,
            "name": item.get("name") or project_id,
            "paths": paths,
            "source": "registry",
            "markers": [],
            "platforms": [],
            "_reference_text": "",
        }
        contexts[project_id] = context
        for value in paths:
            path_owners[value] = project_id

    discovered_paths: List[Path] = []
    for raw_root in roots:
        root = raw_root.expanduser().resolve(strict=False)
        if root.is_file():
            root = root.parent
        if not root.exists() or not root.is_dir() or root.is_symlink():
            continue
        if root.name.lower() in CREDENTIAL_ROOT_NAMES:
            continue
        for current, directories, _files in os.walk(root, followlinks=False):
            current_path = Path(current)
            try:
                depth = len(current_path.relative_to(root).parts)
            except ValueError:
                continue
            directories[:] = [
                name
                for name in directories
                if depth < min(max_depth, 5)
                and not should_ignore_directory(current_path / name)
                and not name.lower().endswith((".xcodeproj", ".xcworkspace", ".swiftpm"))
                and not (current_path / name).is_symlink()
            ]
            markers = project_markers(current_path)
            if markers:
                discovered_paths.append(current_path)

    for path in sorted(set(discovered_paths), key=lambda value: str(value)):
        normalized = str(path.resolve(strict=False))
        if normalized in path_owners:
            owner = contexts[path_owners[normalized]]
            owner["markers"] = sorted(set(owner.get("markers", [])) | set(project_markers(path)))
            continue
        base_id = slugify(path.name, "project")
        project_id = base_id
        if project_id in contexts and normalized not in contexts[project_id].get("paths", []):
            suffix = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:6]
            project_id = f"{base_id}-{suffix}"
        contexts[project_id] = {
            "id": project_id,
            "name": path.name,
            "paths": [normalized],
            "source": "discovered",
            "markers": project_markers(path),
            "platforms": [],
            "_reference_text": "",
        }
        path_owners[normalized] = project_id

    for context in contexts.values():
        corpora: List[str] = []
        markers: set[str] = set(context.get("markers", []))
        for value in context.get("paths", []):
            path = Path(value)
            markers.update(project_markers(path))
            corpus = project_reference_corpus(path, min(max_depth, 7))
            if corpus:
                corpora.append(corpus)
        context["markers"] = sorted(markers)
        context["_reference_text"] = "\n".join(corpora)
        context["platforms"] = infer_project_platforms(context["markers"], context["_reference_text"])
        context["identifiers"] = extract_project_identifiers(context["_reference_text"])
    return sorted(contexts.values(), key=lambda item: (item["name"].lower(), item["id"]))


def project_for_output(project: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in project.items() if not key.startswith("_")}


def purpose_options(kind: str, platforms: Iterable[str], label: str = "", metadata: Optional[Dict[str, Any]] = None) -> List[str]:
    platform_set = set(platforms)
    if kind == "apple_api_key":
        return ["apple.appstore-api", "apple.notary-profile"]
    if kind == "apple_signing_identity":
        identity_class = str((metadata or {}).get("identity_class") or "").lower()
        lowered_label = label.lower()
        if identity_class == "developer-id" or "developer id application" in lowered_label:
            return ["apple.developer-id"]
        if identity_class == "distribution" or "apple distribution" in lowered_label or "iphone distribution" in lowered_label:
            return ["apple.distribution"]
        if identity_class == "development" or "apple development" in lowered_label or "iphone developer" in lowered_label:
            return []
        if "ios" in platform_set and "macos" not in platform_set:
            return ["apple.distribution"]
        if "macos" in platform_set and "ios" not in platform_set:
            return ["apple.developer-id"]
        return ["apple.developer-id", "apple.distribution"]
    if kind == "pkcs12_bundle":
        if "windows" in platform_set and "apple" not in platform_set:
            return ["windows.authenticode"]
        if "apple" in platform_set and "windows" not in platform_set:
            return ["apple.developer-id", "apple.distribution"]
        return ["apple.developer-id", "apple.distribution", "windows.authenticode"]
    return sorted(purpose for purpose, kinds in PURPOSE_KINDS.items() if kind in kinds)


def existing_asset_id(registry: Dict[str, Any], candidate: Dict[str, Any]) -> Optional[str]:
    ref = candidate.get("ref") or {}
    for asset in registry.get("assets", []):
        current = asset.get("ref") or {}
        if all(current.get(key) == ref.get(key) for key in ("source", "provider", "id")):
            return asset.get("id")
    return None


def candidate_project_score(candidate: Dict[str, Any], project: Dict[str, Any]) -> Tuple[int, List[str]]:
    score = 0
    reasons: List[str] = []
    ref = candidate.get("ref") or {}
    locator = str(ref.get("id") or "")
    candidate_path = Path(locator).expanduser().resolve(strict=False) if ref.get("source") == "file" else None
    if candidate_path:
        for value in project.get("paths", []):
            if path_is_within(candidate_path, Path(value)):
                score = max(score, 96)
                reasons.append("凭证文件位于项目目录内")
                break

    corpus = str(project.get("_reference_text") or "")
    tokens: List[Tuple[str, int, str]] = []
    if locator:
        tokens.append((locator.lower(), 92, "项目配置明确引用凭证完整路径"))
        name = Path(locator).name.lower()
        if len(name) >= 6 and name not in {"config", "id_rsa", "id_dsa"}:
            tokens.append((name, 80, "项目配置明确引用凭证文件名"))
    metadata = candidate.get("metadata") or {}
    for key, weight, label in (
        ("key_id_hint", 90, "项目配置匹配 App Store Connect Key ID"),
        ("uuid", 90, "项目配置匹配 Provisioning Profile UUID"),
        ("application_identifier", 90, "项目配置匹配应用标识"),
        ("team_identifier", 50, "项目配置匹配 Apple Team ID"),
        ("profile_name", 74, "项目配置匹配 Provisioning Profile 名称"),
    ):
        value = str(metadata.get(key) or "").strip().lower()
        if value:
            tokens.append((value, weight, label))
            if key == "application_identifier" and "." in value:
                tokens.append((value.split(".", 1)[1], weight, label))
    fingerprint = str(candidate.get("fingerprint") or "").replace(":", "").lower()
    if fingerprint and (candidate.get("ref") or {}).get("source") != "file":
        tokens.append((fingerprint, 88, "项目配置匹配证书指纹"))
    for token, weight, label in tokens:
        if len(token) >= 4 and token in corpus:
            score = max(score, weight)
            if label not in reasons:
                reasons.append(label)

    identifiers = project.get("identifiers") or {}

    def exact_identifier_match(category: str, values: Iterable[str], weight: int, label: str) -> None:
        nonlocal score
        known = {
            re.sub(r"[^a-z0-9._-]", "", str(value).lower())
            for value in identifiers.get(category, [])
            if value
        }
        proposed = {
            re.sub(r"[^a-z0-9._-]", "", str(value).lower())
            for value in values
            if value
        }
        if known & proposed:
            score = max(score, weight)
            if label not in reasons:
                reasons.append(label)

    application_identifier = str(metadata.get("application_identifier") or "")
    application_values = [application_identifier]
    if "." in application_identifier:
        application_values.append(application_identifier.split(".", 1)[1])
    exact_identifier_match("bundle_ids", application_values, 96, "应用 Bundle ID 精确匹配")
    exact_identifier_match(
        "team_ids",
        [metadata.get("team_identifier"), *(metadata.get("team_identifiers") or [])],
        58,
        "Apple Team ID 精确匹配",
    )
    exact_identifier_match("profile_uuids", [metadata.get("uuid")], 98, "Provisioning Profile UUID 精确匹配")
    exact_identifier_match("profile_names", [metadata.get("profile_name")], 90, "Provisioning Profile 名称精确匹配")
    exact_identifier_match("key_ids", [metadata.get("key_id_hint")], 96, "App Store Connect Key ID 精确匹配")
    exact_identifier_match("certificate_thumbprints", [fingerprint], 94, "证书指纹精确匹配")

    platforms = set(project.get("platforms", []))
    kind = candidate.get("kind")
    if score and kind in {"apple_api_key", "apple_signing_identity", "provisioning_profile"} and "apple" in platforms:
        score = min(100, score + 4)
        reasons.append("凭证类型与 Apple 项目一致")
    if score and kind == "windows_codesign_certificate" and "windows" in platforms:
        score = min(100, score + 4)
        reasons.append("凭证类型与 Windows 项目一致")
    return score, reasons


def match_id(candidate: Dict[str, Any], target_type: str, target_id: str, purpose: Optional[str]) -> str:
    ref = candidate.get("ref") or {}
    stable = "\0".join(
        [str(ref.get("source")), str(ref.get("provider")), str(ref.get("id")), target_type, target_id, str(purpose or "")]
    )
    return "match-" + hashlib.sha256(stable.encode("utf-8")).hexdigest()[:14]


def ssh_server_matches(candidates: List[Dict[str, Any]], registry: Dict[str, Any]) -> List[Dict[str, Any]]:
    private_by_path = {
        str(Path(item["ref"]["id"]).expanduser().resolve(strict=False)): item
        for item in candidates
        if item.get("kind") == "ssh_private_key" and (item.get("ref") or {}).get("source") == "file"
    }
    matches: List[Dict[str, Any]] = []
    for config in [item for item in candidates if item.get("kind") == "ssh_config"]:
        config_path = Path(config["ref"]["id"])
        try:
            aliases = parse_ssh_config_aliases(config_path)
        except SecureOpsError:
            continue
        for alias, values in sorted(aliases.items()):
            identity = values.get("identity_file")
            if not identity or "%" in identity:
                continue
            identity_path = str(Path(identity).expanduser().resolve(strict=False))
            candidate = private_by_path.get(identity_path)
            if not candidate:
                continue
            server_id = slugify(alias, "server")
            existing = next(
                (
                    item
                    for item in registry.get("servers", [])
                    if item.get("id") == server_id or (item.get("ssh") or {}).get("config_alias") == alias
                ),
                None,
            )
            asset_id = existing_asset_id(registry, candidate)
            current_credential = (existing.get("ssh") or {}).get("credential_id") if existing else None
            if existing and current_credential and current_credential == asset_id:
                status = "applied"
                selected = False
                issues: List[str] = []
            elif existing and current_credential:
                status = "conflict"
                selected = False
                issues = ["服务器已有其他 SSH 凭证，需确认是否替换"]
            else:
                status = "ready"
                selected = True
                issues = []
            matches.append(
                {
                    "id": match_id(candidate, "server", server_id, None),
                    "target_type": "server",
                    "candidate": candidate,
                    "asset_id": asset_id or asset_id_for(candidate),
                    "server": {
                        "id": existing.get("id") if existing else server_id,
                        "name": existing.get("name") if existing else alias,
                        "config_alias": alias,
                        "host": values.get("host_name") or alias,
                        "user": values.get("user"),
                        "port": int(values.get("port") or 22),
                    },
                    "confidence": "high",
                    "score": 100,
                    "status": status,
                    "selected": selected,
                    "replace": False,
                    "reasons": ["SSH config 的 IdentityFile 明确引用此私钥"],
                    "issues": issues,
                }
            )
    return matches


def build_auto_match_plan(
    candidates: List[Dict[str, Any]],
    roots: Iterable[Path],
    registry: Dict[str, Any],
    max_depth: int,
    project_contexts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    projects = project_contexts if project_contexts is not None else discover_project_contexts(roots, registry, max_depth)
    matches: List[Dict[str, Any]] = []
    pending_unmatched: List[Tuple[Dict[str, Any], List[str]]] = []
    for candidate in candidates:
        if candidate.get("kind") in NON_BINDING_KINDS:
            continue
        scored: List[Tuple[int, Dict[str, Any], List[str]]] = []
        for project in projects:
            score, reasons = candidate_project_score(candidate, project)
            if score:
                scored.append((score, project, reasons))
        def project_specificity(project: Dict[str, Any]) -> int:
            return max((len(Path(value).parts) for value in project.get("paths", [])), default=0)

        scored.sort(key=lambda item: (-item[0], -project_specificity(item[1]), item[1]["id"]))
        if not scored:
            pending_unmatched.append(
                (
                    candidate,
                    purpose_options(
                        str(candidate.get("kind")),
                        [],
                        str(candidate.get("label") or ""),
                        candidate.get("metadata") or {},
                    ),
                )
            )
            continue

        top_score, best_project, reasons = scored[0]
        contenders = [item for item in scored if top_score - item[0] <= 7]

        def is_less_specific(item: Tuple[int, Dict[str, Any], List[str]]) -> bool:
            score, project, _reasons = item
            for other_score, other, _other_reasons in contenders:
                if other is project or other_score < score:
                    continue
                for parent_value in project.get("paths", []):
                    parent = Path(parent_value)
                    for child_value in other.get("paths", []):
                        child = Path(child_value)
                        if child != parent and path_is_within(child, parent):
                            return True
            return False

        contenders = [item for item in contenders if not is_less_specific(item)]
        if best_project not in [item[1] for item in contenders] and contenders:
            top_score, best_project, reasons = contenders[0]
        purposes = purpose_options(
            str(candidate.get("kind")),
            best_project.get("platforms", []),
            str(candidate.get("label") or ""),
            candidate.get("metadata") or {},
        )
        if not purposes:
            pending_unmatched.append((candidate, []))
            continue
        confidence = "high" if top_score >= 80 else "medium" if top_score >= 55 else "low"
        registered_id = existing_asset_id(registry, candidate)
        registry_project = next(
            (item for item in registry.get("projects", []) if item.get("id") == best_project["id"]), None
        )
        for purpose in purposes:
            issues: List[str] = []
            status = "ready" if confidence == "high" else "review"
            selected = confidence == "high"
            environment = "production"
            if len(contenders) > 1:
                status = "conflict"
                selected = False
                issues.append("多个项目具有相近匹配证据，请确认目标项目")
            same_asset_binding = next(
                (
                    binding
                    for binding in (registry_project or {}).get("bindings", [])
                    if binding.get("purpose") == purpose
                    and registered_id
                    and binding.get("asset_id") == registered_id
                ),
                None,
            )
            existing_binding = same_asset_binding or next(
                (
                    binding
                    for binding in (registry_project or {}).get("bindings", [])
                    if binding.get("environment", "production") == "production" and binding.get("purpose") == purpose
                ),
                None,
            )
            if same_asset_binding:
                status = "applied"
                selected = False
                environment = str(same_asset_binding.get("environment") or "production")
            elif existing_binding:
                status = "conflict"
                selected = False
                issues.append("该项目用途已有其他凭证，需确认是否替换")
            matches.append(
                {
                    "id": match_id(candidate, "project", best_project["id"], purpose),
                    "target_type": "project",
                    "candidate": candidate,
                    "asset_id": registered_id or asset_id_for(candidate),
                    "project": project_for_output(best_project),
                    "environment": environment,
                    "purpose": purpose,
                    "purpose_options": purposes,
                    "project_options": [project_for_output(item[1]) for item in contenders],
                    "confidence": confidence,
                    "score": top_score,
                    "status": status,
                    "selected": selected,
                    "replace": False,
                    "reasons": reasons,
                    "issues": issues,
                }
            )

    server_matches = ssh_server_matches(candidates, registry)
    matches.extend(server_matches)
    server_candidate_refs = {
        ((item.get("candidate") or {}).get("ref") or {}).get("id") for item in server_matches
    }
    project_options = [project_for_output(item) for item in projects]
    for candidate, purposes in pending_unmatched:
        ref_id = ((candidate.get("ref") or {}).get("id"))
        if candidate.get("kind") == "ssh_private_key" and ref_id in server_candidate_refs:
            continue
        issues = ["未找到项目中的明确使用证据"]
        if not purposes:
            issues = ["该凭证类型当前没有可自动绑定的用途"]
        matches.append(
            {
                "id": match_id(candidate, "project", "unmatched", purposes[0] if purposes else None),
                "target_type": "project",
                "candidate": candidate,
                "asset_id": existing_asset_id(registry, candidate) or asset_id_for(candidate),
                "project": None,
                "environment": "production",
                "purpose": purposes[0] if purposes else None,
                "purpose_options": purposes,
                "project_options": project_options,
                "confidence": "low",
                "score": 0,
                "status": "unmatched",
                "selected": False,
                "replace": False,
                "reasons": [],
                "issues": issues,
            }
        )

    matches.sort(
        key=lambda item: (
            {"ready": 0, "review": 1, "conflict": 2, "unmatched": 3, "applied": 4}.get(item["status"], 9),
            -int(item.get("score") or 0),
            str((item.get("candidate") or {}).get("label") or ""),
        )
    )
    summary = {
        "candidates": len(candidates),
        "projects": len(projects),
        "matches": len(matches),
        "selected": sum(1 for item in matches if item.get("selected")),
        "ready": sum(1 for item in matches if item.get("status") == "ready"),
        "review": sum(1 for item in matches if item.get("status") == "review"),
        "conflicts": sum(1 for item in matches if item.get("status") == "conflict"),
        "unmatched": sum(1 for item in matches if item.get("status") == "unmatched"),
        "applied": sum(1 for item in matches if item.get("status") == "applied"),
    }
    review_matches = [
        item for item in matches if item.get("status") in {"review", "conflict", "unmatched"}
    ]
    review_candidates: Dict[str, Dict[str, Any]] = {}
    for item in review_matches:
        candidate = item.get("candidate") or {}
        ref = candidate.get("ref") or {}
        stable_id = "\0".join(str(ref.get(key) or "") for key in ("source", "provider", "id"))
        metadata = candidate.get("metadata") or {}
        review_candidates[stable_id] = {
            "label": candidate.get("label"),
            "kind": candidate.get("kind"),
            "ref": ref,
            "fingerprint": candidate.get("fingerprint"),
            "expires_at": candidate.get("expires_at"),
            "metadata": {
                key: value
                for key, value in metadata.items()
                if key in AGENT_SAFE_METADATA_KEYS
            },
        }
    agent_review = {
        "required": bool(review_matches),
        "match_ids": [item.get("id") for item in review_matches],
        "candidates": list(review_candidates.values()),
        "projects": project_options,
        "task": "根据项目标识、配置引用和路径关系，为未匹配或冲突项推荐项目与用途；证据不足时保持未匹配。",
        "constraints": [
            "不读取或输出私钥、密码、Token 正文",
            "不仅根据文件名或目录名生成高置信绑定",
            "不自动替换已存在的生产绑定",
        ],
    }
    return {
        "projects": project_options,
        "matches": matches,
        "summary": summary,
        "agent_review": agent_review,
    }


def apply_cached_project_inventory(home: Path, result: Dict[str, Any], max_depth: int) -> Dict[str, Any]:
    """Use the foreground project index when a macOS background service cannot read project files."""
    cache = load_project_scan_cache(home)
    if not cache:
        return result
    cached_projects = cache.get("projects") or []
    current_projects = result.get("projects") or []
    if len(cached_projects) <= len(current_projects):
        return result
    registry = load_registry(home) if registry_path(home).exists() else initial_registry()
    match_plan = build_auto_match_plan(
        result.get("candidates") or [],
        [],
        registry,
        max_depth,
        project_contexts=cached_projects,
    )
    merged = dict(result)
    merged["projects"] = match_plan["projects"]
    merged["matches"] = match_plan["matches"]
    merged["match_summary"] = match_plan["summary"]
    merged["agent_review"] = match_plan["agent_review"]
    merged["project_roots"] = cache.get("project_roots") or result.get("project_roots") or []
    merged["project_inventory_source"] = "foreground-cache"
    merged["project_inventory_cached_at"] = cache.get("created_at")
    return merged


def apply_match_to_registry(
    registry: Dict[str, Any], suggestion: Dict[str, Any], allow_replace: bool = False
) -> Dict[str, Any]:
    candidate = suggestion.get("candidate")
    if not isinstance(candidate, dict):
        raise SecureOpsError("match is missing candidate metadata")
    asset, asset_created = register_candidate(registry, candidate)
    target_type = suggestion.get("target_type")
    if target_type == "project":
        project_info = suggestion.get("project") or {}
        project_id = slugify(str(project_info.get("id") or ""), "project")
        purpose = suggestion.get("purpose")
        if not project_info.get("id") or purpose not in PURPOSE_KINDS:
            raise SecureOpsError("project match requires a project and supported purpose")
        project, project_created = get_or_create_project(registry, project_id, project_info.get("name"))
        for value in project_info.get("paths") or []:
            normalized = str(Path(value).expanduser().resolve(strict=False))
            if normalized not in project["paths"]:
                project["paths"].append(normalized)
        environment = str(suggestion.get("environment") or "production")
        proposed = {"environment": environment, "purpose": purpose, "asset_id": asset["id"]}
        mismatch = purpose_kind_finding(project_id, proposed, asset)
        if mismatch:
            raise SecureOpsError(f"refusing incompatible automatic binding: {mismatch['message']}")
        existing = [
            item
            for item in project.get("bindings", [])
            if item.get("environment", "default") == environment and item.get("purpose") == purpose
        ]
        current_ids = {item.get("asset_id") for item in existing}
        if existing and current_ids != {asset["id"]} and not (allow_replace or suggestion.get("replace")):
            raise SecureOpsError(f"binding already exists for {project_id}/{environment}/{purpose}: {sorted(current_ids)}")
        project["bindings"] = [item for item in project.get("bindings", []) if item not in existing]
        project["bindings"].append(proposed)
        project["paths"] = sorted(set(project["paths"]))
        project["updated_at"] = now_iso()
        return {
            "match_id": suggestion.get("id"),
            "target_type": "project",
            "asset_id": asset["id"],
            "asset_created": asset_created,
            "project_id": project_id,
            "project_created": project_created,
            "purpose": purpose,
            "environment": environment,
        }
    if target_type == "server":
        server_info = suggestion.get("server") or {}
        if not server_info.get("id") or not server_info.get("config_alias"):
            raise SecureOpsError("server match requires server id and SSH config alias")
        server_id = slugify(str(server_info["id"]), "server")
        existing = next((item for item in registry.get("servers", []) if item.get("id") == server_id), None)
        if existing:
            current = (existing.get("ssh") or {}).get("credential_id")
            if current and current != asset["id"] and not (allow_replace or suggestion.get("replace")):
                raise SecureOpsError(f"server {server_id} already uses another SSH credential")
            existing.setdefault("ssh", {})["credential_id"] = asset["id"]
            existing["ssh"].setdefault("connection_method", "ssh-config")
            existing["ssh"].setdefault("config_alias", server_info.get("config_alias"))
            existing["ssh"].setdefault("user", server_info.get("user"))
            existing["ssh"].setdefault("port", int(server_info.get("port") or 22))
            existing["updated_at"] = now_iso()
            server_created = False
        else:
            timestamp = now_iso()
            registry["servers"].append(
                {
                    "id": server_id,
                    "name": server_info.get("name") or server_id,
                    "provider": "ssh-config",
                    "project_ids": [],
                    "preferred_host": server_info.get("config_alias"),
                    "addresses": [{"type": "ssh-resolved", "value": server_info.get("host") or server_id}],
                    "ssh": {
                        "connection_method": "ssh-config",
                        "config_alias": server_info.get("config_alias"),
                        "user": server_info.get("user"),
                        "port": int(server_info.get("port") or 22),
                        "credential_id": asset["id"],
                        "proxy_jump": None,
                    },
                    "deployments": [],
                    "console_url": None,
                    "created_at": timestamp,
                    "updated_at": timestamp,
                }
            )
            server_created = True
        return {
            "match_id": suggestion.get("id"),
            "target_type": "server",
            "asset_id": asset["id"],
            "asset_created": asset_created,
            "server_id": server_id,
            "server_created": server_created,
        }
    raise SecureOpsError(f"unsupported match target type: {target_type}")


def register_candidate(registry: Dict[str, Any], candidate: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    ref = candidate["ref"]
    for asset in registry["assets"]:
        existing = asset.get("ref", {})
        if all(existing.get(key) == ref.get(key) for key in ("source", "provider", "id")):
            if candidate.get("fingerprint"):
                asset["fingerprint"] = candidate["fingerprint"]
            if candidate.get("expires_at"):
                asset["expires_at"] = candidate["expires_at"]
            asset["metadata"] = {**(asset.get("metadata") or {}), **(candidate.get("metadata") or {})}
            asset["secret_bearing"] = bool(candidate.get("secret_bearing", asset.get("secret_bearing")))
            asset["updated_at"] = now_iso()
            return asset, False
    timestamp = now_iso()
    asset = {
        "id": asset_id_for(candidate),
        "kind": candidate["kind"],
        "label": candidate.get("label") or candidate["kind"],
        "ref": {
            "source": ref["source"],
            "provider": ref.get("provider") or "default",
            "id": ref["id"],
        },
        "fingerprint": candidate.get("fingerprint"),
        "expires_at": candidate.get("expires_at"),
        "secret_bearing": bool(candidate.get("secret_bearing", candidate["kind"] in SECRET_KINDS)),
        "metadata": candidate.get("metadata") or {},
        "tags": sorted(set(candidate.get("tags") or [])),
        "created_at": timestamp,
        "updated_at": timestamp,
    }
    registry["assets"].append(asset)
    return asset, True


def find_by_id(items: Iterable[Dict[str, Any]], item_id: str, label: str) -> Dict[str, Any]:
    for item in items:
        if item.get("id") == item_id:
            return item
    raise SecureOpsError(f"unknown {label} id: {item_id}")


def parse_metadata(values: Iterable[str]) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise SecureOpsError(f"metadata must be KEY=VALUE: {value}")
        key, item = value.split("=", 1)
        if key.strip().lower() in FORBIDDEN_SECRET_KEYS:
            raise SecureOpsError(f"refusing plaintext secret metadata field: {key}")
        result[key.strip()] = item
    return result


def emit(value: Any, json_mode: bool) -> None:
    if json_mode:
        print(json.dumps(value, ensure_ascii=False, sort_keys=True))
    else:
        print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def sanitize_for_output(value: Any) -> Any:
    """Defensively hide forbidden plaintext fields in management responses."""
    if isinstance(value, dict):
        return {
            key: "[REDACTED]" if key.lower() in FORBIDDEN_SECRET_KEYS else sanitize_for_output(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize_for_output(item) for item in value]
    return value


def command_init(args: argparse.Namespace, home: Path) -> int:
    if registry_path(home).exists() and not args.force:
        registry = load_registry(home)
    else:
        organized_root = None
        if args.organized_root:
            organized = Path(args.organized_root).expanduser().resolve(strict=False)
            if organized.exists() and organized.is_symlink():
                raise SecureOpsError(f"organized root must not be a symlink: {organized}")
            organized.mkdir(parents=True, exist_ok=True)
            set_owner_only(organized, directory=True)
            organized_root = str(organized)
        registry = initial_registry(organized_root)
        write_registry(home, registry)
        append_audit(home, "registry.init")
    emit({"home": str(home), "registry": str(registry_path(home)), "schema_version": registry["schema_version"]}, args.json)
    return 0


def command_state(args: argparse.Namespace, home: Path) -> int:
    path = registry_path(home)
    if not path.exists():
        emit(
            {
                "initialized": False,
                "home": str(home),
                "registry_path": str(path),
                "registry": initial_registry(),
                "diagnosis": {"status": "uninitialized", "errors": 0, "warnings": 0, "findings": []},
            },
            args.json,
        )
        return 0
    registry = load_registry(home)
    findings = doctor_registry(home, registry)
    errors = sum(item["severity"] == "error" for item in findings)
    warnings = sum(item["severity"] == "warning" for item in findings)
    emit(
        sanitize_for_output(
            {
                "initialized": True,
                "home": str(home),
                "registry_path": str(path),
                "registry": registry,
                "diagnosis": {
                    "status": "error" if errors else "warning" if warnings else "ok",
                    "errors": errors,
                    "warnings": warnings,
                    "findings": findings,
                },
            }
        ),
        args.json,
    )
    return 0


def command_scan(args: argparse.Namespace, home: Path) -> int:
    credential_roots = [Path(value) for value in args.root]
    if not args.only_roots:
        credential_roots = default_scan_roots() + credential_roots
    if not credential_roots:
        raise SecureOpsError("no scan roots selected")
    project_roots = [Path(value) for value in args.project_root]
    if args.discover_common_projects:
        project_roots = common_project_roots() + project_roots

    def unique_roots(values: Iterable[Path]) -> List[Path]:
        result: List[Path] = []
        seen: set[str] = set()
        for value in values:
            normalized = value.expanduser().resolve(strict=False)
            if str(normalized) in seen:
                continue
            seen.add(str(normalized))
            result.append(normalized)
        return result

    credential_roots = unique_roots(credential_roots)
    project_roots = unique_roots(project_roots)
    candidates = scan_candidates(credential_roots, args.max_depth, args.include_stores)
    ssh_key_pairs = build_ssh_key_pairs(candidates)
    registry = load_registry(home) if registry_path(home).exists() else initial_registry()
    match_plan = build_auto_match_plan(candidates, credential_roots + project_roots, registry, args.max_depth)
    result: Dict[str, Any] = {
        "mode": "apply-high-confidence" if args.apply_high_confidence else "register" if args.register else "dry-run",
        "roots": [str(path) for path in credential_roots],
        "project_roots": [str(path) for path in project_roots],
        "candidates": candidates,
        "count": len(candidates),
        "ssh_key_pairs": ssh_key_pairs,
        "projects": match_plan["projects"],
        "matches": match_plan["matches"],
        "match_summary": match_plan["summary"],
        "agent_review": match_plan["agent_review"],
    }
    if args.register and args.apply_high_confidence:
        raise SecureOpsError("use either --register or --apply-high-confidence, not both")
    if args.register:
        registry = load_registry(home, create=True)
        created: List[str] = []
        existing: List[str] = []
        for candidate in candidates:
            asset, was_created = register_candidate(registry, candidate)
            (created if was_created else existing).append(asset["id"])
        write_registry(home, registry)
        append_audit(home, "asset.scan-register", count=len(created))
        result["created_asset_ids"] = created
        result["existing_asset_ids"] = existing
    if args.apply_high_confidence:
        registry = load_registry(home, create=True)
        applied: List[Dict[str, Any]] = []
        failed: List[Dict[str, str]] = []
        for suggestion in match_plan["matches"]:
            if not suggestion.get("selected"):
                continue
            try:
                applied.append(apply_match_to_registry(registry, suggestion))
            except SecureOpsError as exc:
                failed.append({"match_id": str(suggestion.get("id")), "error": str(exc)})
        if applied:
            write_registry(home, registry)
            append_audit(home, "match.apply-high-confidence", count=len(applied))
        result["applied_matches"] = applied
        result["failed_matches"] = failed
    emit(result, args.json)
    return 0


def command_match_apply(args: argparse.Namespace, home: Path) -> int:
    if len(args.payload.encode("utf-8")) > 1024 * 1024:
        raise SecureOpsError("match payload exceeds 1 MiB")
    try:
        suggestion = json.loads(args.payload)
    except json.JSONDecodeError as exc:
        raise SecureOpsError(f"match payload must be valid JSON: {exc}") from exc
    if not isinstance(suggestion, dict):
        raise SecureOpsError("match payload must be a JSON object")
    forbidden = find_plaintext_fields(suggestion, "match")
    if forbidden:
        raise SecureOpsError(f"refusing plaintext secret fields in match payload: {forbidden}")
    registry = load_registry(home, create=True)
    applied = apply_match_to_registry(registry, suggestion, allow_replace=args.replace)
    write_registry(home, registry)
    append_audit(home, "match.apply", target=str(suggestion.get("id") or applied.get("asset_id")))
    emit(applied, args.json)
    return 0


def command_register(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home, create=True)
    source = args.source
    locator = args.locator
    metadata = parse_metadata(args.meta)
    fingerprint = args.fingerprint
    expires_at = args.expires_at
    label = args.label or args.kind

    if source == "file":
        path = Path(locator).expanduser().resolve(strict=False)
        if not path.exists() or not path.is_file() or path.is_symlink():
            raise SecureOpsError(f"file reference must be an existing regular non-symlink file: {path}")
        discovered = classify_file(path)
        locator = str(path)
        if discovered:
            fingerprint = fingerprint or discovered.get("fingerprint")
            expires_at = expires_at or discovered.get("expires_at")
            metadata = {**discovered.get("metadata", {}), **metadata}
            if not args.label:
                label = discovered.get("label") or label

    candidate = {
        "kind": args.kind,
        "label": label,
        "ref": {"source": source, "provider": args.provider, "id": locator},
        "fingerprint": fingerprint,
        "expires_at": expires_at,
        "secret_bearing": args.kind in SECRET_KINDS,
        "metadata": metadata,
        "tags": args.tag,
    }
    asset, created = register_candidate(registry, candidate)
    write_registry(home, registry)
    append_audit(home, "asset.register", target=asset["id"])
    emit({"created": created, "asset": asset}, args.json)
    return 0


def command_asset_update(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    asset = find_by_id(registry["assets"], args.id, "asset")
    if args.label is not None:
        asset["label"] = args.label.strip() or asset["kind"]
    if args.expires_at is not None:
        if args.expires_at and not parse_datetime(args.expires_at):
            raise SecureOpsError("--expires-at must be empty or valid ISO-8601")
        asset["expires_at"] = args.expires_at or None
    if args.replace_tags:
        asset["tags"] = sorted(set(args.tag))
    elif args.tag:
        asset["tags"] = sorted(set((asset.get("tags") or []) + args.tag))
    asset["updated_at"] = now_iso()
    write_registry(home, registry)
    append_audit(home, "asset.update", target=asset["id"])
    emit({"asset": asset}, args.json)
    return 0


def asset_references(registry: Dict[str, Any], asset_id: str) -> Dict[str, List[str]]:
    projects = [
        project.get("id", "unknown")
        for project in registry["projects"]
        if any(binding.get("asset_id") == asset_id for binding in project.get("bindings", []))
    ]
    servers = [
        server.get("id", "unknown")
        for server in registry["servers"]
        if (server.get("ssh") or {}).get("credential_id") == asset_id
    ]
    return {"projects": projects, "servers": servers}


def command_asset_delete(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    asset = find_by_id(registry["assets"], args.id, "asset")
    references = asset_references(registry, asset["id"])
    if (references["projects"] or references["servers"]) and not args.force:
        raise SecureOpsError(f"asset is still referenced; use --force to detach registry references: {references}")
    if args.force:
        for project in registry["projects"]:
            project["bindings"] = [
                binding for binding in project.get("bindings", []) if binding.get("asset_id") != asset["id"]
            ]
            project["updated_at"] = now_iso()
        for server in registry["servers"]:
            ssh = server.get("ssh") or {}
            if ssh.get("credential_id") == asset["id"]:
                ssh["credential_id"] = None
                server["updated_at"] = now_iso()
    registry["assets"] = [item for item in registry["assets"] if item.get("id") != asset["id"]]
    write_registry(home, registry)
    append_audit(home, "asset.delete-record", target=asset["id"])
    emit({"deleted_asset_id": asset["id"], "file_deleted": False, "detached": references}, args.json)
    return 0


def get_or_create_project(registry: Dict[str, Any], project_id: str, name: Optional[str]) -> Tuple[Dict[str, Any], bool]:
    for project in registry["projects"]:
        if project.get("id") == project_id:
            if name:
                project["name"] = name
            return project, False
    timestamp = now_iso()
    project = {
        "id": project_id,
        "name": name or project_id,
        "paths": [],
        "repositories": [],
        "server_ids": [],
        "bindings": [],
        "created_at": timestamp,
        "updated_at": timestamp,
    }
    registry["projects"].append(project)
    return project, True


def command_bind_project(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home, create=True)
    project_id = slugify(args.project, "project")
    project, created = get_or_create_project(registry, project_id, args.name)

    if args.replace_paths:
        project["paths"] = []
    for value in args.path:
        normalized = str(Path(value).expanduser().resolve(strict=False))
        if normalized not in project["paths"]:
            project["paths"].append(normalized)
    if args.replace_repos:
        project["repositories"] = []
    for value in args.repo:
        if value not in project["repositories"]:
            project["repositories"].append(value)

    if bool(args.purpose) != bool(args.asset_id):
        raise SecureOpsError("--purpose and --asset-id must be provided together")
    if args.asset_id:
        selected_asset = find_by_id(registry["assets"], args.asset_id, "asset")
        proposed_binding = {"environment": args.environment, "purpose": args.purpose, "asset_id": args.asset_id}
        mismatch = purpose_kind_finding(project_id, proposed_binding, selected_asset)
        if mismatch:
            raise SecureOpsError(f"refusing incompatible binding: {mismatch['message']}")
        matching = [
            item
            for item in project["bindings"]
            if item.get("environment") == args.environment and item.get("purpose") == args.purpose
        ]
        if matching:
            current_ids = {item.get("asset_id") for item in matching}
            if current_ids != {args.asset_id} and not args.replace:
                raise SecureOpsError(
                    f"binding already exists for {project_id}/{args.environment}/{args.purpose}: {sorted(current_ids)}"
                )
            project["bindings"] = [item for item in project["bindings"] if item not in matching]
        project["bindings"].append(proposed_binding)

    for server_id in args.server_id:
        server = find_by_id(registry["servers"], server_id, "server")
        if server_id not in project["server_ids"]:
            project["server_ids"].append(server_id)
        if project_id not in server["project_ids"]:
            server["project_ids"].append(project_id)

    project["paths"] = sorted(set(project["paths"]))
    project["repositories"] = sorted(set(project["repositories"]))
    project["server_ids"] = sorted(set(project["server_ids"]))
    project["updated_at"] = now_iso()
    write_registry(home, registry)
    append_audit(home, "project.bind", target=project_id)
    emit({"created": created, "project": project}, args.json)
    return 0


def command_project_show(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    emit(find_by_id(registry["projects"], slugify(args.id, "project"), "project"), args.json)
    return 0


def command_project_unbind(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    project_id = slugify(args.id, "project")
    project = find_by_id(registry["projects"], project_id, "project")
    before = len(project.get("bindings", []))
    project["bindings"] = [
        binding
        for binding in project.get("bindings", [])
        if not (
            binding.get("environment", "default") == args.environment
            and binding.get("purpose") == args.purpose
        )
    ]
    if len(project["bindings"]) == before:
        raise SecureOpsError(f"binding not found: {project_id}/{args.environment}/{args.purpose}")
    project["updated_at"] = now_iso()
    write_registry(home, registry)
    append_audit(home, "project.unbind", target=project_id)
    emit({"project": project, "removed": {"environment": args.environment, "purpose": args.purpose}}, args.json)
    return 0


def command_project_delete(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    project_id = slugify(args.id, "project")
    project = find_by_id(registry["projects"], project_id, "project")
    linked_servers = sorted(set(project.get("server_ids") or []))
    if linked_servers and not args.force:
        raise SecureOpsError(f"project is linked to servers; use --force to detach records: {linked_servers}")
    if args.force:
        for server in registry["servers"]:
            server["project_ids"] = [value for value in server.get("project_ids", []) if value != project_id]
            server["deployments"] = [
                item for item in server.get("deployments", []) if item.get("project_id") != project_id
            ]
            server["updated_at"] = now_iso()
    registry["projects"] = [item for item in registry["projects"] if item.get("id") != project_id]
    write_registry(home, registry)
    append_audit(home, "project.delete-record", target=project_id)
    emit({"deleted_project_id": project_id, "detached_server_ids": linked_servers}, args.json)
    return 0


def asset_findings(asset: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    asset_id = asset.get("id", "unknown")
    ref = asset.get("ref")
    if not isinstance(ref, dict) or not all(ref.get(key) for key in ("source", "provider", "id")):
        return [{"severity": "error", "code": "INVALID_REF", "target": asset_id, "message": "asset reference is incomplete"}]
    source = ref["source"]
    if source not in SUPPORTED_SOURCES:
        findings.append(
            {"severity": "warning", "code": "UNKNOWN_SOURCE", "target": asset_id, "message": f"unknown reference source: {source}"}
        )
    if source == "file":
        path = Path(ref["id"]).expanduser()
        if not path.exists():
            findings.append(
                {"severity": "error", "code": "MISSING_FILE", "target": asset_id, "message": f"referenced file is missing: {path}"}
            )
        elif path.is_symlink() or not path.is_file():
            findings.append(
                {"severity": "error", "code": "UNSAFE_FILE_TYPE", "target": asset_id, "message": f"reference is not a regular non-symlink file: {path}"}
            )
        elif os.name != "nt" and asset.get("secret_bearing"):
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode & 0o077:
                findings.append(
                    {
                        "severity": "warning",
                        "code": "BROAD_PERMISSIONS",
                        "target": asset_id,
                        "message": f"secret-bearing file permissions are {oct(mode)}; recommended 0o600: {path}",
                    }
                )
        if path.exists() and path.is_file() and not path.is_symlink():
            expected_hash = (asset.get("metadata") or {}).get("content_sha256")
            if expected_hash:
                try:
                    actual_hash = sha256_file(path)
                except OSError:
                    actual_hash = None
                if actual_hash and actual_hash != expected_hash:
                    findings.append(
                        {
                            "severity": "warning",
                            "code": "FILE_CHANGED",
                            "target": asset_id,
                            "message": f"file content changed since registration; rescan and review: {path}",
                        }
                    )
    expires = parse_datetime(asset.get("expires_at"))
    if asset.get("expires_at") and not expires:
        findings.append(
            {"severity": "warning", "code": "INVALID_EXPIRY", "target": asset_id, "message": "expiration is not valid ISO-8601"}
        )
    elif expires:
        seconds = (expires - datetime.now(timezone.utc)).total_seconds()
        if seconds <= 0:
            findings.append(
                {"severity": "error", "code": "EXPIRED", "target": asset_id, "message": f"asset expired at {asset['expires_at']}"}
            )
        elif seconds <= 30 * 86400:
            findings.append(
                {
                    "severity": "warning",
                    "code": "NEAR_EXPIRY",
                    "target": asset_id,
                    "message": f"asset expires within 30 days at {asset['expires_at']}",
                }
            )
    return findings


def purpose_kind_finding(project_id: str, binding: Dict[str, Any], asset: Dict[str, Any]) -> Optional[Dict[str, str]]:
    purpose = binding.get("purpose", "")
    allowed = PURPOSE_KINDS.get(purpose)
    if allowed and asset.get("kind") not in allowed:
        return {
            "severity": "error",
            "code": "PURPOSE_KIND_MISMATCH",
            "target": project_id,
            "message": f"{binding.get('environment', 'default')}/{purpose} requires {sorted(allowed)}, not {asset.get('kind')}",
        }
    if purpose == "windows.authenticode" and asset.get("kind") == "windows_codesign_certificate":
        has_private_key = (asset.get("metadata") or {}).get("has_private_key")
        if has_private_key is False:
            return {
                "severity": "error",
                "code": "SIGNING_KEY_UNAVAILABLE",
                "target": project_id,
                "message": "Windows code-signing certificate has no available private key",
            }
    return None


def find_plaintext_fields(value: Any, path: str = "registry") -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}"
            if key.lower() in FORBIDDEN_SECRET_KEYS and item not in (None, "", [], {}):
                findings.append(
                    {
                        "severity": "error",
                        "code": "PLAINTEXT_SECRET_FIELD",
                        "target": child,
                        "message": f"forbidden plaintext secret field: {child}",
                    }
                )
            findings.extend(find_plaintext_fields(item, child))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            findings.extend(find_plaintext_fields(item, f"{path}[{index}]"))
    return findings


def doctor_registry(home: Path, registry: Dict[str, Any]) -> List[Dict[str, str]]:
    findings = find_plaintext_fields(registry)
    if os.name != "nt":
        home_mode = stat.S_IMODE(home.stat().st_mode)
        if home_mode & 0o077:
            findings.append(
                {"severity": "warning", "code": "HOME_PERMISSIONS", "target": str(home), "message": f"registry directory permissions are {oct(home_mode)}"}
            )
        reg_mode = stat.S_IMODE(registry_path(home).stat().st_mode)
        if reg_mode & 0o077:
            findings.append(
                {"severity": "warning", "code": "REGISTRY_PERMISSIONS", "target": str(registry_path(home)), "message": f"registry file permissions are {oct(reg_mode)}"}
            )

    asset_map = {asset.get("id"): asset for asset in registry["assets"]}
    asset_ids = set(asset_map)
    fingerprints: Dict[str, List[str]] = {}
    for asset in registry["assets"]:
        findings.extend(asset_findings(asset))
        if asset.get("fingerprint"):
            fingerprints.setdefault(asset["fingerprint"], []).append(asset.get("id", "unknown"))
    for fingerprint, ids in fingerprints.items():
        if len(ids) > 1:
            findings.append(
                {"severity": "warning", "code": "DUPLICATE_FINGERPRINT", "target": ",".join(ids), "message": f"multiple assets share fingerprint {fingerprint}"}
            )

    server_ids = {server.get("id") for server in registry["servers"]}
    for project in registry["projects"]:
        seen: Dict[Tuple[str, str], set[str]] = {}
        for binding in project.get("bindings", []):
            asset_id = binding.get("asset_id")
            if asset_id not in asset_ids:
                findings.append(
                    {"severity": "error", "code": "BROKEN_BINDING", "target": project.get("id", "unknown"), "message": f"binding references missing asset: {asset_id}"}
                )
            else:
                mismatch = purpose_kind_finding(project.get("id", "unknown"), binding, asset_map[asset_id])
                if mismatch:
                    findings.append(mismatch)
            key = (binding.get("environment", "default"), binding.get("purpose", ""))
            seen.setdefault(key, set()).add(str(asset_id))
        for key, ids in seen.items():
            if len(ids) > 1:
                findings.append(
                    {
                        "severity": "error",
                        "code": "AMBIGUOUS_BINDING",
                        "target": project.get("id", "unknown"),
                        "message": f"{key[0]}/{key[1]} resolves to multiple assets: {sorted(ids)}",
                    }
                )
        for server_id in project.get("server_ids", []):
            if server_id not in server_ids:
                findings.append(
                    {"severity": "error", "code": "BROKEN_SERVER_REF", "target": project.get("id", "unknown"), "message": f"project references missing server: {server_id}"}
                )

    for server in registry["servers"]:
        server_id = server.get("id", "unknown")
        ssh = server.get("ssh") or {}
        if not ssh.get("config_alias") and not server.get("preferred_host"):
            findings.append(
                {"severity": "error", "code": "MISSING_SERVER_HOST", "target": server_id, "message": "server has neither SSH alias nor preferred host"}
            )
        credential_id = ssh.get("credential_id")
        if credential_id and credential_id not in asset_ids:
            findings.append(
                {"severity": "error", "code": "BROKEN_SERVER_CREDENTIAL", "target": server_id, "message": f"server references missing credential: {credential_id}"}
            )
    return findings


def command_doctor(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    findings = doctor_registry(home, registry)
    errors = sum(item["severity"] == "error" for item in findings)
    warnings = sum(item["severity"] == "warning" for item in findings)
    status_value = "error" if errors else "warning" if warnings else "ok"
    emit({"status": status_value, "errors": errors, "warnings": warnings, "findings": findings}, args.json)
    return 2 if errors else 1 if warnings else 0


def command_list(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    emit(registry[args.entity], args.json)
    return 0


def command_resolve(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    project = find_by_id(registry["projects"], slugify(args.project, "project"), "project")
    matches = [
        item
        for item in project.get("bindings", [])
        if item.get("environment") == args.environment and item.get("purpose") == args.purpose
    ]
    asset_ids = sorted({item.get("asset_id") for item in matches if item.get("asset_id")})
    if len(asset_ids) != 1:
        raise SecureOpsError(
            f"expected exactly one binding for {project['id']}/{args.environment}/{args.purpose}; found {asset_ids}"
        )
    asset = find_by_id(registry["assets"], asset_ids[0], "asset")
    mismatch = purpose_kind_finding(project["id"], matches[0], asset)
    if mismatch:
        raise SecureOpsError(f"resolved asset failed purpose validation: {mismatch['message']}")
    findings = asset_findings(asset)
    errors = [item for item in findings if item["severity"] == "error"]
    if errors:
        raise SecureOpsError(f"resolved asset failed preflight: {errors}")
    emit(
        {
            "project_id": project["id"],
            "environment": args.environment,
            "purpose": args.purpose,
            "asset": asset,
            "warnings": [item for item in findings if item["severity"] == "warning"],
        },
        args.json,
    )
    return 0


def command_organize(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    asset = find_by_id(registry["assets"], args.asset_id, "asset")
    ref = asset.get("ref") or {}
    if ref.get("source") != "file":
        raise SecureOpsError("only file-backed assets can be organized")
    source = Path(ref["id"]).expanduser()
    if not source.exists() or not source.is_file() or source.is_symlink():
        raise SecureOpsError(f"source must be an existing regular non-symlink file: {source}")
    configured = registry.get("settings", {}).get("organized_root")
    if not args.destination and not configured:
        raise SecureOpsError("provide --destination or configure an organized root during init")
    destination = Path(args.destination or configured).expanduser().resolve(strict=False)
    if destination.exists() and destination.is_symlink():
        raise SecureOpsError(f"destination must not be a symlink: {destination}")
    destination.mkdir(parents=True, exist_ok=True)
    set_owner_only(destination, directory=True)
    kind_dir = destination / slugify(asset["kind"], "credential")
    kind_dir.mkdir(parents=True, exist_ok=True)
    set_owner_only(kind_dir, directory=True)
    target = kind_dir / f"{asset['id']}{source.suffix.lower()}"
    if source.resolve() == target.resolve(strict=False):
        raise SecureOpsError("source and organized target are the same file")
    source_hash = sha256_file(source)
    copied = False
    if target.exists():
        if not target.is_file() or target.is_symlink() or sha256_file(target) != source_hash:
            raise SecureOpsError(f"target already exists with different content or unsafe type: {target}")
    else:
        temporary = kind_dir / f".{target.name}.{uuid.uuid4().hex}.tmp"
        try:
            shutil.copy2(source, temporary)
            set_owner_only(temporary)
            if sha256_file(temporary) != source_hash:
                raise SecureOpsError("copied file hash does not match source")
            os.replace(temporary, target)
            set_owner_only(target)
            copied = True
        finally:
            if temporary.exists():
                temporary.unlink()
    if args.update_locator:
        asset["ref"]["id"] = str(target)
        asset.setdefault("metadata", {})["content_sha256"] = source_hash
        asset["updated_at"] = now_iso()
        write_registry(home, registry)
    append_audit(home, "asset.organize", target=asset["id"])
    emit(
        {
            "asset_id": asset["id"],
            "source_preserved": str(source),
            "organized_copy": str(target),
            "sha256": source_hash,
            "copied": copied,
            "locator_updated": bool(args.update_locator),
        },
        args.json,
    )
    return 0


def parse_ssh_config_aliases(path: Path) -> Dict[str, Dict[str, Any]]:
    aliases: Dict[str, Dict[str, Any]] = {}
    current: List[str] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise SecureOpsError(f"cannot read SSH config: {exc}") from exc
    mapping = {
        "hostname": "host_name",
        "user": "user",
        "port": "port",
        "identityfile": "identity_file",
        "proxyjump": "proxy_jump",
    }
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            tokens = shlex.split(stripped, comments=True)
        except ValueError:
            continue
        if len(tokens) < 2:
            continue
        directive = tokens[0].lower()
        values = tokens[1:]
        if directive == "host":
            current = [value for value in values if not any(char in value for char in "*!?")]
            for alias in current:
                aliases.setdefault(alias, {"config_alias": alias})
            continue
        target = mapping.get(directive)
        if not target:
            continue
        value = " ".join(values)
        for alias in current:
            aliases[alias].setdefault(target, value)
    return aliases


def resolve_ssh_alias(alias: str, fallback: Dict[str, Any], config_path: Path) -> Dict[str, Any]:
    if not shutil.which("ssh"):
        return fallback
    try:
        result = run_metadata_command(["ssh", "-G", "-F", str(config_path), alias], timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return fallback
    if result.returncode != 0:
        return fallback
    resolved = dict(fallback)
    first_values: Dict[str, str] = {}
    for line in result.stdout.splitlines():
        if " " not in line:
            continue
        key, value = line.split(" ", 1)
        first_values.setdefault(key.lower(), value.strip())
    if first_values.get("hostname"):
        resolved["host_name"] = first_values["hostname"]
    if first_values.get("user"):
        resolved["user"] = first_values["user"]
    if first_values.get("port"):
        resolved["port"] = first_values["port"]
    identity = first_values.get("identityfile")
    if identity and identity.lower() != "none":
        resolved["identity_file"] = identity
    proxy_jump = first_values.get("proxyjump")
    if proxy_jump and proxy_jump.lower() != "none":
        resolved["proxy_jump"] = proxy_jump
    return resolved


def server_object_from_ssh(alias: str, values: Dict[str, Any], project_id: Optional[str], config_path: Path) -> Dict[str, Any]:
    resolved = resolve_ssh_alias(alias, values, config_path)
    host_name = resolved.get("host_name") or alias
    try:
        port = int(resolved.get("port") or 22)
    except (TypeError, ValueError):
        port = 22
    timestamp = now_iso()
    return {
        "id": slugify(alias, "server"),
        "name": alias,
        "provider": "ssh-config",
        "project_ids": [project_id] if project_id else [],
        "preferred_host": alias,
        "addresses": [{"type": "ssh-resolved", "value": host_name}],
        "ssh": {
            "connection_method": "ssh-config",
            "config_alias": alias,
            "user": resolved.get("user"),
            "port": port,
            "credential_id": None,
            "proxy_jump": resolved.get("proxy_jump"),
        },
        "deployments": [],
        "console_url": None,
        "created_at": timestamp,
        "updated_at": timestamp,
        "_identity_file": resolved.get("identity_file"),
    }


def command_server_import(args: argparse.Namespace, home: Path) -> int:
    path = Path(args.path).expanduser().resolve(strict=False)
    if not path.exists() or not path.is_file() or path.is_symlink():
        raise SecureOpsError(f"SSH config must be an existing regular non-symlink file: {path}")
    aliases = parse_ssh_config_aliases(path)
    project_id = slugify(args.project, "project") if args.project else None
    servers = [server_object_from_ssh(alias, values, project_id, path) for alias, values in sorted(aliases.items())]
    preview = []
    for server in servers:
        identity = server.pop("_identity_file", None)
        preview.append({**server, "identity_file": identity})
        server["_identity_file"] = identity
    if not args.register:
        emit({"mode": "dry-run", "path": str(path), "servers": preview, "count": len(preview)}, args.json)
        return 0

    registry = load_registry(home, create=True)
    created_servers: List[str] = []
    updated_servers: List[str] = []
    existing_ids = {item.get("id"): item for item in registry["servers"]}
    for server in servers:
        identity = server.pop("_identity_file", None)
        if identity:
            identity_path = Path(identity).expanduser().resolve(strict=False)
            if identity_path.exists() and identity_path.is_file() and not identity_path.is_symlink():
                candidate = classify_file(identity_path)
                if candidate:
                    asset, _ = register_candidate(registry, candidate)
                    server["ssh"]["credential_id"] = asset["id"]
        existing = existing_ids.get(server["id"])
        if existing and not args.replace:
            continue
        if existing:
            registry["servers"] = [item for item in registry["servers"] if item.get("id") != server["id"]]
            updated_servers.append(server["id"])
        else:
            created_servers.append(server["id"])
        registry["servers"].append(server)
        if args.project:
            project, _ = get_or_create_project(registry, project_id or "project", args.project)
            if server["id"] not in project["server_ids"]:
                project["server_ids"].append(server["id"])
    write_registry(home, registry)
    append_audit(home, "server.import-ssh-config", count=len(created_servers) + len(updated_servers))
    emit(
        {"path": str(path), "created_server_ids": created_servers, "updated_server_ids": updated_servers},
        args.json,
    )
    return 0


def command_server_add(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home, create=True)
    connection_method = str(args.connection_method or ("ssh-config" if args.config_alias else "ssh"))
    if connection_method not in CONNECTION_METHODS:
        raise SecureOpsError(f"unsupported connection method: {connection_method}")

    overlay_ips = list(args.overlay_ip)
    resolved_user = args.user
    resolved_port = args.port
    resolved_proxy_jump = args.proxy_jump
    resolved_identity: Optional[str] = None
    resolved_host: Optional[str] = None
    preferred_host = args.host or args.config_alias
    if connection_method == "tailscale-ssh":
        tailscale_value = args.tailscale_ip or (overlay_ips[0] if overlay_ips else args.host)
        if not tailscale_value:
            raise SecureOpsError("Tailscale SSH requires only --tailscale-ip")
        try:
            address = ipaddress.ip_address(str(tailscale_value).strip())
        except ValueError as exc:
            raise SecureOpsError(f"invalid Tailscale IP address: {tailscale_value}") from exc
        tailscale_v4 = ipaddress.ip_network("100.64.0.0/10")
        tailscale_v6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
        if address not in tailscale_v4 and address not in tailscale_v6:
            raise SecureOpsError(f"address is outside the Tailscale ranges: {address}")
        preferred_host = str(address)
        overlay_ips = [preferred_host, *[value for value in overlay_ips if value != preferred_host]]
    elif connection_method == "ssh-config":
        if not args.config_alias:
            raise SecureOpsError("SSH config connection requires --config-alias")
        preferred_host = args.config_alias
        config_path = Path.home() / ".ssh" / "config"
        if config_path.exists() and config_path.is_file() and not config_path.is_symlink():
            aliases = parse_ssh_config_aliases(config_path)
            if args.config_alias in aliases:
                resolved = resolve_ssh_alias(args.config_alias, aliases[args.config_alias], config_path)
                resolved_host = resolved.get("host_name")
                resolved_user = args.user or resolved.get("user")
                try:
                    resolved_port = int(resolved.get("port") or args.port or 22)
                except (TypeError, ValueError):
                    resolved_port = args.port or 22
                resolved_proxy_jump = args.proxy_jump or resolved.get("proxy_jump")
                resolved_identity = resolved.get("identity_file")
    elif not args.host:
        raise SecureOpsError("standard SSH connection requires --host")

    server_id = slugify(args.id or args.name or f"{connection_method}-{preferred_host}", "server")
    existing = [item for item in registry["servers"] if item.get("id") == server_id]
    if existing and not args.replace:
        raise SecureOpsError(f"server already exists: {server_id}; use --replace to update")
    if args.credential_id and args.credential_path:
        raise SecureOpsError("use either --credential-id or --credential-path, not both")
    credential_id = args.credential_id
    if credential_id:
        find_by_id(registry["assets"], credential_id, "asset")
    if args.credential_path:
        credential_path = Path(args.credential_path).expanduser().resolve(strict=False)
        if not credential_path.exists() or not credential_path.is_file() or credential_path.is_symlink():
            raise SecureOpsError(f"SSH credential path must be an existing regular file: {credential_path}")
        candidate = classify_file(credential_path)
        if not candidate or candidate.get("kind") != "ssh_private_key":
            raise SecureOpsError(f"credential path is not a recognized SSH private key: {credential_path}")
        enrich_ssh_private_candidate(candidate)
        asset, _created = register_candidate(registry, candidate)
        credential_id = asset["id"]
    if not credential_id and resolved_identity:
        identity_path = Path(resolved_identity).expanduser().resolve(strict=False)
        if identity_path.exists() and identity_path.is_file() and not identity_path.is_symlink():
            candidate = classify_file(identity_path)
            if candidate and candidate.get("kind") == "ssh_private_key":
                enrich_ssh_private_candidate(candidate)
                asset, _created = register_candidate(registry, candidate)
                credential_id = asset["id"]
    if connection_method == "tailscale-ssh" and credential_id:
        raise SecureOpsError("Tailscale SSH authenticates through Tailscale and does not use a local SSH private key")
    project_ids = [slugify(value, "project") for value in args.project]
    for project_id in project_ids:
        get_or_create_project(registry, project_id, project_id)
    addresses: List[Dict[str, str]] = []
    for address_type, values in (
        ("public", args.public_ip),
        ("private", args.private_ip),
        ("overlay", overlay_ips),
    ):
        addresses.extend({"type": address_type, "value": value} for value in values)
    if args.host:
        addresses.insert(0, {"type": "preferred", "value": args.host})
    if resolved_host and resolved_host != preferred_host:
        addresses.append({"type": "ssh-resolved", "value": str(resolved_host)})
    timestamp = now_iso()
    deployments = [
        {
            "project_id": project_id,
            "environment": args.environment,
            "remote_root": args.remote_root,
            "service": args.service,
            "health_url": args.health_url,
        }
        for project_id in project_ids
        if args.remote_root or args.service or args.health_url
    ]
    server = {
        "id": server_id,
        "name": args.name or preferred_host,
        "provider": "tailscale" if connection_method == "tailscale-ssh" else args.provider,
        "project_ids": sorted(set(project_ids)),
        "preferred_host": preferred_host,
        "addresses": addresses,
        "ssh": {
            "connection_method": connection_method,
            "config_alias": args.config_alias,
            "user": resolved_user,
            "port": resolved_port,
            "credential_id": credential_id,
            "proxy_jump": resolved_proxy_jump,
        },
        "deployments": deployments,
        "console_url": args.console_url,
        "created_at": existing[0].get("created_at", timestamp) if existing else timestamp,
        "updated_at": timestamp,
    }
    previous_project_ids = set(existing[0].get("project_ids", [])) if existing else set()
    registry["servers"] = [item for item in registry["servers"] if item.get("id") != server_id]
    registry["servers"].append(server)
    for previous_project_id in previous_project_ids - set(project_ids):
        previous_project = find_by_id(registry["projects"], previous_project_id, "project")
        previous_project["server_ids"] = [value for value in previous_project.get("server_ids", []) if value != server_id]
        previous_project["updated_at"] = timestamp
    for project_id in project_ids:
        project = find_by_id(registry["projects"], project_id, "project")
        if server_id not in project["server_ids"]:
            project["server_ids"].append(server_id)
    write_registry(home, registry)
    append_audit(home, "server.add", target=server_id)
    emit({"created": not bool(existing), "server": server}, args.json)
    return 0


def build_ssh_command(registry: Dict[str, Any], server: Dict[str, Any]) -> List[str]:
    ssh = server.get("ssh") or {}
    connection_method = ssh.get("connection_method") or ("ssh-config" if ssh.get("config_alias") else "ssh")
    host = server.get("preferred_host")
    if connection_method == "tailscale-ssh":
        if not host:
            raise SecureOpsError(f"server {server.get('id')} is missing its Tailscale IP")
        target = f"{ssh.get('user')}@{host}" if ssh.get("user") else str(host)
        return ["tailscale", "ssh", target]
    alias = ssh.get("config_alias")
    if alias:
        return ["ssh", alias]
    user = ssh.get("user")
    if not host or not user:
        raise SecureOpsError(f"server {server.get('id')} requires an explicit host and SSH user")
    command = ["ssh", "-p", str(ssh.get("port") or 22)]
    credential_id = ssh.get("credential_id")
    if credential_id:
        asset = find_by_id(registry["assets"], credential_id, "asset")
        blocking = [item for item in asset_findings(asset) if item["severity"] == "error"]
        if blocking:
            raise SecureOpsError(f"SSH credential failed preflight: {blocking}")
        ref = asset.get("ref") or {}
        if ref.get("source") == "file":
            command.extend(["-i", ref["id"]])
        elif ref.get("source") not in {"ssh-agent", "macos-keychain", "external"}:
            raise SecureOpsError(f"SSH credential source cannot be rendered safely: {ref.get('source')}")
    if ssh.get("proxy_jump"):
        command.extend(["-J", ssh["proxy_jump"]])
    command.append(f"{user}@{host}")
    return command


def command_server_list(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    emit(registry["servers"], args.json)
    return 0


def command_server_show(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    emit(find_by_id(registry["servers"], args.id, "server"), args.json)
    return 0


def command_server_delete(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    server = find_by_id(registry["servers"], args.id, "server")
    for project in registry["projects"]:
        if server["id"] in project.get("server_ids", []):
            project["server_ids"] = [value for value in project["server_ids"] if value != server["id"]]
            project["updated_at"] = now_iso()
    registry["servers"] = [item for item in registry["servers"] if item.get("id") != server["id"]]
    write_registry(home, registry)
    append_audit(home, "server.delete-record", target=server["id"])
    emit({"deleted_server_id": server["id"], "remote_server_changed": False}, args.json)
    return 0


def command_server_command(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    server = find_by_id(registry["servers"], args.id, "server")
    command = build_ssh_command(registry, server)
    emit({"server_id": server["id"], "argv": command, "shell": shlex.join(command)}, args.json)
    return 0


def command_server_connect(args: argparse.Namespace, home: Path) -> int:
    registry = load_registry(home)
    server = find_by_id(registry["servers"], args.id, "server")
    command = build_ssh_command(registry, server)
    append_audit(home, "server.connect", target=server["id"])
    os.execvp(command[0], command)
    return 0


def service_url(port: int = DEFAULT_UI_PORT) -> str:
    return f"http://127.0.0.1:{port}/"


def launch_agent_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{SERVICE_LABEL}.plist"


def launch_agent_payload(home: Path, port: int, script_path: Optional[Path] = None) -> Dict[str, Any]:
    script = (script_path or Path(__file__)).resolve(strict=False)
    return {
        "Label": SERVICE_LABEL,
        "ProgramArguments": [
            sys.executable,
            str(script),
            "--home",
            str(home.resolve(strict=False)),
            "ui",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--no-browser",
        ],
        "RunAtLoad": True,
        "KeepAlive": True,
        "ProcessType": "Background",
        "ThrottleInterval": 5,
        "StandardOutPath": str(home / "service.stdout.log"),
        "StandardErrorPath": str(home / "service.stderr.log"),
        "EnvironmentVariables": {"PYTHONDONTWRITEBYTECODE": "1"},
    }


def write_launch_agent(path: Path, payload: Dict[str, Any]) -> None:
    if path.exists() and path.is_symlink():
        raise SecureOpsError(f"launch agent path must not be a symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{SERVICE_LABEL}-", suffix=".plist", dir=str(path.parent))
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            plistlib.dump(payload, handle, fmt=plistlib.FMT_XML, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        set_owner_only(temporary)
        os.replace(temporary, path)
        set_owner_only(path)
    finally:
        if temporary.exists():
            temporary.unlink()


def launchctl_domain() -> str:
    return f"gui/{os.getuid()}"


def command_service_install(args: argparse.Namespace, home: Path) -> int:
    if platform.system() != "Darwin" or not shutil.which("launchctl"):
        raise SecureOpsError("automatic UI service installation is currently supported on macOS")
    if args.port < 1 or args.port > 65535:
        raise SecureOpsError("service port must be between 1 and 65535")
    ensure_home(home)
    cache_refreshed = False
    cached_projects = 0
    scan_command = [
        sys.executable,
        str(Path(__file__).resolve(strict=False)),
        "--home",
        str(home.resolve(strict=False)),
        "--json",
        "scan",
        "--discover-common-projects",
        "--max-depth",
        "6",
    ]
    try:
        scan_process = subprocess.run(scan_command, capture_output=True, text=True, timeout=180, check=False)
        if scan_process.returncode == 0:
            scan_result = json.loads(scan_process.stdout)
            cache_payload = write_project_scan_cache(home, scan_result)
            cached_projects = len(cache_payload.get("projects") or [])
            cache_refreshed = cached_projects > 0
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, SecureOpsError):
        cache_refreshed = False
    path = launch_agent_path()
    write_launch_agent(path, launch_agent_payload(home, args.port))
    domain = launchctl_domain()
    subprocess.run(["launchctl", "bootout", domain, str(path)], capture_output=True, text=True, check=False)
    result = subprocess.run(["launchctl", "bootstrap", domain, str(path)], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SecureOpsError(f"cannot start local UI service: {result.stderr.strip() or result.stdout.strip()}")
    subprocess.run(
        ["launchctl", "kickstart", "-k", f"{domain}/{SERVICE_LABEL}"],
        capture_output=True,
        text=True,
        check=False,
    )
    append_audit(home, "service.install")
    emit(
        {
            "installed": True,
            "started": True,
            "label": SERVICE_LABEL,
            "plist": str(path),
            "url": service_url(args.port),
            "project_cache_refreshed": cache_refreshed,
            "cached_projects": cached_projects,
        },
        args.json,
    )
    return 0


def command_service_status(args: argparse.Namespace, home: Path) -> int:
    path = launch_agent_path()
    loaded = False
    if platform.system() == "Darwin" and shutil.which("launchctl"):
        result = subprocess.run(
            ["launchctl", "print", f"{launchctl_domain()}/{SERVICE_LABEL}"],
            capture_output=True,
            text=True,
            check=False,
        )
        loaded = result.returncode == 0
    port = args.port or DEFAULT_UI_PORT
    emit(
        {
            "installed": path.exists() and path.is_file() and not path.is_symlink(),
            "loaded": loaded,
            "label": SERVICE_LABEL,
            "plist": str(path),
            "url": service_url(port),
        },
        args.json,
    )
    return 0 if loaded else 1


def command_service_uninstall(args: argparse.Namespace, home: Path) -> int:
    if platform.system() != "Darwin" or not shutil.which("launchctl"):
        raise SecureOpsError("automatic UI service installation is currently supported on macOS")
    path = launch_agent_path()
    subprocess.run(
        ["launchctl", "bootout", launchctl_domain(), str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    removed = False
    if path.exists() and path.is_file() and not path.is_symlink():
        path.unlink()
        removed = True
    append_audit(home, "service.uninstall")
    emit({"installed": False, "removed": removed, "plist": str(path)}, args.json)
    return 0


def command_ui(args: argparse.Namespace, home: Path) -> int:
    try:
        from secureops_ui import serve_ui
    except ImportError as exc:
        raise SecureOpsError(f"management UI component is unavailable: {exc}") from exc
    return serve_ui(
        home=home,
        host=args.host,
        port=args.port,
        open_browser=not args.no_browser,
        read_only=args.read_only,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secureops",
        description="Lightweight local manager for server access and release credential references.",
    )
    parser.add_argument("--home", help="registry data directory; defaults to the OS application-data location")
    parser.add_argument("--json", action="store_true", help="emit compact JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create an empty owner-only registry")
    init_parser.add_argument("--organized-root", help="optional approved directory for organized copies")
    init_parser.add_argument("--force", action="store_true", help="replace an existing registry with an empty one")
    init_parser.set_defaults(handler=command_init)

    state_parser = subparsers.add_parser("state", help="show the sanitized registry and health summary without creating it")
    state_parser.set_defaults(handler=command_state)

    scan_parser = subparsers.add_parser("scan", help="discover credentials and infer project/server relationships")
    scan_parser.add_argument("--root", action="append", default=[], help="additional credential scan root; repeatable")
    scan_parser.add_argument(
        "--project-root",
        action="append",
        default=[],
        help="approved project discovery root used only for relationship analysis; repeatable",
    )
    scan_parser.add_argument(
        "--discover-common-projects",
        action="store_true",
        help="discover project markers under common local project directories",
    )
    scan_parser.add_argument("--only-roots", action="store_true", help="do not add the bounded default roots")
    scan_parser.add_argument("--max-depth", type=int, default=6, help="maximum directory depth per root")
    scan_parser.add_argument("--include-stores", action="store_true", help="include macOS or Windows code-signing store metadata")
    scan_parser.add_argument("--register", action="store_true", help="register every discovered candidate")
    scan_parser.add_argument(
        "--apply-high-confidence",
        action="store_true",
        help="register and bind only high-confidence automatic matches",
    )
    scan_parser.set_defaults(handler=command_scan)

    match_parser = subparsers.add_parser("match", help="apply an explicit reviewed automatic match")
    match_subparsers = match_parser.add_subparsers(dest="match_command", required=True)
    match_apply = match_subparsers.add_parser("apply", help="register and bind one reviewed match JSON object")
    match_apply.add_argument("--payload", required=True, help="one match object returned by scan, as JSON")
    match_apply.add_argument("--replace", action="store_true", help="replace an existing project/server credential link")
    match_apply.set_defaults(handler=command_match_apply)

    register_parser = subparsers.add_parser("register", help="register one path or secure-store reference")
    register_parser.add_argument("--kind", required=True, choices=sorted(KNOWN_KINDS))
    register_parser.add_argument("--source", required=True, choices=sorted(SUPPORTED_SOURCES))
    register_parser.add_argument("--provider", default="default")
    register_parser.add_argument("--locator", required=True, help="path or backend identifier, never a resolved secret")
    register_parser.add_argument("--label")
    register_parser.add_argument("--fingerprint")
    register_parser.add_argument("--expires-at")
    register_parser.add_argument("--tag", action="append", default=[])
    register_parser.add_argument("--meta", action="append", default=[], help="non-secret KEY=VALUE metadata")
    register_parser.set_defaults(handler=command_register)

    asset_parser = subparsers.add_parser("asset", help="update or delete credential records without changing credential files")
    asset_subparsers = asset_parser.add_subparsers(dest="asset_command", required=True)

    asset_update = asset_subparsers.add_parser("update", help="update a credential record label, tags, or expiry")
    asset_update.add_argument("--id", required=True)
    asset_update.add_argument("--label")
    asset_update.add_argument("--expires-at")
    asset_update.add_argument("--tag", action="append", default=[])
    asset_update.add_argument("--replace-tags", action="store_true")
    asset_update.set_defaults(handler=command_asset_update)

    asset_delete = asset_subparsers.add_parser("delete", help="delete only the registry record, never the credential file")
    asset_delete.add_argument("--id", required=True)
    asset_delete.add_argument("--force", action="store_true", help="detach project and server references first")
    asset_delete.set_defaults(handler=command_asset_delete)

    list_parser = subparsers.add_parser("list", help="list registry entities")
    list_parser.add_argument("entity", nargs="?", choices=["assets", "projects", "servers"], default="assets")
    list_parser.set_defaults(handler=command_list)

    bind_parser = subparsers.add_parser("bind-project", help="create or update a project and its credential binding")
    bind_parser.add_argument("--project", required=True)
    bind_parser.add_argument("--name")
    bind_parser.add_argument("--path", action="append", default=[])
    bind_parser.add_argument("--repo", action="append", default=[])
    bind_parser.add_argument("--replace-paths", action="store_true", help="replace project paths instead of adding")
    bind_parser.add_argument("--replace-repos", action="store_true", help="replace repository URLs instead of adding")
    bind_parser.add_argument("--server-id", action="append", default=[])
    bind_parser.add_argument("--environment", default="default")
    bind_parser.add_argument("--purpose")
    bind_parser.add_argument("--asset-id")
    bind_parser.add_argument("--replace", action="store_true")
    bind_parser.set_defaults(handler=command_bind_project)

    project_parser = subparsers.add_parser("project", help="inspect, unbind, or delete project records")
    project_subparsers = project_parser.add_subparsers(dest="project_command", required=True)

    project_show = project_subparsers.add_parser("show", help="show one project record")
    project_show.add_argument("--id", required=True)
    project_show.set_defaults(handler=command_project_show)

    project_unbind = project_subparsers.add_parser("unbind", help="remove one environment and purpose binding")
    project_unbind.add_argument("--id", required=True)
    project_unbind.add_argument("--environment", default="default")
    project_unbind.add_argument("--purpose", required=True)
    project_unbind.set_defaults(handler=command_project_unbind)

    project_delete = project_subparsers.add_parser("delete", help="delete a project record without deleting project files")
    project_delete.add_argument("--id", required=True)
    project_delete.add_argument("--force", action="store_true", help="detach linked server records first")
    project_delete.set_defaults(handler=command_project_delete)

    resolve_parser = subparsers.add_parser("resolve", help="resolve exactly one project credential binding")
    resolve_parser.add_argument("--project", required=True)
    resolve_parser.add_argument("--environment", default="default")
    resolve_parser.add_argument("--purpose", required=True)
    resolve_parser.set_defaults(handler=command_resolve)

    doctor_parser = subparsers.add_parser("doctor", help="audit registry integrity, permissions, and expiry")
    doctor_parser.set_defaults(handler=command_doctor)

    organize_parser = subparsers.add_parser("organize", help="copy one registered file to an approved private directory")
    organize_parser.add_argument("--asset-id", required=True)
    organize_parser.add_argument("--destination")
    organize_parser.add_argument("--update-locator", action="store_true")
    organize_parser.set_defaults(handler=command_organize)

    server_parser = subparsers.add_parser("server", help="manage server records and SSH commands")
    server_subparsers = server_parser.add_subparsers(dest="server_command", required=True)

    server_import = server_subparsers.add_parser("import-ssh-config", help="read SSH aliases without rewriting the config")
    server_import.add_argument("--path", default=str(Path.home() / ".ssh" / "config"))
    server_import.add_argument("--project")
    server_import.add_argument("--register", action="store_true")
    server_import.add_argument("--replace", action="store_true")
    server_import.set_defaults(handler=command_server_import)

    server_add = server_subparsers.add_parser("add", help="add or replace a server record")
    server_add.add_argument("--id", help="optional stable id; generated from the connection target when omitted")
    server_add.add_argument("--name")
    server_add.add_argument("--provider", default="manual")
    server_add.add_argument("--connection-method", choices=sorted(CONNECTION_METHODS))
    server_add.add_argument("--project", action="append", default=[])
    server_add.add_argument("--host")
    server_add.add_argument("--tailscale-ip", help="Tailscale IPv4 or IPv6 address for tailscale-ssh")
    server_add.add_argument("--public-ip", action="append", default=[])
    server_add.add_argument("--private-ip", action="append", default=[])
    server_add.add_argument("--overlay-ip", action="append", default=[])
    server_add.add_argument("--config-alias")
    server_add.add_argument("--user")
    server_add.add_argument("--port", type=int, default=22)
    server_add.add_argument("--credential-id")
    server_add.add_argument("--credential-path", help="discovered SSH private-key path to register and pair automatically")
    server_add.add_argument("--proxy-jump")
    server_add.add_argument("--environment", default="default")
    server_add.add_argument("--remote-root")
    server_add.add_argument("--service")
    server_add.add_argument("--health-url")
    server_add.add_argument("--console-url")
    server_add.add_argument("--replace", action="store_true")
    server_add.set_defaults(handler=command_server_add)

    server_list = server_subparsers.add_parser("list", help="list server records")
    server_list.set_defaults(handler=command_server_list)

    server_show = server_subparsers.add_parser("show", help="show one server record")
    server_show.add_argument("--id", required=True)
    server_show.set_defaults(handler=command_server_show)

    server_delete = server_subparsers.add_parser("delete", help="delete only the local server record")
    server_delete.add_argument("--id", required=True)
    server_delete.set_defaults(handler=command_server_delete)

    server_command = server_subparsers.add_parser("command", help="render the SSH command without connecting")
    server_command.add_argument("--id", required=True)
    server_command.set_defaults(handler=command_server_command)

    server_connect = server_subparsers.add_parser("connect", help="connect to a registered server with SSH")
    server_connect.add_argument("--id", required=True)
    server_connect.set_defaults(handler=command_server_connect)

    ui_parser = subparsers.add_parser("ui", help="start the local credential and server management interface")
    ui_parser.add_argument("--host", default="127.0.0.1", help="loopback host only")
    ui_parser.add_argument("--port", type=int, default=0, help="local port; 0 selects an available port")
    ui_parser.add_argument("--no-browser", action="store_true", help="print the URL without opening a browser")
    ui_parser.add_argument("--read-only", action="store_true", help="disable all registry mutations in the UI")
    ui_parser.set_defaults(handler=command_ui)

    service_parser = subparsers.add_parser("service", help="install or inspect the fixed local Web UI service")
    service_subparsers = service_parser.add_subparsers(dest="service_command", required=True)
    service_install = service_subparsers.add_parser("install", help="install and start the macOS login service")
    service_install.add_argument("--port", type=int, default=DEFAULT_UI_PORT)
    service_install.set_defaults(handler=command_service_install)
    service_status = service_subparsers.add_parser("status", help="show the fixed Web URL and service state")
    service_status.add_argument("--port", type=int, default=DEFAULT_UI_PORT)
    service_status.set_defaults(handler=command_service_status)
    service_uninstall = service_subparsers.add_parser("uninstall", help="stop and remove only the local UI service")
    service_uninstall.set_defaults(handler=command_service_uninstall)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    home = Path(args.home).expanduser().resolve(strict=False) if args.home else default_home().resolve(strict=False)
    try:
        return int(args.handler(args, home))
    except SecureOpsError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("ERROR: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
