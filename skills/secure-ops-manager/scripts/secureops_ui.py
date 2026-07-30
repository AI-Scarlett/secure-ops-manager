#!/usr/bin/env python3
"""Loopback-only management UI for Secure Ops Manager."""

from __future__ import annotations

import hmac
import importlib.util
import ipaddress
import json
import os
import secrets
import subprocess
import sys
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


SCRIPT_PATH = Path(__file__).with_name("secureops.py")
UI_DIR = Path(__file__).resolve().parents[1] / "assets" / "ui"
MAX_BODY_SIZE = 2 * 1024 * 1024


def load_core() -> Any:
    spec = importlib.util.spec_from_file_location("secureops_ui_core", SCRIPT_PATH)
    if not spec or not spec.loader:
        raise RuntimeError(f"cannot load Secure Ops core: {SCRIPT_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CORE = load_core()


class ApiError(RuntimeError):
    def __init__(self, message: str, status: int = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = int(status)


def run_cli(home: Path, arguments: Sequence[str], timeout: int = 180) -> Any:
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    command = [sys.executable, str(SCRIPT_PATH), "--home", str(home), "--json", *arguments]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=environment,
        )
    except subprocess.TimeoutExpired as exc:
        raise ApiError(f"operation timed out after {timeout} seconds", HTTPStatus.GATEWAY_TIMEOUT) from exc
    payload: Any = None
    if result.stdout.strip():
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ApiError("Secure Ops returned invalid JSON", HTTPStatus.INTERNAL_SERVER_ERROR) from exc
    if result.returncode != 0:
        message = result.stderr.strip() or f"Secure Ops exited with status {result.returncode}"
        try:
            error_payload = json.loads(message)
            message = str(error_payload.get("error") or message)
        except json.JSONDecodeError:
            pass
        raise ApiError(message, HTTPStatus.CONFLICT if result.returncode == 2 else HTTPStatus.BAD_REQUEST)
    return payload


def string_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.replace("\n", ",").split(",") if item.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ApiError("expected a string or array")


def add_option(arguments: List[str], option: str, value: Any) -> None:
    if value is not None and str(value) != "":
        arguments.extend([option, str(value)])


def add_repeat(arguments: List[str], option: str, values: Iterable[str]) -> None:
    for value in values:
        arguments.extend([option, value])


class ManagementApi:
    def __init__(self, home: Path, read_only: bool = False):
        self.home = home
        self.read_only = read_only

    @staticmethod
    def is_mutating(method: str, path: str) -> bool:
        if method == "POST" and path == "/api/scan":
            return False
        return method in {"POST", "PATCH", "DELETE"}

    def dispatch(
        self,
        method: str,
        path: str,
        query: Dict[str, List[str]],
        body: Optional[Dict[str, Any]],
    ) -> Tuple[int, Any]:
        if self.read_only and self.is_mutating(method, path):
            raise ApiError("management UI is running in read-only mode", HTTPStatus.FORBIDDEN)
        body = body or {}
        segments = [urllib.parse.unquote(item) for item in path.strip("/").split("/") if item]

        if method == "GET" and path == "/api/config":
            return HTTPStatus.OK, {
                "kinds": sorted(CORE.KNOWN_KINDS),
                "sources": sorted(CORE.SUPPORTED_SOURCES),
                "purposes": sorted(CORE.PURPOSE_KINDS),
                "purpose_kinds": {key: sorted(value) for key, value in CORE.PURPOSE_KINDS.items()},
                "connection_methods": sorted(CORE.CONNECTION_METHODS),
                "common_project_roots": [str(path) for path in CORE.common_project_roots()],
                "service_url": CORE.service_url(),
                "read_only": self.read_only,
            }
        if method == "GET" and path == "/api/state":
            return HTTPStatus.OK, run_cli(self.home, ["state"])
        if method == "POST" and path == "/api/init":
            arguments = ["init"]
            add_option(arguments, "--organized-root", body.get("organized_root"))
            return HTTPStatus.CREATED, run_cli(self.home, arguments)
        if method == "POST" and path == "/api/scan":
            arguments = ["scan"]
            roots = string_list(body.get("roots"))
            if body.get("only_roots", bool(roots)):
                arguments.append("--only-roots")
            add_repeat(arguments, "--root", roots)
            add_repeat(arguments, "--project-root", string_list(body.get("project_roots")))
            if body.get("discover_common_projects"):
                arguments.append("--discover-common-projects")
            add_option(arguments, "--max-depth", body.get("max_depth", 6))
            if body.get("include_stores"):
                arguments.append("--include-stores")
            result = run_cli(self.home, arguments)
            return HTTPStatus.OK, CORE.apply_cached_project_inventory(
                self.home,
                result,
                int(body.get("max_depth", 6)),
            )
        if method == "POST" and path == "/api/matches/apply":
            matches = body.get("matches")
            if not isinstance(matches, list) or not matches:
                raise ApiError("matches must be a non-empty array")
            if len(matches) > 300:
                raise ApiError("at most 300 matches can be applied at once")
            applied: List[Dict[str, Any]] = []
            failed: List[Dict[str, str]] = []
            for item in matches:
                if not isinstance(item, dict):
                    failed.append({"match_id": "unknown", "error": "match must be an object"})
                    continue
                arguments = ["match", "apply", "--payload", json.dumps(item, ensure_ascii=False)]
                if item.get("replace"):
                    arguments.append("--replace")
                try:
                    applied.append(run_cli(self.home, arguments))
                except ApiError as exc:
                    failed.append({"match_id": str(item.get("id") or "unknown"), "error": str(exc)})
            return HTTPStatus.OK, {
                "requested": len(matches),
                "applied": applied,
                "failed": failed,
            }
        if method == "POST" and path == "/api/assets":
            candidate = body.get("candidate") if isinstance(body.get("candidate"), dict) else body
            ref = candidate.get("ref") if isinstance(candidate.get("ref"), dict) else {}
            kind = candidate.get("kind")
            source = candidate.get("source") or ref.get("source")
            locator = candidate.get("locator") or ref.get("id")
            if not all((kind, source, locator)):
                raise ApiError("asset requires kind, source, and locator")
            arguments = ["register", "--kind", str(kind), "--source", str(source), "--locator", str(locator)]
            add_option(arguments, "--provider", candidate.get("provider") or ref.get("provider") or "default")
            add_option(arguments, "--label", candidate.get("label"))
            add_option(arguments, "--fingerprint", candidate.get("fingerprint"))
            add_option(arguments, "--expires-at", candidate.get("expires_at"))
            add_repeat(arguments, "--tag", string_list(candidate.get("tags")))
            return HTTPStatus.CREATED, run_cli(self.home, arguments)
        if len(segments) == 3 and segments[:2] == ["api", "assets"] and method == "PATCH":
            arguments = ["asset", "update", "--id", segments[2]]
            if "label" in body:
                arguments.extend(["--label", str(body.get("label") or "")])
            if "expires_at" in body:
                arguments.extend(["--expires-at", str(body.get("expires_at") or "")])
            if "tags" in body:
                arguments.append("--replace-tags")
                add_repeat(arguments, "--tag", string_list(body.get("tags")))
            return HTTPStatus.OK, run_cli(self.home, arguments)
        if len(segments) == 3 and segments[:2] == ["api", "assets"] and method == "DELETE":
            arguments = ["asset", "delete", "--id", segments[2]]
            if query.get("force", [""])[0] in {"1", "true", "yes"}:
                arguments.append("--force")
            return HTTPStatus.OK, run_cli(self.home, arguments)

        if method == "POST" and path == "/api/projects":
            project_id = body.get("id") or body.get("project")
            if not project_id:
                raise ApiError("project requires id")
            arguments = ["bind-project", "--project", str(project_id)]
            add_option(arguments, "--name", body.get("name"))
            if "paths" in body:
                arguments.append("--replace-paths")
                add_repeat(arguments, "--path", string_list(body.get("paths")))
            if "repositories" in body:
                arguments.append("--replace-repos")
                add_repeat(arguments, "--repo", string_list(body.get("repositories")))
            return HTTPStatus.CREATED, run_cli(self.home, arguments)
        if len(segments) == 4 and segments[:2] == ["api", "projects"] and segments[3] == "bindings":
            project_id = segments[2]
            if method == "POST":
                if not body.get("purpose") or not body.get("asset_id"):
                    raise ApiError("binding requires purpose and asset_id")
                arguments = [
                    "bind-project",
                    "--project",
                    project_id,
                    "--environment",
                    str(body.get("environment") or "default"),
                    "--purpose",
                    str(body["purpose"]),
                    "--asset-id",
                    str(body["asset_id"]),
                ]
                if body.get("replace"):
                    arguments.append("--replace")
                return HTTPStatus.OK, run_cli(self.home, arguments)
            if method == "DELETE":
                purpose = query.get("purpose", [""])[0]
                environment = query.get("environment", ["default"])[0]
                if not purpose:
                    raise ApiError("purpose query parameter is required")
                return HTTPStatus.OK, run_cli(
                    self.home,
                    ["project", "unbind", "--id", project_id, "--environment", environment, "--purpose", purpose],
                )
        if len(segments) == 3 and segments[:2] == ["api", "projects"] and method == "DELETE":
            arguments = ["project", "delete", "--id", segments[2]]
            if query.get("force", [""])[0] in {"1", "true", "yes"}:
                arguments.append("--force")
            return HTTPStatus.OK, run_cli(self.home, arguments)

        if method == "POST" and path == "/api/servers":
            arguments = ["server", "add"]
            for option, key in (
                ("--id", "id"),
                ("--name", "name"),
                ("--provider", "provider"),
                ("--connection-method", "connection_method"),
                ("--host", "host"),
                ("--tailscale-ip", "tailscale_ip"),
                ("--config-alias", "config_alias"),
                ("--user", "user"),
                ("--port", "port"),
                ("--credential-id", "credential_id"),
                ("--credential-path", "credential_path"),
                ("--proxy-jump", "proxy_jump"),
                ("--environment", "environment"),
                ("--remote-root", "remote_root"),
                ("--service", "service"),
                ("--health-url", "health_url"),
                ("--console-url", "console_url"),
            ):
                add_option(arguments, option, body.get(key))
            add_repeat(arguments, "--project", string_list(body.get("project_ids")))
            add_repeat(arguments, "--public-ip", string_list(body.get("public_ips")))
            add_repeat(arguments, "--private-ip", string_list(body.get("private_ips")))
            add_repeat(arguments, "--overlay-ip", string_list(body.get("overlay_ips")))
            if body.get("replace"):
                arguments.append("--replace")
            return HTTPStatus.CREATED, run_cli(self.home, arguments)
        if len(segments) == 4 and segments[:2] == ["api", "servers"] and segments[3] == "command" and method == "GET":
            return HTTPStatus.OK, run_cli(self.home, ["server", "command", "--id", segments[2]])
        if len(segments) == 3 and segments[:2] == ["api", "servers"] and method == "DELETE":
            return HTTPStatus.OK, run_cli(self.home, ["server", "delete", "--id", segments[2]])

        if method == "POST" and path == "/api/organize":
            if body.get("confirm") is not True:
                raise ApiError("organize requires confirm=true")
            if not body.get("asset_id"):
                raise ApiError("organize requires asset_id")
            arguments = ["organize", "--asset-id", str(body["asset_id"])]
            add_option(arguments, "--destination", body.get("destination"))
            if body.get("update_locator"):
                arguments.append("--update-locator")
            return HTTPStatus.OK, run_cli(self.home, arguments)

        raise ApiError("API route not found", HTTPStatus.NOT_FOUND)


class SecureOpsHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: Tuple[str, int], handler: type[BaseHTTPRequestHandler], api: ManagementApi, token: str):
        super().__init__(address, handler)
        self.api = api
        self.token = token


class SecureOpsHandler(BaseHTTPRequestHandler):
    server: SecureOpsHttpServer
    server_version = "SecureOpsUI/1"
    sys_version = ""

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def _allowed_host(self) -> bool:
        host = (self.headers.get("Host") or "").split(":", 1)[0].strip("[]").lower()
        return host in {"127.0.0.1", "localhost", "::1"}

    def _authorized(self) -> bool:
        provided_values = [self.headers.get("X-SecureOps-Token") or ""]
        for part in (self.headers.get("Cookie") or "").split(";"):
            key, separator, value = part.strip().partition("=")
            if separator and key == "secureops_session":
                provided_values.append(urllib.parse.unquote(value))
                break
        return any(hmac.compare_digest(value, self.server.token) for value in provided_values if value)

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urllib.parse.urlsplit(origin)
        return parsed.scheme == "http" and (parsed.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}

    def _headers(self, status: int, content_type: str, length: int, set_session_cookie: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if set_session_cookie:
            cookie_value = urllib.parse.quote(self.server.token, safe="")
            self.send_header("Set-Cookie", f"secureops_session={cookie_value}; Path=/; HttpOnly; SameSite=Strict")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )
        self.end_headers()

    def _json(self, status: int, payload: Any) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(encoded))
        self.wfile.write(encoded)

    def _read_json(self) -> Dict[str, Any]:
        raw_length = self.headers.get("Content-Length") or "0"
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ApiError("invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_SIZE:
            raise ApiError("request body is too large", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        if length == 0:
            return {}
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError("request body must be a JSON object") from exc
        if not isinstance(payload, dict):
            raise ApiError("request body must be a JSON object")
        return payload

    def _serve_static(self, path: str) -> None:
        names = {"/": "index.html", "/index.html": "index.html", "/app.js": "app.js", "/styles.css": "styles.css"}
        name = names.get(path)
        if not name:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})
            return
        file_path = UI_DIR / name
        try:
            data = file_path.read_bytes()
        except OSError:
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "UI asset is unavailable"})
            return
        content_type = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
        }[file_path.suffix]
        self._headers(HTTPStatus.OK, content_type, len(data), set_session_cookie=name == "index.html")
        self.wfile.write(data)

    def _handle_api(self, method: str) -> None:
        split = urllib.parse.urlsplit(self.path)
        if not self._allowed_host():
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid Host header"})
            return
        if not self._authorized():
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "missing or invalid local session token"})
            return
        if method in {"POST", "PATCH", "DELETE"} and not self._same_origin():
            self._json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "cross-origin request rejected"})
            return
        try:
            body = self._read_json() if method in {"POST", "PATCH"} else {}
            status, data = self.server.api.dispatch(
                method,
                split.path,
                urllib.parse.parse_qs(split.query, keep_blank_values=True),
                body,
            )
            self._json(status, {"ok": True, "data": data})
        except ApiError as exc:
            self._json(exc.status, {"ok": False, "error": str(exc)})
        except Exception:
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "internal management error"})

    def do_GET(self) -> None:
        split = urllib.parse.urlsplit(self.path)
        if split.path.startswith("/api/"):
            self._handle_api("GET")
        else:
            self._serve_static(split.path)

    def do_POST(self) -> None:
        self._handle_api("POST")

    def do_PATCH(self) -> None:
        self._handle_api("PATCH")

    def do_DELETE(self) -> None:
        self._handle_api("DELETE")

    def do_OPTIONS(self) -> None:
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"ok": False, "error": "CORS is not enabled"})


def loopback_host(host: str) -> str:
    normalized = host.strip().lower()
    if normalized == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError as exc:
        raise CORE.SecureOpsError("management UI host must be 127.0.0.1, ::1, or localhost") from exc
    if not address.is_loopback:
        raise CORE.SecureOpsError("management UI refuses non-loopback network binding")
    return normalized


def serve_ui(home: Path, host: str, port: int, open_browser: bool, read_only: bool) -> int:
    if not UI_DIR.is_dir():
        raise CORE.SecureOpsError(f"management UI assets are missing: {UI_DIR}")
    selected_host = loopback_host(host)
    if port < 0 or port > 65535:
        raise CORE.SecureOpsError("UI port must be between 0 and 65535")
    token = secrets.token_urlsafe(32)
    api = ManagementApi(home=home, read_only=read_only)
    server = SecureOpsHttpServer((selected_host, port), SecureOpsHandler, api, token)
    actual_port = int(server.server_address[1])
    url_host = f"[{selected_host}]" if ":" in selected_host else selected_host
    url = f"http://{url_host}:{actual_port}/"
    print(
        json.dumps(
            {
                "event": "secureops-ui-ready",
                "url": url,
                "home": str(home),
                "read_only": read_only,
                "pid": os.getpid(),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    if open_browser:
        threading.Timer(0.15, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit("run secureops.py ui instead")
