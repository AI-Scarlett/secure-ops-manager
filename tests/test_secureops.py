from __future__ import annotations

import json
import importlib.util
import http.cookiejar
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "secure-ops-manager" / "scripts" / "secureops.py"
SPEC = importlib.util.spec_from_file_location("secureops_test_module", SCRIPT)
assert SPEC and SPEC.loader
SECUREOPS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SECUREOPS)
UI_SCRIPT = ROOT / "skills" / "secure-ops-manager" / "scripts" / "secureops_ui.py"
UI_SPEC = importlib.util.spec_from_file_location("secureops_ui_test_module", UI_SCRIPT)
assert UI_SPEC and UI_SPEC.loader
SECUREOPS_UI = importlib.util.module_from_spec(UI_SPEC)
UI_SPEC.loader.exec_module(SECUREOPS_UI)


class SecureOpsCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.registry_home = self.root / "registry"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_cli(self, *arguments: str, expected: int = 0) -> tuple[subprocess.CompletedProcess[str], object]:
        command = [sys.executable, str(SCRIPT), "--home", str(self.registry_home), "--json", *arguments]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(
            expected,
            result.returncode,
            msg=f"command: {command}\nstdout: {result.stdout}\nstderr: {result.stderr}",
        )
        payload = json.loads(result.stdout) if result.stdout.strip() else None
        return result, payload

    def make_private_key(self, directory: Path, name: str = "id_test") -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        path.write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTOP-SECRET-TEST-MATERIAL\n-----END OPENSSH PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        if os.name != "nt":
            path.chmod(0o600)
        return path

    def test_scan_register_bind_resolve_without_secret_output(self) -> None:
        scan_root = self.root / "approved-scan"
        key_path = self.make_private_key(scan_root)
        self.run_cli("init")

        scan_result, scan_payload = self.run_cli("scan", "--only-roots", "--root", str(scan_root))
        self.assertNotIn("TOP-SECRET-TEST-MATERIAL", scan_result.stdout)
        self.assertEqual(1, scan_payload["count"])
        self.assertEqual("ssh_private_key", scan_payload["candidates"][0]["kind"])
        self.assertEqual("dry-run", scan_payload["mode"])

        _, registered = self.run_cli("scan", "--only-roots", "--root", str(scan_root), "--register")
        asset_id = registered["created_asset_ids"][0]
        self.run_cli(
            "bind-project",
            "--project",
            "sample-app",
            "--path",
            str(self.root / "sample-app"),
            "--environment",
            "production",
            "--purpose",
            "server.ssh",
            "--asset-id",
            asset_id,
        )
        _, resolved = self.run_cli(
            "resolve",
            "--project",
            "sample-app",
            "--environment",
            "production",
            "--purpose",
            "server.ssh",
        )
        self.assertEqual(str(key_path.resolve()), resolved["asset"]["ref"]["id"])
        self.assertEqual([], resolved["warnings"])
        self.run_cli("doctor")

    def test_source_code_containing_private_key_fixture_is_not_a_candidate(self) -> None:
        scan_root = self.root / "source"
        scan_root.mkdir()
        (scan_root / "fixture.py").write_text(
            'SAMPLE = "-----BEGIN OPENSSH PRIVATE KEY-----\\nnot-a-real-key\\n"\n',
            encoding="utf-8",
        )
        _, scan_payload = self.run_cli("scan", "--only-roots", "--root", str(scan_root))
        self.assertEqual(0, scan_payload["count"])

    def test_pem_public_key_is_not_misclassified_as_certificate(self) -> None:
        scan_root = self.root / "public"
        scan_root.mkdir()
        key_path = scan_root / "pub_key.pem"
        key_path.write_text(
            "-----BEGIN PUBLIC KEY-----\nTEST-ONLY\n-----END PUBLIC KEY-----\n",
            encoding="utf-8",
        )
        _, scan_payload = self.run_cli("scan", "--only-roots", "--root", str(scan_root))
        self.assertEqual(1, scan_payload["count"])
        self.assertEqual("public_key", scan_payload["candidates"][0]["kind"])

    def test_state_and_record_crud_never_delete_credential_files(self) -> None:
        _, empty_state = self.run_cli("state")
        self.assertFalse(empty_state["initialized"])
        self.assertFalse((self.registry_home / "registry.json").exists())

        key_path = self.make_private_key(self.root / "keys")
        _, registered = self.run_cli(
            "register",
            "--kind",
            "ssh_private_key",
            "--source",
            "file",
            "--locator",
            str(key_path),
            "--label",
            "initial label",
        )
        asset_id = registered["asset"]["id"]
        _, updated = self.run_cli(
            "asset",
            "update",
            "--id",
            asset_id,
            "--label",
            "production key",
            "--tag",
            "production",
            "--replace-tags",
        )
        self.assertEqual("production key", updated["asset"]["label"])
        self.assertEqual(["production"], updated["asset"]["tags"])

        self.run_cli(
            "bind-project",
            "--project",
            "sample-app",
            "--purpose",
            "server.ssh",
            "--asset-id",
            asset_id,
        )
        self.run_cli("asset", "delete", "--id", asset_id, expected=2)
        _, deleted = self.run_cli("asset", "delete", "--id", asset_id, "--force")
        self.assertFalse(deleted["file_deleted"])
        self.assertTrue(key_path.exists())
        _, state = self.run_cli("state")
        self.assertTrue(state["initialized"])
        self.assertEqual([], state["registry"]["assets"])
        self.assertEqual([], state["registry"]["projects"][0]["bindings"])

    def test_project_and_server_record_deletion_detaches_relationships(self) -> None:
        self.run_cli("init")
        self.run_cli("bind-project", "--project", "sample")
        self.run_cli(
            "server",
            "add",
            "--id",
            "sample-production",
            "--project",
            "sample",
            "--host",
            "10.0.0.8",
            "--user",
            "deploy",
        )
        self.run_cli("project", "delete", "--id", "sample", expected=2)
        _, deleted_server = self.run_cli("server", "delete", "--id", "sample-production")
        self.assertFalse(deleted_server["remote_server_changed"])
        _, deleted_project = self.run_cli("project", "delete", "--id", "sample")
        self.assertEqual("sample", deleted_project["deleted_project_id"])

    def test_scan_builds_high_confidence_project_match_and_applies_it(self) -> None:
        project = self.root / "sample-app"
        project.mkdir()
        (project / "package.json").write_text('{"name":"sample-app"}\n', encoding="utf-8")
        key_path = self.make_private_key(project / "ops", "deploy_key")

        _, scan = self.run_cli("scan", "--only-roots", "--root", str(project))
        project_matches = [item for item in scan["matches"] if item["target_type"] == "project"]
        self.assertEqual(1, len(project_matches))
        match = project_matches[0]
        self.assertEqual("sample-app", match["project"]["id"])
        self.assertEqual("server.ssh", match["purpose"])
        self.assertEqual("high", match["confidence"])
        self.assertTrue(match["selected"])
        self.assertIn("凭证文件位于项目目录内", match["reasons"])
        self.assertFalse((self.registry_home / "registry.json").exists())

        _, applied_scan = self.run_cli(
            "scan",
            "--only-roots",
            "--root",
            str(project),
            "--apply-high-confidence",
        )
        self.assertEqual(1, len(applied_scan["applied_matches"]))
        _, state = self.run_cli("state")
        self.assertEqual(str(key_path.resolve()), state["registry"]["assets"][0]["ref"]["id"])
        saved_project = state["registry"]["projects"][0]
        self.assertEqual("sample-app", saved_project["id"])
        self.assertEqual("server.ssh", saved_project["bindings"][0]["purpose"])

    def test_scan_uses_separate_project_roots_without_treating_projects_as_credentials(self) -> None:
        credential_root = self.root / "credentials"
        key_path = self.make_private_key(credential_root, "outside_deploy_key")
        project_root = self.root / "projects"
        project = project_root / "separate-app"
        project.mkdir(parents=True)
        (project / "pyproject.toml").write_text(
            f'[project]\nname="separate-app"\n[tool.deploy]\nidentity_file="{key_path}"\n',
            encoding="utf-8",
        )
        (project / "looks-like-key.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\nPROJECT-FIXTURE-MUST-NOT-BE-SCANNED\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )

        output, scan = self.run_cli(
            "scan",
            "--only-roots",
            "--root",
            str(credential_root),
            "--project-root",
            str(project_root),
        )
        self.assertNotIn("PROJECT-FIXTURE-MUST-NOT-BE-SCANNED", output.stdout)
        self.assertEqual(1, scan["count"])
        self.assertEqual([str(project_root.resolve())], scan["project_roots"])
        self.assertEqual("separate-app", scan["projects"][0]["id"])
        match = scan["matches"][0]
        self.assertEqual("separate-app", match["project"]["id"])
        self.assertEqual("high", match["confidence"])
        self.assertIn("项目配置明确引用凭证文件名", match["reasons"])

    def test_unmatched_scan_returns_sanitized_agent_review_packet(self) -> None:
        credential_root = self.root / "credentials"
        key_path = self.make_private_key(credential_root, "unmatched_key")
        _, scan = self.run_cli("scan", "--only-roots", "--root", str(credential_root))
        packet = scan["agent_review"]
        self.assertTrue(packet["required"])
        self.assertEqual(1, len(packet["match_ids"]))
        self.assertEqual(str(key_path.resolve()), packet["candidates"][0]["ref"]["id"])
        serialized = json.dumps(packet)
        self.assertNotIn("TOP-SECRET-TEST-MATERIAL", serialized)
        self.assertIn("证据不足时保持未匹配", packet["task"])

    def test_management_api_bulk_applies_reviewed_match(self) -> None:
        project = self.root / "api-app"
        project.mkdir()
        (project / "pyproject.toml").write_text('[project]\nname="api-app"\n', encoding="utf-8")
        self.make_private_key(project / "ops", "api_deploy_key")
        api = SECUREOPS_UI.ManagementApi(self.registry_home)
        status, scan = api.dispatch(
            "POST",
            "/api/scan",
            {},
            {"roots": [str(project)], "only_roots": True},
        )
        self.assertEqual(200, status)
        selected = [item for item in scan["matches"] if item.get("selected")]
        self.assertEqual(1, len(selected))
        selected[0]["environment"] = "staging"
        status, result = api.dispatch("POST", "/api/matches/apply", {}, {"matches": selected})
        self.assertEqual(200, status)
        self.assertEqual(1, len(result["applied"]))
        self.assertEqual([], result["failed"])
        _, state = api.dispatch("GET", "/api/state", {}, None)
        binding = state["registry"]["projects"][0]["bindings"][0]
        self.assertEqual("staging", binding["environment"])
        _, rescanned = api.dispatch(
            "POST",
            "/api/scan",
            {},
            {"roots": [str(project)], "only_roots": True},
        )
        self.assertEqual("applied", rescanned["matches"][0]["status"])
        self.assertEqual("staging", rescanned["matches"][0]["environment"])

    def test_scan_matches_ssh_config_identity_to_server(self) -> None:
        ssh_root = self.root / ".ssh"
        key_path = self.make_private_key(ssh_root, "id_demo")
        config = ssh_root / "config"
        config.write_text(
            f"Host demo-server\n  HostName 10.0.0.8\n  User deploy\n  IdentityFile {key_path}\n",
            encoding="utf-8",
        )
        _, scan = self.run_cli("scan", "--only-roots", "--root", str(ssh_root))
        server_matches = [item for item in scan["matches"] if item["target_type"] == "server"]
        self.assertEqual(1, len(server_matches))
        self.assertEqual("demo-server", server_matches[0]["server"]["id"])
        self.assertEqual("high", server_matches[0]["confidence"])
        self.assertTrue(server_matches[0]["selected"])

        _, applied = self.run_cli(
            "match",
            "apply",
            "--payload",
            json.dumps(server_matches[0], ensure_ascii=False),
        )
        self.assertEqual("demo-server", applied["server_id"])
        _, state = self.run_cli("state")
        server = state["registry"]["servers"][0]
        self.assertEqual(state["registry"]["assets"][0]["id"], server["ssh"]["credential_id"])

    def test_scan_pairs_ssh_private_and_public_key_paths(self) -> None:
        ssh_root = self.root / ".ssh"
        private_path = self.make_private_key(ssh_root, "id_pair")
        public_path = private_path.with_name(private_path.name + ".pub")
        public_path.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOnly pair@test\n", encoding="utf-8")
        _, scan = self.run_cli("scan", "--only-roots", "--root", str(ssh_root))
        self.assertEqual(1, len(scan["ssh_key_pairs"]))
        pair = scan["ssh_key_pairs"][0]
        self.assertEqual("paired", pair["status"])
        self.assertEqual(str(private_path.resolve()), pair["private_path"])
        self.assertEqual(str(public_path.resolve()), pair["public_path"])
        private = next(item for item in scan["candidates"] if item["kind"] == "ssh_private_key")
        self.assertEqual(str(public_path.resolve()), private["metadata"]["public_key_path"])

    def test_tailscale_server_requires_only_ip_and_builds_tailscale_command(self) -> None:
        _, added = self.run_cli(
            "server",
            "add",
            "--connection-method",
            "tailscale-ssh",
            "--tailscale-ip",
            "100.64.0.10",
        )
        server = added["server"]
        self.assertEqual("tailscale-ssh", server["ssh"]["connection_method"])
        self.assertIsNone(server["ssh"]["credential_id"])
        self.assertEqual("tailscale", server["provider"])
        _, command = self.run_cli("server", "command", "--id", server["id"])
        self.assertEqual(["tailscale", "ssh", "100.64.0.10"], command["argv"])

    def test_server_add_registers_discovered_ssh_key_pair_path(self) -> None:
        private_path = self.make_private_key(self.root / ".ssh", "id_server")
        public_path = private_path.with_name(private_path.name + ".pub")
        public_path.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOnly server@test\n", encoding="utf-8")
        _, added = self.run_cli(
            "server",
            "add",
            "--host",
            "10.0.0.8",
            "--user",
            "deploy",
            "--credential-path",
            str(private_path),
        )
        self.assertTrue(added["server"]["ssh"]["credential_id"])
        _, state = self.run_cli("state")
        asset = state["registry"]["assets"][0]
        self.assertEqual(str(private_path.resolve()), asset["ref"]["id"])
        self.assertEqual(str(public_path.resolve()), asset["metadata"]["public_key_path"])
        _, command = self.run_cli("server", "command", "--id", added["server"]["id"])
        self.assertIn(str(private_path.resolve()), command["argv"])

    def test_launch_agent_payload_uses_fixed_local_url_without_secrets(self) -> None:
        payload = SECUREOPS.launch_agent_payload(self.registry_home, 8765, self.root / "secureops.py")
        arguments = payload["ProgramArguments"]
        self.assertIn("8765", arguments)
        self.assertIn("127.0.0.1", arguments)
        self.assertNotIn("token", json.dumps(payload).lower())
        self.assertEqual("http://127.0.0.1:8765/", SECUREOPS.service_url())

    def test_background_scan_uses_sanitized_foreground_project_cache(self) -> None:
        candidate = {
            "kind": "apple_api_key",
            "label": "AuthKey_DEMO123.p8",
            "ref": {"source": "file", "provider": "local", "id": str(self.root / "AuthKey_DEMO123.p8")},
            "fingerprint": "A" * 64,
            "expires_at": None,
            "secret_bearing": True,
            "metadata": {"key_id_hint": "DEMO123"},
            "tags": [],
        }
        cached = SECUREOPS.write_project_scan_cache(
            self.registry_home,
            {
                "project_roots": [str(self.root / "Projects")],
                "projects": [
                    {
                        "id": "demo-app",
                        "name": "Demo App",
                        "paths": [str(self.root / "Projects" / "Demo App")],
                        "source": "discovered",
                        "markers": ["project.pbxproj"],
                        "platforms": ["apple", "ios"],
                        "identifiers": {"key_ids": ["DEMO123"]},
                        "_reference_text": "must never be persisted",
                    }
                ],
            },
        )
        self.assertNotIn("_reference_text", cached["projects"][0])
        fresh = {
            "mode": "dry-run",
            "roots": [],
            "project_roots": [],
            "candidates": [candidate],
            "count": 1,
            "ssh_key_pairs": [],
            "projects": [],
            "matches": [],
            "match_summary": {},
            "agent_review": {},
        }
        merged = SECUREOPS.apply_cached_project_inventory(self.registry_home, fresh, 6)
        self.assertEqual("foreground-cache", merged["project_inventory_source"])
        self.assertEqual("demo-app", merged["projects"][0]["id"])
        self.assertGreater(merged["match_summary"]["ready"], 0)
        if os.name != "nt":
            self.assertEqual(0o600, stat.S_IMODE(SECUREOPS.scan_cache_path(self.registry_home).stat().st_mode))

    def test_management_api_uses_json_cli_and_read_only_mode_blocks_mutation(self) -> None:
        key_path = self.make_private_key(self.root / "api-keys")
        api = SECUREOPS_UI.ManagementApi(self.registry_home)
        status, _ = api.dispatch("POST", "/api/init", {}, {})
        self.assertEqual(201, status)
        status, registered = api.dispatch(
            "POST",
            "/api/assets",
            {},
            {"kind": "ssh_private_key", "source": "file", "locator": str(key_path), "label": "API key"},
        )
        self.assertEqual(201, status)
        asset_id = registered["asset"]["id"]
        api.dispatch("POST", "/api/projects", {}, {"id": "api-project", "name": "API Project"})
        api.dispatch(
            "POST",
            "/api/projects/api-project/bindings",
            {},
            {"environment": "production", "purpose": "server.ssh", "asset_id": asset_id},
        )
        status, state = api.dispatch("GET", "/api/state", {}, None)
        self.assertEqual(200, status)
        self.assertEqual("api-project", state["registry"]["projects"][0]["id"])

        read_only = SECUREOPS_UI.ManagementApi(self.registry_home, read_only=True)
        with self.assertRaises(SECUREOPS_UI.ApiError):
            read_only.dispatch("POST", "/api/init", {}, {})
        status, scan = read_only.dispatch(
            "POST",
            "/api/scan",
            {},
            {"roots": [str(key_path.parent)], "only_roots": True},
        )
        self.assertEqual(200, status)
        self.assertEqual(1, scan["count"])

    def test_http_api_requires_ephemeral_session_token(self) -> None:
        api = SECUREOPS_UI.ManagementApi(self.registry_home)
        server = SECUREOPS_UI.SecureOpsHttpServer(
            ("127.0.0.1", 0), SECUREOPS_UI.SecureOpsHandler, api, "test-session-token"
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_address[1]}/api/state"
        try:
            with self.assertRaises(urllib.error.HTTPError) as unauthorized:
                urllib.request.urlopen(url, timeout=3)
            self.assertEqual(401, unauthorized.exception.code)
            request = urllib.request.Request(url, headers={"X-SecureOps-Token": "test-session-token"})
            with urllib.request.urlopen(request, timeout=3) as response:
                payload = json.loads(response.read())
            self.assertTrue(payload["ok"])
            self.assertFalse(payload["data"]["initialized"])

            cookie_jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))
            with opener.open(f"http://127.0.0.1:{server.server_address[1]}/", timeout=3) as response:
                self.assertEqual(200, response.status)
            with opener.open(url, timeout=3) as response:
                cookie_payload = json.loads(response.read())
            self.assertTrue(cookie_payload["ok"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    @unittest.skipIf(os.name == "nt", "POSIX permission test")
    def test_doctor_warns_about_broad_private_key_permissions(self) -> None:
        key_path = self.make_private_key(self.root / "keys")
        self.run_cli("init")
        _, registered = self.run_cli(
            "register",
            "--kind",
            "ssh_private_key",
            "--source",
            "file",
            "--locator",
            str(key_path),
        )
        key_path.chmod(0o644)
        _, diagnosis = self.run_cli("doctor", expected=1)
        codes = {finding["code"] for finding in diagnosis["findings"]}
        self.assertIn("BROAD_PERMISSIONS", codes)
        self.assertEqual("warning", diagnosis["status"])
        self.assertTrue(registered["asset"]["secret_bearing"])

    def test_organize_copies_and_preserves_source(self) -> None:
        source = self.root / "incoming" / "AuthKey_TEST123.p8"
        source.parent.mkdir(parents=True)
        source.write_text("-----BEGIN PRIVATE KEY-----\nTEST-ONLY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        if os.name != "nt":
            source.chmod(0o600)
        destination = self.root / "organized"
        self.run_cli("init", "--organized-root", str(destination))
        _, registered = self.run_cli(
            "register",
            "--kind",
            "apple_api_key",
            "--source",
            "file",
            "--locator",
            str(source),
            "--label",
            "test ASC key",
        )
        asset_id = registered["asset"]["id"]
        _, organized = self.run_cli("organize", "--asset-id", asset_id, "--update-locator")
        target = Path(organized["organized_copy"])
        self.assertTrue(source.exists())
        self.assertTrue(target.exists())
        self.assertEqual(source.read_bytes(), target.read_bytes())
        if os.name != "nt":
            self.assertEqual(0o600, stat.S_IMODE(target.stat().st_mode))
        _, assets = self.run_cli("list", "assets")
        self.assertEqual(str(target), assets[0]["ref"]["id"])

    def test_server_command_uses_registered_key_without_password_field(self) -> None:
        key_path = self.make_private_key(self.root / "keys")
        self.run_cli("init")
        _, registered = self.run_cli(
            "register",
            "--kind",
            "ssh_private_key",
            "--source",
            "file",
            "--locator",
            str(key_path),
        )
        asset_id = registered["asset"]["id"]
        self.run_cli(
            "server",
            "add",
            "--id",
            "sample-production",
            "--project",
            "sample-app",
            "--host",
            "10.0.0.8",
            "--private-ip",
            "10.0.0.8",
            "--user",
            "deploy",
            "--credential-id",
            asset_id,
            "--remote-root",
            "/opt/sample-app",
        )
        command_result, command = self.run_cli("server", "command", "--id", "sample-production")
        self.assertEqual("ssh", command["argv"][0])
        self.assertIn(str(key_path.resolve()), command["argv"])
        self.assertIn("deploy@10.0.0.8", command["argv"])
        self.assertNotIn("password", command_result.stdout.lower())
        self.run_cli("doctor")

    def test_import_ssh_config_prefers_alias_and_registers_identity(self) -> None:
        key_path = self.make_private_key(self.root / "ssh")
        config = self.root / "ssh" / "config"
        config.write_text(
            "Host demo-prod\n"
            "  HostName 100.64.0.10\n"
            "  User root\n"
            "  Port 2222\n"
            f"  IdentityFile {key_path}\n"
            "  ProxyJump bastion\n",
            encoding="utf-8",
        )
        if os.name != "nt":
            config.chmod(0o600)
        self.run_cli("init")
        _, preview = self.run_cli("server", "import-ssh-config", "--path", str(config))
        self.assertEqual("dry-run", preview["mode"])
        self.assertEqual("demo-prod", preview["servers"][0]["ssh"]["config_alias"])
        self.run_cli(
            "server",
            "import-ssh-config",
            "--path",
            str(config),
            "--project",
            "demo",
            "--register",
        )
        _, command = self.run_cli("server", "command", "--id", "demo-prod")
        self.assertEqual(["ssh", "demo-prod"], command["argv"])
        _, projects = self.run_cli("list", "projects")
        self.assertEqual(["demo-prod"], projects[0]["server_ids"])
        self.run_cli("doctor")

    def test_plaintext_secret_metadata_is_rejected(self) -> None:
        key_path = self.make_private_key(self.root / "keys")
        self.run_cli("init")
        command = [
            sys.executable,
            str(SCRIPT),
            "--home",
            str(self.registry_home),
            "--json",
            "register",
            "--kind",
            "ssh_private_key",
            "--source",
            "file",
            "--locator",
            str(key_path),
            "--meta",
            "password=forbidden",
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(2, result.returncode)
        self.assertNotIn("forbidden\"", result.stderr)
        self.assertIn("refusing plaintext secret metadata field", result.stderr)

    def test_doctor_detects_changed_file_and_rescan_accepts_new_fingerprint(self) -> None:
        scan_root = self.root / "scan"
        key_path = self.make_private_key(scan_root)
        self.run_cli("init")
        _, registered = self.run_cli("scan", "--only-roots", "--root", str(scan_root), "--register")
        self.assertEqual(1, len(registered["created_asset_ids"]))
        key_path.write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nROTATED-TEST-MATERIAL\n-----END OPENSSH PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        if os.name != "nt":
            key_path.chmod(0o600)
        doctor_result, diagnosis = self.run_cli("doctor", expected=1)
        self.assertNotIn("ROTATED-TEST-MATERIAL", doctor_result.stdout)
        self.assertIn("FILE_CHANGED", {item["code"] for item in diagnosis["findings"]})

        _, rescanned = self.run_cli("scan", "--only-roots", "--root", str(scan_root), "--register")
        self.assertEqual(1, len(rescanned["existing_asset_ids"]))
        self.run_cli("doctor")

    def test_known_purpose_rejects_wrong_asset_kind(self) -> None:
        key_path = self.make_private_key(self.root / "keys")
        self.run_cli("init")
        _, registered = self.run_cli(
            "register",
            "--kind",
            "ssh_private_key",
            "--source",
            "file",
            "--locator",
            str(key_path),
        )
        command = [
            sys.executable,
            str(SCRIPT),
            "--home",
            str(self.registry_home),
            "--json",
            "bind-project",
            "--project",
            "sample-app",
            "--purpose",
            "apple.notary-profile",
            "--asset-id",
            registered["asset"]["id"],
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(2, result.returncode)
        self.assertIn("refusing incompatible binding", result.stderr)

    def test_mocked_macos_keychain_identity_scan(self) -> None:
        output = '  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Apple Distribution: Example"\n'
        completed = subprocess.CompletedProcess(["security"], 0, output, "")
        with mock.patch.object(SECUREOPS.platform, "system", return_value="Darwin"), mock.patch.object(
            SECUREOPS.shutil, "which", return_value="/usr/bin/security"
        ), mock.patch.object(SECUREOPS, "run_metadata_command", return_value=completed):
            candidates = SECUREOPS.scan_macos_identities()
        self.assertEqual(1, len(candidates))
        self.assertEqual("apple_signing_identity", candidates[0]["kind"])
        self.assertEqual("macos-keychain", candidates[0]["ref"]["source"])

    def test_provisioning_profile_falls_back_to_openssl_decoder(self) -> None:
        profile = self.root / "example.mobileprovision"
        profile.write_bytes(b"not-used-by-mock")
        payload = plistlib.dumps(
            {
                "UUID": "profile-uuid",
                "Name": "Example Store Profile",
                "AppIDName": "Example App",
                "TeamName": "Example Team",
                "ExpirationDate": SECUREOPS.datetime(2030, 1, 1, tzinfo=SECUREOPS.timezone.utc),
                "Entitlements": {"com.apple.application-identifier": "TEAM123.com.example.app"},
            }
        )
        failed_security = subprocess.CompletedProcess(["security"], 1, b"", b"decode failed")
        successful_openssl = subprocess.CompletedProcess(["openssl"], 0, payload, b"")
        with mock.patch.object(SECUREOPS.platform, "system", return_value="Darwin"), mock.patch.object(
            SECUREOPS.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"
        ), mock.patch.object(
            SECUREOPS,
            "run_metadata_command",
            side_effect=[failed_security, successful_openssl],
        ):
            info = SECUREOPS.provisioning_profile_info(profile)
        self.assertEqual("Example Store Profile", info["profile_name"])
        self.assertEqual("Example App", info["app_id_name"])
        self.assertEqual("TEAM123.com.example.app", info["application_identifier"])
        self.assertEqual("2030-01-01T00:00:00Z", info["expires_at"])

    def test_mocked_windows_code_signing_store_scan(self) -> None:
        output = json.dumps(
            [
                {
                    "Thumbprint": "AABBCC",
                    "Subject": "CN=Example",
                    "NotAfter": "2030-01-01T00:00:00+00:00",
                    "HasPrivateKey": True,
                }
            ]
        )
        completed = subprocess.CompletedProcess(["powershell"], 0, output, "")
        with mock.patch.object(SECUREOPS.platform, "system", return_value="Windows"), mock.patch.object(
            SECUREOPS.shutil, "which", return_value="powershell"
        ), mock.patch.object(SECUREOPS, "run_metadata_command", return_value=completed):
            candidates = SECUREOPS.scan_windows_cert_store()
        self.assertEqual(1, len(candidates))
        self.assertEqual("windows_codesign_certificate", candidates[0]["kind"])
        self.assertTrue(candidates[0]["metadata"]["has_private_key"])

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
    def test_real_openssl_certificate_metadata_scan(self) -> None:
        fixture = self.root / "tls"
        fixture.mkdir()
        key_path = fixture / "server.key"
        cert_path = fixture / "server.crt"
        generated = subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=secureops-test",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, generated.returncode, generated.stderr)
        if os.name != "nt":
            key_path.chmod(0o600)
        self.run_cli("init")
        scan_result, scan = self.run_cli("scan", "--only-roots", "--root", str(fixture))
        self.assertNotIn("PRIVATE KEY", scan_result.stdout)
        by_kind = {candidate["kind"]: candidate for candidate in scan["candidates"]}
        certificate = by_kind["tls_certificate"]
        self.assertTrue(certificate["fingerprint"].startswith("SHA256:"))
        self.assertIsNotNone(certificate["expires_at"])
        self.assertIn("tls_private_key", by_kind)


if __name__ == "__main__":
    unittest.main()
