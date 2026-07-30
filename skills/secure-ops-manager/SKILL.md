---
name: secure-ops-manager
description: Automatically discover, match, manage, and safely resolve a local registry of servers, projects, SSH keys, TLS certificates, Apple signing identities, App Store Connect keys, provisioning profiles, notarization profiles, Windows code-signing certificates, and password or token references through a lightweight local UI or JSON CLI. Use when an Agent needs to scan this machine for credential files, infer project or SSH relationships, review and bulk-apply high-confidence matches, fix conflicts, manage project and server mappings, organize credential paths, preview or connect to a known server, diagnose missing or expired credentials, or prepare macOS, iOS, Windows, App Store, notarization, Authenticode, SSH, Tailscale, bastion, or deployment workflows.
---

# Secure Ops Manager

Use `scripts/secureops.py` as the deterministic interface. Treat the registry as an index of references, never as a password manager or a place to paste private-key contents. Prefer `../../bin/secureops` from the plugin root when available.

## Load the applicable contract

- Read `references/security-policy.md` before scanning, registering, copying, or resolving any credential.
- Read `references/registry-schema.md` when adding fields or repairing registry data.
- Read `references/apple-signing.md` for macOS, iOS, App Store Connect, Developer ID, provisioning, or notarization work.
- Read `references/windows-signing.md` for Authenticode, PFX, Windows Certificate Store, SignTool, or HSM-backed signing.
- Read `references/server-access.md` for SSH, Tailscale, private IP, bastion, VNC, RDP, or cloud-console work.
- Read `references/design-decisions.md` before expanding storage backends, adding MCP tools, or changing the local-first architecture.
- Read `references/http-api.md` when using the browser manager, integrating another Agent, or scripting the JSON CLI.

## Locate the tool and registry

Resolve `<skill-dir>` as this skill folder. Run:

```bash
python3 <skill-dir>/scripts/secureops.py --help
```

The default data directory is outside the plugin source:

- macOS: `~/Library/Application Support/SecureOpsManager`
- Windows: `%APPDATA%/SecureOpsManager`
- Linux: `${XDG_DATA_HOME:-~/.local/share}/secure-ops-manager`

Use `--home <path>` or `SECUREOPS_HOME` only for an explicitly selected registry or an isolated test.

## Initialize and inspect

Initialize without importing real secrets:

```bash
python3 <skill-dir>/scripts/secureops.py init
python3 <skill-dir>/scripts/secureops.py doctor
python3 <skill-dir>/scripts/secureops.py --json state
```

Run `doctor` before a release or server connection. Treat ambiguous bindings, missing files, expired certificates, unsafe permissions, unresolved references, and plaintext secret findings as blockers for the affected operation.

## Scan safely

State the exact scan roots before scanning. Default to the bounded SSH and Apple provisioning directories; never broaden to the whole home directory or disk without explicit authorization.

```bash
python3 <skill-dir>/scripts/secureops.py scan
python3 <skill-dir>/scripts/secureops.py scan --only-roots --root <approved-path>
python3 <skill-dir>/scripts/secureops.py scan --discover-common-projects
python3 <skill-dir>/scripts/secureops.py scan \
  --only-roots --root <approved-credential-path> --project-root <approved-project-parent>
```

Scanning is read-only unless `--register` or `--apply-high-confidence` is explicitly present. It classifies files, calculates fingerprints, reads public certificate metadata, and may list OS certificate-store metadata. It must never print credential contents. Show the inferred relationship list for review before writing.

The Web UI starts this read-only discovery automatically after loading. Do not ask the user to press Scan for the default workflow. `ssh_key_pairs` pairs a discovered private key with the same-name `.pub` file and makes a single unambiguous pair available to the server form automatically. On macOS, `service install` also builds an owner-only cache of sanitized project metadata while running in the authorized foreground. If the login background process is denied access to project files by macOS privacy controls, the API automatically uses that cache with the current credential scan and current registry to recompute matches. Never treat the cache as project source or credential storage.

Credential roots and project roots have different scopes. `--root` discovers credential candidates. `--project-root` and `--discover-common-projects` only discover bounded project markers and signing/config references; files under those project roots are not registered as credential candidates. When the default scan reports zero projects, rerun with common-project discovery before concluding that credentials are unrelated.

Treat `matches` as the primary scan output. It contains detected projects, inferred purposes, SSH `IdentityFile` relationships, confidence, evidence, conflicts, and unmatched items. High-confidence rows may be applied together only after the user reviews the list or explicitly asks for automatic application:

```bash
python3 <skill-dir>/scripts/secureops.py scan \
  --only-roots --root <approved-path> --apply-high-confidence
```

Do not silently apply medium/low-confidence or conflicting rows. Use `match apply --payload <reviewed-match-json>` for an explicitly edited row. Never replace an existing binding unless the user selects the replacement.

When `agent_review.required` is true, analyze that sanitized packet as the second matching layer. First use its identifiers, project markers, paths, and rule evidence. If evidence is still insufficient, inspect only approved project configuration files and return proposed project/purpose edits; do not read private-key, password, token, or PFX contents. Keep an item unmatched when evidence is weak. The standalone UI exposes the same packet through “复制 Agent 分析包”; it does not embed a model API key or silently send local metadata to a remote model.

## Register and bind

Register a path or secure-store reference, not a secret value:

```bash
python3 <skill-dir>/scripts/secureops.py register \
  --kind apple_api_key --source file --locator <AuthKey-path> --label <label>

python3 <skill-dir>/scripts/secureops.py bind-project \
  --project <project-id> --path <project-root> \
  --purpose apple.appstore-api --asset-id <asset-id>
```

Use explicit environments such as `production`, `staging`, or `default`. Do not silently replace an existing purpose binding; use `--replace` only after confirming the intended old and new assets.

Resolve exactly one binding before use:

```bash
python3 <skill-dir>/scripts/secureops.py resolve \
  --project <project-id> --environment production --purpose apple.notary-profile
```

Stop when zero or multiple assets match. Do not guess based on a similar filename, certificate label, IP address, or previous project.

## Use the local manager

Start the dependency-free management interface on loopback:

```bash
python3 <skill-dir>/scripts/secureops.py ui
```

On macOS, prefer the fixed login service for daily use:

```bash
python3 <skill-dir>/scripts/secureops.py service install
python3 <skill-dir>/scripts/secureops.py --json service status
```

After installation, open `http://127.0.0.1:8765/` directly. The login service starts automatically, binds only to loopback, and issues a SameSite local session cookie when the page loads; no tokenized URL or repeated terminal command is needed.

Use `--read-only` for review sessions and `--no-browser` for headless or Agent-driven startup. The UI can initialize the registry; scan and automatically match candidates; edit target projects, purposes, environments, and replacement choices; bulk-apply reviewed relationships; edit labels and tags; manage project bindings; manage server addresses and SSH references; copy an explicitly selected credential into an approved organized directory; and delete registry records. Record deletion must never delete real credentials, project directories, or remote servers.

For another Agent or CLI, use `--json` before the subcommand. Prefer JSON commands over browser automation. The local HTTP server is a convenience adapter around the same CLI, not a second source of truth.

## Manage servers

Import or inspect existing SSH configuration without rewriting it:

```bash
python3 <skill-dir>/scripts/secureops.py server import-ssh-config
python3 <skill-dir>/scripts/secureops.py server import-ssh-config --register
python3 <skill-dir>/scripts/secureops.py server command --id <server-id>
```

Use `server command` for a preview. Run `server connect` only when the user explicitly asks to connect. Prefer an existing SSH alias because it preserves `HostName`, `User`, `IdentityFile`, `ProxyJump`, and other user-managed directives. Never invent a username or enable a different access mode merely to bypass a failure.

Model the connection method explicitly:

- `tailscale-ssh`: require only `--tailscale-ip`; generate `tailscale ssh <ip>`. Do not request or bind a local private key because Tailscale SSH supplies the identity layer.
- `ssh-config`: require only the alias; resolve and register its `IdentityFile` reference automatically when present.
- `ssh`: require host and user. Reuse a selected registered key or accept one discovered `--credential-path`, register the reference, and retain its paired `.pub` path as metadata.

Example minimal Tailscale record:

```bash
python3 <skill-dir>/scripts/secureops.py server add \
  --connection-method tailscale-ssh --tailscale-ip 100.64.0.10
```

Use `asset delete`, `project delete`, and `server delete` only to remove registry records. Tell the user that underlying files, project folders, and remote systems remain unchanged. Require `--force` before detaching referenced assets or linked projects.

## Organize files

Use `organize` only after the user selects an asset and destination. It copies one regular file, verifies the copy hash, applies restrictive permissions, and preserves the original. Do not interpret organization as permission to move or delete the source.

```bash
python3 <skill-dir>/scripts/secureops.py organize \
  --asset-id <asset-id> --destination <approved-private-directory>
```

Update the registry locator only when the user explicitly wants the organized copy to become authoritative.

## Preserve project-owned workflows

Use this skill to resolve and preflight credentials. Keep each project's existing build, signing, notarization, upload, deployment, and rollback entrypoint authoritative. Do not duplicate a working release script inside this plugin.

Report release milestones separately: built, signed, notarized, uploaded, submitted, publicly verified, and installed. A resolved credential is only readiness evidence, not proof that a later milestone succeeded.
