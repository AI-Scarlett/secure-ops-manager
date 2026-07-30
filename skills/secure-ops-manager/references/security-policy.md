# Security policy

## Non-negotiable rules

- Store references and metadata only. Never place passwords, tokens, passphrases, private-key contents, PFX contents, or exported Keychain material in `registry.json`, `audit.jsonl`, source control, commentary, or final reports.
- Prefer macOS Keychain, Windows Credential Manager, Windows Certificate Store, an SSH agent, or an external password manager. Represent them as `{source, provider, id}` references.
- Keep plugin source and user data separate. Set the data directory to owner-only access and the registry to owner read/write on POSIX systems.
- Default scans to bounded, known directories. Skip `.git`, dependency trees, caches, virtual environments, build output, symlinks, and oversized files.
- Read only bounded project configuration text when calculating relationships. Never return source text; return only matched token categories, confidence, and safe reasons.
- Keep credential discovery roots separate from project discovery roots. Project discovery may return paths, marker names, and extracted identifiers, but must never promote arbitrary project files into credential candidates.
- Give Agents only the sanitized `agent_review` packet. Never include configuration source text or secret contents, and never embed a model provider key in the plugin.
- Treat plain scan as discovery. Require an explicit `--register`, `--apply-high-confidence`, `match apply`, or UI “应用所选” action before changing the registry.
- Automatic page-load discovery must remain read-only. Selecting and saving one server may register only its explicitly selected discovered SSH private-key reference and paired public-key path.
- Require an explicit asset and destination before copying. Copy atomically, verify SHA-256, preserve the source, and never delete automatically.
- Do not export an Apple signing identity or Windows private key merely to make it portable.
- Do not write or rewrite `~/.ssh/config` in this version. Import it read-only and prefer its aliases when connecting.
- Tailscale SSH records must not require or silently bind a local SSH private key. Standard SSH and SSH Config records may bind a discovered key reference without reading or storing its contents.
- The fixed Web service must bind to loopback, enforce exact loopback Host values and same-origin mutations, and issue only an HttpOnly SameSite session cookie from its own index page. Never place its session token in a bookmarkable fixed URL.
- A foreground project-index cache may contain only project paths, marker names, platforms, and extracted non-secret identifiers. Keep it owner-only; never persist project/configuration source text, credential contents, passwords, tokens, or private-key material. Use it only when the macOS login service discovers fewer projects because of privacy controls, and recompute matches against current credentials and registry state.
- Do not store server passwords in server objects or environment files. Store only a secure-store reference.
- Redact errors from secret resolvers. Report which reference failed, not its resolved value.

## Authorization boundaries

- Viewing a scan does not authorize registration or relationship application.
- Registration does not authorize copying.
- Copying does not authorize deleting the original.
- Resolving credentials does not authorize signing, publishing, uploading, deployment, or server connection.
- Uploading a build does not prove review submission; publishing a release does not authorize local installation.

## Doctor severity

- `error`: plaintext secret field, broken reference, missing required asset, expired certificate, ambiguous binding, or missing server target.
- `warning`: overly broad POSIX permissions, near-expiry certificate, duplicate fingerprint, unknown external backend, or metadata that cannot be verified on the current OS.
- `info`: healthy reference or an intentionally inactive backend.

Block only the affected workflow, but do not downgrade an error to a warning to make an operation proceed.
