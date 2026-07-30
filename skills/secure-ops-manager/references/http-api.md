# Local management API

Use the HTTP API only through the loopback UI. The server generates a random in-memory session token on every start, places it in an HttpOnly SameSite cookie when the index page loads, and returns no secret file contents.

## Start

```bash
./bin/secureops ui
./bin/secureops ui --no-browser --port 8787
./bin/secureops ui --read-only
./bin/secureops service install
```

The fixed macOS service URL is `http://127.0.0.1:8765/`. Opening it establishes the local cookie automatically. `X-SecureOps-Token` remains supported for short-lived Agent-driven sessions and tests. Service installation refreshes an owner-only, sanitized project metadata index so macOS background privacy restrictions do not silently collapse the automatic match list.

## API shape

Successful responses use `{"ok": true, "data": {}}`. Errors use `{"ok": false, "error": "safe explanation"}`.

Main endpoints:

- `GET /api/state`: sanitized registry plus health findings; does not initialize storage.
- `GET /api/config`: supported kinds, sources, purpose-to-kind compatibility, common project roots, and UI mode.
- `POST /api/init`: initialize the local registry.
- `POST /api/scan`: read-only scan returning `candidates`, `ssh_key_pairs`, discovered `projects`, scored `matches`, `match_summary`, and a sanitized `agent_review` packet for ambiguous rows. Credential `roots` and analysis-only `project_roots` are separate request fields. When `project_inventory_source` is `foreground-cache`, current credentials and registry state were matched against the installation-time safe project index because the background service could not traverse all project files.
- `POST /api/matches/apply`: bulk-apply explicitly selected or edited match objects; returns per-row successes and failures.
- `POST /api/assets`: register a credential reference.
- `PATCH /api/assets/<id>`: update label, tags, or expiry.
- `DELETE /api/assets/<id>`: delete the record only; use `?force=1` to detach references.
- `POST /api/projects`: add or update a project.
- `POST /api/projects/<id>/bindings`: bind one environment and purpose.
- `DELETE /api/projects/<id>/bindings`: unbind using `environment` and `purpose` query fields.
- `DELETE /api/projects/<id>`: delete the record only.
- `POST /api/servers`: add or replace a server record. `tailscale-ssh` accepts only `connection_method` plus `tailscale_ip`; `ssh` may send a discovered `credential_path`, which is validated and registered during this explicit save.
- `GET /api/servers/<id>/command`: render an SSH command without connecting.
- `DELETE /api/servers/<id>`: delete the local record only.
- `POST /api/organize`: copy and verify one selected credential file; requires `confirm: true`.

## Agent and CLI contract

Prefer the JSON CLI over driving browser controls:

```bash
./bin/secureops --json state
./bin/secureops --json scan --only-roots --root <approved-root>
./bin/secureops --json scan --discover-common-projects
./bin/secureops --json scan --only-roots --root <credential-root> --project-root <project-parent>
./bin/secureops --json scan --only-roots --root <approved-root> --apply-high-confidence
./bin/secureops --json match apply --payload '<one-reviewed-match-json>'
./bin/secureops --json list assets
./bin/secureops --json server command --id <server-id>
./bin/secureops --json server add --connection-method tailscale-ssh --tailscale-ip 100.64.0.10
./bin/secureops --json service status
```

Any Agent capable of executing a process and parsing JSON can use this contract. Keep `--json` before the subcommand. Never put password, token, private-key content, or passphrase values in arguments, metadata, or the registry.

Use the match fields as follows:

- `confidence`: `high`, `medium`, or `low` based on explicit path/config evidence.
- `status`: `ready`, `review`, `conflict`, `unmatched`, or `applied`.
- `selected`: defaults to true only for high-confidence, non-conflicting matches.
- `reasons` and `issues`: human-review evidence; no source-file contents are included.
- `project`, `purpose`, `environment`, and `replace`: editable before apply.
- `agent_review`: safe metadata, project identifiers, and constraints for an Agent to review only ambiguous/conflicting rows; it contains no credential file contents.

Applying a match registers the candidate reference and creates or updates only the selected relationship. `replace` defaults to false. A batch may partially succeed, so inspect both `applied` and `failed` arrays.
