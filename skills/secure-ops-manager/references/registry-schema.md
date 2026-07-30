# Registry schema

`registry.json` uses schema version 1 and contains four top-level collections:

```json
{
  "schema_version": 1,
  "settings": {"organized_root": null},
  "assets": [],
  "projects": [],
  "servers": []
}
```

## Asset

```json
{
  "id": "asset-...",
  "kind": "ssh_private_key",
  "label": "production SSH key",
  "ref": {"source": "file", "provider": "local", "id": "/absolute/path"},
  "fingerprint": "SHA256:...",
  "expires_at": null,
  "secret_bearing": true,
  "metadata": {},
  "tags": []
}
```

Supported reference sources include `file`, `macos-keychain`, `windows-cert-store`, `windows-credential-manager`, `environment`, `ssh-agent`, and `external`. The `id` is a locator or backend identifier, never a resolved secret.

## Project

Projects contain stable IDs, display names, local paths, repository URLs, server IDs, and bindings:

```json
{
  "id": "lingglow",
  "bindings": [
    {"environment": "production", "purpose": "apple.notary-profile", "asset_id": "asset-..."}
  ]
}
```

The pair `(environment, purpose)` must resolve to no more than one asset. Useful purposes include:

- `apple.developer-id`
- `apple.distribution`
- `apple.provisioning-profile`
- `apple.appstore-api`
- `apple.notary-profile`
- `windows.authenticode`
- `windows.pfx-password`
- `server.ssh`
- `server.password`
- `tls.certificate`
- `tls.private-key`

## Server

Servers contain project relationships and routes, but no password fields:

```json
{
  "id": "example-production",
  "project_ids": ["example"],
  "preferred_host": "example-prod",
  "addresses": [{"type": "tailscale", "value": "100.x.y.z"}],
  "ssh": {
    "connection_method": "ssh-config",
    "config_alias": "example-prod",
    "user": null,
    "port": 22,
    "credential_id": null,
    "proxy_jump": null
  },
  "deployments": [{"project_id": "example", "environment": "production", "remote_root": "/opt/example"}]
}
```

`connection_method` is `tailscale-ssh`, `ssh-config`, or `ssh`. Tailscale SSH needs only a valid Tailscale IP and has no `credential_id`. SSH Config resolves the alias and IdentityFile. Standard SSH requires an explicit preferred host and user.

For a file-backed SSH private key, safe metadata may contain `public_key_path`, `public_key_fingerprint`, and `key_pair_status=path-paired`. These fields are references and public metadata, never key contents.
