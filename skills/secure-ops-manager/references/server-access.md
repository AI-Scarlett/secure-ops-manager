# Server access

## Source of truth

Prefer an existing SSH alias in `~/.ssh/config`. Import `Host`, `HostName`, `User`, `Port`, `IdentityFile`, and `ProxyJump` read-only. Preserve include files, comments, wildcards, and unknown directives by not rewriting the file.

For each server, record:

- provider and server/product type;
- associated projects and environments;
- public, private, overlay-network, DNS, and SSH-alias addresses;
- explicit preferred route;
- SSH user and port;
- credential reference or SSH-agent usage;
- bastion/ProxyJump route;
- remote project root, service name, health endpoint, and console/VNC/RDP URL when useful.

## Connection workflow

1. Show the selected server record and generated command.
2. Confirm the project, environment, host, user, route, and credential reference.
3. Prefer private or overlay routes only when the record marks them as authoritative and current.
4. Connect only after explicit user intent. Do not add keys, reset passwords, enable Tailscale SSH, or alter firewall rules as an implicit connection step.
5. On authentication failure, compare the selected public-key fingerprint and recorded username; do not cycle through unrelated identities.
6. If application HTTP, SSH, and overlay-network checks all fail, diagnose host/network reachability before restarting a container or service.

## Connection methods

- `tailscale-ssh`: accept one IP in `100.64.0.0/10` or `fd7a:115c:a1e0::/48` and render `tailscale ssh <ip>`. A local private key is neither requested nor stored for this method.
- `ssh-config`: accept one alias and read `HostName`, `User`, `Port`, `IdentityFile`, and `ProxyJump` from `~/.ssh/config`; register only the IdentityFile reference.
- `ssh`: accept host, user, and optional port. Prefer an explicitly selected discovered key pair or SSH-agent reference.

Pair a file private key with `<private-path>.pub` when that public key exists and is recognized. Store the public-key path and fingerprint as non-secret metadata on the private-key asset. Do not claim cryptographic verification from filename pairing alone.

## Command safety

- Prefer `ssh <config-alias>` to a reconstructed command.
- Quote all paths and arguments when showing a reconstructed command.
- Do not use `StrictHostKeyChecking=no` as a convenience default.
- Do not enable agent forwarding by default.
- Treat VNC, RDP, cloud-console, and password-reset actions as distinct routes with their own authorization and side effects.
