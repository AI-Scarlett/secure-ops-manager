# Design decisions from open-source review

- Follow Purple's local-first approach and use existing SSH configuration as the source of truth. Keep any future agent/MCP surface read-only by default and auditable.
- Follow Git Credential Manager's backend abstraction: macOS Keychain and Windows Credential Manager remain the normal password stores instead of inventing encryption.
- Follow SecretRef-style configuration: store `{source, provider, id}`, preflight before activation, fail closed for unresolved active references, and audit for plaintext residue.
- Follow codesigndoc's project-derived diagnosis: actual Xcode targets and archive settings determine which certificates and provisioning profiles are required.
- Follow Windows signing tools that identify a certificate by store thumbprint or external Key Vault/HSM identifier and avoid exporting the private key.
- Do not copy MCP SSH managers that place plaintext passwords or passphrases in `.env` files. Do not add remote command execution, database operations, backups, or container control to the credential registry.
- Do not add fastlane Match-style Git synchronization in version 0.1. Support registering an existing Match repository or encrypted store later without making it mandatory.

Primary references:

- https://github.com/erickochen/purple
- https://github.com/git-ecosystem/git-credential-manager/blob/main/docs/credstores.md
- https://github.com/openclaw/openclaw/blob/main/docs/gateway/secrets.md
- https://github.com/bitrise-io/codesigndoc
- https://github.com/fastlane/fastlane
- https://github.com/dotnet/sign
- https://github.com/codemagic-ci-cd/cli-tools
