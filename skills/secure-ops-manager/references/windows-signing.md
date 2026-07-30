# Windows code signing

## Supported references

- `windows_codesign_certificate` with `source=windows-cert-store` and `id=<thumbprint>`.
- `pkcs12_bundle` with `source=file` for `.pfx` or `.p12` files.
- `password_ref` with `source=windows-credential-manager`, `environment`, or `external` for a PFX password.
- `windows_codesign_certificate` with `source=external` for Azure Key Vault, HSM, USB token, or another signing service.

## Preflight

1. Resolve the exact project, environment, certificate thumbprint, and signing backend.
2. Check Enhanced Key Usage for code signing, certificate validity, chain availability, and private-key availability.
3. Confirm the target format and tool: SignTool, `dotnet sign`, electron-builder, MSIX tooling, or the project-owned wrapper.
4. Select an HTTPS RFC 3161 timestamp service explicitly and verify the signed artifact afterward.
5. For PFX input, pass the password through a secure resolver or interactive prompt; never add it to the registry or command output.
6. For HSM or Azure Key Vault, keep the private key non-exportable and grant only the permissions needed to read public certificate metadata and sign.

## Verification

- Verify every distributable executable, DLL, MSI, MSIX, NuGet, VSIX, or installer required by the project.
- Check signature status, signer thumbprint, digest algorithm, timestamp, and post-signing file hash.
- Treat a locally built unsigned installer, a signed artifact, an uploaded artifact, and real Windows-device validation as different outcomes.
- Disclose SmartScreen reputation separately from cryptographic signature validity.
