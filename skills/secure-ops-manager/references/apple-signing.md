# Apple signing and notarization

## Asset types

- `apple_signing_identity`: Keychain code-signing identity reference and fingerprint.
- `apple_api_key`: App Store Connect `.p8` path reference; keep issuer ID and key ID as metadata or project configuration, never the key contents.
- `apple_notary_profile`: `notarytool` Keychain profile name; do not store its password.
- `provisioning_profile`: `.mobileprovision` or `.provisionprofile` path, UUID, team metadata, bundle/application identifiers, and expiration.
- `pkcs12_bundle`: `.p12` path; bind its password through a separate secure-store reference.

## Preflight

1. Resolve the project and requested endpoint: Developer ID distribution, Mac App Store, iOS App Store, ad hoc, or development.
2. Inspect the selected Xcode path and actual project signing settings.
3. Verify the identity exists in the active Keychain and has a private key.
4. Verify every required target's provisioning profile, not just the main application target.
5. Check certificate and profile expiration and ensure their team and application identifiers match the project.
6. For notarization, verify that exactly one Keychain profile or complete App Store Connect API-key configuration is selected before packaging.
7. Keep build, signing, notarization submission, accepted status, stapling, upload, review submission, and installation as separate milestones.

## Operating rules

- Use `security find-identity -v -p codesigning` only for identity metadata.
- Prefer an existing project release script. This plugin supplies resolved references and readiness checks.
- Never export a Keychain identity during a normal scan.
- Never update public release metadata before local signature, notarization, stapling, and artifact verification pass.
- A notarization request ID in `In Progress` is not success; query the final status.
- An uploaded App Store Connect build is not automatically submitted for review.
