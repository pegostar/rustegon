# Signing a release (PD-782)

Nothing here needs a secret in the repository: `cargo xtask dist --sign` signs with what the
environment of the release machine (or of a CI job) provides, and fails when `--sign` is given
and nothing is configured or a signature cannot be made. Without `--sign` the build is the
unsigned development build, and a `SHA256SUMS.asc` left by an earlier run is removed.

| Variable | What it signs | Value |
|---|---|---|
| `RUSTEGON_SIGN_GPG_KEY` | `dist/SHA256SUMS` → `dist/SHA256SUMS.asc` (detached, armored), and the site's `SHA256SUMS` with `--site` | key id or fingerprint of a key GnuPG can use without asking (agent, token) |
| `RUSTEGON_SIGN_GPG_HOME` | — | another GnuPG home directory (default: GnuPG's) |
| `RUSTEGON_SIGN_FILE_CMD` | `rustegond.exe`, `rustegon.exe` (before they go into the zip and the MSI) and the MSI | a command and its arguments, run once per file with the file's path appended; it signs in place |

Examples of `RUSTEGON_SIGN_FILE_CMD` (Authenticode; the certificate stays in the Windows store,
on a token or in the service):

```text
signtool sign /sha1 <thumbprint> /fd sha256 /tr http://timestamp.digicert.com /td sha256
AzureSignTool sign -kvu <vault url> -kvc <certificate> -kvm -tr http://timestamp.digicert.com -td sha256
```

```bash
RUSTEGON_SIGN_GPG_KEY=<fingerprint> RUSTEGON_SIGN_FILE_CMD="signtool sign /sha1 … /td sha256" \
  cargo xtask dist --packages --sign
```

What a user checks:

```bash
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS --ignore-missing
```

Every build also writes `dist/rustegon-<version>-<target>.cdx.json`, a CycloneDX 1.5 bill of
materials of the Rust crates in `rustegond` and `rustegon` (the console's npm packages are in
`THIRD-PARTY-LICENSES.txt`); it is listed in `SHA256SUMS`.

Not done by `xtask` (open in PD-782 and PD-783):

- **DEB and RPM signatures of their own.** The packages are covered by the signed `SHA256SUMS`.
  Package-manager verification (`apt`, `dnf` with `gpgcheck`) needs signed repository metadata
  and signed RPMs: that comes with the repositories.
- **The container image.** After pushing it: `cosign sign <image>@<digest>` (keyless with the
  CI identity, or `--key`), and `cosign attest --type cyclonedx --predicate <the .cdx.json>`.
- **Which identities.** An Authenticode certificate (or a signing service) and the GPG key are
  the owner's to obtain; none exists yet.
