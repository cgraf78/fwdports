# Native releases

The standalone installer and Shdeps both consume immutable native assets.
They do not build from a checkout.

## Build an archive

`scripts/release.conf` declares the payload. The locked `cgraf78/actions`
provider owns the shared scripts and rendered installers. Update generated
outputs with `consumer-ci/sync.sh` from a clean provider checkout at the
revision in `.github/cgraf78-actions.lock`.

From the repository root, build and smoke the archive for an installed
native Rust target. For example, on x86_64 Linux with the Rust musl target
installed:

```sh
scripts/package-release.sh x86_64-unknown-linux-musl linux-x86_64-musl
scripts/smoke-release.sh linux-x86_64-musl
```

The artifact contains the executable at `bin/fwdports`, install metadata,
documentation, and the examples. It does not contain the standalone
installer. Release builds report `fwdports TAG` for `--version`
using the packager's `FWDPORTS_BUILD_VERSION` so Shdeps can compare installed
and available versions. Unstamped source builds report the Cargo version.

## Publish and verify

After the normal tests pass, start from a clean `main` at `origin/main`.
The shared release tool checks this state and derives the immutable
`YYYYMMDD-HHMMSS-<8hex>` tag from the commit.

```sh
scripts/release.sh --dry-run
scripts/release.sh --push
```

Wait for the `Release` workflow to publish the verified assets. Expect one
`fwdports-TAG-PLATFORM.tar.gz` and matching `.sha256` for each platform:

- `linux-x86_64-musl` and `linux-aarch64-musl`
- `macos-x86_64` and `macos-aarch64`
- `android-aarch64` and `android-x86_64`

Verify each archive's checksum and attestation. Use the tagged source commit
for `SOURCE_SHA` and the Actions lock **at that tag** for `ACTIONS_SHA`:

```sh
gh attestation verify "$ARCHIVE" --repo cgraf78/fwdports \
  --source-digest "$SOURCE_SHA" \
  --signer-workflow cgraf78/actions/.github/workflows/rust-release.yml \
  --signer-digest "$ACTIONS_SHA"
```

Run the packaged executable where its platform permits and confirm the
release version and driver API. The release workflow runs native desktop
smoke and validates the ELF target of cross-built Android archives. Native
Termux behavior belongs to the emulator test rather than the host smoke job.

The standalone installer uses GitHub's latest published release by default.
To verify the consumer path without touching an existing installation, use
the archive and its checksum beside it with explicit scratch directories:

```sh
install_root=$(mktemp -d)
bash install.sh --archive "$ARCHIVE" --data-home "$install_root/data" \
  --bin-dir "$install_root/bin" --man-dir "$install_root/man"
"$install_root/bin/fwdports" --version
"$install_root/bin/fwdports" --driver-api-version
```

The original cutover verified a native release before switching its Shdeps
dependency and standalone installer. Keep that order if recovering a
checkout-based installation. The installer refuses to overwrite paths owned
by another install method.
