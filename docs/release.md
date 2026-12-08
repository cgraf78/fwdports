# Native releases

The checkout installer remains the default while the Rust CLI is being
integrated. Publish the first native release before changing the installer or
the managed Shdeps dependency. This keeps existing source-based installs
working while release assets are created and verified.

## Build an archive

`scripts/release.conf` declares the payload. The locked `cgraf78/actions`
provider owns the shared scripts and rendered installers. Update generated
outputs with `consumer-ci/sync.sh` from a clean provider checkout at the
revision in `.github/cgraf78-actions.lock`.

From the repository root, build and smoke the archive for an installed native
Rust target. For example, on x86_64 Linux with the Rust musl target installed:

```sh
scripts/package-release.sh x86_64-unknown-linux-musl linux-x86_64-musl
scripts/smoke-release.sh linux-x86_64-musl
```

The artifact contains the executable at `bin/fwdports`, install metadata,
documentation, and the examples. It has no Bash fwdports implementation or
checkout installer. Release builds report `fwdports TAG` for `--version`
using the packager's `FWDPORTS_BUILD_VERSION` so Shdeps can compare installed
and available versions. Unstamped source builds report the Cargo version.

## Publish and verify

After the native CLI has landed and its normal tests pass, start from a
clean `main` at `origin/main`. The shared release tool checks this state and
derives the immutable `YYYYMMDD-HHMMSS-<8hex>` tag from the commit.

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

## Switch consumers

After verification, switch `scripts/checkout-installer.conf` off and
`RELEASE_STANDALONE_INSTALLER` on in the same synchronization. The two
policies cannot both own `install.sh`. Test a real local archive installation
before directing new standalone installs at the release installer.

Move the dotfiles dependency to `github:release` separately. Test the normal
Shdeps transition from an existing repo installation and verify the selected
release and command link before retiring the Bash checkout implementation.
