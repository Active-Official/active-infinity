# Maturity release runbook — dual remote + crates.io

The program ships to two organizations (Active-Official and RatioArtificiosa)
and two crates (the library and its CLI). This runbook is executed for every
maturity release; the executed record lives in `STATUS.md`.

## Preconditions

1. Every CI job is green on both remotes at the candidate commit.
2. Versions are bumped in `Cargo.toml` (library and CLI) and the lockfiles are
   refreshed; `CHANGELOG.md` has a dated section; `REGISTRY.md` lists the
   versions.
3. `cargo publish --dry-run` succeeds for the library, and for the CLI once the
   library version is resolvable.
4. `STATUS.md` reflects the candidate state and its residual risks.

## The release workflow

Pushing the tag runs `.github/workflows/release.yml`, which first verifies the
tag's SSH signature (`scripts/verify_tag.sh`), asserts the tag version equals
the library version in `Cargo.toml`, and requires the CI workflow to be green
for the tagged commit; then it re-runs the format, clippy and test gates on the
tagged commit, generates `dist/active-infinity-<version>.cdx.json` from
`cargo metadata --locked`, verifies it with `scripts/sbom.py --check`, creates
the GitHub Release if it does not exist, uploads the SBOM (never replacing an
existing asset) and asserts the asset is attached. The job can also be run for
an existing tag with `workflow_dispatch` -- it checks out the tag itself, not
the dispatch branch.

Signing, attestation and the Sigstore spike: `docs/release-attestation.md`.

## Order

1. **Commit and push both remotes.**
   ```text
   git push official HEAD
   git push ratio HEAD
   git ls-remote official refs/heads/main
   git ls-remote ratio refs/heads/main
   ```
   Both SHAs must equal the local `HEAD`.
2. **Tag and push the tag.**
   ```text
   git tag -s vX.Y.Z -m "active-infinity X.Y.Z"
   git push official vX.Y.Z
   git push ratio vX.Y.Z
   ```
   Tag pushes run the full CI, including the audit, deny and SBOM release gates.
   The tag MUST be signed (`git tag -s`): the release job refuses unsigned
   tags (`scripts/verify_tag.sh`), and an unsigned tag can never be released.
3. **Publish the library.** `cargo publish`, waiting for the registry to report
   the version available.
4. **Publish the CLI.** It pins the library version, so it must follow:
   `cd cli/active-infinity-cli && cargo publish`.
5. **Verify from the registry.**
   ```text
   cargo install active-infinity-cli --locked --root <temporary-root>
   <temporary-root>/bin/active-infinity-cli doctor
   <temporary-root>/bin/active-infinity-cli conformance run --manifest conformance/manifest.json
   ```
6. **Record.** Append the version, the two remote SHAs and the date to
   `STATUS.md`.

## Store migration across a dialect bump

A dialect bump re-addresses every stored image: the old bytes are not
canonical under the new dialect, and a store holding them cannot migrate
them on its own — `Store::get` proves canonical form, so after the upgrade
it reports a stored 1.0 image as "absent or unreadable", and `Store::put`
refuses the old bytes for the same reason. Export before upgrading:

1. List the objects: each is a `<hex>.ainf` file in the store root
   (default `.active-store`).
2. Export every object with the OLD binary, before upgrading:
   ```text
   active-infinity-cli store get <hash> --output <path>
   ```
   (`<hash>` is the file name without `.ainf`.) Exporting with the old
   binary works because the old bytes are canonical under the old dialect.
3. Upgrade the binary, then re-encode each exported image and store it:
   ```text
   active-infinity-cli store put <image.ainf>
   ```
   Re-encoding is the library migration path — lenient decode
   (`DecodeOpts { verify_canonical: false, ..Default::default() }`) then
   `encode` — or, where the source text exists, `encode <source.active>
   --output <image.ainf>` from source. The CLI has no migrate command;
   do not `store put` the exported old bytes, the new binary refuses them.

Images whose named unit spells a built-in have no migration path: the new
validator refuses them (`infinity/unit-ref`), and the store reports them
as "absent or unreadable". Rebuild those from source with the unit renamed,
and re-sign the object if it is enveloped, instead of exporting them.

Images whose annotation `Constraint { expr }` closes a cycle with the
content graph likewise have no migration path: the new validator refuses
them (`infinity/cycle`), and the store reports them as "absent or
unreadable". Edit the annotation and rebuild from the edited source —
remove or re-point the annotation that closes the cycle — instead of
exporting them.

Images with interleaved annotation chains over 128 edges likewise have
no migration path: the new validator refuses them (`infinity/limit`, kind
`annotation depth`), and the store reports them as "absent or unreadable".
Shorten the chain to 128 edges or fewer and rebuild from the edited source
— the new encoder refuses the same shape — instead of exporting them.

Images whose combined content-plus-annotation depth is over 4096 likewise
have no migration path: the new validator refuses them
(`infinity/depth`), and the store reports them as "absent or unreadable".
Shorten the chain, move the annotation to a shallower subject, or move the
secret locator out of the deepest node, and rebuild from the edited source
— the new encoder refuses the same shape — instead of exporting them.
An image at exactly 4096 whose re-encode grows a promoted secret child is in the
same class: a SecretRef to a literal-only Interpolate at the deepest node gains a
promoted Secret child, making the encoded depth 4097.

Images whose annotation key work exceeds 80 MiB likewise have
no migration path: the new validator refuses them
(`infinity/limit`, kind `annotation key work`), and the store reports them as "absent or unreadable".
Consolidate or remove constraint annotations, or reduce the number of tied
subjects, then rebuild from the edited source
— the new encoder refuses the same shape — instead of exporting them.

## Rollback

- A published version cannot be replaced: `cargo yank --version X.Y.Z` stops new
  resolutions while existing lockfiles keep working, then publish a fixed patch.
- Tags are immutable; a bad tag is superseded by a new patch release, and the
  release notes point at the replacement.

## Executed record

| Date | Library | CLI | Commit | Tag (both remotes) | crates.io |
|------|---------|-----|--------|--------------------|-----------|
| 2026-10-31 | 2.3.0 | 0.3.0 | `fd3f23d` (`v2.3.0^{}`) | `f67ba71` on Active-Official and RatioArtificiosa, identical peeled SHA | `active-infinity` 2.3.0, `active-infinity-cli` 0.3.0 |
| 2026-10-31 | 2.2.0 | 0.2.0 | `ddc4e3f` (`v2.2.0^{}`) | backfilled tag for the published 2.2.0 | `active-infinity` 2.2.0 |

Release commit `fd3f23d`: CI 41203155120 (Active-Official) and 41203157346
(RatioArtificiosa), both green. Tag object `f67ba71f86505fca2cd5b3bd0db8a2fa0de5884f`
on both remotes, peeled to `fd3f23dac0425106398adcd42b41a995b82994c3`.

Install verification: `cargo install active-infinity-cli --version 0.3.0
--locked` then `doctor` and `conformance run` from the registry build.

### Release objects

| Tag | Active-Official | RatioArtificiosa | Assets |
|-----|-----------------|------------------|--------|
| `v2.3.0` | https://github.com/Active-Official/active-infinity/releases/tag/v2.3.0 | https://github.com/RatioArtificiosa/active-infinity/releases/tag/v2.3.0 | `active-infinity-2.3.0.cdx.json` (161 components) |

Both are marked **Latest** (`gh api repos/<owner>/active-infinity/releases/latest`
returns `v2.3.0`). The notes summarise the release, the hardening and the
verification; the tag is verified with `--verify-tag` at creation.

A CLI-only patch release is recorded here with its commit and does not move the
library tag: the tag names the library version, and the CLI has its own.

| 2026-10-31 | 2.3.0 | 0.3.1 | `5755064` | CLI-only patch; the library tag stays `v2.3.0` | `active-infinity-cli` 0.3.1 |

Registry verification: `cargo install active-infinity-cli --version 0.3.1
--locked` replaced 0.3.0, `active-infinity-cli --version` prints
`active-infinity-cli 0.3.1 (active-infinity 2.3.0)`, and `conformance run`
passes all 49 cases from the registry build. A consumer crate with
`active-infinity = "2.3.0"` encodes, validates, hashes and decodes a module and
reproduces the same bytes. The SBOM lists 161 components.

