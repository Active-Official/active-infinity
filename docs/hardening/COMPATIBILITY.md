# Compatibility and deprecation policy

This document is the written compatibility contract required by H8.1 and H8.5.

## Active Infinity (AINF)

| Change | Policy |
|---|---|
| major (`1.x` → `2.0`) | may change layout, meaning or canonical rules; readers refuse the old major with `infinity/version-major` |
| minor (`1.0` → `1.1`) | may add a section, node kind, unit or error code; an old reader refuses the new minor with `infinity/version-minor` |
| patch | no wire change; fixes must keep every valid image valid and every canonical image byte-identical |
| dialect hash | changes when the meaning of an existing id changes (which the major/minor rules forbid under the same major) or when a canonical-form rule changes — that change bumps `DIALECT_VERSION` and `FORMAT_MINOR` together, never in a patch release; a reader accepts the current dialect and the legacy 1.1 and 1.0 dialects |

A reader refuses a different dialect before parsing a record (`infinity/dialect`). A writer always emits the current major/minor.

## Unknown flags, kinds and extensions

- Header flag bits above the defined set are refused (`infinity/flags`).
- A node kind above the implemented range is refused (`infinity/node`).
- An unknown unit discriminant is `infinity/unknown-unit`; a named unit is the
  forward-compatible escape hatch (`UNIT_NAMED` with a non-empty string).
- An extension tag is opaque and order-independent. Duplicate tags are refused
  (`infinity/extension`); an unknown tag is preserved by decode/encode and
  redacted by the projections when its payload contains a secret.
- Unknown aux tags are refused where the consumer validates them
  (`infinity/type`, `infinity/node`); they are not silently ignored.

## Old images

The conformance suite is the regression contract. `tests/vectors/valid` holds
images that must validate and re-encode identically on every patch release.
On a minor release that bumps the dialect, the valid vectors are regenerated
in place (the header is re-addressed and the content hash re-pinned, proven
header-only); the vectors are not a frozen suite. `tests/vectors/invalid`
holds one image per declared failure code, so a change that silently accepts
a previously rejected class fails the suite.

Legacy coverage is the six fixtures `tests/fixtures/dialect-1_0.ainf`,
`tests/fixtures/dialect-1_1.ainf`,
`tests/fixtures/dialect-1_0-annotation-cycle.ainf`,
`tests/fixtures/dialect-1_0-combined-depth.ainf`,
`tests/fixtures/dialect-1_0-annotation-key-work.ainf` and
`tests/fixtures/dialect-1_0-shape-b-exact-4096.ainf` plus the migration tests
in `tests/dialect_version_tests.rs`: a stored 1.0 or 1.1 image still
validates structurally under the lenient options and migrates to the
current form by lenient decode → `encode` → store — except the five
classes with no migration path (see `docs/spec/layout.md` §1.2). All five
classes require editing the source — a plain rebuild fails, because the
current encoder refuses each of these shapes too: interleaved annotation
chains over 128 edges (shorten the chain to 128 edges or fewer), a named
unit spelling a built-in name (rename the unit), an annotation
`Constraint { expr }` that closes a cycle with the content graph (remove
or re-point the annotation), and a combined content-plus-annotation depth
over 4096 (shorten the chain, move the annotation to a shallower subject,
or move the secret locator out of the deepest node; an image at exactly
4096 whose re-encode grows a promoted secret child is in the same class),
and images whose annotation key work exceeds 80 MiB (consolidate or remove
constraint annotations, or reduce the number of tied subjects, then rebuild).
Older corpus bytes live in git history (`git show
<pre-bump commit>:tests/vectors/...`); there is no frozen `v1` suite and
the vectors were never moved to one.

AINF 1.0 is the latest released wire version (shipped in Active Infinity
2.4.2); 1.1 and 1.2 are unreleased development formats. A store holding an image
whose named unit spells a built-in is reported by `Store::get` as "absent
or unreadable" — the store collapses validation faults into that single
error — not as "invalid but present"; such an image has no migration path
and must be rebuilt from source with the unit renamed (see the store
migration section in `docs/release-runbook.md`). A store holding an image
whose annotation closes a cycle with the content graph is reported the
same way; edit the annotation and rebuild from the edited source —
remove or re-point the annotation that closes the cycle — since the new
encoder refuses the same source. A store holding an image with interleaved annotation chains over 128
edges is reported the same way;
shorten the chain to 128 edges or fewer and rebuild from the edited source
— the new encoder refuses the same shape (`infinity/limit`, kind
`annotation depth`). A store holding an image whose combined
content-plus-annotation depth is over 4096 is reported the same way;
shorten the chain, move the annotation to a shallower subject, or move the
secret locator out of the deepest node, and rebuild from the edited source
— the new encoder refuses the same shape (`infinity/depth`). The same class
covers an image at exactly 4096 whose re-encode grows a promoted secret child.

A store holding an image whose annotation key work exceeds 80 MiB is reported the same way; consolidate or remove constraint annotations, or reduce the number of tied subjects, then rebuild from the edited source — the new encoder refuses the same shape (`infinity/limit`, kind `annotation key work`).

## Active RPC (ARP1)

| Change | Policy |
|---|---|
| envelope version | fixed at 1; a different version is `rpc/wire` |
| new method or capability attribute | additive; an old peer ignores an unknown method or refuses it with a stable code |
| new transport | additive; a transport that is unavailable returns `rpc/transport-unavailable`, never a silent fallback |
| error codes | stable strings; removing or renaming one is a major change |

## Deprecation window

A shipped behavior is deprecated in a `CHANGELOG.md` entry and a doc comment,
then kept for at least one minor release (or 90 days, whichever is longer)
before removal. Security fixes may remove a behavior immediately; the removal is
recorded in an ADR and the release notes, and the replacement is documented.
