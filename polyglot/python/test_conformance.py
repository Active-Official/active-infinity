"""Conformance test for the Python binding.

Run from the repository root after building the shared library:

    python polyglot/python/test_conformance.py
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import active_infinity as ai

ROOT = pathlib.Path(__file__).resolve().parents[2]


def main() -> int:
    manifest = json.loads((ROOT / "conformance" / "manifest.json").read_text())
    # R2-INF-CF-03: every manifest case is pinned by its file bytes --
    # size and sha256 -- including the invalid_stream cases, which no
    # decoder lane can check (the FFI has no stream decode, so they are
    # CLI-only). Before this, a corrupted sha256/size pin was invisible
    # to this test and to every other CI consumer of the manifest: the
    # Rust suite pins manifest<->index agreement (the CF-01 gate) and
    # the CLI enforces the pins in `conformance run`, but this lane
    # never looked at them. The per-kind counts are pinned literally
    # (INF-POLY-03): a slack `>=` let a dropped vector pass silently.
    pinned = 0
    for case in manifest["cases"]:
        data = (ROOT / case["path"]).read_bytes()
        assert len(data) == case["size"], case["name"]
        assert hashlib.sha256(data).hexdigest() == case["sha256"], case["name"]
        pinned += 1
    assert pinned == len(manifest["cases"])
    kinds = {
        kind: len([case for case in manifest["cases"] if case["kind"] == kind])
        for kind in ("valid", "invalid", "invalid_stream")
    }
    # R2-INF-CF-02: valid is 6, not 5 -- the kinds.ainf vector.
    assert kinds == {"valid": 6, "invalid": 36, "invalid_stream": 12}, kinds
    checked = 0
    for case in manifest["cases"]:
        if case["kind"] != "valid":
            continue
        image = ai.Image((ROOT / case["path"]).read_bytes())
        if case["name"] == "non_canonical":
            # NF-INF02-01: validate and content_hash prove the canonical
            # form (INF-02), so a non-canonical image is refused; reencode
            # is the repair path.
            try:
                image.validate()
            except ai.ActiveInfinityError as error:
                assert error.code == "infinity/not-canonical", case["name"]
            else:  # pragma: no cover
                raise AssertionError("non-canonical image was validated")
            try:
                image.content_hash_hex()
            except ai.ActiveInfinityError as error:
                assert error.code == "infinity/not-canonical", case["name"]
            else:  # pragma: no cover
                raise AssertionError("non-canonical image was hashed")
            # INF-POLY-03: the binding surfaces validate_canonical; it must
            # refuse the non-canonical image with the same code.
            try:
                image.validate_canonical()
            except ai.ActiveInfinityError as error:
                assert error.code == "infinity/not-canonical", case["name"]
            else:  # pragma: no cover
                raise AssertionError("non-canonical image passed validate_canonical")
        else:
            image.validate()
            image.validate_canonical()
            assert image.content_hash_hex() == case["content_hash"], case["name"]
        canonical = image.reencode()
        if case["name"] == "non_canonical":
            assert canonical != image.data
            ai.Image(canonical).validate()
        else:
            assert canonical == image.data, case["name"]
        checked += 1
    # INF-POLY-03: pin the exact count, derived from the manifest --
    # a slack `>=` let a dropped vector pass silently.
    assert checked == len(
        [case for case in manifest["cases"] if case["kind"] == "valid"]
    )

    # INF-POLY-02: every invalid vector must be refused with exactly the
    # manifest's expected_code. INF-FFI-02: the two limits-dependent ones
    # (limit, too_deep) go through validate_with_limits with the narrowed
    # budget from the case's options.limits (max_nodes:1, max_depth:8);
    # the rest go through validate_canonical. invalid_stream vectors are
    # CLI-only: no stream decode exists in the FFI.
    invalid_checked = 0
    for case in manifest["cases"]:
        if case["kind"] != "invalid":
            continue
        image = ai.Image((ROOT / case["path"]).read_bytes())
        limits_spec = case.get("options", {}).get("limits")
        if limits_spec is not None:
            field, _, value = limits_spec.partition(":")
            limits = ai.Limits.default()
            if not hasattr(limits, field):
                raise AssertionError(
                    f"{case['name']}: unknown limits field {field!r}"
                )
            setattr(limits, field, int(value))
            try:
                image.validate_with_limits(limits)
            except ai.ActiveInfinityError as error:
                assert error.code == case["expected_code"], case["name"]
            else:  # pragma: no cover
                raise AssertionError(f"{case['name']}: invalid image was accepted")
        else:
            try:
                image.validate_canonical()
            except ai.ActiveInfinityError as error:
                assert error.code == case["expected_code"], case["name"]
            else:  # pragma: no cover
                raise AssertionError(f"{case['name']}: invalid image was accepted")
        invalid_checked += 1
    invalid_total = len(
        [case for case in manifest["cases"] if case["kind"] == "invalid"]
    )
    assert invalid_checked == invalid_total

    source = b'port = 8080\nname = "py"\n'
    first = ai.Image.from_active(source, "py.active")
    second = ai.Image.from_active(source, "py.active")
    assert first == second
    ai.Image(first).validate()

    full = ai.Image((ROOT / "tests/vectors/valid/full.ainf").read_bytes())
    redacted = full.redacted_json()
    assert "CANARY_SECRET_" not in redacted
    json.loads(redacted)

    try:
        ai.Image(b"\xff\xff\xff").validate()
    except ai.ActiveInfinityError as error:
        assert error.code.startswith("infinity/")
    else:  # pragma: no cover
        raise AssertionError("malformed input was accepted")

    print(f"Python conformance PASS ({checked} vectors, {pinned} manifest pins, ABI {ai.ABI_VERSION})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
