"""Public smoke tests for SLSA v3 provenance verification."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from slsapro import (
    STAGES,
    canonical_statement,
    check_subjects,
    evaluate_policy,
    parse_statement,
    profile,
    run_provenance,
    verify_signature,
)

KEY = b"slsa-provenance-key-v1"
D1 = "a" * 64
D2 = "b" * 64
BUILDER = "https://builder.example/slsa/v1"
BTYPE = "https://slsa.dev/provenance/v1/buildtypes/generic"


def statement(subjects=None, builder=BUILDER, build_type=BTYPE, materials=None):
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "app.tar.gz", "digest": {"sha256": D1}}
        ]
        if subjects is None
        else list(subjects),
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "builder": {"id": builder},
            "buildType": build_type,
            "materials": [] if materials is None else list(materials),
        },
    }


def sign(document, key=KEY):
    return hmac.new(
        key,
        json.dumps(document, sort_keys=True, separators=(",", ":")).encode(),
        hashlib.sha256,
    ).hexdigest()


def parsed(document=None):
    return parse_statement(statement() if document is None else document)


def bound(document=None):
    return check_subjects(parsed(document), {"app.tar.gz": D1})


def test_profile_and_canonical_bytes():
    front = profile()
    assert front["policy"] == "strict"
    assert front["builders"] == (BUILDER,)
    assert front["max_subjects"] == 8 and front["max_materials"] == 16
    assert front["stages"] == list(STAGES)
    assert canonical_statement({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    statement_bytes = canonical_statement(statement())
    assert b" " not in statement_bytes
    assert statement_bytes.startswith(b'{"_type"')
    assert parsed()["subjects"] == ["app.tar.gz"]
    with pytest.raises(ValueError):
        profile("loose")


def test_malformed_statements_are_refused():
    twice = statement(
        subjects=[
            {"name": "app.tar.gz", "digest": {"sha256": D1}},
            {"name": "app.tar.gz", "digest": {"sha256": D2}},
        ]
    )
    with pytest.raises(ValueError):
        parsed(twice)
    for name in ("../etc/passwd", "/abs/app", "a\\b"):
        broken = statement(subjects=[{"name": name, "digest": {"sha256": D1}}])
        with pytest.raises(ValueError):
            parsed(broken)
    upper = statement(subjects=[{"name": "app.tar.gz", "digest": {"sha256": D1.upper()}}])
    with pytest.raises(ValueError):
        parsed(upper)
    wrong_type = statement()
    wrong_type["predicateType"] = "https://slsa.dev/provenance/v0.2"
    with pytest.raises(ValueError):
        parsed(wrong_type)


def test_subject_set_must_match_exactly():
    extra = statement(
        subjects=[
            {"name": "app.tar.gz", "digest": {"sha256": D1}},
            {"name": "extra.tar.gz", "digest": {"sha256": D2}},
        ]
    )
    with pytest.raises(ValueError):
        check_subjects(parsed(extra), {"app.tar.gz": D1})
    with pytest.raises(ValueError):
        check_subjects(parsed(), {"app.tar.gz": D1, "extra.tar.gz": D2})
    with pytest.raises(ValueError):
        check_subjects(parsed(), {"app.tar.gz": D2})
    ok = bound()
    assert ok["state"] == "subject"
    assert ok["stages"] == ["parse", "subject"]


def test_signature_is_lowercase_and_bound_to_canonical_bytes():
    document = statement()
    good = verify_signature(bound(), sign(document), KEY)
    assert good["state"] == "verified" and good["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        verify_signature(bound(), sign(document).upper(), KEY)
    with pytest.raises(ValueError):
        verify_signature(bound(), "0" * 64, KEY)
    with pytest.raises(ValueError):
        verify_signature(bound(), sign(document)[:63], KEY)


def test_policy_checks_builder_type_and_material_pinning():
    with pytest.raises(ValueError):
        evaluate_policy(
            verify_signature(
                bound(statement(builder="https://evil.example/build")),
                sign(statement(builder="https://evil.example/build")),
                KEY,
            )
        )
    with pytest.raises(ValueError):
        evaluate_policy(
            verify_signature(
                bound(statement(build_type="https://slsa.dev/provenance/v1/buildtypes/other")),
                sign(statement(build_type="https://slsa.dev/provenance/v1/buildtypes/other")),
                KEY,
            )
        )
    loose = statement(materials=[{"uri": "pkg:generic/base@1.0", "digest": {"sha256": "latest"}}])
    with pytest.raises(ValueError):
        state = evaluate_policy(verify_signature(bound(loose), sign(loose), KEY), "strict")
    relaxed = run_provenance(
        loose,
        {"app.tar.gz": D1},
        sign(loose),
        KEY,
        "relaxed",
    )
    assert relaxed["state"] == "attested"
    assert relaxed["unpinned"] == ["pkg:generic/base@1.0"]
    assert relaxed["stages"] == list(STAGES)
