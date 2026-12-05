"""SLSA v3 provenance: canonical statements, subject checks, staged policy."""

from __future__ import annotations

import hashlib
import hmac
import json

ERROR = "invalid provenance statement"
STAGES = ("parse", "subject", "verify", "policy", "attest")
TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
ALLOWED_BUILDERS = ("https://builder.example/slsa/v1",)
ALLOWED_TYPES = ("https://slsa.dev/provenance/v1/buildtypes/generic",)
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
HEX_CHARS = frozenset("0123456789abcdef")
MAX_SUBJECTS = 8
MAX_MATERIALS = 16
MAX_NAME = 128
MAX_URI = 256
MAX_TYPE = 128
DIGEST_ALGS = ("sha256",)
UNPINNED = "latest"
SEP = "|"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _digest(value, allow_unpinned=False):
    if not isinstance(value, dict) or set(value) != set(DIGEST_ALGS):
        raise ValueError(ERROR)
    raw = value["sha256"]
    if not isinstance(raw, str):
        raise ValueError(ERROR)
    if raw == UNPINNED:
        if not allow_unpinned:
            raise ValueError(ERROR)
        return {alg: raw for alg in DIGEST_ALGS}
    if len(raw) != 64 or any(char not in HEX_CHARS for char in raw):
        raise ValueError(ERROR)
    return {alg: raw for alg in DIGEST_ALGS}


def _subject_name(value):
    name = _text(value, MAX_NAME)
    if name.startswith("/") or "\\" in name:
        raise ValueError(ERROR)
    if any(segment == ".." for segment in name.split("/")):
        raise ValueError(ERROR)
    return name


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "subjects": [],
        "builder": "",
        "build_type": "",
        "unpinned": [],
    }


def profile(policy=DEFAULT_POLICY):
    """Report the trust policy vocabulary and the statement budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "builders": tuple(ALLOWED_BUILDERS),
        "build_types": tuple(ALLOWED_TYPES),
        "max_subjects": MAX_SUBJECTS,
        "max_materials": MAX_MATERIALS,
        "digest_algs": list(DIGEST_ALGS),
        "stages": list(STAGES),
    }


def canonical_statement(document):
    """Serialize a statement into the exact bytes an attestation signs."""
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def parse_statement(document):
    """Validate the statement shape and normalize subject and material order."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"_type", "subject", "predicateType", "predicate"}:
        raise ValueError(ERROR)
    if document["_type"] != TYPE or document["predicateType"] != PREDICATE_TYPE:
        raise ValueError(ERROR)
    subjects = document["subject"]
    if not isinstance(subjects, list) or not 1 <= len(subjects) <= MAX_SUBJECTS:
        raise ValueError(ERROR)
    parsed_subjects = []
    names = set()
    for item in subjects:
        if not isinstance(item, dict) or set(item) != {"name", "digest"}:
            raise ValueError(ERROR)
        name = _subject_name(item["name"])
        if name in names:
            raise ValueError(ERROR)
        names.add(name)
        parsed_subjects.append({"name": name, "digest": _digest(item["digest"])})
    predicate = document["predicate"]
    if not isinstance(predicate, dict) or set(predicate) != {"builder", "buildType", "materials"}:
        raise ValueError(ERROR)
    builder = predicate["builder"]
    if not isinstance(builder, dict) or set(builder) != {"id"}:
        raise ValueError(ERROR)
    build_type = _text(predicate["buildType"], MAX_TYPE)
    materials = predicate["materials"]
    if not isinstance(materials, list) or len(materials) > MAX_MATERIALS:
        raise ValueError(ERROR)
    parsed_materials = []
    uris = set()
    for item in materials:
        if not isinstance(item, dict) or set(item) != {"uri", "digest"}:
            raise ValueError(ERROR)
        uri = _text(item["uri"], MAX_URI)
        if uri in uris:
            raise ValueError(ERROR)
        uris.add(uri)
        parsed_materials.append(
            {"uri": uri, "digest": _digest(item["digest"], allow_unpinned=True)}
        )
    builder_id = _text(builder["id"], MAX_URI)
    state = {
        "state": "parsed",
        "_type": TYPE,
        "subject": parsed_subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "builder": {"id": builder_id},
            "buildType": build_type,
            "materials": parsed_materials,
        },
        "subjects": sorted(names),
        "builder": builder_id,
        "build_type": build_type,
        "materials": parsed_materials,
        "unpinned": [],
    }
    state["stage"] = "parse"
    state["stages"] = list(STAGES[:1])
    return state


def check_subjects(parsed, expected):
    """Compare the statement subjects with the expected artifact set."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(expected, dict) or not expected:
        raise ValueError(ERROR)
    names = set(parsed["subjects"])
    if names != set(expected):
        raise ValueError(ERROR)
    for item in parsed["subject"]:
        if expected[item["name"]] != item["digest"]["sha256"]:
            raise ValueError(ERROR)
    state = dict(parsed)
    state["state"] = "subject"
    state["stages"] = list(STAGES[:2])
    state["stage"] = "subject"
    return state


def verify_signature(state, signature, key):
    """Check the lowercase hexadecimal authenticator over the statement bytes."""
    if state.get("state") != "subject":
        return state
    if not isinstance(signature, str) or len(signature) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in signature):
        raise ValueError(ERROR)
    statement = {
        "_type": state["_type"],
        "subject": state["subject"],
        "predicateType": state["predicateType"],
        "predicate": state["predicate"],
    }
    expected = hmac.new(
        bytes(key), canonical_statement(statement), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise ValueError(ERROR)
    state = dict(state)
    state["state"] = "verified"
    state["stages"] = list(STAGES[:3])
    state["stage"] = "verify"
    return state


def evaluate_policy(state, policy=DEFAULT_POLICY):
    """Judge builder, build type and material pinning under a policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "verified":
        return state
    if state["builder"] not in ALLOWED_BUILDERS:
        raise ValueError(ERROR)
    if state["build_type"] not in ALLOWED_TYPES:
        raise ValueError(ERROR)
    unpinned = []
    for item in state["materials"]:
        digest = item["digest"]["sha256"]
        if digest == UNPINNED:
            unpinned.append(item["uri"])
    unpinned = sorted(unpinned)
    if policy == "strict" and unpinned:
        raise ValueError(ERROR)
    state = dict(state)
    state["unpinned"] = unpinned
    state["policy"] = policy
    state["state"] = "judged"
    state["stages"] = list(STAGES[:4])
    state["stage"] = "policy"
    return state


def run_provenance(statement, expected, signature, key, policy=DEFAULT_POLICY):
    """Walk parse, subject, verify, policy and attest over one statement."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_statement(statement)
    except ValueError:
        return _reject("parse", "malformed_statement")
    try:
        bound = check_subjects(parsed, expected)
    except ValueError:
        return _reject("subject", "subject_mismatch")
    try:
        verified = verify_signature(bound, signature, key)
    except ValueError:
        return _reject("verify", "signature_mismatch")
    try:
        judged = evaluate_policy(verified, policy)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "attested",
        "stage": "attest",
        "reason": "",
        "stages": list(STAGES),
        "subjects": list(judged["subjects"]),
        "builder": judged["builder"],
        "build_type": judged["build_type"],
        "unpinned": list(judged["unpinned"]),
        "policy": policy,
    }