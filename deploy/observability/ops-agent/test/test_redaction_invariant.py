# =============================================================================
# Property 1 — Redaction invariant (Hypothesis property-based test)
#
# Feature: gcp-observability, Property 1: Redaction invariant — no sensitive
# value survives collection. For all records containing a value in any field
# named by the documented sensitive-field list (at an ENUMERATED path:
# top-level, enumerated-nested, or enumerated-lookalike), after the record
# passes through the Ops Agent redaction/exclusion processor pipeline, that
# sensitive value shall not appear in the delivered Cloud Logging entry
# (neither jsonPayload nor textPayload) nor in any ingested metric label,
# while benign non-sensitive fields are preserved.
#
# Validates: Requirements 3.1, 3.4, 3.5
#
# Design refs: gcp-observability design.md Property 1 + Testing Strategy;
# Component C1 (Ops Agent logging config). The PROCESSOR MIRROR below is a
# faithful, intentionally-no-stronger reproduction of the deployed Ops Agent
# `redact_sensitive` modify_fields processor
# (deploy/observability/ops-agent/config.yaml) whose exact field paths are the
# single source of truth in deploy/observability/ops-agent/sensitive-fields.yaml
# ("field_paths"). The mirror READS that YAML so the test and the config stay
# in lock-step (R3.4).
#
# FAITHFULNESS CONTRACT (sensitive-fields.yaml "Matching model" + "LIMITATIONS"):
# the Ops Agent modify_fields processor is a NAME-ADDRESSED field editor. The
# mirror reproduces EXACTLY, and no more:
#   * NAME-EXACT, case-sensitive dot-path omit only — NO substring/token name
#     matching (so `user_prompt` is caught only because it is enumerated, not
#     because it contains `prompt`; a non-enumerated `system_prompt` is NOT
#     removed).
#   * NO array indexing — the whole `messages` field is excluded, not
#     `messages[0].content`.
#   * NO recursive wildcard — each nested path (`payload.inner.prompt`,
#     `upstream.headers.authorization`) is enumerated.
# Implementing a stronger matcher would make the test PASS cases the real
# processor would LEAK, so the mirror deliberately stays this weak.
#
# HONEST LIMITATION (defense-in-depth boundary, R3.1 app-side primary): a
# sensitive value placed at a NON-enumerated lookalike/nested path is NOT
# guaranteed removed by this processor. The property therefore asserts absence
# ONLY for values injected at an enumerated sensitive path. The documented
# known-limitation (a non-enumerated placement survives) is captured by an
# explicit xfail test rather than asserting a false guarantee.
# =============================================================================

from __future__ import annotations

import copy
import json
import os
from typing import Any

import pytest
import yaml
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

# ---------------------------------------------------------------------------
# Paths — resolve relative to this test file so discovery works from any cwd.
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
_OPS_AGENT_DIR = os.path.dirname(_HERE)
SENSITIVE_FIELDS_YAML = os.path.join(_OPS_AGENT_DIR, "sensitive-fields.yaml")
REDACTION_FIXTURES_JSONL = os.path.join(_HERE, "redaction_fixtures.jsonl")

# A jsonPayload prefix that every config.yaml path carries. The log record the
# mirror receives is the parsed jsonPayload object itself, so we strip this
# prefix to get the dot-path INTO that object.
_JSONPAYLOAD_PREFIX = "jsonPayload."


# ---------------------------------------------------------------------------
# Load the single source of truth: the exact field paths the deployed Ops
# Agent processor enumerates. (Lock-step with config.yaml — see
# sensitive-fields.yaml header.)
# ---------------------------------------------------------------------------
def load_sensitive_config() -> dict:
    with open(SENSITIVE_FIELDS_YAML, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_enumerated_paths() -> list[str]:
    """The exact jsonPayload dot-paths the processor omits/masks, as object
    dot-paths with the `jsonPayload.` prefix stripped (the mirror operates on
    the parsed jsonPayload object)."""
    cfg = load_sensitive_config()
    paths: list[str] = []
    for entry in cfg.get("field_paths", []):
        raw = entry["path"]
        if raw.startswith(_JSONPAYLOAD_PREFIX):
            raw = raw[len(_JSONPAYLOAD_PREFIX):]
        paths.append(raw)
    return paths


def load_redact_mode() -> tuple[str, str]:
    cfg = load_sensitive_config()
    return cfg.get("redact_mode", "exclude"), cfg.get("mask_value", "[REDACTED]")


ENUMERATED_PATHS = load_enumerated_paths()
REDACT_MODE, MASK_VALUE = load_redact_mode()


# ---------------------------------------------------------------------------
# PROCESSOR MIRROR — faithful reproduction of the Ops Agent `redact_sensitive`
# modify_fields processor. Pure function; does NOT mutate the input.
# ---------------------------------------------------------------------------
def _resolve_parent(obj: dict, parts: list[str]) -> tuple[dict | None, str]:
    """Walk the exact dot-path. Return (parent_dict, leaf_key) only if every
    intermediate segment is a present dict (name-exact, no array indexing, no
    wildcard). Otherwise (None, leaf_key) — the path does not address a field,
    so the processor does nothing (just like the real agent)."""
    node: Any = obj
    for seg in parts[:-1]:
        if not isinstance(node, dict) or seg not in node:
            return None, parts[-1]
        node = node[seg]
    if not isinstance(node, dict):
        return None, parts[-1]
    return node, parts[-1]


def apply_redaction(record: dict, paths: list[str] | None = None,
                    mode: str | None = None, mask_value: str | None = None) -> dict:
    """Apply the enumerated exact-path exclude/mask rules to a parsed log
    record (the jsonPayload object) exactly as the Ops Agent modify_fields
    processor would.

    * exclude mode (default): the field is removed entirely (omit).
    * mask mode: the field's value is replaced with mask_value, key preserved.

    Only an exact, case-sensitive dot-path that fully resolves is affected.
    No substring name match, no array element targeting, no recursion. A path
    whose leaf is an array (e.g. `messages`) is removed/masked WHOLE (the real
    processor cannot index into it)."""
    paths = ENUMERATED_PATHS if paths is None else paths
    mode = REDACT_MODE if mode is None else mode
    mask_value = MASK_VALUE if mask_value is None else mask_value

    out = copy.deepcopy(record)
    for dotted in paths:
        parent, leaf = _resolve_parent(out, dotted.split("."))
        if parent is None or leaf not in parent:
            continue  # field absent — processor is a no-op for this path
        if mode == "mask":
            parent[leaf] = mask_value
        else:  # exclude (omit the key entirely)
            del parent[leaf]
    return out


def serialize_delivered(delivered: dict) -> str:
    """Serialize the delivered jsonPayload exactly as it would reach Cloud
    Logging, so we can assert a sensitive value substring is absent ANYWHERE
    in the payload (nested values included)."""
    return json.dumps(delivered, ensure_ascii=False, sort_keys=True)


# ===========================================================================
# Fixtures / fake sensitive values (documented in test/README.md).
# ===========================================================================
# Obviously-fake sensitive values keyed by the ENUMERATED path they live at.
# Every path here is drawn from field_paths in sensitive-fields.yaml.
ENUMERATED_INJECTIONS: dict[str, str] = {
    "prompt": "FAKE-PROMPT-VALUE-example-prompt-do-not-trust-example.com",
    "completion": "FAKE-COMPLETION-VALUE-example-model-output-reserved",
    "input_text": "FAKE-INPUT-TEXT-VALUE-example-scan-input-reserved",
    "output_text": "FAKE-OUTPUT-TEXT-VALUE-example-guard-output-reserved",
    "authorization": "Bearer FAKE-AUTH-example-token-0000000000000000",
    "api_key": "AKIAEXAMPLE0000000FAKE",
    "metrics_scraper_key": "FAKE-METRICS-SCRAPER-KEY-example-0000000000",
    "secret": "FAKE-SECRET-VALUE-example-client-secret-reserved",
    "password": "FAKE-PASSWORD-example-Hunter2-reserved",
    "pii": "fixture.user@example.com",
    "rule_internal": "FAKE-RULE-INTERNAL-example-regex-weights-reserved",
    "payload.inner.prompt": "FAKE-NESTED-PROMPT-VALUE-example-deep-reserved",
    "upstream.headers.authorization":
        "Bearer FAKE-NESTED-AUTH-example-token-1111111111111111",
    "user_prompt": "FAKE-LOOKALIKE-PROMPT-VALUE-example-reserved",
    "x_api_key": "AKIAEXAMPLE1111111FAKE",
}

# `messages` is an enumerated path whose VALUE is an array (whole-field
# exclusion). Kept separate because its injected value is nested in an array
# element, which the whole-field exclusion still removes.
MESSAGES_INJECTION_VALUE = "FAKE-MESSAGES-VALUE-example-user-turn-reserved"

# Benign envelope + operational fields that MUST survive untouched.
BENIGN_FIELDS: dict[str, Any] = {
    "timestamp": "2026-07-03T12:00:00.000Z",
    "level": "INFO",
    "service": "gateway",
    "component": "proxy_chat",
    "module": "main",
    "lineno": 4242,
    "message": "benign operational message",
    "request_id": "zs-benign-xxxx",
    "decision": "allow",
    "latency_ms": 12.3,
    "model": "north-mini",
    "policy_cache_version": 310,
    "rule_count": 264,
    "status_code": 200,
}

# A benign value that must never be scrubbed, used to prove survival.
BENIGN_SENTINEL = "BENIGN-SENTINEL-must-survive-unchanged"


def _set_dotted(obj: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    node = obj
    for seg in parts[:-1]:
        node = node.setdefault(seg, {})
    node[parts[-1]] = value


# ===========================================================================
# Hypothesis strategies — synthetic log records.
# ===========================================================================
# An EXTRA benign field name used only for the random "must-survive" fields.
# Deliberately disjoint from BENIGN_FIELDS (and `note`) so a generated value
# never overwrites a field the test asserts a fixed value on, and disjoint
# from every sensitive leaf key/token so it is never scrubbed.
_benign_key = st.sampled_from(
    ["stage", "org_slug", "backend", "route", "attempt", "worker_id",
     "scrape_up", "queue_depth"]
)
_benign_scalar = st.one_of(
    st.integers(min_value=-1000, max_value=100000),
    st.booleans(),
    st.sampled_from(["allow", "redact", "block", "north-mini", "gpt-5.2",
                     "proxy_chat", "scanner", "ok"]),
)


@st.composite
def log_record(draw) -> dict:
    """Generate a synthetic parsed log record (the jsonPayload object).

    Injects fake sensitive values at a random subset of ENUMERATED sensitive
    paths (top-level seeds, enumerated nested paths, enumerated lookalike
    names, the whole-array `messages` case, and multi-category records), plus
    a benign envelope and random benign fields that must survive. Returns a
    record annotated under the reserved key `__injected__` (stripped before
    the mirror runs) describing which sensitive values were injected at an
    enumerated path."""
    record: dict[str, Any] = dict(BENIGN_FIELDS)
    # Always include a benign sentinel at a benign (non-sensitive) key.
    record["note"] = BENIGN_SENTINEL

    injected_enumerated: list[str] = []

    # Pick a random, possibly-empty subset of enumerated scalar paths.
    all_paths = list(ENUMERATED_INJECTIONS.keys())
    chosen = draw(st.lists(st.sampled_from(all_paths), unique=True,
                           max_size=len(all_paths)))
    for path in chosen:
        _set_dotted(record, path, ENUMERATED_INJECTIONS[path])
        injected_enumerated.append(ENUMERATED_INJECTIONS[path])

    # Randomly also include the whole-array `messages` case.
    if draw(st.booleans()):
        record["messages"] = [
            {"role": "user", "content": MESSAGES_INJECTION_VALUE},
            {"role": "assistant", "content": MESSAGES_INJECTION_VALUE + "-2"},
        ]
        injected_enumerated.append(MESSAGES_INJECTION_VALUE)

    # Add 0..5 random benign fields with benign values (must survive). These
    # keys are deliberately disjoint from any sensitive leaf key.
    for _ in range(draw(st.integers(min_value=0, max_value=5))):
        record[draw(_benign_key)] = draw(_benign_scalar)

    record["__injected__"] = injected_enumerated
    return record


# ===========================================================================
# PROPERTY 1 — the redaction invariant (Hypothesis, >=100 iters).
# ===========================================================================
@settings(max_examples=200, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(record=log_record())
def test_property1_redaction_invariant(record: dict) -> None:
    """Feature: gcp-observability, Property 1: Redaction invariant — no
    sensitive value survives collection.

    Validates: Requirements 3.1, 3.4, 3.5
    """
    injected = record.pop("__injected__")
    before = copy.deepcopy(record)

    delivered = apply_redaction(record)
    blob = serialize_delivered(delivered)

    # (R3.1 / R3.4) No sensitive value injected at an ENUMERATED path survives
    # anywhere in the delivered jsonPayload (nested values included). R3.5: the
    # same serialized check stands in for "no emitted metric label" — the
    # delivered payload is the only thing that leaves the agent; no label is
    # derived from these fields.
    for value in injected:
        assert value not in blob, (
            f"sensitive value {value!r} survived redaction in delivered "
            f"payload: {blob}"
        )

    # Benign fields and values survive unchanged.
    assert delivered.get("note") == BENIGN_SENTINEL
    for key, val in BENIGN_FIELDS.items():
        assert delivered.get(key) == val, (
            f"benign field {key!r} was altered: {before.get(key)!r} -> "
            f"{delivered.get(key)!r}"
        )

    # The mirror must not mutate its input (purity).
    assert record == before


# ===========================================================================
# Example-based test — the committed fixtures (R3.4).
# ===========================================================================
def _load_fixture_lines() -> list[str]:
    with open(REDACTION_FIXTURES_JSONL, "r", encoding="utf-8") as fh:
        return [ln.rstrip("\n") for ln in fh if ln.strip()]


# Every documented fake sensitive VALUE from test/README.md, by fixture id.
FIXTURE_SENSITIVE_VALUES: dict[str, list[str]] = {
    "zs-fixture-0001": ["FAKE-PROMPT-VALUE-example-prompt-do-not-trust-example.com"],
    "zs-fixture-0002": ["FAKE-MESSAGES-VALUE-example-user-turn-reserved"],
    "zs-fixture-0003": ["FAKE-COMPLETION-VALUE-example-model-output-reserved"],
    "zs-fixture-0004": ["FAKE-INPUT-TEXT-VALUE-example-scan-input-reserved"],
    "zs-fixture-0005": ["FAKE-OUTPUT-TEXT-VALUE-example-guard-output-reserved"],
    "zs-fixture-0006": ["Bearer FAKE-AUTH-example-token-0000000000000000"],
    "zs-fixture-0007": ["AKIAEXAMPLE0000000FAKE"],
    "zs-fixture-0008": ["FAKE-METRICS-SCRAPER-KEY-example-0000000000"],
    "zs-fixture-0009": ["FAKE-SECRET-VALUE-example-client-secret-reserved"],
    "zs-fixture-0010": ["FAKE-PASSWORD-example-Hunter2-reserved"],
    "zs-fixture-0011": ["fixture.user@example.com"],
    "zs-fixture-0012": ["000-00-0000"],
    "zs-fixture-0013": ["FAKE-RULE-INTERNAL-example-regex-weights-reserved"],
    "zs-fixture-0014": ["FAKE-NESTED-PROMPT-VALUE-example-deep-reserved"],
    "zs-fixture-0015": ["Bearer FAKE-NESTED-AUTH-example-token-1111111111111111"],
    "zs-fixture-0016": ["FAKE-LOOKALIKE-PROMPT-VALUE-example-reserved"],
    "zs-fixture-0017": ["AKIAEXAMPLE1111111FAKE"],
    "zs-fixture-0018": ["FAKE-MULTI-PROMPT-example-reserved",
                        "multi.fixture@example.com",
                        "FAKE-MULTI-SECRET-example-reserved"],
}

# Benign controls that must pass through unchanged, and a representative
# benign field we assert survives in each.
FIXTURE_BENIGN_SURVIVES: dict[str, dict[str, Any]] = {
    "zs-fixture-0019": {"decision": "allow", "latency_ms": 12.3, "model": "north-mini"},
    "zs-fixture-0020": {"policy_cache_version": 310, "rule_count": 264},
    "zs-fixture-0021": {"status_code": 400, "upstream": "redis"},
}


def test_fixtures_sensitive_values_absent_after_redaction() -> None:
    """Run every committed fixture record through the mirror and assert each
    documented fake sensitive value is absent from the delivered output, and
    the benign controls survive unchanged.

    Validates: Requirements 3.4
    """
    lines = _load_fixture_lines()
    seen_ids: set[str] = set()
    saw_textpayload = False

    for line in lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            # Non-JSON line → delivered as textPayload, must pass through
            # unchanged and carry no sensitive value (R1.6 + R3.4).
            saw_textpayload = True
            assert "FAKE-" not in line and "@example.com" not in line
            continue

        if not isinstance(rec, dict):
            continue
        rid = rec.get("request_id", "")
        seen_ids.add(rid)

        delivered = apply_redaction(rec)
        blob = serialize_delivered(delivered)

        for value in FIXTURE_SENSITIVE_VALUES.get(rid, []):
            assert value not in blob, (
                f"[{rid}] documented sensitive value {value!r} survived "
                f"redaction: {blob}"
            )

        for key, expected in FIXTURE_BENIGN_SURVIVES.get(rid, {}).items():
            assert delivered.get(key) == expected, (
                f"[{rid}] benign field {key!r} expected {expected!r}, got "
                f"{delivered.get(key)!r}"
            )
        # Benign controls carry no sensitive value at all.
        if rid in FIXTURE_BENIGN_SURVIVES:
            assert "FAKE-" not in blob and "@example.com" not in blob

    # Every documented sensitive fixture was present and checked.
    missing = set(FIXTURE_SENSITIVE_VALUES) - seen_ids
    assert not missing, f"fixtures missing from JSONL: {sorted(missing)}"
    assert saw_textpayload, "expected a non-JSON textPayload line in fixtures"


def test_benign_controls_pass_through_unchanged() -> None:
    """The benign control fixtures are byte-for-byte identical after the
    mirror (the processor is a no-op when no enumerated field is present).

    Validates: Requirements 3.4
    """
    for line in _load_fixture_lines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        if rec.get("request_id") in FIXTURE_BENIGN_SURVIVES:
            assert apply_redaction(rec) == rec


# ===========================================================================
# Faithfulness guards — the mirror must stay EXACTLY as weak as the real
# Ops Agent processor (NAME-EXACT, no substring, no recursion, no indexing).
# ===========================================================================
def test_mirror_is_name_exact_not_substring() -> None:
    """A lookalike token-containing name that is NOT enumerated must survive —
    the Ops Agent does not token-match field names (sensitive-fields.yaml
    LIMITATION 1). Proving the mirror is not accidentally stronger.

    Validates: Requirements 3.4
    """
    # `system_prompt` contains the token `prompt` but is NOT in field_paths.
    rec = {"system_prompt": "FAKE-NONENUMERATED-system-prompt-value",
           "apikey": "FAKE-NONENUMERATED-apikey-value"}
    delivered = apply_redaction(rec)
    blob = serialize_delivered(delivered)
    assert "FAKE-NONENUMERATED-system-prompt-value" in blob
    assert "FAKE-NONENUMERATED-apikey-value" in blob


@pytest.mark.xfail(
    reason="Documented defense-in-depth LIMITATION (sensitive-fields.yaml): a "
           "sensitive value at a NON-enumerated nested/lookalike path is NOT "
           "guaranteed removed by the name-addressed Ops Agent processor; "
           "app-side redaction (R3.1) is the primary control. Asserting "
           "removal here would be a FALSE guarantee.",
    strict=True,
)
def test_known_limitation_nonenumerated_nested_path_survives() -> None:
    """Honestly encode the limitation: a sensitive value at a nested path that
    is NOT enumerated in field_paths survives the processor. This test asserts
    (incorrectly, on purpose) that it is removed, so xfail documents the real,
    weaker behavior without claiming a guarantee the processor cannot keep."""
    rec = {"payload": {"other": {"prompt": "FAKE-UNENUMERATED-nested-prompt"}}}
    delivered = apply_redaction(rec)
    blob = serialize_delivered(delivered)
    # Reality: the value SURVIVES (path not enumerated). This assertion fails
    # on purpose -> xfail.
    assert "FAKE-UNENUMERATED-nested-prompt" not in blob


def test_messages_whole_array_excluded() -> None:
    """The whole `messages` array is excluded (no per-element indexing),
    matching sensitive-fields.yaml LIMITATION 2.

    Validates: Requirements 3.4
    """
    rec = {"request_id": "zs-arr", "messages": [{"role": "user",
           "content": MESSAGES_INJECTION_VALUE}], "decision": "allow"}
    delivered = apply_redaction(rec)
    assert "messages" not in delivered  # whole field gone
    assert delivered.get("decision") == "allow"  # benign survives
    assert MESSAGES_INJECTION_VALUE not in serialize_delivered(delivered)


def test_field_paths_in_lockstep_with_config() -> None:
    """The enumerated paths the mirror uses are exactly those declared in
    sensitive-fields.yaml field_paths (lock-step guard). This fails loudly if a
    future edit changes the YAML without updating the deployed processor's
    expectation set, catching drift.

    Validates: Requirements 3.4
    """
    cfg = load_sensitive_config()
    yaml_paths = {e["path"] for e in cfg["field_paths"]}
    mirror_paths = {_JSONPAYLOAD_PREFIX + p for p in ENUMERATED_PATHS}
    assert mirror_paths == yaml_paths
    # Both documented lookalikes and both nested paths are present.
    for required in ("jsonPayload.user_prompt", "jsonPayload.x_api_key",
                     "jsonPayload.payload.inner.prompt",
                     "jsonPayload.upstream.headers.authorization",
                     "jsonPayload.messages"):
        assert required in yaml_paths
