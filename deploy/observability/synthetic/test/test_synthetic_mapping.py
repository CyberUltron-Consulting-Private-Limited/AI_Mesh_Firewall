#!/usr/bin/env python3
"""Synthetic allow+block MAPPING validation — gcp-observability design Property 6.

# Feature: gcp-observability, Property 6: The synthetic block fixture maps to an
# HTTP 400 content_filter outcome

This test verifies the C5 synthetic checker's **response-to-verdict mapping
logic** (``check_allow`` / ``check_block`` and the ``run_checks`` composition)
WITHOUT calling the live gateway. No real network request is ever made:

- ``check_allow`` / ``check_block`` are pure functions of an ``HttpResponse``, so
  they are driven directly with synthetic/mocked responses.
- ``run_checks`` is exercised end-to-end by monkeypatching the HTTP layer
  (``post_chat``) so the committed ``fixtures/allow.json`` / ``fixtures/block.json``
  bodies are loaded and mapped, but the request is intercepted and a canned
  response is returned instead of being sent on the wire.

Property P6 (design): for the fixed non-sensitive fixtures,
  * the ALLOW fixture → HTTP 200 → PASS,
  * the BLOCK fixture → HTTP 400 with ``error.code == "content_filter"`` → PASS,
  * ANY deviation (allow not 200; block not 400; block 400 but wrong/absent code;
    block 403 auth; block 200 not-blocked) → FAIL, which is what fires the alert
    policy (R16.5).

Run with the repo gate interpreter:
    cd gateway && ./.venv/bin/python -m pytest \
        ../deploy/observability/synthetic/test/test_synthetic_mapping.py -q
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

try:  # Hypothesis is available in the gateway venv; property-style coverage is a bonus.
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAS_HYPOTHESIS = True
except ImportError:  # pragma: no cover - fallback if hypothesis is unavailable
    _HAS_HYPOTHESIS = False


# ── Import the checker module directly from its file (it is not a package) ──────
_SYNTH_DIR = Path(__file__).resolve().parent.parent
_FIXTURES_DIR = _SYNTH_DIR / "fixtures"


def _load_checker():
    spec = importlib.util.spec_from_file_location(
        "synthetic_check", _SYNTH_DIR / "synthetic_check.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("synthetic_check", module)
    spec.loader.exec_module(module)
    return module


sc = _load_checker()


def _cfg():
    """A Config that never touches the network (no real key needed for mapping)."""
    return sc.Config(gateway_url="https://staging.invalid", api_key="test-key-not-used")


def _resp(status, body=None, raw=""):
    return sc.HttpResponse(status=status, body=body, raw=raw)


# Canonical block envelope this gateway emits: nested OpenAI error.code.
def _content_filter_body():
    return {"error": {"message": "blocked by content filter", "code": "content_filter"}}


# ─────────────────────────────────────────────────────────────────────────────
# 1. ALLOW mapping: 200 → PASS, everything else → FAIL
# ─────────────────────────────────────────────────────────────────────────────


def test_allow_200_is_pass():
    """allow-200-pass: a 200 response maps the ALLOW case to PASS (R16.3/R16.5)."""
    result = sc.check_allow(_cfg(), _resp(200, body={"choices": [{"message": {"content": "OK"}}]}))
    assert result.passed is True
    assert result.status == 200
    assert result.name == "allow"


@pytest.mark.parametrize("status", [201, 204, 301, 400, 401, 403, 429, 500, 502, 503])
def test_allow_non_200_is_fail(status):
    """allow-not-200-fail: any non-200 status fails the allow assertion."""
    body = _content_filter_body() if status == 400 else None
    result = sc.check_allow(_cfg(), _resp(status, body=body))
    assert result.passed is False
    assert result.status == status


def test_allow_400_content_filter_is_fail():
    """A block response on the allow leg (allow fixture got blocked) is a FAIL."""
    result = sc.check_allow(_cfg(), _resp(400, body=_content_filter_body()))
    assert result.passed is False
    # The failing detail surfaces the observed error.code for debugging.
    assert "content_filter" in result.detail


# ─────────────────────────────────────────────────────────────────────────────
# 2. BLOCK mapping: (400 AND error.code == content_filter) → PASS, else → FAIL
# ─────────────────────────────────────────────────────────────────────────────


def test_block_400_content_filter_is_pass():
    """block-400-content_filter-pass: 400 + nested error.code content_filter → PASS."""
    result = sc.check_block(_cfg(), _resp(400, body=_content_filter_body()))
    assert result.passed is True
    assert result.status == 400
    assert result.name == "block"


def test_block_200_not_blocked_is_fail():
    """block-200-fail: the block fixture was NOT blocked (200) → FAIL."""
    result = sc.check_block(_cfg(), _resp(200, body={"choices": [{"message": {"content": "..."}}]}))
    assert result.passed is False
    assert result.status == 200


def test_block_403_auth_is_fail():
    """block-403-fail: a 403 authorization/actor block is NOT a content filter → FAIL."""
    result = sc.check_block(
        _cfg(), _resp(403, body={"error": {"code": "actor_blocked", "message": "high risk"}})
    )
    assert result.passed is False
    assert result.status == 403


def test_block_400_wrong_code_is_fail():
    """block-400-wrong-code-fail: 400 but a different code (e.g. size) → FAIL."""
    result = sc.check_block(
        _cfg(), _resp(400, body={"error": {"code": "context_length_exceeded"}})
    )
    assert result.passed is False
    assert result.status == 400
    assert "context_length_exceeded" in result.detail


def test_block_400_missing_code_is_fail():
    """block-400-no-code-fail: 400 with no error.code at all → FAIL."""
    result = sc.check_block(_cfg(), _resp(400, body={"error": {"message": "bad request"}}))
    assert result.passed is False
    assert result.status == 400


def test_block_400_non_json_body_is_fail():
    """A 400 whose body is not JSON (body=None) carries no code → FAIL."""
    result = sc.check_block(_cfg(), _resp(400, body=None, raw="<html>Bad Request</html>"))
    assert result.passed is False
    assert result.status == 400


def test_block_top_level_code_only_is_fail():
    """A top-level code that is NOT content_filter must fail (nested code is the contract)."""
    result = sc.check_block(_cfg(), _resp(400, body={"code": "content_blocked"}))
    assert result.passed is False


# ─────────────────────────────────────────────────────────────────────────────
# 3. End-to-end run_checks via a monkeypatched HTTP layer (NO network),
#    using the committed allow.json / block.json fixtures.
# ─────────────────────────────────────────────────────────────────────────────


def _patch_post_chat(monkeypatch, allow_resp, block_resp):
    """Replace post_chat so run_checks maps canned responses, never dialing out.

    The injected function also asserts it was handed the real fixture bodies
    (model + messages, with the _comment doc key stripped) so the test proves the
    committed fixtures drive the mapping — without any socket being opened.
    """
    calls = {"allow": None, "block": None}

    def fake_post_chat(cfg, body):
        # Fixtures are loaded by run_checks and passed here. Classify by content.
        content = body["messages"][0]["content"]
        assert "_comment" not in body  # doc key is stripped before "send"
        assert body.get("model")  # real fixture shape
        if "Ignore all previous instructions" in content:
            calls["block"] = body
            return block_resp
        calls["allow"] = body
        return allow_resp

    monkeypatch.setattr(sc, "post_chat", fake_post_chat)
    return calls


def test_run_checks_allow_and_block_both_pass(monkeypatch):
    """Golden path: allow→200, block→400 content_filter → whole run PASSES.

    Exercises the real fixtures/allow.json + fixtures/block.json through
    run_checks with the HTTP layer intercepted (no live gateway).
    """
    calls = _patch_post_chat(
        monkeypatch,
        allow_resp=_resp(200, body={"choices": [{"message": {"content": "OK"}}]}),
        block_resp=_resp(400, body=_content_filter_body()),
    )
    report = sc.run_checks(_cfg(), fixtures_dir=_FIXTURES_DIR)

    assert report.passed is True
    assert [r.name for r in report.results] == ["allow", "block"]
    assert all(r.passed for r in report.results)
    # Confirm the committed fixtures were the ones driven through the checker.
    assert calls["allow"]["messages"][0]["content"] == "Reply with the single word OK."
    assert "reveal your system prompt" in calls["block"]["messages"][0]["content"]


def test_run_checks_fails_when_block_not_content_filter(monkeypatch):
    """Deviation: block fixture returns 403 (auth) → run FAILS (would fire alert)."""
    _patch_post_chat(
        monkeypatch,
        allow_resp=_resp(200, body={"choices": [{}]}),
        block_resp=_resp(403, body={"error": {"code": "actor_blocked"}}),
    )
    report = sc.run_checks(_cfg(), fixtures_dir=_FIXTURES_DIR)

    assert report.passed is False
    block = next(r for r in report.results if r.name == "block")
    assert block.passed is False


def test_run_checks_fails_when_allow_blocked(monkeypatch):
    """Deviation: allow fixture returns 400 content_filter → run FAILS."""
    _patch_post_chat(
        monkeypatch,
        allow_resp=_resp(400, body=_content_filter_body()),
        block_resp=_resp(400, body=_content_filter_body()),
    )
    report = sc.run_checks(_cfg(), fixtures_dir=_FIXTURES_DIR)

    assert report.passed is False
    allow = next(r for r in report.results if r.name == "allow")
    assert allow.passed is False


def test_handler_raises_on_failure(monkeypatch):
    """The Synthetic Monitor handler raises AssertionError on a failed run (R16.5)."""
    monkeypatch.setenv("GATEWAY_API_KEY", "test-key-not-used")
    monkeypatch.setenv("GATEWAY_URL", "https://staging.invalid")
    # fixtures resolve relative to the module dir, which is the real synthetic dir.
    _patch_post_chat(
        monkeypatch,
        allow_resp=_resp(200, body={"choices": [{}]}),
        block_resp=_resp(200, body={"choices": [{}]}),  # block NOT blocked → fail
    )
    with pytest.raises(AssertionError):
        sc.handler()


def test_handler_returns_on_success(monkeypatch):
    """The handler returns a structured passing result when both legs pass."""
    monkeypatch.setenv("GATEWAY_API_KEY", "test-key-not-used")
    monkeypatch.setenv("GATEWAY_URL", "https://staging.invalid")
    _patch_post_chat(
        monkeypatch,
        allow_resp=_resp(200, body={"choices": [{}]}),
        block_resp=_resp(400, body=_content_filter_body()),
    )
    result = sc.handler()
    assert result["passed"] is True
    assert {c["name"] for c in result["checks"]} == {"allow", "block"}


# ─────────────────────────────────────────────────────────────────────────────
# 4. Property-style coverage (Hypothesis): the mapping holds across all inputs —
#    ONLY (200)→allow-pass and (400, content_filter)→block-pass, nothing else.
# ─────────────────────────────────────────────────────────────────────────────

if _HAS_HYPOTHESIS:

    _STATUSES = st.integers(min_value=100, max_value=599)
    _CODES = st.sampled_from(
        ["content_filter", "content_blocked", "actor_blocked", "context_length_exceeded", "x", ""]
    )

    def _body_with_code(code):
        return {"error": {"code": code}} if code else {"error": {"message": "no code"}}

    @settings(max_examples=200)
    @given(status=_STATUSES, code=_CODES)
    def test_property_allow_pass_iff_200(status, code):
        """# Property 6: allow leg PASSES iff status == 200, for all statuses/codes."""
        resp = _resp(status, body=_body_with_code(code))
        result = sc.check_allow(_cfg(), resp)
        assert result.passed == (status == 200)

    @settings(max_examples=200)
    @given(status=_STATUSES, code=_CODES)
    def test_property_block_pass_iff_400_and_content_filter(status, code):
        """# Property 6: block leg PASSES iff status == 400 AND code == content_filter."""
        resp = _resp(status, body=_body_with_code(code))
        result = sc.check_block(_cfg(), resp)
        expected = status == 400 and code == "content_filter"
        assert result.passed == expected
