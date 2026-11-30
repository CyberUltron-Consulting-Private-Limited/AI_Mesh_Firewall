#!/usr/bin/env python3
"""Unit tests for the AI Mesh Firewall health-field exporter (Component C3).

Covers Requirement R12 (security-posture / configuration health gauges):

- The field -> gauge mapping in ``update_metrics`` for every /health field, incl.
  the ``enforcement_mode{mode}`` current->1 / others->0 change-detection contract
  (R12.1, R12.2, R12.3, R12.4).
- The coercion helpers ``_as_bool_gauge`` and ``_as_number``.
- The fail-safe scrape-down path: a failed/timed-out /health fetch sets
  ``amf_health_scrape_up`` to 0 and does NOT raise (R12.5).
- A successful scrape sets ``amf_health_scrape_up`` to 1.
- A missing /health field does not crash ``update_metrics`` (tolerated).

The HTTP fetch is mocked throughout; no test touches a real gateway. Gauge
values are read via the Gauge ``._value.get()`` accessor and, for the labelled
``enforcement_mode`` gauge, via ``REGISTRY.get_sample_value(...)``.

Run (in an env with ``prometheus_client`` + ``pytest``):

    python -m pytest deploy/observability/health-exporter/test_health_exporter.py -q
"""

from __future__ import annotations

import urllib.error

import pytest

import health_exporter as hx
from prometheus_client import REGISTRY


# ── Helpers ────────────────────────────────────────────────────────────────
def _gval(gauge) -> float:
    """Read the current value of an unlabelled Gauge."""
    return gauge._value.get()


def _mode_val(mode: str) -> float | None:
    """Read the amf_health_enforcement_mode{mode=...} sample from the registry."""
    return REGISTRY.get_sample_value("amf_health_enforcement_mode", {"mode": mode})


@pytest.fixture(autouse=True)
def _reset_gauges():
    """Reset every exporter gauge to a known state before each test.

    The gauges are module-level singletons registered once; tests must not leak
    values into one another, so we zero/clear them up front.
    """
    hx.G_FIREWALL_ENABLED.set(0.0)
    hx.G_CONFIG_SYNC_LOADED.set(0.0)
    hx.G_POLICY_CACHE_LOADED.set(0.0)
    hx.G_POLICY_CACHE_VERSION.set(0.0)
    hx.G_VECTOR_POLICY_COUNT.set(0.0)
    hx.G_TELEMETRY_QUEUE_DEPTH.set(0.0)
    hx.G_SCRAPE_UP.set(0.0)
    hx.G_ENFORCEMENT_MODE.clear()
    yield


def _representative_health() -> dict:
    """A representative gateway /health payload with all mapped fields present."""
    return {
        "status": "ok",
        "firewall_enabled": True,
        "config_sync_loaded": True,
        "policy_cache_loaded": True,
        "enforcement_mode": "block",
        "policy_cache_version": 310,
        "vector_policy_count": 42,
        "telemetry_queue_depth": 7,
    }


# ── _as_bool_gauge ─────────────────────────────────────────────────────────
class TestAsBoolGauge:
    @pytest.mark.parametrize(
        "value,expected",
        [
            (True, 1.0),
            (False, 0.0),
            ("true", 1.0),
            ("false", 0.0),
            ("True", 1.0),       # case-insensitive
            ("FALSE", 0.0),
            ("  true  ", 1.0),   # whitespace tolerated
            ("1", 1.0),
            ("0", 0.0),
            ("yes", 1.0),
            ("on", 1.0),
            ("no", 0.0),
            (1, 1.0),
            (0, 0.0),
            (2, 1.0),            # truthy int
            (None, 0.0),         # fail-safe toward "not protected"
            ("garbage", 0.0),
        ],
    )
    def test_coercion(self, value, expected):
        assert hx._as_bool_gauge(value) == expected


# ── _as_number ─────────────────────────────────────────────────────────────
class TestAsNumber:
    @pytest.mark.parametrize(
        "value,expected",
        [
            (310, 310.0),
            (0, 0.0),
            (-5, -5.0),
            (3.14, 3.14),
            ("310", 310.0),
            ("  42 ", 42.0),     # whitespace tolerated
            ("3.5", 3.5),
        ],
    )
    def test_numeric(self, value, expected):
        assert hx._as_number(value) == expected

    @pytest.mark.parametrize("value", ["abc", "", "1,000", None, [], {}])
    def test_non_numeric_returns_default(self, value):
        # default is -1.0 (sentinel for "unparseable")
        assert hx._as_number(value) == -1.0

    @pytest.mark.parametrize("value", [True, False])
    def test_bool_is_not_a_number(self, value):
        # bool is an int subclass, but a version/count should never be a bool;
        # treat it as unparseable rather than 1/0.
        assert hx._as_number(value) == -1.0

    def test_custom_default(self):
        assert hx._as_number("nope", default=0.0) == 0.0


# ── update_metrics: field -> gauge mapping ─────────────────────────────────
class TestUpdateMetrics:
    def test_full_payload_maps_all_gauges(self):
        seen = set(hx.KNOWN_ENFORCEMENT_MODES)
        hx.update_metrics(_representative_health(), seen)

        assert _gval(hx.G_FIREWALL_ENABLED) == 1.0
        assert _gval(hx.G_CONFIG_SYNC_LOADED) == 1.0
        assert _gval(hx.G_POLICY_CACHE_LOADED) == 1.0
        assert _gval(hx.G_POLICY_CACHE_VERSION) == 310.0
        assert _gval(hx.G_VECTOR_POLICY_COUNT) == 42.0
        assert _gval(hx.G_TELEMETRY_QUEUE_DEPTH) == 7.0

    def test_booleans_false_map_to_zero(self):
        health = _representative_health()
        health.update(
            firewall_enabled=False,
            config_sync_loaded=False,
            policy_cache_loaded=False,
        )
        hx.update_metrics(health, set(hx.KNOWN_ENFORCEMENT_MODES))

        assert _gval(hx.G_FIREWALL_ENABLED) == 0.0
        assert _gval(hx.G_CONFIG_SYNC_LOADED) == 0.0
        assert _gval(hx.G_POLICY_CACHE_LOADED) == 0.0

    def test_enforcement_mode_current_is_one_others_zero(self):
        seen = set(hx.KNOWN_ENFORCEMENT_MODES)
        health = _representative_health()
        health["enforcement_mode"] = "block"
        hx.update_metrics(health, seen)

        # current mode -> 1
        assert _mode_val("block") == 1.0
        # every other pre-declared mode -> 0 (so a change is a detectable flip)
        assert _mode_val("monitor") == 0.0
        assert _mode_val("redact") == 0.0
        assert _mode_val("tag") == 0.0

    def test_enforcement_mode_change_flips_series(self):
        """A mode transition must flip old->0 / new->1, not just appear/vanish."""
        seen = set(hx.KNOWN_ENFORCEMENT_MODES)

        health = _representative_health()
        health["enforcement_mode"] = "block"
        hx.update_metrics(health, seen)
        assert _mode_val("block") == 1.0
        assert _mode_val("monitor") == 0.0

        # now the gateway reports monitor
        health["enforcement_mode"] = "monitor"
        hx.update_metrics(health, seen)
        assert _mode_val("monitor") == 1.0
        assert _mode_val("block") == 0.0  # detectable 1 -> 0

    def test_enforcement_mode_case_insensitive(self):
        seen = set(hx.KNOWN_ENFORCEMENT_MODES)
        health = _representative_health()
        health["enforcement_mode"] = "BLOCK"
        hx.update_metrics(health, seen)
        assert _mode_val("block") == 1.0

    def test_unknown_mode_added_dynamically(self):
        seen = set(hx.KNOWN_ENFORCEMENT_MODES)
        health = _representative_health()
        health["enforcement_mode"] = "quarantine"  # not pre-declared
        hx.update_metrics(health, seen)
        assert _mode_val("quarantine") == 1.0
        assert "quarantine" in seen
        # pre-declared ones still 0
        assert _mode_val("block") == 0.0

    def test_numeric_fields_accept_numeric_strings(self):
        health = _representative_health()
        health["policy_cache_version"] = "315"
        health["vector_policy_count"] = "9"
        hx.update_metrics(health, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert _gval(hx.G_POLICY_CACHE_VERSION) == 315.0
        assert _gval(hx.G_VECTOR_POLICY_COUNT) == 9.0

    def test_unparseable_version_becomes_sentinel(self):
        health = _representative_health()
        health["policy_cache_version"] = "not-a-number"
        hx.update_metrics(health, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert _gval(hx.G_POLICY_CACHE_VERSION) == -1.0


# ── update_metrics: missing fields tolerated (no crash) ────────────────────
class TestMissingFieldsTolerated:
    def test_empty_payload_does_not_crash(self):
        # No field present at all -> booleans fail-safe to 0, mode -> "unknown",
        # optional numerics left untouched, and no exception is raised.
        hx.update_metrics({}, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert _gval(hx.G_FIREWALL_ENABLED) == 0.0
        assert _gval(hx.G_CONFIG_SYNC_LOADED) == 0.0
        assert _gval(hx.G_POLICY_CACHE_LOADED) == 0.0
        assert _mode_val("unknown") == 1.0

    def test_partial_payload_does_not_crash(self):
        # Only one field present; the rest must be tolerated.
        hx.update_metrics({"firewall_enabled": True}, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert _gval(hx.G_FIREWALL_ENABLED) == 1.0

    def test_missing_optional_numeric_left_unwritten(self):
        # policy_cache_version absent -> gauge keeps its prior (reset) value, no crash.
        health = {"firewall_enabled": True, "enforcement_mode": "block"}
        hx.update_metrics(health, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert _gval(hx.G_POLICY_CACHE_VERSION) == 0.0  # untouched reset value


# ── scrape_once: fail-safe + success paths (R12.5) ─────────────────────────
class TestScrapeOnce:
    def test_success_sets_scrape_up_one(self, monkeypatch):
        monkeypatch.setattr(hx, "fetch_health", lambda url, timeout: _representative_health())
        ok = hx.scrape_once("http://gw/health", 5.0, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert ok is True
        assert _gval(hx.G_SCRAPE_UP) == 1.0
        # and the mapped gauges reflect the payload
        assert _gval(hx.G_FIREWALL_ENABLED) == 1.0

    def test_urlerror_fails_safe(self, monkeypatch):
        def _boom(url, timeout):
            raise urllib.error.URLError("connection refused")

        monkeypatch.setattr(hx, "fetch_health", _boom)
        hx.G_SCRAPE_UP.set(1.0)  # pretend a prior scrape was up
        ok = hx.scrape_once("http://gw/health", 5.0, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert ok is False
        assert _gval(hx.G_SCRAPE_UP) == 0.0  # R12.5: marked down, no raise

    def test_timeout_fails_safe(self, monkeypatch):
        def _timeout(url, timeout):
            raise TimeoutError("timed out")

        monkeypatch.setattr(hx, "fetch_health", _timeout)
        ok = hx.scrape_once("http://gw/health", 0.001, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert ok is False
        assert _gval(hx.G_SCRAPE_UP) == 0.0

    def test_json_error_fails_safe(self, monkeypatch):
        import json

        def _bad_json(url, timeout):
            raise json.JSONDecodeError("bad", "doc", 0)

        monkeypatch.setattr(hx, "fetch_health", _bad_json)
        ok = hx.scrape_once("http://gw/health", 5.0, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert ok is False
        assert _gval(hx.G_SCRAPE_UP) == 0.0

    def test_unexpected_error_fails_safe(self, monkeypatch):
        def _weird(url, timeout):
            raise RuntimeError("unexpected")

        monkeypatch.setattr(hx, "fetch_health", _weird)
        ok = hx.scrape_once("http://gw/health", 5.0, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert ok is False
        assert _gval(hx.G_SCRAPE_UP) == 0.0

    def test_mapping_error_fails_safe(self, monkeypatch):
        # fetch succeeds but update_metrics blows up -> still fail-safe, no raise.
        monkeypatch.setattr(hx, "fetch_health", lambda url, timeout: _representative_health())

        def _boom(health, seen):
            raise ValueError("mapping failed")

        monkeypatch.setattr(hx, "update_metrics", _boom)
        hx.G_SCRAPE_UP.set(1.0)
        ok = hx.scrape_once("http://gw/health", 5.0, set(hx.KNOWN_ENFORCEMENT_MODES))
        assert ok is False
        assert _gval(hx.G_SCRAPE_UP) == 0.0


# ── fetch_health: non-dict payload rejected (via mocked urlopen) ───────────
class TestFetchHealth:
    def test_non_dict_payload_raises(self, monkeypatch):
        import io

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        monkeypatch.setattr(
            hx.urllib.request, "urlopen", lambda req, timeout: _Resp(b"[1, 2, 3]")
        )
        with pytest.raises(ValueError):
            hx.fetch_health("http://gw/health", 5.0)

    def test_dict_payload_parsed(self, monkeypatch):
        import io

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        monkeypatch.setattr(
            hx.urllib.request,
            "urlopen",
            lambda req, timeout: _Resp(b'{"firewall_enabled": true}'),
        )
        data = hx.fetch_health("http://gw/health", 5.0)
        assert data == {"firewall_enabled": True}
