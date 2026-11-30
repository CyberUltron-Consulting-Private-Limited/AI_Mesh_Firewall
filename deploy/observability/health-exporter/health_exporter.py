#!/usr/bin/env python3
"""AI Mesh Firewall health-field exporter (Component C3, Decision D7).

Reads the gateway ``/gw-health`` (same-origin proxy) or ``/health`` JSON on a
short, configurable interval and re-exposes the security-posture fields as
Prometheus gauges so Cloud Monitoring (via the Ops Agent Prometheus receiver,
task 3.2) can alert on them (Requirement R12).

Design intent (D7): a ``/health`` log-based metric would require the gateway to
log these fields on a schedule (it does not), and an uptime content-match can
express only a single boolean — not ``enforcement_mode`` change-detection nor
``policy_cache_version`` staleness. A tiny scrape target turns every field into
a first-class metric with full alerting fidelity while staying reproducible.

Gauges exposed on ``/metrics``:

- ``amf_health_firewall_enabled``        1/0 from ``firewall_enabled``        (R12.1)
- ``amf_health_config_sync_loaded``      1/0 from ``config_sync_loaded``      (R12.3)
- ``amf_health_policy_cache_loaded``     1/0 from ``policy_cache_loaded``     (R12.4)
- ``amf_health_enforcement_mode{mode}``  1 for the current mode, 0 others    (R12.2)
- ``amf_health_policy_cache_version``    numeric ``policy_cache_version``     (R12.4)
- ``amf_health_vector_policy_count``     numeric ``vector_policy_count``      (optional)
- ``amf_health_telemetry_queue_depth``   numeric ``telemetry_queue_depth``    (optional)
- ``amf_health_scrape_up``               1 if the last scrape succeeded, else 0 (R12.5)

Fail-safe (R12.5 error handling): a failed or timed-out ``/health`` scrape sets
``amf_health_scrape_up`` to 0 and never crashes the exporter.

Dependency-light: ``prometheus_client`` + the stdlib HTTP client only.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from typing import Any

from prometheus_client import Gauge, start_http_server

LOG = logging.getLogger("amf_health_exporter")

# ── Configuration (all via env, with documented defaults) ──────────────────
#: Gateway health URL. Prefer the same-origin ``/gw-health`` proxy where it is
#: reachable; defaults to the gateway's own ``/health`` on :8300.
GATEWAY_HEALTH_URL = os.environ.get("GATEWAY_HEALTH_URL", "http://localhost:8300/health")
#: Scrape interval in seconds (how often we poll the gateway /health).
SCRAPE_INTERVAL = float(os.environ.get("SCRAPE_INTERVAL", "15"))
#: Per-request timeout in seconds for the /health fetch.
SCRAPE_TIMEOUT = float(os.environ.get("SCRAPE_TIMEOUT", "5"))
#: Port the exporter serves /metrics on.
EXPORTER_PORT = int(os.environ.get("EXPORTER_PORT", "9315"))
#: Address the exporter binds to.
EXPORTER_ADDR = os.environ.get("EXPORTER_ADDR", "0.0.0.0")

#: Enforcement modes we pre-declare so a transition is always observable as a
#: 0->1 / 1->0 flip rather than a series appearing/disappearing. Any mode the
#: gateway reports that is not in this set is added dynamically on first sight.
KNOWN_ENFORCEMENT_MODES = ("block", "monitor", "redact", "tag", "flag", "unknown")

# ── Metric definitions ─────────────────────────────────────────────────────
G_FIREWALL_ENABLED = Gauge(
    "amf_health_firewall_enabled",
    "Gateway /health firewall_enabled (1=enabled, 0=disabled).",
)
G_CONFIG_SYNC_LOADED = Gauge(
    "amf_health_config_sync_loaded",
    "Gateway /health config_sync_loaded (1=loaded, 0=not loaded).",
)
G_POLICY_CACHE_LOADED = Gauge(
    "amf_health_policy_cache_loaded",
    "Gateway /health policy_cache_loaded (1=loaded, 0=not loaded).",
)
G_ENFORCEMENT_MODE = Gauge(
    "amf_health_enforcement_mode",
    "Gateway /health enforcement_mode; 1 for the current mode, 0 for others.",
    ["mode"],
)
G_POLICY_CACHE_VERSION = Gauge(
    "amf_health_policy_cache_version",
    "Gateway /health policy_cache_version as a numeric value (-1 if unparseable).",
)
G_VECTOR_POLICY_COUNT = Gauge(
    "amf_health_vector_policy_count",
    "Gateway /health vector_policy_count (numeric passthrough).",
)
G_TELEMETRY_QUEUE_DEPTH = Gauge(
    "amf_health_telemetry_queue_depth",
    "Gateway /health telemetry_queue_depth (numeric passthrough).",
)
G_SCRAPE_UP = Gauge(
    "amf_health_scrape_up",
    "1 if the last gateway /health scrape succeeded, 0 otherwise.",
)


def _as_bool_gauge(value: Any) -> float:
    """Coerce a JSON health value to a 1.0/0.0 gauge.

    The gateway emits real booleans, but a stale/legacy control plane could
    send the truthy string ``"true"``/``"false"``; treat only genuine truthy
    booleans (and the explicit string ``"true"``) as 1.
    """
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return 1.0 if value else 0.0
    if isinstance(value, str):
        return 1.0 if value.strip().lower() in ("true", "1", "yes", "on") else 0.0
    return 0.0


def _as_number(value: Any, default: float = -1.0) -> float:
    """Coerce a JSON health value to a float gauge, or ``default`` if it cannot."""
    if isinstance(value, bool):
        # bool is an int subclass; a version/count should never be a bool, so
        # treat it as unparseable rather than 0/1.
        return default
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except (ValueError, AttributeError):
            return default
    return default


def fetch_health(url: str, timeout: float) -> dict[str, Any]:
    """Fetch and parse the gateway /health JSON.

    Returns the parsed dict on success. Raises on any transport/parse error so
    the caller can mark the scrape down (fail-safe handled in :func:`scrape_once`).
    """
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (trusted internal URL)
        raw = resp.read()
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"/health did not return a JSON object: {type(data).__name__}")
    return data


def update_metrics(health: dict[str, Any], seen_modes: set[str]) -> None:
    """Map a parsed /health dict onto the gauges.

    Missing fields are tolerated: a field absent from the payload leaves its
    gauge unset for this cycle (we only write fields that are present), except
    the booleans which default to 0 (fail-safe toward "not protected").
    """
    G_FIREWALL_ENABLED.set(_as_bool_gauge(health.get("firewall_enabled", False)))
    G_CONFIG_SYNC_LOADED.set(_as_bool_gauge(health.get("config_sync_loaded", False)))
    G_POLICY_CACHE_LOADED.set(_as_bool_gauge(health.get("policy_cache_loaded", False)))

    # enforcement_mode: set 1 for the current mode, 0 for every other mode we
    # have ever seen or pre-declared, so a change is a detectable 1->0 / 0->1.
    current_mode = str(health.get("enforcement_mode", "unknown")).strip().lower() or "unknown"
    seen_modes.add(current_mode)
    for mode in seen_modes:
        G_ENFORCEMENT_MODE.labels(mode=mode).set(1.0 if mode == current_mode else 0.0)

    if "policy_cache_version" in health:
        G_POLICY_CACHE_VERSION.set(_as_number(health.get("policy_cache_version")))
    if "vector_policy_count" in health:
        G_VECTOR_POLICY_COUNT.set(_as_number(health.get("vector_policy_count")))
    if "telemetry_queue_depth" in health:
        G_TELEMETRY_QUEUE_DEPTH.set(_as_number(health.get("telemetry_queue_depth")))


def scrape_once(url: str, timeout: float, seen_modes: set[str]) -> bool:
    """Perform one scrape cycle. Returns True on success, False on failure.

    Fail-safe: any error sets ``amf_health_scrape_up`` to 0 and is logged, but
    never propagates (the exporter keeps serving the last-known gauges + a
    down scrape signal so health-scrape-unreachable is alertable, R12.5).
    """
    try:
        health = fetch_health(url, timeout)
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
        LOG.warning("health scrape failed for %s: %s", url, exc)
        G_SCRAPE_UP.set(0.0)
        return False
    except Exception as exc:  # pragma: no cover - defensive, never crash the loop
        LOG.warning("health scrape unexpected error for %s: %s", url, exc)
        G_SCRAPE_UP.set(0.0)
        return False

    try:
        update_metrics(health, seen_modes)
    except Exception as exc:  # pragma: no cover - defensive
        LOG.warning("failed to map /health payload to gauges: %s", exc)
        G_SCRAPE_UP.set(0.0)
        return False

    G_SCRAPE_UP.set(1.0)
    return True


def run_forever(
    url: str = GATEWAY_HEALTH_URL,
    interval: float = SCRAPE_INTERVAL,
    timeout: float = SCRAPE_TIMEOUT,
    port: int = EXPORTER_PORT,
    addr: str = EXPORTER_ADDR,
) -> None:
    """Start the /metrics server and poll the gateway /health forever."""
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    LOG.info(
        "amf-health-exporter starting: metrics on %s:%d, scraping %s every %.1fs (timeout %.1fs)",
        addr,
        port,
        url,
        interval,
        timeout,
    )
    start_http_server(port, addr=addr)

    # Pre-declare known modes so a 1->0 transition is observable from the start.
    seen_modes: set[str] = set(KNOWN_ENFORCEMENT_MODES)
    G_SCRAPE_UP.set(0.0)  # start "down" until the first successful scrape

    while True:
        scrape_once(url, timeout, seen_modes)
        time.sleep(interval)


if __name__ == "__main__":
    run_forever()
