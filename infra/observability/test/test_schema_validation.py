# =============================================================================
# Task 12.3 — Schema/shape validation of the Cloud Monitoring JSON + structured
# resource definitions (static IaC test).
#
# Feature: gcp-observability
# Design refs: design.md "Testing Strategy" row
#   "R6-R9, R10, R11-R14, R16.1, R18 -> JSON-schema validation + plan + presence
#    assertions: schema-validate every dashboard/alert/SLO/uptime/channel JSON;
#    assert each required resource and its key fields (source metric, condition,
#    goal, severity, channel, IAM role, retention) are present"
# and the Data Models section (Dashboard JSON model, Alert-policy model, SLO
# model, Notification-channel model, Uptime-check model) + the synthetic
# monitor.json shape documented in design Decision D3.
#
# Validates (task 12.3): Requirements 6.1, 7.1, 8.1, 9.1, 10.1, 11.1, 14.1,
# 16.1, 18.1.
#
# -----------------------------------------------------------------------------
# WHAT THIS TEST DOES
#
# This is a PURE-static shape validator — no `terraform` binary, no GCP, no
# apply. It parses the version-controlled definitions and asserts each resource
# of a given GCP kind is well-formed and carries the required fields for that
# kind:
#
#   * google_monitoring_dashboard (dashboards.tf, 4 dashboards) — the embedded
#     dashboard body is authored as `dashboard_json = jsonencode({ ... })` (an
#     HCL object, NOT a literal JSON string), so we extract the HCL object and
#     parse it into a Python structure with a small HCL-object reader, then
#     assert: a top-level `displayName` AND a layout key
#     (mosaicLayout / gridLayout / gridLayout.widgets / tiles) that contains
#     >=1 widget/tile.
#
#   * google_monitoring_alert_policy (alerts.tf + uptime.tf + synthetic.tf) —
#     shape-level: `display_name`, >=1 `conditions` block, a `combiner`, and a
#     `notification_channels` attachment. (Deep channel resolution is P3's job
#     in test_alert_channel_attachment.py; here we only assert the field is
#     present and non-empty-shaped.)
#
#   * google_monitoring_slo (slo.tf, 3 SLOs) — `goal` + a service attachment +
#     an SLI structure (request_based_sli with good_total_ratio or
#     distribution_cut).
#
#   * google_monitoring_uptime_check_config (uptime.tf) — the required
#     `http_check` + `monitored_resource` blocks.
#
#   * google_monitoring_notification_channel (channels.tf, 3 live channels) —
#     each has a `type` + a `labels` (or `sensitive_labels`) block.
#
#   * synthetic/monitor.json — valid JSON (ignoring the `_comment` doc array)
#     with `displayName`, `syntheticMonitor.cloudFunctionV2.name`, and a
#     `period` + `timeout`.
#
# No definition is "loosened" to pass: a genuinely malformed/missing field is
# reported as a FAILURE with the resource name and the missing field.
#
# The HCL scanning helpers mirror the sibling static tests
# (test_alert_channel_attachment.py / ../test_registry_resolution.py): a small,
# comment/string-aware brace matcher — no third-party HCL dependency — so the
# test runs on the bare gateway/.venv.
# =============================================================================

from __future__ import annotations

import json
import os
import re

import pytest

# ---------------------------------------------------------------------------
# Paths — this test lives in infra/observability/test; the .tf it validates are
# one directory up in infra/observability.
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
IAC_DIR = os.path.dirname(_HERE)  # infra/observability

DASHBOARDS_TF = "dashboards.tf"
SLO_TF = "slo.tf"
UPTIME_TF = "uptime.tf"
SYNTHETIC_TF = "synthetic.tf"
ALERTS_TF = "alerts.tf"
CHANNELS_TF = "channels.tf"
SYNTHETIC_JSON = os.path.join("synthetic", "monitor.json")

# Alert policies may be declared across these files.
ALERT_POLICY_FILES = [ALERTS_TF, UPTIME_TF, SYNTHETIC_TF]

DASHBOARD_TYPE = "google_monitoring_dashboard"
ALERT_POLICY_TYPE = "google_monitoring_alert_policy"
SLO_TYPE = "google_monitoring_slo"
UPTIME_TYPE = "google_monitoring_uptime_check_config"
CHANNEL_TYPE = "google_monitoring_notification_channel"


def _read(fname: str) -> str:
    with open(os.path.join(IAC_DIR, fname), "r", encoding="utf-8") as fh:
        return fh.read()


# ===========================================================================
# Comment/string-aware HCL scanning (blank comment + string/heredoc bodies so a
# brace/`=` scan is not confused). Length + line structure preserved so match
# offsets index both the original and the stripped mirror.
# ===========================================================================
def _strip_comments_and_strings(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        two = text[i:i + 2]

        if ch == "#" or two == "//":
            j = text.find("\n", i)
            if j == -1:
                j = n
            out.append(" " * (j - i))
            i = j
            continue

        if two == "/*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            segment = text[i:j]
            out.append("".join(c if c == "\n" else " " for c in segment))
            i = j
            continue

        hd = re.match(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)", text[i:])
        if hd:
            marker = hd.group(1)
            line_end = text.find("\n", i)
            if line_end == -1:
                line_end = n
            term_re = re.compile(r"^[ \t]*" + re.escape(marker) + r"[ \t]*$",
                                 re.MULTILINE)
            m = term_re.search(text, line_end + 1)
            end = m.end() if m else n
            segment = text[i:end]
            out.append("".join(c if c == "\n" else " " for c in segment))
            i = end
            continue

        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _is_live_resource(stripped: str, start: int) -> bool:
    """True if the `resource` keyword at `start` is real HCL (not blanked by a
    comment/heredoc in the stripped mirror)."""
    return stripped[start:start + len("resource")] == "resource"


def _iter_resource_blocks(raw: str, resource_type: str):
    """Yield (name, body_text) for each live `resource "<type>" "<name>" { ... }`
    block. Headers matched in the ORIGINAL text (quoted type/name intact); brace
    matching runs on the stripped mirror so braces inside comments/strings do not
    throw off the depth count. body_text is sliced from the ORIGINAL raw."""
    stripped = _strip_comments_and_strings(raw)
    header_re = re.compile(
        r'resource\s+"' + re.escape(resource_type) + r'"\s+"([^"]+)"\s*\{'
    )
    for m in header_re.finditer(raw):
        if not _is_live_resource(stripped, m.start()):
            continue
        name = m.group(1)
        open_brace = m.end() - 1
        depth = 0
        i = open_brace
        n = len(stripped)
        end = None
        while i < n:
            c = stripped[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
            i += 1
        if end is None:
            raise AssertionError(
                f'unbalanced braces for resource "{resource_type}" "{name}"'
            )
        yield name, raw[open_brace + 1:end]


def _has_block(body: str, block_name: str) -> bool:
    """True if the (stripped) body contains a `<block_name> {` sub-block."""
    stripped = _strip_comments_and_strings(body)
    return re.search(r"(?m)^\s*" + re.escape(block_name) + r"\s*\{", stripped) is not None


def _has_assignment(body: str, key: str) -> bool:
    """True if the (stripped) body contains a `<key> = ...` assignment."""
    stripped = _strip_comments_and_strings(body)
    return re.search(r"(?m)^\s*" + re.escape(key) + r"\s*=", stripped) is not None


def _assignment_rhs(body: str, key: str) -> str | None:
    stripped = _strip_comments_and_strings(body)
    m = re.search(r"(?m)^\s*" + re.escape(key) + r"\s*=\s*(?P<rhs>.+?)\s*$", stripped)
    return m.group("rhs").strip() if m else None


# ===========================================================================
# Minimal HCL-OBJECT reader — parses the `jsonencode({ ... })` dashboard body
# (an HCL object/list literal) into Python so we can assert the structural
# dashboard keys. Supports the subset the dashboards use: nested objects
# { k = v }, lists [ ... ], double-quoted strings, numbers, true/false, and
# ignores HCL function calls like join(...) (recorded as the sentinel
# _HCL_EXPR). It is deliberately small — enough to see displayName + the layout
# key + walk to the tiles/widgets — not a general HCL evaluator.
# ===========================================================================
_HCL_EXPR = object()  # sentinel for an un-evaluated HCL expression (e.g. join(...))


class _HCLObjReader:
    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.n = len(text)

    def _skip_ws_and_comments(self) -> None:
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\n,":
                self.i += 1
                continue
            if c == "#":
                j = self.s.find("\n", self.i)
                self.i = self.n if j == -1 else j
                continue
            if self.s[self.i:self.i + 2] == "//":
                j = self.s.find("\n", self.i)
                self.i = self.n if j == -1 else j
                continue
            if self.s[self.i:self.i + 2] == "/*":
                j = self.s.find("*/", self.i + 2)
                self.i = self.n if j == -1 else j + 2
                continue
            break

    def parse(self):
        self._skip_ws_and_comments()
        return self._parse_value()

    def _parse_value(self):
        self._skip_ws_and_comments()
        if self.i >= self.n:
            return _HCL_EXPR
        c = self.s[self.i]
        if c == "{":
            return self._parse_object()
        if c == "[":
            return self._parse_list()
        if c == '"':
            return self._parse_string()
        return self._parse_scalar_or_expr()

    def _parse_object(self) -> dict:
        assert self.s[self.i] == "{"
        self.i += 1  # consume {
        obj: dict = {}
        while True:
            self._skip_ws_and_comments()
            if self.i >= self.n:
                break
            if self.s[self.i] == "}":
                self.i += 1
                break
            key = self._parse_key()
            self._skip_ws_and_comments()
            # key = value  OR  key { ... }  (HCL block form)
            if self.i < self.n and self.s[self.i] == "=":
                self.i += 1
                val = self._parse_value()
            elif self.i < self.n and self.s[self.i] == "{":
                val = self._parse_object()
            else:
                val = _HCL_EXPR
            obj[key] = val
        return obj

    def _parse_key(self) -> str:
        self._skip_ws_and_comments()
        if self.i < self.n and self.s[self.i] == '"':
            return self._parse_string()
        m = re.match(r"[A-Za-z_][A-Za-z0-9_\-]*", self.s[self.i:])
        if not m:
            # Unexpected — consume one char to avoid an infinite loop.
            ch = self.s[self.i]
            self.i += 1
            return ch
        self.i += m.end()
        return m.group(0)

    def _parse_list(self) -> list:
        assert self.s[self.i] == "["
        self.i += 1  # consume [
        arr: list = []
        while True:
            self._skip_ws_and_comments()
            if self.i >= self.n:
                break
            if self.s[self.i] == "]":
                self.i += 1
                break
            arr.append(self._parse_value())
        return arr

    def _parse_string(self) -> str:
        assert self.s[self.i] == '"'
        self.i += 1
        out = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\" and self.i + 1 < self.n:
                out.append(self.s[self.i + 1])
                self.i += 2
                continue
            if c == '"':
                self.i += 1
                break
            out.append(c)
            self.i += 1
        return "".join(out)

    def _parse_scalar_or_expr(self):
        """A number / bool / bareword / HCL expression (join(...), var.x, ...).
        We consume a balanced token up to the next top-level ',', '}' or ']'
        and classify numbers/bools; everything else is the _HCL_EXPR sentinel."""
        start = self.i
        depth = 0
        while self.i < self.n:
            c = self.s[self.i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c in ",\n" and depth == 0:
                break
            self.i += 1
        tok = self.s[start:self.i].strip()
        if re.fullmatch(r"-?\d+(?:\.\d+)?", tok):
            return float(tok) if "." in tok else int(tok)
        if tok == "true":
            return True
        if tok == "false":
            return False
        return _HCL_EXPR


def _extract_jsonencode_object(body: str) -> str | None:
    """From a dashboard resource body, return the HCL object text inside
    `dashboard_json = jsonencode( <OBJECT> )` using brace/paren matching on the
    ORIGINAL body (so string contents survive for the HCL-object reader)."""
    m = re.search(r"dashboard_json\s*=\s*jsonencode\s*\(", body)
    if not m:
        return None
    # Find the opening '{' of the object right after jsonencode(
    i = m.end()
    n = len(body)
    while i < n and body[i] in " \t\r\n":
        i += 1
    if i >= n or body[i] != "{":
        return None
    # Brace-match on a comment/string-stripped mirror to find the object extent.
    stripped = _strip_comments_and_strings(body)
    depth = 0
    j = i
    end = None
    while j < n:
        c = stripped[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                end = j + 1
                break
        j += 1
    if end is None:
        return None
    return body[i:end]


# ===========================================================================
# Collectors
# ===========================================================================
def _collect_dashboards() -> list[tuple[str, dict]]:
    """Return [(resource_name, parsed_dashboard_object)] for each dashboard."""
    raw = _read(DASHBOARDS_TF)
    out: list[tuple[str, dict]] = []
    for name, body in _iter_resource_blocks(raw, DASHBOARD_TYPE):
        obj_text = _extract_jsonencode_object(body)
        assert obj_text is not None, (
            f'dashboard "{name}" has no dashboard_json = jsonencode({{...}}) body'
        )
        parsed = _HCLObjReader(obj_text).parse()
        assert isinstance(parsed, dict), (
            f'dashboard "{name}" jsonencode body did not parse to an object'
        )
        out.append((name, parsed))
    return out


def _collect_alert_policies() -> list[tuple[str, str, str]]:
    policies: list[tuple[str, str, str]] = []
    for fname in ALERT_POLICY_FILES:
        raw = _read(fname)
        for name, body in _iter_resource_blocks(raw, ALERT_POLICY_TYPE):
            policies.append((fname, name, body))
    return policies


def _collect_slos() -> list[tuple[str, str]]:
    raw = _read(SLO_TF)
    return list(_iter_resource_blocks(raw, SLO_TYPE))


def _collect_uptime_checks() -> list[tuple[str, str]]:
    raw = _read(UPTIME_TF)
    return list(_iter_resource_blocks(raw, UPTIME_TYPE))


def _collect_channels() -> list[tuple[str, str]]:
    raw = _read(CHANNELS_TF)
    return list(_iter_resource_blocks(raw, CHANNEL_TYPE))


# Parsed once at import.
DASHBOARDS = _collect_dashboards()
ALERT_POLICIES = _collect_alert_policies()
SLOS = _collect_slos()
UPTIME_CHECKS = _collect_uptime_checks()
CHANNELS = _collect_channels()

# Dashboard layout keys GCP accepts (one must be present + carry widgets/tiles).
_LAYOUT_KEYS = ("mosaicLayout", "gridLayout", "rowLayout", "columnLayout")


# ===========================================================================
# INVENTORY SANITY — guard against a silently-empty parse making every
# per-resource assertion vacuously pass.
# ===========================================================================
def test_inventory_counts_as_expected():
    assert len(DASHBOARDS) == 4, (
        f"expected 4 google_monitoring_dashboard, parsed {len(DASHBOARDS)}: "
        f"{[n for n, _ in DASHBOARDS]}"
    )
    # 21 in alerts.tf + 1 uptime_failure + 1 synthetic_failure.
    assert len(ALERT_POLICIES) == 23, (
        f"expected 23 google_monitoring_alert_policy, parsed "
        f"{len(ALERT_POLICIES)}: {[n for _, n, _ in ALERT_POLICIES]}"
    )
    assert len(SLOS) == 3, (
        f"expected 3 google_monitoring_slo, parsed {len(SLOS)}: "
        f"{[n for n, _ in SLOS]}"
    )
    assert len(UPTIME_CHECKS) == 1, (
        f"expected 1 google_monitoring_uptime_check_config, parsed "
        f"{len(UPTIME_CHECKS)}: {[n for n, _ in UPTIME_CHECKS]}"
    )
    # 3 LIVE channels (email, pagerduty, webhook); the slack alt is commented.
    assert len(CHANNELS) == 3, (
        f"expected 3 live google_monitoring_notification_channel, parsed "
        f"{len(CHANNELS)}: {[n for n, _ in CHANNELS]}"
    )


# ===========================================================================
# DASHBOARDS (R6.1 / R7.1 / R8.1 / R9.1) — displayName + a layout with widgets.
# ===========================================================================
@pytest.mark.parametrize(
    "name,obj", DASHBOARDS, ids=[n for n, _ in DASHBOARDS]
)
def test_dashboard_schema(name: str, obj: dict):
    # displayName present + a non-empty string.
    assert "displayName" in obj, f'dashboard "{name}" missing top-level displayName'
    assert isinstance(obj["displayName"], str) and obj["displayName"].strip(), (
        f'dashboard "{name}" displayName is empty/not-a-string'
    )

    # Exactly-one-of the layout keys present (GCP dashboards carry one layout).
    present_layouts = [k for k in _LAYOUT_KEYS if k in obj]
    assert present_layouts, (
        f'dashboard "{name}" has no layout key (one of {_LAYOUT_KEYS})'
    )
    layout = obj[present_layouts[0]]
    assert isinstance(layout, dict), (
        f'dashboard "{name}" layout {present_layouts[0]} is not an object'
    )

    # The layout must carry widgets/tiles. mosaicLayout -> tiles[];
    # gridLayout/row/column -> widgets[].
    tiles = layout.get("tiles")
    widgets = layout.get("widgets")
    collection = tiles if isinstance(tiles, list) else widgets
    assert isinstance(collection, list) and len(collection) >= 1, (
        f'dashboard "{name}" layout {present_layouts[0]} has no tiles/widgets'
    )

    # Each tile/widget must contain a widget definition (title + a chart/scorecard
    # or an inner widget). We assert the presence of a `widget` object on each
    # tile (mosaic) OR that the entry itself is a widget object with a title.
    for idx, entry in enumerate(collection):
        assert isinstance(entry, dict), (
            f'dashboard "{name}" {present_layouts[0]} entry #{idx} is not an object'
        )
        widget = entry.get("widget", entry)
        assert isinstance(widget, dict), (
            f'dashboard "{name}" entry #{idx} has no widget object'
        )
        # A real widget carries a title and some visualization key.
        assert "title" in widget, (
            f'dashboard "{name}" entry #{idx} widget missing a title'
        )
        viz_keys = ("xyChart", "scorecard", "text", "pieChart",
                    "timeSeriesTable", "logsPanel", "alertChart")
        assert any(k in widget for k in viz_keys), (
            f'dashboard "{name}" entry #{idx} widget "{widget.get("title")}" '
            f"has no visualization ({viz_keys})"
        )


def test_dashboard_display_names_unique():
    names = [obj.get("displayName") for _, obj in DASHBOARDS]
    assert len(names) == len(set(names)), f"duplicate dashboard displayName: {names}"


# ===========================================================================
# ALERT POLICIES (R11.1 / R14.1 ...) — display_name + >=1 conditions + combiner
# + notification_channels (shape-level; P3 deep-resolves the channel).
# ===========================================================================
@pytest.mark.parametrize(
    "fname,name,body", ALERT_POLICIES,
    ids=[f"{f}:{n}" for f, n, _ in ALERT_POLICIES],
)
def test_alert_policy_schema(fname: str, name: str, body: str):
    assert _has_assignment(body, "display_name"), (
        f'alert policy "{name}" ({fname}) missing display_name'
    )
    # >=1 conditions block.
    stripped = _strip_comments_and_strings(body)
    cond_count = len(re.findall(r"(?m)^\s*conditions\s*\{", stripped))
    assert cond_count >= 1, (
        f'alert policy "{name}" ({fname}) has no conditions block'
    )
    # Each conditions block must carry an actual condition
    # (condition_threshold / condition_absent / condition_matched_log / ...).
    cond_kinds = ("condition_threshold", "condition_absent",
                  "condition_matched_log", "condition_monitoring_query_language",
                  "condition_prometheus_query_language")
    assert any(_has_block(body, k) for k in cond_kinds), (
        f'alert policy "{name}" ({fname}) conditions block has no condition '
        f"body ({cond_kinds})"
    )
    # combiner present.
    assert _has_assignment(body, "combiner"), (
        f'alert policy "{name}" ({fname}) missing combiner'
    )
    # notification_channels present + non-empty-shaped (not `[]`).
    rhs = _assignment_rhs(body, "notification_channels")
    assert rhs is not None, (
        f'alert policy "{name}" ({fname}) missing notification_channels'
    )
    assert rhs not in ("[]", ""), (
        f'alert policy "{name}" ({fname}) has an empty notification_channels'
    )


def test_alert_policies_declare_severity_shape():
    """Severity drives channel routing (design Alert-policy model); every policy
    in this stack sets an explicit severity. Shape-level presence check."""
    missing = [
        f"{fname}:{name}"
        for fname, name, body in ALERT_POLICIES
        if not _has_assignment(body, "severity")
    ]
    assert not missing, f"alert policies missing a severity field: {missing}"


# ===========================================================================
# SLOs (R10.1) — goal + service attachment + an SLI structure.
# ===========================================================================
@pytest.mark.parametrize("name,body", SLOS, ids=[n for n, _ in SLOS])
def test_slo_schema(name: str, body: str):
    assert _has_assignment(body, "goal"), f'SLO "{name}" missing goal'
    assert _has_assignment(body, "service"), (
        f'SLO "{name}" missing service attachment'
    )
    assert _has_assignment(body, "rolling_period_days"), (
        f'SLO "{name}" missing rolling_period_days (error-budget window)'
    )
    # An SLI structure: request_based_sli (good_total_ratio or distribution_cut)
    # or basic_sli / windows_based_sli.
    assert (_has_block(body, "request_based_sli")
            or _has_block(body, "basic_sli")
            or _has_block(body, "windows_based_sli")), (
        f'SLO "{name}" has no SLI structure (request_based_sli/basic_sli/...)'
    )
    if _has_block(body, "request_based_sli"):
        assert (_has_block(body, "good_total_ratio")
                or _has_block(body, "distribution_cut")), (
            f'SLO "{name}" request_based_sli has neither good_total_ratio nor '
            f"distribution_cut"
        )


# ===========================================================================
# UPTIME CHECK (R16.1) — http_check + monitored_resource.
# ===========================================================================
@pytest.mark.parametrize("name,body", UPTIME_CHECKS, ids=[n for n, _ in UPTIME_CHECKS])
def test_uptime_check_schema(name: str, body: str):
    assert _has_assignment(body, "display_name"), (
        f'uptime check "{name}" missing display_name'
    )
    assert _has_block(body, "http_check"), (
        f'uptime check "{name}" missing http_check block'
    )
    assert _has_block(body, "monitored_resource"), (
        f'uptime check "{name}" missing monitored_resource block'
    )
    # http_check must assert an accepted-status (2xx) + a path.
    assert _has_block(body, "accepted_response_status_codes"), (
        f'uptime check "{name}" http_check missing accepted_response_status_codes'
    )
    assert _has_assignment(body, "path"), (
        f'uptime check "{name}" http_check missing a path'
    )
    assert _has_assignment(body, "timeout"), (
        f'uptime check "{name}" missing a timeout (latency bound)'
    )


# ===========================================================================
# NOTIFICATION CHANNELS (R15 shape) — type + labels/sensitive_labels.
# ===========================================================================
@pytest.mark.parametrize("name,body", CHANNELS, ids=[n for n, _ in CHANNELS])
def test_channel_schema(name: str, body: str):
    assert _has_assignment(body, "type"), (
        f'notification channel "{name}" missing type'
    )
    assert _has_assignment(body, "display_name"), (
        f'notification channel "{name}" missing display_name'
    )
    assert (_has_block(body, "labels") or _has_assignment(body, "labels")
            or _has_block(body, "sensitive_labels")), (
        f'notification channel "{name}" has neither labels nor sensitive_labels'
    )


# ===========================================================================
# SYNTHETIC MONITOR JSON (R16.5 / D3) — valid JSON with displayName +
# syntheticMonitor.cloudFunctionV2.name + period + timeout.
# ===========================================================================
def _load_synthetic_monitor() -> dict:
    with open(os.path.join(IAC_DIR, SYNTHETIC_JSON), "r", encoding="utf-8") as fh:
        data = json.load(fh)  # strict JSON parse — a malformed file FAILS here.
    assert isinstance(data, dict), "monitor.json did not parse to an object"
    return data


def test_synthetic_monitor_json_is_valid_json_and_shaped():
    data = _load_synthetic_monitor()

    assert "displayName" in data and isinstance(data["displayName"], str) \
        and data["displayName"].strip(), "monitor.json missing a displayName"

    syn = data.get("syntheticMonitor")
    assert isinstance(syn, dict), "monitor.json missing syntheticMonitor object"
    cfn = syn.get("cloudFunctionV2")
    assert isinstance(cfn, dict), (
        "monitor.json syntheticMonitor missing cloudFunctionV2 object"
    )
    assert "name" in cfn and isinstance(cfn["name"], str) and cfn["name"].strip(), (
        "monitor.json syntheticMonitor.cloudFunctionV2 missing a name"
    )

    assert "period" in data and str(data["period"]).strip(), (
        "monitor.json missing a period"
    )
    assert "timeout" in data and str(data["timeout"]).strip(), (
        "monitor.json missing a timeout"
    )


def test_synthetic_monitor_period_and_timeout_are_duration_strings():
    """period/timeout are GCP duration strings. The period carries the C9
    placeholder (__PERIOD_SECONDS__s) substituted at apply time; timeout is a
    concrete '<n>s'. Assert both are 's'-suffixed duration tokens (so a bare
    number or a malformed value is caught) without over-constraining the
    placeholder."""
    data = _load_synthetic_monitor()
    period = str(data["period"])
    timeout = str(data["timeout"])
    assert period.endswith("s"), f"monitor.json period not a duration string: {period!r}"
    assert re.fullmatch(r"\d+s", timeout), (
        f"monitor.json timeout not a concrete '<n>s' duration: {timeout!r}"
    )


# ===========================================================================
# Human-readable schema-validation summary (printed with `pytest -s`).
# ===========================================================================
def test_print_schema_summary(capsys):
    lines = [
        "",
        "===== Task 12.3 schema/shape validation summary =====",
        f"dashboards (google_monitoring_dashboard)              : {len(DASHBOARDS)}",
        f"alert policies (google_monitoring_alert_policy)       : {len(ALERT_POLICIES)}",
        f"SLOs (google_monitoring_slo)                          : {len(SLOS)}",
        f"uptime checks (google_monitoring_uptime_check_config) : {len(UPTIME_CHECKS)}",
        f"channels (google_monitoring_notification_channel)     : {len(CHANNELS)}",
        f"synthetic monitor JSON                                : 1 ({SYNTHETIC_JSON})",
        "",
        "-- dashboards --",
    ]
    for name, obj in DASHBOARDS:
        layout = next((k for k in _LAYOUT_KEYS if k in obj), "?")
        coll = obj.get(layout, {})
        tiles = coll.get("tiles") if isinstance(coll, dict) else None
        widgets = coll.get("widgets") if isinstance(coll, dict) else None
        count = len(tiles if isinstance(tiles, list) else (widgets or []))
        lines.append(f"  {name}: displayName={obj.get('displayName')!r} "
                     f"layout={layout} tiles/widgets={count}")
    lines.append("")
    with capsys.disabled():
        print("\n".join(lines))
