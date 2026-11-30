# test_registry_resolution.py — Static IaC validation for design Property 4 (P4)
# =============================================================================
# Feature: gcp-observability
# Design Correctness Property 4 — "Every stakeholder-confirmed value resolves to
#   the single registry source":
#
#   For all numeric thresholds, SLO goals, retention periods, and bounds
#   referenced by an alert policy, SLO, uptime check, or retention resource, the
#   value is sourced from a variable defined in the single
#   Stakeholder_Confirmed_Value registry file (never an inline literal), and each
#   registry entry carries a documented confirmation marker.
#
#   Validates: Requirements 10.5.
#
# TASK 8.7 — Static IaC validation — registry resolution.
#
# -----------------------------------------------------------------------------
# WHAT THIS TEST DOES (per design Testing Strategy: "Static IaC test ... lightweight
# HCL text parse, runnable with gateway/.venv/bin/python + pytest; terraform may
# not be installed"):
#
#   1. Lightweight HCL text parse of the Terraform files under infra/observability
#      that carry TUNABLE thresholds: alerts.tf, slo.tf, uptime.tf, synthetic.tf,
#      logging.tf.
#   2. Extract every threshold-bearing field:
#        * google_monitoring_alert_policy   -> condition_threshold.threshold_value
#                                             (+ var-sourced `duration` windows)
#        * google_monitoring_slo            -> goal, distribution_cut.range.max
#        * google_monitoring_uptime_check_config -> timeout
#        * google_logging_project_bucket_config  -> retention_days
#   3. Classify each extracted value as EITHER:
#        (a) REGISTRY-RESOLVED — the value is a `var.*` (or a `local.*` that is
#            provably derived from a `var.*`), i.e. it resolves from the C9
#            Stakeholder_Confirmed_Value registry; OR
#        (b) ALLOWED-STRUCTURAL — a small, EXPLICIT, documented allowlist of fixed
#            structural boundaries the alert authors intentionally hardcoded
#            (0/1 gauge-domain bounds, ">0" first-occurrence/any-drop boundaries,
#            and uptime/count structural bounds). These are NOT stakeholder
#            tunables, so P4 does not require them to be registry vars.
#      Any value that is a bare numeric literal and is NOT on the structural
#      allowlist is a P4 VIOLATION (an inline tunable that escaped the registry).
#   4. For every REGISTRY-RESOLVED var.* used as a threshold, assert the variable
#      is (i) DECLARED in variables.tf and (ii) ASSIGNED in values.auto.tfvars
#      with a `confirmed = <true|false>` marker.
#
# NO terraform binary is required — this is a pure text/regex parse of the HCL,
# matching the sibling P3 static-IaC approach and the design's testability-honesty
# note that pre-apply confidence comes from parsing the IaC.
# =============================================================================

from __future__ import annotations

import re
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Paths — this test lives IN infra/observability next to the .tf it validates.
# ---------------------------------------------------------------------------
HERE = Path(__file__).resolve().parent

ALERTS_TF = HERE / "alerts.tf"
SLO_TF = HERE / "slo.tf"
UPTIME_TF = HERE / "uptime.tf"
SYNTHETIC_TF = HERE / "synthetic.tf"
LOGGING_TF = HERE / "logging.tf"
VARIABLES_TF = HERE / "variables.tf"
VALUES_TFVARS = HERE / "values.auto.tfvars"

# The threshold-bearing Terraform files Property 4 ranges over.
THRESHOLD_FILES = [ALERTS_TF, SLO_TF, UPTIME_TF, SYNTHETIC_TF, LOGGING_TF]


# =============================================================================
# ALLOWLIST — intentional fixed structural boundaries (NOT C9 tunables).
# =============================================================================
# The alert authors documented a small set of INTENTIONAL fixed structural
# boundaries in the HCL comments. These are NOT Stakeholder_Confirmed_Values
# (there is no number to tune — the boundary is defined by the metric's own
# semantics or by a requirement's exact "first occurrence / any drop" wording),
# so Property 4 explicitly PERMITS them as inline literals. Each entry below is
# keyed by the Terraform resource name and records WHY the literal is permitted.
#
# A structural literal is only accepted when BOTH:
#   (1) the resource name is in this allowlist, AND
#   (2) the literal value matches one of the allowed values for that resource.
# This is a tight allowlist: a *new* bare literal in an un-listed resource (or a
# non-structural value in a listed one) still fails P4, catching a tunable that
# slipped past the registry.
#
# Categories (from the implementation comments):
#   * "> 0" first-occurrence / any-increase / any-drop boundaries  -> literal 0
#     (COMPARISON_GT 0): MCP audit dropped (R13.3 "greater than 0"), kill-switch
#     increase (R12.5 "increases"), LB backend serving-5xx (R14.1 "any unhealthy
#     backend"), autoscaler actively-at-capacity floor (R14.2 — the TUNABLE is
#     the sustain WINDOW var.mig_max_sustained_window_s, not this 0 floor), and
#     the synthetic-failure "any failed run" boundary (design P6).
#   * boolean / health-gauge 0/1 false-encoding and MIG zero-healthy -> literal 1
#     (COMPARISON_LT 1 == "fell to 0 == false / no instances / scrape down"):
#     firewall_enabled, enforcement_mode (expected-mode series), config_sync_
#     loaded, policy_cache_loaded, policy_cache_version minimum integer STEP,
#     Prometheus `up` gauge for backing-store exporters, and MIG size < 1.
#   * uptime structural COUNT_FALSE region bound -> literal 1 (COMPARISON_GT 1 ==
#     "failed from more than one checker region", a structural multi-region
#     quorum, not a tunable).
#
# The unhandled-error signature policy uses `var.unhandled_error_count_5m - 1`
# (a var-DERIVED expression), so it is REGISTRY-RESOLVED, not structural — it is
# deliberately NOT in this allowlist.
# -----------------------------------------------------------------------------
STRUCTURAL_ALLOWLIST: dict[str, dict] = {
    # --- R12 health-posture boolean gauges (0/1 false-encoding): LT 1 ---------
    "posture_firewall_disabled": {
        "allowed": {1.0},
        "why": "amf_health_firewall_enabled is a 0/1 boolean gauge; '< 1' means "
        "the firewall fell to 0 (disabled). The 1 is the gauge's own true/false "
        "encoding, not a tunable (R12.1).",
    },
    "posture_enforcement_mode_changed": {
        "allowed": {1.0},
        "why": "amf_health_enforcement_mode{mode=expected} is 1 for the active "
        "mode, 0 otherwise; '< 1' means the EXPECTED mode is no longer active. "
        "The 1 is the gauge's current-mode encoding; the tunable is the expected "
        "mode var.enforcement_mode_expected in the filter (R12.2).",
    },
    "posture_config_sync_not_loaded": {
        "allowed": {1.0},
        "why": "amf_health_config_sync_loaded is a 0/1 boolean gauge; '< 1' == "
        "config sync not loaded. 1 is the 0/1 false encoding, not a tunable "
        "(R12.3).",
    },
    "posture_policy_cache_not_loaded": {
        "allowed": {1.0},
        "why": "amf_health_policy_cache_loaded is a 0/1 boolean gauge; '< 1' == "
        "no policy cache loaded. 1 is the 0/1 false encoding (R12.4 part 1). The "
        "staleness WINDOW tunable lives in the sibling version-stale policy.",
    },
    "posture_policy_cache_version_stale": {
        "allowed": {1.0},
        "why": "policy_cache_version advances by >=1 per update; ALIGN_DELTA '< 1' "
        "over the window == it did not advance (stale). The 1 is the minimum "
        "integer version STEP, not a tunable; the TUNABLE is the window "
        "var.policy_cache_staleness_s (checked separately as a var-sourced "
        "duration) (R12.4 part 2).",
    },
    "posture_kill_switch_triggered": {
        "allowed": {0.0},
        "why": "amf_gateway_kill_switch_triggers_total counter DELTA '> 0' == the "
        "kill switch triggered at least once. R12.5 says 'increases' (no number); "
        "0 is the any-increase boundary of a counter, not a tunable.",
    },
    # --- R13 dependency/saturation structural bounds --------------------------
    "gateway_mcp_audit_dropped": {
        "allowed": {0.0},
        "why": "amf_gateway_mcp_audit_dropped_total '> 0'. R13.3 mandates the "
        "EXACT boundary 'greater than 0' (any dropped audit record is actionable); "
        "a fixed requirement boundary, not a stakeholder tunable.",
    },
    "backing_store_dependency_down": {
        "allowed": {1.0},
        "why": "Prometheus `up` gauge is 0/1 (0 = scrape unreachable); '< 1' == "
        "dependency down. The 1/0 are the fixed semantics of the `up` gauge, not "
        "a tunable threshold (R13.1 dependency-availability complement).",
    },
    # --- R14 infrastructure / endpoint structural bounds ----------------------
    "lb_backend_unhealthy": {
        "allowed": {0.0},
        "why": "LB backend serving-5xx rate '> 0' == any unhealthy backend "
        "actively serving errors. R14.1 'any unhealthy backend' is a structural "
        "zero bound, not a tunable percentage.",
    },
    "mig_zero_healthy": {
        "allowed": {1.0},
        "why": "MIG instance_group/size '< 1' == zero instances (hard outage). "
        "R14.2 'zero healthy instances' is a fixed zero-capacity condition, not a "
        "tunable.",
    },
    "mig_autoscaler_at_max_sustained": {
        "allowed": {0.0},
        "why": "Autoscaler capacity '> 0' is the structural 'actively at capacity' "
        "floor; the TUNABLE for R14.2 is the sustain WINDOW "
        "var.mig_max_sustained_window_s (checked as a var-sourced duration), not "
        "this 0 floor.",
    },
    # --- R16 external-verification structural bounds --------------------------
    "uptime_failure": {
        "allowed": {1.0},
        "why": "COUNT_FALSE '> 1' == the uptime probe failed from MORE THAN ONE "
        "checker region (a structural multi-region quorum so a single flaky probe "
        "does not page), not a tunable (R16.1/R14.4).",
    },
    "synthetic_failure": {
        "allowed": {0.0},
        "why": "COUNT_FALSE '> 0' == at least one synthetic run failed (design P6 "
        "any-failed-run boundary). The TUNABLE is the run PERIOD "
        "var.synthetic_check_period_s (checked as a var-sourced alignment "
        "window), not this 0 boundary (R16.5).",
    },
}

# -----------------------------------------------------------------------------
# SEMANTIC-CONSTANT LOCALS allowlist — a `local.X` whose value is a FIXED SLI/
# metric semantic (NOT derived from a var.* and NOT a tunable). Property 4 ranges
# over Stakeholder_Confirmed_VALUES; a quantity whose value IS its definition
# (not a knob anyone would tune) is not such a value. The ONE case here is the
# latency SLO's `goal`:
#
#   slo.tf: local.latency_slo_goal = 0.95
#
# "p95" is BY DEFINITION the 95th percentile, so the fraction-good target that
# expresses "p95 <= bound" is exactly 0.95 — a fixed semantic constant, not a
# tunable. The TUNABLE part of the latency SLO (the latency BOUND itself) IS
# registry-sourced: var.latency_slo_p95_seconds flows into distribution_cut
# range.max (verified separately as a registry-resolved threshold). slo.tf
# documents this split explicitly. We allow this derived-local goal ONLY because
# it is on this tight allowlist; any OTHER non-var-derived local used as a
# threshold still fails P4.
SEMANTIC_CONSTANT_LOCALS: dict[str, dict] = {
    "latency_slo_goal": {
        "allowed": {0.95},
        "why": "0.95 is the fixed semantic meaning of a p95 SLI (95th percentile), "
        "not a tunable. The latency SLO's TUNABLE is the bound "
        "var.latency_slo_p95_seconds (-> distribution_cut range.max), which IS "
        "registry-resolved. slo.tf documents this split (R10.2).",
    },
}


def _local_literal_value(tf_name: str, local_name: str):
    """Return the float value of a local defined as a bare numeric literal in
    `tf_name`, or None if it is not a bare literal (e.g. var-derived)."""
    defs_text = _strip_comments((HERE / tf_name).read_text(encoding="utf-8"))
    for block in _LOCALS_BLOCK_RE.finditer(defs_text):
        for m in re.finditer(
            rf"(?m)^\s*{re.escape(local_name)}\s*=\s*(.+?)\s*$", block.group("body")
        ):
            rhs = m.group(1).strip()
            if _PURE_NUMBER_RE.match(rhs):
                return float(rhs)
    return None


# =============================================================================
# HCL parsing helpers (lightweight text parse — no terraform binary needed)
# =============================================================================

# A top-level resource block:  resource "TYPE" "NAME" {  ...balanced braces... }
_RESOURCE_HEADER_RE = re.compile(
    r'resource\s+"(?P<type>[A-Za-z0-9_]+)"\s+"(?P<name>[A-Za-z0-9_]+)"\s*\{'
)


def _strip_comments(text: str) -> str:
    """Remove '#' and '//' line comments so a literal inside a comment is never
    parsed as a real threshold. Block heredocs/strings are left intact; we only
    ever match structural `key = value` lines, and the fields we read
    (threshold_value / goal / timeout / retention_days / duration) are never
    legitimately inside a quoted string value we care about."""
    out_lines = []
    for line in text.splitlines():
        # Strip a trailing/inline comment, but do NOT strip a '#' that sits
        # inside a quoted string (none of the keys we parse do that).
        # Simple approach: cut at the first '#' or '//' not preceded by a quote
        # on that line. The HCL here uses leading-'#' comments and trailing
        # '# ...' annotations, so a plain split is sufficient and safe.
        hash_idx = line.find("#")
        slash_idx = line.find("//")
        cut = min([i for i in (hash_idx, slash_idx) if i != -1], default=-1)
        if cut != -1:
            line = line[:cut]
        out_lines.append(line)
    return "\n".join(out_lines)


def _iter_resource_blocks(text: str):
    """Yield (resource_type, resource_name, block_body) for every top-level
    `resource` block, using brace-balancing to find the body extent."""
    for m in _RESOURCE_HEADER_RE.finditer(text):
        start = m.end()  # just past the opening '{'
        depth = 1
        i = start
        n = len(text)
        while i < n and depth > 0:
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        body = text[start : i - 1]
        yield m.group("type"), m.group("name"), body


# key = value   (value may be a var ref, a local ref, an expression, a number,
# or a "....s" duration string). Captures the raw RHS up to end-of-line.
def _assignments(body: str, key: str):
    """Yield each raw right-hand-side string for `key = <rhs>` in the body."""
    rhs_re = re.compile(rf'(?m)^\s*{re.escape(key)}\s*=\s*(?P<rhs>.+?)\s*$')
    for m in rhs_re.finditer(body):
        yield m.group("rhs").strip()


_PURE_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_VAR_REF_RE = re.compile(r"\bvar\.[A-Za-z0-9_]+\b")
_LOCAL_REF_RE = re.compile(r"\blocal\.[A-Za-z0-9_]+\b")
# A duration string wholly derived from a var, e.g. "${var.policy_cache_staleness_s}s"
_VAR_DURATION_RE = re.compile(r'^"\$\{var\.[A-Za-z0-9_]+\}s"$')


class Threshold:
    """One extracted threshold-bearing value from the IaC."""

    def __init__(self, file: str, resource: str, field: str, raw: str):
        self.file = file
        self.resource = resource
        self.field = field
        self.raw = raw

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"<{self.file}:{self.resource}.{self.field} = {self.raw!r}>"


def _var_names(raw: str) -> set[str]:
    return {ref.split(".", 1)[1] for ref in _VAR_REF_RE.findall(raw)}


def _local_names(raw: str) -> set[str]:
    return {ref.split(".", 1)[1] for ref in _LOCAL_REF_RE.findall(raw)}


# =============================================================================
# Extraction — collect every threshold the four resource kinds carry.
# =============================================================================

def _collect_thresholds() -> list[Threshold]:
    thresholds: list[Threshold] = []

    for tf in THRESHOLD_FILES:
        assert tf.exists(), f"expected Terraform file missing: {tf}"
        raw_text = tf.read_text(encoding="utf-8")
        text = _strip_comments(raw_text)
        fname = tf.name

        for rtype, rname, body in _iter_resource_blocks(text):
            if rtype == "google_monitoring_alert_policy":
                # Every condition_threshold.threshold_value in the policy.
                for rhs in _assignments(body, "threshold_value"):
                    thresholds.append(Threshold(fname, rname, "threshold_value", rhs))
                # var-SOURCED evaluation/duration windows are ALSO registry-
                # resolved tunables (e.g. var.policy_cache_staleness_s,
                # var.mig_max_sustained_window_s). A plain "300s"/"60s"/"0s"
                # literal duration is a fixed evaluation cadence (not a
                # stakeholder tunable) and is ignored; only var-derived
                # durations are tracked as registry-resolved.
                for rhs in _assignments(body, "duration"):
                    if _VAR_DURATION_RE.match(rhs):
                        thresholds.append(Threshold(fname, rname, "duration", rhs))

            elif rtype == "google_monitoring_slo":
                for rhs in _assignments(body, "goal"):
                    thresholds.append(Threshold(fname, rname, "goal", rhs))
                for rhs in _assignments(body, "max"):  # distribution_cut range max
                    thresholds.append(Threshold(fname, rname, "range.max", rhs))

            elif rtype == "google_monitoring_uptime_check_config":
                for rhs in _assignments(body, "timeout"):
                    thresholds.append(Threshold(fname, rname, "timeout", rhs))

            elif rtype == "google_logging_project_bucket_config":
                for rhs in _assignments(body, "retention_days"):
                    thresholds.append(Threshold(fname, rname, "retention_days", rhs))

    return thresholds


def _classify(th: Threshold) -> str:
    """Return one of: 'registry' (resolves from a var.*/var-derived local),
    'structural' (allowed fixed boundary), or 'violation' (bare inline literal
    that is NOT an allowed structural boundary)."""
    raw = th.raw

    # (a) directly or expression-wise references a var.*  -> registry-resolved.
    if _VAR_REF_RE.search(raw):
        return "registry"

    # (a') references a local.* that is derived from a var.* -> registry-resolved
    #      (resolved against slo.tf / alerts.tf locals below).
    if _LOCAL_REF_RE.search(raw):
        return "registry-local"

    # (b) a bare numeric literal: allowed only if the resource is on the
    #     structural allowlist AND the value matches an allowed structural bound.
    if _PURE_NUMBER_RE.match(raw):
        return "structural-candidate"

    # Anything else (an unexpected shape) is treated as needing review.
    return "unknown"


# =============================================================================
# Local-derivation resolution: a `local.X` threshold is registry-resolved iff
# the local's definition (in the same file) is derived from a var.*.
# =============================================================================

_LOCALS_BLOCK_RE = re.compile(r"(?ms)^\s*locals\s*\{(?P<body>.*?)^\s*\}")


def _locals_derived_from_var(tf: Path) -> dict[str, bool]:
    """Map each `local.<name>` defined in `tf` to whether its RHS references a
    var.* (possibly transitively through another local in the same file)."""
    text = _strip_comments(tf.read_text(encoding="utf-8"))
    defs: dict[str, str] = {}
    for block in _LOCALS_BLOCK_RE.finditer(text):
        body = block.group("body")
        for m in re.finditer(r"(?m)^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$", body):
            defs[m.group(1)] = m.group(2)

    resolved: dict[str, bool] = {}

    def derives(name: str, seen: set[str]) -> bool:
        if name in seen:
            return False
        seen.add(name)
        rhs = defs.get(name)
        if rhs is None:
            return False
        if _VAR_REF_RE.search(rhs):
            return True
        return any(derives(n, seen) for n in _local_names(rhs))

    for name in defs:
        resolved[name] = derives(name, set())
    return resolved


# =============================================================================
# Registry (variables.tf + values.auto.tfvars) parsing.
# =============================================================================

def _declared_variables() -> set[str]:
    text = VARIABLES_TF.read_text(encoding="utf-8")
    return set(re.findall(r'(?m)^\s*variable\s+"([A-Za-z0-9_]+)"\s*\{', text))


def _tfvars_assignments_with_confirmed() -> dict[str, bool]:
    """Parse values.auto.tfvars -> {var_name: has_confirmed_marker}. The registry
    convention (VALUES.md / values.auto.tfvars header) is a trailing
    `confirmed = <true|false>` comment on each assignment line."""
    out: dict[str, bool] = {}
    for raw_line in VALUES_TFVARS.read_text(encoding="utf-8").splitlines():
        # An assignment line looks like:  name = value   # ... confirmed = false
        m = re.match(r'^\s*([A-Za-z0-9_]+)\s*=\s*', raw_line)
        if not m:
            continue
        name = m.group(1)
        has_confirmed = re.search(r"confirmed\s*=\s*(true|false)", raw_line) is not None
        out[name] = has_confirmed
    return out


# =============================================================================
# Module-level computed fixtures (parsed once).
# =============================================================================

_THRESHOLDS = _collect_thresholds()
_DECLARED_VARS = _declared_variables()
_TFVARS = _tfvars_assignments_with_confirmed()
_LOCALS_DERIVED: dict[str, dict[str, bool]] = {
    SLO_TF.name: _locals_derived_from_var(SLO_TF),
    ALERTS_TF.name: _locals_derived_from_var(ALERTS_TF),
}


def _is_structural_ok(th: Threshold) -> bool:
    entry = STRUCTURAL_ALLOWLIST.get(th.resource)
    if entry is None:
        return False
    try:
        val = float(th.raw)
    except ValueError:
        return False
    return val in entry["allowed"]


def _final_class(th: Threshold) -> str:
    c = _classify(th)
    if c == "registry":
        return "registry"
    if c == "registry-local":
        derived = _LOCALS_DERIVED.get(th.file, {})
        names = _local_names(th.raw)
        # Registry-resolved iff every referenced local derives from a var.*.
        if names and all(derived.get(n, False) for n in names):
            return "registry"
        # Otherwise: a non-var-derived local is allowed ONLY if it is a listed
        # fixed semantic constant whose literal value matches the allowlist.
        if names and all(
            n in SEMANTIC_CONSTANT_LOCALS
            and _local_literal_value(th.file, n) in SEMANTIC_CONSTANT_LOCALS[n]["allowed"]
            for n in names
        ):
            return "structural"
        return "violation"
    if c == "structural-candidate":
        return "structural" if _is_structural_ok(th) else "violation"
    return "violation"


# =============================================================================
# TESTS
# =============================================================================

def test_threshold_inventory_nonempty():
    """Sanity: the parse actually found the threshold-bearing resources (guards
    against a silently-empty parse making every assertion vacuously pass)."""
    assert _THRESHOLDS, "no thresholds parsed from the Terraform files"
    resources = {t.resource for t in _THRESHOLDS}
    # A representative spread across the four resource kinds must be present.
    for expected in (
        "gateway_5xx_rate_high",          # alert, var-resolved
        "availability",                   # SLO goal, var-resolved
        "latency",                        # SLO goal (local) + range.max (var)
        "public_gw_health",               # uptime timeout, var-resolved
        "default_retention",              # retention_days, var-resolved
        "posture_firewall_disabled",      # structural boolean gauge
        "gateway_mcp_audit_dropped",      # structural ">0" boundary
    ):
        assert expected in resources, f"expected resource {expected!r} not parsed"


def test_no_inline_literal_tunables_p4():
    """P4 core: every extracted threshold is EITHER registry-resolved OR an
    explicitly-allowed fixed structural boundary. A bare numeric literal that is
    not on the structural allowlist is an inline tunable that escaped the C9
    registry — a Property 4 violation."""
    violations = []
    for th in _THRESHOLDS:
        if _final_class(th) == "violation":
            violations.append(
                f"  {th.file}: resource {th.resource!r} field {th.field} = {th.raw!r} "
                f"(bare literal, not a var.* and not an allowed structural boundary)"
            )
    assert not violations, (
        "Property 4 VIOLATION — inline tunable threshold(s) not sourced from the "
        "C9 registry (values.auto.tfvars) and not on the documented structural "
        "allowlist:\n" + "\n".join(violations)
    )


def test_registry_vars_declared_and_confirmed_p4():
    """P4 second half: every var.* used as a threshold is DECLARED in
    variables.tf AND ASSIGNED in values.auto.tfvars with a `confirmed` marker."""
    # Gather every var name referenced by a registry-resolved threshold,
    # including vars reached transitively through a derived local.
    used_vars: set[str] = set()
    for th in _THRESHOLDS:
        if _final_class(th) != "registry":
            continue
        used_vars |= _var_names(th.raw)
        for lname in _local_names(th.raw):
            # pull the var(s) the local derives from
            defs_text = _strip_comments((HERE / th.file).read_text(encoding="utf-8"))
            for block in _LOCALS_BLOCK_RE.finditer(defs_text):
                for m in re.finditer(
                    rf"(?m)^\s*{re.escape(lname)}\s*=\s*(.+?)\s*$", block.group("body")
                ):
                    used_vars |= _var_names(m.group(1))

    assert used_vars, "no registry-resolved threshold vars found (unexpected)"

    missing_decl = sorted(v for v in used_vars if v not in _DECLARED_VARS)
    assert not missing_decl, (
        "Property 4 VIOLATION — threshold var.* not DECLARED in variables.tf: "
        + ", ".join(missing_decl)
    )

    missing_binding = sorted(v for v in used_vars if v not in _TFVARS)
    assert not missing_binding, (
        "Property 4 VIOLATION — threshold var.* not ASSIGNED in "
        "values.auto.tfvars (C9 registry): " + ", ".join(missing_binding)
    )

    missing_confirmed = sorted(
        v for v in used_vars if _TFVARS.get(v) is not True
    )
    assert not missing_confirmed, (
        "Property 4 VIOLATION — C9 registry entry missing a `confirmed = "
        "<true|false>` marker for: " + ", ".join(missing_confirmed)
    )


def test_structural_literals_are_on_allowlist_only():
    """Defense-in-depth: every bare numeric literal that we ACCEPT must be
    accepted because it is on the explicit structural allowlist (not because the
    classifier silently passed it). This asserts the allowlist is actually doing
    the gating."""
    for th in _THRESHOLDS:
        if _classify(th) == "structural-candidate":
            # A structural-candidate is only OK if the allowlist accepts it.
            assert _is_structural_ok(th), (
                f"structural literal not on allowlist: {th.file} {th.resource!r} "
                f"{th.field} = {th.raw!r}"
            )


def test_every_registry_var_binding_is_confirmed_consistent():
    """Each registry var used as a threshold has a 1:1 variables.tf declaration
    AND a values.auto.tfvars binding — i.e. the single-source-of-truth chain
    (declare -> bind -> confirm) is intact for the thresholds P4 ranges over."""
    for th in _THRESHOLDS:
        if _final_class(th) != "registry":
            continue
        for v in _var_names(th.raw):
            assert v in _DECLARED_VARS, f"{v} used in {th.resource} not declared"
            assert v in _TFVARS, f"{v} used in {th.resource} not bound in tfvars"


# =============================================================================
# Human-readable classification report (printed with `pytest -s`).
# =============================================================================

def test_print_classification_summary(capsys):
    """Not an assertion of behavior beyond the above — emits the P4
    classification breakdown (registry-resolved vs allowed-structural) so the
    task result is auditable."""
    registry = [t for t in _THRESHOLDS if _final_class(t) == "registry"]
    structural = [t for t in _THRESHOLDS if _final_class(t) == "structural"]
    violations = [t for t in _THRESHOLDS if _final_class(t) == "violation"]

    lines = [
        "",
        "===== Property 4 (registry-resolution) classification =====",
        f"total thresholds parsed : {len(_THRESHOLDS)}",
        f"  registry-resolved     : {len(registry)}",
        f"  allowed-structural    : {len(structural)}",
        f"  violations            : {len(violations)}",
        "",
        "-- registry-resolved (var.* / var-derived local / var-duration) --",
    ]
    for t in sorted(registry, key=lambda x: (x.file, x.resource, x.field)):
        lines.append(f"  [{t.file}] {t.resource}.{t.field} = {t.raw}")
    lines.append("")
    lines.append("-- allowed-structural (fixed boundaries, documented) --")
    for t in sorted(structural, key=lambda x: (x.file, x.resource, x.field)):
        if t.resource in STRUCTURAL_ALLOWLIST:
            why = STRUCTURAL_ALLOWLIST[t.resource]["why"]
        else:
            # semantic-constant local (e.g. latency_slo_goal)
            lname = next(iter(_local_names(t.raw)), "")
            why = SEMANTIC_CONSTANT_LOCALS.get(lname, {}).get("why", "semantic constant")
        lines.append(f"  [{t.file}] {t.resource}.{t.field} = {t.raw}  — {why[:70]}...")
    report = "\n".join(lines)
    print(report)

    with capsys.disabled():
        print(report)

    assert not violations
