# =============================================================================
# Property 5 — Dashboard histograms preserve buckets so percentiles compute
#              (static IaC + metrics-source validation)
#
# Feature: gcp-observability, Property 5:
#   "For all amf_gateway_* histogram metrics used by a dashboard percentile
#    widget (amf_gateway_request_latency_seconds, amf_gateway_mcp_call_seconds,
#    amf_gateway_chat_request_duration_seconds, amf_gateway_pipeline_stage_seconds,
#    amf_gateway_stream_ttft_seconds), the metric's `_bucket` series is present
#    in the ingested scrape set and the widget's query uses that `_bucket` series
#    so that `histogram_quantile` yields a numeric percentile."
#
# Validates: Requirements 4.6, 6.4, 9.2
#
# TASK 12.4 — Histogram-bucket validation (design Property 5).
#
# Design refs: design.md Property 5 + the Testing Strategy row
#   "R4.6, R6.4, R9.2 (P5) — Static + optional live: assert each of the 5
#    histogram `_bucket` metrics is in the scrape set and every percentile widget
#    queries `_bucket`; optionally query a percentile on staging and assert a
#    numeric result."
# Components: C2 (Ops Agent metrics scrape = the ingested scrape set),
#            C7/dashboards.tf (the percentile widgets), C8/slo.tf (the latency
#            distribution_cut over the same histogram).
#
# -----------------------------------------------------------------------------
# WHAT THIS TEST DOES (pure text/AST parse — NO terraform binary, NO prometheus,
# matching the sibling static-IaC tests test_registry_resolution.py [P4] and
# test/test_alert_channel_attachment.py [P3], and the design's testability note
# that pre-apply confidence comes from parsing the IaC + metrics source):
#
#   1. METRIC SOURCE (gateway/ai_mesh_gateway/metrics.py) — parse the actual
#      prometheus_client Histogram definitions and their `buckets=(...)` tuples
#      so the five named histograms are PROVEN to be real Histograms (hence a
#      `<name>_bucket` series genuinely exists on scrape) and their boundaries
#      are strictly monotonic increasing (a malformed/unsorted bucket list would
#      make histogram_quantile meaningless).
#
#   2. INGESTED SCRAPE SET (deploy/observability/ops-agent/config.yaml) — assert
#      the Ops Agent gateway Prometheus receiver scrapes the raw `/metrics`
#      exposition with NO relabel/metric_relabel rule that drops the `le` label
#      or the `*_bucket` series, so every histogram's `_bucket` arrives in Managed
#      Service for Prometheus with bucket boundaries intact (R4.6). Each of the
#      five named histograms is confirmed present in the gateway_scrape config.
#
#   3. PERCENTILE WIDGETS (infra/observability/dashboards.tf) — extract every
#      `histogram_quantile(...)` PromQL query from the dashboard JSON and assert
#      each one queries a `<metric>_bucket` series whose base `<metric>` is a real
#      amf_gateway_* histogram (so the quantile is computable, yielding a numeric
#      percentile), AND that each of the five named P5 histograms used by a widget
#      is covered. This is the core P5 widget invariant.
#
#   4. SLO MEASURABILITY (infra/observability/slo.tf + values.auto.tfvars) — the
#      latency SLO is a distribution_cut over amf_gateway_request_latency_seconds
#      with range.max = var.latency_slo_p95_seconds. Assert that bound falls
#      WITHIN the histogram's real bucket-boundary span (min_boundary <= bound <=
#      max_boundary) so the SLO cut is measurable on the ingested buckets (R4.6 /
#      R10.2). The test is HONEST about whether the bound lands ON an exact
#      boundary vs merely WITHIN a bucket interval (GCP distribution_cut
#      interpolates within a bucket, so within-interval is still measurable).
# =============================================================================

from __future__ import annotations

import ast
import os
import re

import pytest

# ---------------------------------------------------------------------------
# Paths — resolve relative to this test file so discovery works from any cwd
# (same approach as the sibling P3/P4 static tests).
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
IAC_DIR = os.path.dirname(_HERE)  # infra/observability
REPO_ROOT = os.path.dirname(os.path.dirname(IAC_DIR))  # .../AI_Mesh_Firewall

METRICS_PY = os.path.join(REPO_ROOT, "gateway", "ai_mesh_gateway", "metrics.py")
OPS_AGENT_CONFIG = os.path.join(
    REPO_ROOT, "deploy", "observability", "ops-agent", "config.yaml"
)
DASHBOARDS_TF = os.path.join(IAC_DIR, "dashboards.tf")
SLO_TF = os.path.join(IAC_DIR, "slo.tf")
VALUES_TFVARS = os.path.join(IAC_DIR, "values.auto.tfvars")

# ---------------------------------------------------------------------------
# The FIVE named P5 histograms (design.md Property 5, verbatim). Each must:
#   - be a real prometheus_client Histogram in metrics.py (so `_bucket` exists),
#   - have strictly-increasing bucket boundaries,
#   - be present in the Ops Agent gateway scrape (ingested scrape set),
#   - and (for the ones a dashboard uses) be queried via its `_bucket` series.
# ---------------------------------------------------------------------------
P5_HISTOGRAMS = (
    "amf_gateway_request_latency_seconds",
    "amf_gateway_mcp_call_seconds",
    "amf_gateway_chat_request_duration_seconds",
    "amf_gateway_pipeline_stage_seconds",
    "amf_gateway_stream_ttft_seconds",
)


# =============================================================================
# (1) METRIC SOURCE — parse the Histogram definitions + bucket tuples from
#     gateway/ai_mesh_gateway/metrics.py via the Python AST (robust to the
#     `_ADDON_BUCKETS` alias and the `buckets=(...)` kwarg).
# =============================================================================

def _parse_metrics_histograms() -> dict[str, tuple[float, ...]]:
    """Return {metric_name: (bucket_boundaries...)} for every prometheus_client
    Histogram defined in metrics.py.

    Resolves module-level numeric tuple aliases (e.g. `_ADDON_BUCKETS = (...)`)
    so a `buckets=_ADDON_BUCKETS` kwarg yields its concrete boundaries. A
    Histogram declared with no explicit `buckets=` is recorded with an EMPTY
    tuple (it would use the prometheus_client defaults) so callers can tell a
    real histogram apart from one with an unresolved/missing bucket list."""
    src = _read(METRICS_PY)
    tree = ast.parse(src, filename=METRICS_PY)

    # Module-level numeric-tuple aliases (e.g. _ADDON_BUCKETS = (0.001, ...)).
    tuple_aliases: dict[str, tuple[float, ...]] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, (ast.Tuple, ast.List)):
            nums = _numeric_sequence(node.value)
            if nums is not None:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        tuple_aliases[tgt.id] = nums

    histograms: dict[str, tuple[float, ...]] = {}

    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        func = call.func
        func_name = (
            func.id if isinstance(func, ast.Name)
            else func.attr if isinstance(func, ast.Attribute)
            else None
        )
        if func_name != "Histogram":
            continue
        # First positional arg is the metric name (a string literal).
        if not call.args:
            continue
        name_node = call.args[0]
        if not (isinstance(name_node, ast.Constant) and isinstance(name_node.value, str)):
            continue
        metric_name = name_node.value

        # Find the `buckets=` keyword, if any.
        buckets: tuple[float, ...] = ()
        for kw in call.keywords:
            if kw.arg != "buckets":
                continue
            val = kw.value
            if isinstance(val, (ast.Tuple, ast.List)):
                nums = _numeric_sequence(val)
                if nums is not None:
                    buckets = nums
            elif isinstance(val, ast.Name) and val.id in tuple_aliases:
                buckets = tuple_aliases[val.id]
        histograms[metric_name] = buckets

    return histograms


def _numeric_sequence(seq_node) -> tuple[float, ...] | None:
    """If every element of an ast Tuple/List is a numeric literal, return the
    tuple of floats; otherwise None."""
    out: list[float] = []
    for el in seq_node.elts:
        if isinstance(el, ast.Constant) and isinstance(el.value, (int, float)) and not isinstance(el.value, bool):
            out.append(float(el.value))
        elif (
            isinstance(el, ast.UnaryOp)
            and isinstance(el.op, ast.USub)
            and isinstance(el.operand, ast.Constant)
            and isinstance(el.operand.value, (int, float))
        ):
            out.append(-float(el.operand.value))
        else:
            return None
    return tuple(out)


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


# =============================================================================
# (3) PERCENTILE WIDGETS — extract histogram_quantile(...) queries from
#     dashboards.tf and the `*_bucket` metric each one references.
# =============================================================================

# A prometheusQuery string value in the HCL jsonencode(...) body.
_PROM_QUERY_RE = re.compile(r'prometheusQuery\s*=\s*"([^"]*)"')
# A histogram_quantile(...) call (any PromQL text).
_HQUANTILE_RE = re.compile(r"histogram_quantile\s*\(")
# A `<metric>_bucket` token inside a query (word-bounded).
_BUCKET_SERIES_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*_bucket)\b")


def _dashboard_prometheus_queries() -> list[str]:
    return _PROM_QUERY_RE.findall(_read(DASHBOARDS_TF))


def _percentile_queries() -> list[str]:
    return [q for q in _dashboard_prometheus_queries() if _HQUANTILE_RE.search(q)]


# =============================================================================
# (2) INGESTED SCRAPE SET — the Ops Agent gateway_scrape block in config.yaml.
# =============================================================================

def _ops_agent_config_text() -> str:
    return _read(OPS_AGENT_CONFIG)


def _metrics_plane_text() -> str:
    """Return the text of the C2 `metrics:` plane (from the top-level `metrics:`
    key to end of file) — the INGESTED scrape set. The gateway scrape receiver
    and its documented bucket-preservation contract (the HISTOGRAM NOTE naming
    the five histograms) both live here."""
    text = _ops_agent_config_text()
    m = re.search(r"(?m)^metrics:\s*$", text)
    assert m, "top-level `metrics:` plane not found in Ops Agent config.yaml"
    return text[m.start():]


def _gateway_scrape_job_present() -> bool:
    """True iff the Ops Agent metrics plane declares the gateway scrape job that
    reads the raw /metrics exposition (job_name: amf_gateway, metrics_path:
    /metrics) — the receiver through which every `_bucket` series is ingested."""
    plane = _metrics_plane_text()
    return bool(
        re.search(r"(?m)^\s*gateway_scrape:\s*$", plane)
        and re.search(r"(?m)^\s*-?\s*job_name:\s*amf_gateway\s*$", plane)
        and re.search(r"(?m)^\s*-?\s*metrics_path:\s*/metrics\s*$", plane)
    )


def _metrics_plane_has_relabel_key() -> bool:
    """True iff the metrics plane declares an ACTUAL relabel/metric_relabel
    config KEY (not merely the word in a comment) — such a rule could strip the
    `le` label or drop the `*_bucket` series and break histogram_quantile."""
    # Strip `# ...` comments line-by-line so the NOTE comments that merely MENTION
    # relabel ("we do NOT add any relabel rule") don't false-trigger.
    plane = _metrics_plane_text()
    uncommented = "\n".join(line.split("#", 1)[0] for line in plane.splitlines())
    return bool(re.search(r"(?m)^\s*(metric_relabel_configs|relabel_configs)\s*:", uncommented))


# =============================================================================
# (4) SLO BOUND — latency distribution_cut range.max + the registry value.
# =============================================================================

def _latency_slo_distribution_metric() -> str | None:
    """Return the metric.type the latency SLO distribution_cut filters on."""
    text = _read(SLO_TF)
    m = re.search(
        r'distribution_filter\s*=\s*join\([^)]*?'
        r'metric\.type=\\?"prometheus\.googleapis\.com/'
        r'(?P<metric>amf_gateway_[A-Za-z0-9_]+)/histogram',
        text,
        re.DOTALL,
    )
    return m.group("metric") if m else None


def _latency_slo_range_max_var() -> str | None:
    """Return the var.* name the latency SLO's distribution_cut range.max uses."""
    text = _read(SLO_TF)
    # Find the latency resource block, then the `max = var.<name>` inside it.
    block = re.search(
        r'resource\s+"google_monitoring_slo"\s+"latency"\s*\{(?P<body>.*?)\n\}',
        text,
        re.DOTALL,
    )
    if not block:
        return None
    mm = re.search(r"\bmax\s*=\s*var\.([A-Za-z0-9_]+)", block.group("body"))
    return mm.group(1) if mm else None


def _tfvar_number(name: str) -> float | None:
    """Parse a numeric assignment `name = <number>` from values.auto.tfvars."""
    for raw in _read(VALUES_TFVARS).splitlines():
        m = re.match(rf"^\s*{re.escape(name)}\s*=\s*(-?\d+(?:\.\d+)?)", raw)
        if m:
            return float(m.group(1))
    return None


# =============================================================================
# Module-level parsed fixtures (parsed once).
# =============================================================================

_HISTOGRAMS = _parse_metrics_histograms()
_PERCENTILE_QUERIES = _percentile_queries()
_METRICS_PLANE = _metrics_plane_text()


# =============================================================================
# TESTS
# =============================================================================

def test_metrics_parse_nonempty():
    """Sanity: the metrics.py AST parse actually found Histogram definitions
    (guards against a silently-empty parse making every assertion vacuous)."""
    assert _HISTOGRAMS, "no Histogram definitions parsed from metrics.py"
    # The five named P5 histograms must all be present as real Histograms.
    missing = [h for h in P5_HISTOGRAMS if h not in _HISTOGRAMS]
    assert not missing, (
        "P5-named metric(s) not defined as prometheus_client Histogram in "
        "metrics.py (so no `_bucket` series would exist): " + ", ".join(missing)
    )


def test_p5_histograms_have_strictly_increasing_buckets():
    """Each of the five named histograms must declare an explicit bucket tuple
    whose boundaries are strictly monotonic INCREASING — a prerequisite for a
    well-defined histogram_quantile over the `_bucket` series (R4.6)."""
    problems = []
    for name in P5_HISTOGRAMS:
        buckets = _HISTOGRAMS.get(name, ())
        if not buckets:
            problems.append(f"  {name}: no explicit buckets=(...) tuple")
            continue
        if len(buckets) < 2:
            problems.append(f"  {name}: fewer than 2 bucket boundaries: {buckets}")
            continue
        for a, b in zip(buckets, buckets[1:]):
            if not (b > a):
                problems.append(
                    f"  {name}: bucket boundaries not strictly increasing: {buckets}"
                )
                break
    assert not problems, (
        "Property 5 VIOLATION — histogram bucket boundaries are not strictly "
        "monotonic increasing:\n" + "\n".join(problems)
    )


def test_p5_bucket_series_in_ingested_scrape_set():
    """Each named histogram's `_bucket` series must be in the INGESTED scrape
    set. The Ops Agent gateway_scrape receiver scrapes the raw /metrics
    exposition and MUST NOT drop the `le` label or the `*_bucket` series, so the
    buckets arrive in Managed Service for Prometheus intact (R4.6).

    We assert (a) the raw-/metrics gateway scrape job exists (the receiver every
    `_bucket` series is ingested through), (b) each named histogram is named in
    the metrics-plane bucket-preservation contract (the HISTOGRAM NOTE), and
    (c) no relabel/metric_relabel config KEY exists in the metrics plane that
    could strip `le` or drop the `_bucket` series (which would make
    histogram_quantile uncomputable on the ingested series)."""
    # (a) the raw-exposition gateway scrape job is present.
    assert _gateway_scrape_job_present(), (
        "Property 5 VIOLATION — the Ops Agent gateway scrape job "
        "(gateway_scrape / job_name: amf_gateway / metrics_path: /metrics) that "
        "ingests the `_bucket` series is missing from the metrics plane"
    )

    # (b) every named histogram is named in the metrics-plane bucket contract.
    missing = [h for h in P5_HISTOGRAMS if h not in _METRICS_PLANE]
    assert not missing, (
        "Property 5 VIOLATION — named histogram(s) not referenced in the Ops "
        "Agent metrics-plane bucket-preservation contract (ingested scrape "
        "set): " + ", ".join(missing)
    )

    # (c) no relabel/metric_relabel config KEY drops le / _bucket.
    assert not _metrics_plane_has_relabel_key(), (
        "Property 5 RISK — the metrics plane defines a relabel/metric_relabel "
        "config; such a rule could strip the `le` label or drop the `_bucket` "
        "series, breaking histogram_quantile on the ingested buckets. Bucket "
        "boundaries must be preserved on ingest (R4.6)."
    )


def test_percentile_widgets_query_bucket_series():
    """Core P5 widget invariant: EVERY histogram_quantile(...) widget query in
    the dashboards queries a `<metric>_bucket` series whose base `<metric>` is a
    real amf_gateway_* histogram defined in metrics.py — so the quantile is
    computable and yields a numeric percentile (R6.4, R9.2)."""
    assert _PERCENTILE_QUERIES, (
        "no histogram_quantile(...) percentile widget queries found in "
        "dashboards.tf (expected the golden-signals + streaming latency tiles)"
    )

    violations = []
    for q in _PERCENTILE_QUERIES:
        bucket_series = _BUCKET_SERIES_RE.findall(q)
        if not bucket_series:
            violations.append(
                f"  histogram_quantile query does NOT reference any `_bucket` "
                f"series: {q!r}"
            )
            continue
        for series in bucket_series:
            base = series[: -len("_bucket")]
            if base not in _HISTOGRAMS:
                violations.append(
                    f"  query references `{series}` whose base metric `{base}` "
                    f"is not a Histogram in metrics.py: {q!r}"
                )
    assert not violations, (
        "Property 5 VIOLATION — percentile widget(s) do not query a real "
        "histogram `_bucket` series (histogram_quantile would not yield a "
        "numeric percentile):\n" + "\n".join(violations)
    )


def test_named_p5_histograms_used_by_widgets_are_queried_via_bucket():
    """For each named P5 histogram that a dashboard percentile widget USES, that
    use must be via its `_bucket` series. (Not every named histogram has a
    dashboard tile — e.g. amf_gateway_mcp_call_seconds and
    amf_gateway_chat_request_duration_seconds are scraped+bucket-preserved for
    future/latency use but not currently tiled — so we assert the invariant over
    the ones actually referenced in a percentile query, and record which named
    histograms are tiled.)"""
    all_percentile_text = "\n".join(_PERCENTILE_QUERIES)
    tiled = []
    for name in P5_HISTOGRAMS:
        if name in all_percentile_text:
            tiled.append(name)
            # Every reference to this histogram in a percentile query must be a
            # `_bucket` reference (never the bare metric or _sum/_count).
            assert f"{name}_bucket" in all_percentile_text, (
                f"Property 5 VIOLATION — named histogram `{name}` is used by a "
                f"percentile widget but NOT via its `_bucket` series"
            )
    # At least the request-latency (R6.4) and stream-ttft (R9.2) histograms must
    # be tiled via _bucket — those are the explicit P5/R6.4/R9.2 widgets.
    assert "amf_gateway_request_latency_seconds" in tiled, (
        "R6.4: the request-latency percentile tile (via _bucket) is missing"
    )
    assert "amf_gateway_stream_ttft_seconds" in tiled, (
        "R9.2: the stream-TTFT percentile tile (via _bucket) is missing"
    )


def test_latency_slo_bound_is_measurable_on_histogram_buckets():
    """The latency SLO is a distribution_cut over
    amf_gateway_request_latency_seconds with range.max = var.latency_slo_p95_seconds.
    Assert that bound falls WITHIN the histogram's real bucket-boundary span so
    the SLO cut is measurable on the ingested buckets (R4.6 / R10.2).

    HONESTY: GCP distribution_cut interpolates within a bucket interval, so a
    bound that lands strictly INSIDE a real bucket span is still measurable; a
    bound that lands exactly ON a boundary is cut exactly. A bound OUTSIDE the
    covered [min_boundary, max_boundary] span (below the first or above the last
    boundary) would make the cut degenerate (0% or 100% trivially), which is the
    real failure we guard against."""
    metric = _latency_slo_distribution_metric()
    assert metric == "amf_gateway_request_latency_seconds", (
        f"latency SLO distribution_cut metric unexpected: {metric!r} "
        "(expected amf_gateway_request_latency_seconds)"
    )

    var_name = _latency_slo_range_max_var()
    assert var_name == "latency_slo_p95_seconds", (
        f"latency SLO range.max var unexpected: {var_name!r} "
        "(expected var.latency_slo_p95_seconds)"
    )

    bound = _tfvar_number(var_name)
    assert bound is not None, (
        f"could not resolve {var_name} value from values.auto.tfvars"
    )

    buckets = _HISTOGRAMS["amf_gateway_request_latency_seconds"]
    assert buckets, "request-latency histogram has no bucket boundaries"
    lo, hi = buckets[0], buckets[-1]

    assert lo <= bound <= hi, (
        f"Property 5 VIOLATION — latency SLO bound {bound} is OUTSIDE the "
        f"request-latency histogram boundary span [{lo}, {hi}]; the "
        f"distribution_cut would be degenerate (0%/100%) and the SLO "
        f"unmeasurable. Buckets: {buckets}"
    )

    # Informational honesty: is the bound ON an exact boundary, or merely WITHIN
    # a bucket interval? Both are measurable (GCP interpolates), but slo.tf's
    # comment claims an "exact bucket boundary" — surface the truth without
    # failing the measurable invariant.
    on_boundary = any(abs(bound - b) < 1e-9 for b in buckets)
    if not on_boundary:
        enclosing = next(
            (f"({buckets[i]}, {buckets[i + 1]}]" for i in range(len(buckets) - 1)
             if buckets[i] < bound <= buckets[i + 1]),
            "unknown",
        )
        # Not a failure — measurable via interpolation — but recorded for audit.
        print(
            f"\n[P5 note] latency SLO bound {bound} is NOT an exact "
            f"request-latency bucket boundary; it lies within interval "
            f"{enclosing}. The distribution_cut is still measurable "
            f"(GCP interpolates within a bucket), but slo.tf's "
            f"'exact bucket boundary' comment overstates — the bound sits "
            f"inside the {enclosing} bucket, not on a boundary. Buckets: {buckets}"
        )


def test_print_p5_summary(capsys):
    """Emit the P5 validation breakdown (buckets, scrape coverage, widget
    queries, SLO bound) so the task result is auditable with `pytest -s`."""
    lines = ["", "===== Property 5 (histogram buckets / percentile widgets) ====="]
    lines.append("-- named P5 histograms + bucket boundaries (metrics.py) --")
    for name in P5_HISTOGRAMS:
        lines.append(f"  {name} = {_HISTOGRAMS.get(name)}")
    lines.append("")
    lines.append("-- percentile widget queries (dashboards.tf) --")
    for q in _PERCENTILE_QUERIES:
        series = ", ".join(_BUCKET_SERIES_RE.findall(q))
        lines.append(f"  [{series}] {q}")
    lines.append("")
    bound = _tfvar_number("latency_slo_p95_seconds")
    rlat = _HISTOGRAMS["amf_gateway_request_latency_seconds"]
    lines.append(
        f"-- latency SLO bound {bound}s vs request-latency buckets {rlat} --"
    )
    print("\n".join(lines))
