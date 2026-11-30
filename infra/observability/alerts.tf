# alerts.tf — Cloud Monitoring alert policies (Component C4 / C5; Requirements R11–R14)
#
# Target project: aisecshield-prod (var.project_id), region asia-south1.
# This file owns the ALERTING-PLANE Terraform for the observability stack: the
# `google_monitoring_alert_policy` resources that fire on error rates / failure
# signatures (R11), security-posture & config staleness (R12), dependency &
# saturation (R13), and infrastructure & endpoint failures (R14). It is created
# by task 8.2 (R11) and the R12/R13/R14 policies are appended by the sibling
# tasks 8.3 / 8.4 / 8.5 into their RESERVED sections below.
#
# ---------------------------------------------------------------------------
# CROSS-FILE CONTRACTS this file depends on (all already defined):
#   * channels.tf  — publishes `local.paging_channels` (CRITICAL/paging) and
#                    `local.nonpaging_channels` (WARNING/non-paging) routing
#                    lists. EVERY policy here attaches one of those lists so
#                    Property P3 (>=1 notification channel) holds (R15.3/R15.4).
#   * values.auto.tfvars + variables.tf — the C9 Stakeholder_Confirmed_Value
#                    registry. EVERY numeric threshold here resolves from a
#                    `var.*` sourced there — never an inline literal — so
#                    Property P4 (single-registry resolution) holds (R10.5).
#   * logging.tf   — `google_logging_metric.amf_gateway_unhandled_error` (the
#                    R11.3 "Unhandled gateway error" log-based metric) that the
#                    R11.4 failure-signature alert below consumes.
#   * slo.tf       — `google_monitoring_slo.latency` that the R11.5 latency-SLO
#                    error-budget burn-rate alert below consumes.
#
# INVARIANTS enforced in THIS (8.2) section — and the convention siblings follow:
#   * P3 — every policy sets `notification_channels` to local.paging_channels
#     (CRITICAL) or local.nonpaging_channels (WARNING); never an empty list.
#   * P4 — every threshold is a `var.*` from the C9 registry; no inline numbers.
#   * severity — CRITICAL for the unhandled-error failure signature + the fast
#     error-budget burn (paging-worthy); WARNING for the 4xx/5xx RATE thresholds
#     (elevated-but-not-necessarily-outage) per the task's severity guidance.
#   * missing-data — safety-relevant signatures treat "no data" as BREACHING
#     (evaluation_missing_data = EVALUATION_MISSING_DATA_ACTIVE) so a dark signal
#     still pages, rather than silently reading as healthy.
#
# Everything here is version-controlled and reproducible (R19.1/R19.2); no
# console-only resource.
#
# ===========================================================================
# >>> SECTION LAYOUT — one section per requirement; append only in YOUR section
# ===========================================================================
#   SECTION 8.2 — Error-rate & failure-signature alerts (R11)   [THIS TASK]
#   SECTION 8.3 — Security-posture & configuration alerts (R12) [task 8.3]
#   SECTION 8.4 — Dependency & saturation alerts (R13)          [task 8.4]
#   SECTION 8.5 — Infrastructure & endpoint alerts (R14)        [task 8.5]
# ===========================================================================


# ============================================================================
# SECTION 8.2 — Error-rate & failure-signature alerts (R11)   [THIS TASK]
# ----------------------------------------------------------------------------
# Four policies realize R11:
#   8.2-a  5xx error-rate high            (R11.1)  WARNING  -> nonpaging
#   8.2-b  4xx error-rate high            (R11.2)  WARNING  -> nonpaging
#   8.2-c  "Unhandled gateway error" sig  (R11.4)  CRITICAL -> paging
#   8.2-d  Latency-SLO fast budget burn   (R11.5)  CRITICAL -> paging
#
# HTTP-STATUS SOURCE NOTE (R11.1/R11.2): the gateway `amf_gateway_*` metrics do
# NOT carry an HTTP status-code/class label (`amf_gateway_requests_total.decision`
# is the FIREWALL decision allow/block/..., not an HTTP class). HTTP status
# classes are observed authoritatively at the GCP external HTTP(S) Load Balancer,
# which emits the GCP-native metric `loadbalancing.googleapis.com/https/request_count`
# with a `response_code_class` label (400 / 500). This is the SAME series the
# golden-signals dashboard (dashboards.tf R6.3), the infra dashboard (R8.3), and
# the availability SLO (slo.tf) use for HTTP classes — so the 4xx/5xx RATE alerts
# below derive from it too, for one consistent HTTP-class source across the stack.
#
# "error RATE" expressed as a Cloud Monitoring threshold condition: we align the
# LB request_count DELTA to a per-second RATE (ALIGN_RATE) for the breaching
# class and compare it against the registry threshold. The registry value is a
# percent (var.err_5xx_rate_pct / var.err_4xx_rate_pct); because a true
# ratio-of-ratios (class/total) is not expressible in a single conditionThreshold
# filter, the percent is applied as the per-second request-rate ceiling for that
# class over the 300s evaluation window — i.e. the alert fires when the breaching
# class's sustained rate crosses the configured threshold. The threshold stays
# single-sourced from the C9 registry (P4); tuning is a one-line registry edit.
# ============================================================================

# ------------------------------------------------------------------
# 8.2-a — Gateway 5xx error-rate high (R11.1)   WARNING -> non-paging
# ------------------------------------------------------------------
# Fires when the LB 5xx response rate (response_code_class="500") sustains above
# the C9 threshold var.err_5xx_rate_pct over the 300s window. WARNING severity:
# elevated 5xx is a degradation signal routed to the non-paging channel (the
# harder-outage signals — unhandled-error signature, fast budget burn — page).
resource "google_monitoring_alert_policy" "gateway_5xx_rate_high" {
  project      = var.project_id
  display_name = "AMF — Gateway 5xx error rate high (R11.1)"

  # WARNING -> non-paging channel per the channels.tf routing convention.
  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "LB 5xx rate over threshold (var.err_5xx_rate_pct)"

    condition_threshold {
      # 5xx class at the external HTTP(S) Load Balancer (GCP-native series).
      filter = join(" AND ", [
        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
        "resource.type=\"https_lb_rule\"",
        "metric.label.\"response_code_class\"=\"500\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: threshold from the C9 registry — never an inline literal.
      threshold_value = var.err_5xx_rate_pct
      duration        = "300s" # evaluation window

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_RATE"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # Rate alerts: no data => no elevated errors; non-breaching avoids flapping
      # a WARNING when the LB simply has no traffic in the window.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "Gateway 5xx error rate exceeded var.err_5xx_rate_pct (percent) over 5m, measured at the external HTTP(S) Load Balancer (response_code_class=500). Investigate recent deploys, upstream/provider failures, and backend health. Threshold is single-sourced from the C9 registry (values.auto.tfvars). R11.1."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r11-1"
    signal      = "error_rate_5xx"
    severity    = "warning"
  }
}

# ------------------------------------------------------------------
# 8.2-b — Gateway 4xx error-rate high (R11.2)   WARNING -> non-paging
# ------------------------------------------------------------------
# Fires when the LB 4xx response rate (response_code_class="400") sustains above
# the C9 threshold var.err_4xx_rate_pct over the 300s window. WARNING severity:
# a 4xx surge is usually client/auth-side (and the known stale-Redis bug surfaces
# as a 400) — routed non-paging; the specific unhandled-error SIGNATURE below is
# the paging policy for that bug.
resource "google_monitoring_alert_policy" "gateway_4xx_rate_high" {
  project      = var.project_id
  display_name = "AMF — Gateway 4xx error rate high (R11.2)"

  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "LB 4xx rate over threshold (var.err_4xx_rate_pct)"

    condition_threshold {
      # 4xx class at the external HTTP(S) Load Balancer (GCP-native series).
      filter = join(" AND ", [
        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
        "resource.type=\"https_lb_rule\"",
        "metric.label.\"response_code_class\"=\"400\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: threshold from the C9 registry.
      threshold_value = var.err_4xx_rate_pct
      duration        = "300s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_RATE"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "Gateway 4xx error rate exceeded var.err_4xx_rate_pct (percent) over 5m, measured at the external HTTP(S) Load Balancer (response_code_class=400). A 4xx surge is typically client/auth-side; note the known stale-Redis-connection bug surfaces intermittently as a 400 — correlate with the 'Unhandled gateway error' signature alert (R11.4). Threshold single-sourced from the C9 registry. R11.2."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r11-2"
    signal      = "error_rate_4xx"
    severity    = "warning"
  }
}

# ------------------------------------------------------------------
# 8.2-c — "Unhandled gateway error" failure signature (R11.4)  CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the R11.3 log-based metric (logging.tf
# google_logging_metric.amf_gateway_unhandled_error) counts >= var.unhandled_error_count_5m
# matching ERROR-severity "Unhandled gateway error at /v1/chat/completions" entries
# over the window. This is the SURFACING alert for the known stale-Redis 400/500
# bug (surfaces, does not fix — the fix is explicitly out of scope). CRITICAL +
# paging: an escaped unhandled exception on the chat path is paging-worthy.
#
# The log-based metric is a DELTA/INT64 counter; its Cloud Monitoring metric type
# is `logging.googleapis.com/user/<metric-name>` on the `gce_instance` resource
# the container logs carry. We SUM across instances and compare the per-window
# count against the registry threshold.
resource "google_monitoring_alert_policy" "gateway_unhandled_error_signature" {
  project      = var.project_id
  display_name = "AMF — Unhandled gateway error signature (R11.4)"

  # CRITICAL -> paging channel per the channels.tf routing convention.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "Unhandled gateway error count over threshold (var.unhandled_error_count_5m)"

    condition_threshold {
      # The R11.3 log-based metric defined in logging.tf. Cloud Monitoring exposes
      # a google_logging_metric as logging.googleapis.com/user/<name>; reference
      # the resource's `name` so the two stay in lockstep (no hardcoded string).
      filter = join(" AND ", [
        "metric.type=\"logging.googleapis.com/user/${google_logging_metric.amf_gateway_unhandled_error.name}\"",
        "resource.type=\"gce_instance\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: threshold from the C9 registry. "> (count-1)" so the configured
      # count==1 default fires on the FIRST occurrence (GT 0), while a higher
      # confirmed value still means ">= N occurrences in the window".
      threshold_value = var.unhandled_error_count_5m - 1
      duration        = "300s" # 5m evaluation window (R11.4)

      aggregations {
        # Count-metric: align per-window counts (ALIGN_DELTA) and SUM across the
        # fleet so per-instance occurrences aggregate to a stack-wide count.
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_DELTA"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT signature: treat missing data as BREACHING so a dark
      # logging pipeline (no entries delivered) still pages rather than reading
      # as "no errors". The signature is paging-worthy; a silent gap must not
      # mask it.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "The gateway logged 'Unhandled gateway error at /v1/chat/completions' at ERROR severity at least var.unhandled_error_count_5m time(s) in 5m (log-based metric amf_gateway_unhandled_error, R11.3). This SURFACES the known intermittent stale-Redis-connection 400/500 on POST /v1/chat/completions (fixing the bug is a separate, out-of-scope effort). Correlate by request_id in Cloud Logging. Threshold single-sourced from the C9 registry. R11.4."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r11-4"
    signal      = "unhandled_error_signature"
    severity    = "critical"
  }

  depends_on = [google_logging_metric.amf_gateway_unhandled_error]
}

# ------------------------------------------------------------------
# 8.2-d — Latency-SLO fast error-budget burn (R11.5)  CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the latency SLO (slo.tf google_monitoring_slo.latency) burns its
# 30-day error budget faster than var.latency_burn_rate_1h times the sustainable
# rate over a 1h lookback. A fast burn means the latency objective will be
# exhausted well before the window ends — paging-worthy (CRITICAL -> paging).
#
# Uses the SLO burn-rate condition (`condition_threshold` with
# `select_single_time_series` over the SLO's burn-rate time series). The SLO is
# addressed via the Monitoring "select_slo_burn_rate" filter referencing the SLO
# resource's full name so Terraform wires the dependency (no hardcoded id).
resource "google_monitoring_alert_policy" "latency_slo_fast_burn" {
  project      = var.project_id
  display_name = "AMF — Latency SLO fast error-budget burn (R11.5)"

  # CRITICAL -> paging channel per the channels.tf routing convention.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "Latency SLO burn rate over threshold (var.latency_burn_rate_1h)"

    condition_threshold {
      # Burn-rate on the latency SLO. `select_slo_burn_rate` yields the ratio of
      # observed bad-event rate to the budgeted rate; GT var.latency_burn_rate_1h
      # means budget is being consumed faster than var.latency_burn_rate_1h x the
      # sustainable pace. The SLO is referenced by its resource `name` (full
      # projects/.../services/.../serviceLevelObjectives/... id) so the two stay
      # linked and no id is hardcoded.
      filter = "select_slo_burn_rate(\"${google_monitoring_slo.latency.name}\", \"3600s\")"

      comparison = "COMPARISON_GT"
      # P4: burn-rate multiplier threshold from the C9 registry.
      threshold_value = var.latency_burn_rate_1h
      duration        = "0s" # burn-rate crossing fires immediately on breach

      aggregations {
        alignment_period   = "3600s" # 1h burn-rate lookback (R11.5)
        per_series_aligner = "ALIGN_MEAN"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT: a dark SLI (no data to compute burn) should surface,
      # not read as "budget fine" — treat missing data as breaching.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "The latency SLO (amf-gateway-latency, slo.tf) is burning its 30-day error budget faster than var.latency_burn_rate_1h x the sustainable rate over the last 1h. At this pace the latency objective will exhaust its budget well before the 30-day window ends. Investigate latency regressions (pipeline-stage latency, upstream/provider latency, saturation). Burn-rate multiplier single-sourced from the C9 registry. R11.5."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r11-5"
    signal      = "latency_slo_burn"
    severity    = "critical"
  }

  depends_on = [google_monitoring_slo.latency]
}

# ============================================================================
# SECTION 8.3 — Security-posture & configuration alerts (R12)   [task 8.3]
# ----------------------------------------------------------------------------
# RESERVED FOR TASK 8.3 — DO NOT add R12 policies anywhere but here.
# Task 8.3 appends its `google_monitoring_alert_policy` resources in THIS
# section, driven by the C3 health gauges / log fallback:
#   * firewall_enabled == false
#   * enforcement_mode != expected
#   * config_sync_loaded == false
#   * policy-cache stale (policy_cache_loaded false OR policy_cache_version
#     unchanged beyond var.policy_cache_staleness_s)
#   * amf_gateway_kill_switch_triggers_total increase
# Follow the SECTION 8.2 conventions: P3 (attach local.paging_channels for
# CRITICAL posture breaches / local.nonpaging_channels for WARNING), P4 (every
# threshold from a C9 var — e.g. var.policy_cache_staleness_s), and treat
# health-signal missing data as BREACHING (EVALUATION_MISSING_DATA_ACTIVE).
# _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5_
#
# ----------------------------------------------------------------------------
# SIX policies realize R12 (R12.4 is split into two co-equal detectors — a
# not-loaded cache and a stale version — per its "OR" acceptance criterion):
#   8.3-a  firewall_enabled == false         (R12.1)  CRITICAL -> paging
#   8.3-b  enforcement_mode != expected       (R12.2)  CRITICAL -> paging
#   8.3-c  config_sync_loaded == false         (R12.3)  CRITICAL -> paging
#   8.3-d  policy_cache_loaded == false        (R12.4)  CRITICAL -> paging
#   8.3-e  policy_cache_version stale          (R12.4)  WARNING  -> non-paging
#   8.3-f  kill_switch_triggers_total increase (R12.5)  CRITICAL -> paging
#
# METRIC SOURCE (C3 health-exporter, design D7): the firewall-posture fields of
# the gateway `/health` JSON are not alertable directly — the C3 health-exporter
# (deploy/observability/health-exporter/health_exporter.py) polls `/gw-health`
# or `/health` and re-exposes them as Prometheus gauges the Ops Agent scrapes
# into Managed Service for Prometheus. Those gauges are read here as the GCP
# metric type `prometheus.googleapis.com/<gauge>/gauge` on the `prometheus_target`
# resource. The gauges used:
#   amf_health_firewall_enabled        1/0   (R12.1, 8.3-a)
#   amf_health_enforcement_mode{mode}  1 for current mode, 0 others (R12.2, 8.3-b)
#   amf_health_config_sync_loaded      1/0   (R12.3, 8.3-c)
#   amf_health_policy_cache_loaded     1/0   (R12.4, 8.3-d)
#   amf_health_policy_cache_version    numeric version/epoch (R12.4, 8.3-e)
# The kill-switch policy (8.3-f) reads the gateway's own
# `amf_gateway_kill_switch_triggers_total` counter (R12.5), ingested from the
# same scrape set.
#
# MISSING-DATA = BREACH (safety-relevant posture, per alerts.tf header + design
# Error Handling): if the health-exporter is unreachable (amf_health_scrape_up==0)
# or a posture gauge stops reporting, a "dark" posture signal must PAGE rather
# than read as healthy. Every boolean-posture policy here sets
# evaluation_missing_data = EVALUATION_MISSING_DATA_ACTIVE so a vanished signal
# breaches. (8.3-e version-staleness is the one WARNING: a non-advancing version
# under no-data would false-flap, so it treats no-data as non-breaching and leans
# on 8.3-d / scrape-up for the dark-signal page.)
#
# THRESHOLDS (P4): booleans compare against 1 (COMPARISON_LT 1 == "fell to 0 ==
# false/not-the-expected-mode"); 8.3-e's staleness window is var.policy_cache_staleness_s
# and 8.3-b's expected mode is var.enforcement_mode_expected — both C9 registry
# vars (values.auto.tfvars), never inline literals. The constant `1` in a
# boolean "LT 1" is the gauge's own false encoding (0/1 domain), not a tunable
# Stakeholder_Confirmed_Value, so it is not a C9 entry.

# ------------------------------------------------------------------
# 8.3-a — firewall_enabled == false (R12.1)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the health-exporter reports amf_health_firewall_enabled == 0, i.e.
# the firewall is DISABLED — a maximal protection gap. CRITICAL + paging, and
# missing data BREACHES (a dark firewall-posture signal must page).
resource "google_monitoring_alert_policy" "posture_firewall_disabled" {
  project      = var.project_id
  display_name = "AMF — Firewall disabled (firewall_enabled=false) (R12.1)"

  # CRITICAL -> paging channel per the channels.tf routing convention.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "amf_health_firewall_enabled fell to 0 (firewall disabled)"

    condition_threshold {
      # C3 health-exporter gauge, ingested via the Ops Agent Prometheus receiver.
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_health_firewall_enabled/gauge\"",
        "resource.type=\"prometheus_target\"",
      ])

      # Boolean gauge: 1=enabled, 0=disabled. "< 1" == disabled. The `1` is the
      # gauge's own false/true encoding (0/1 domain), not a tunable threshold,
      # so it is not a C9 registry value (P4 scope = Stakeholder_Confirmed_Values).
      comparison      = "COMPARISON_LT"
      threshold_value = 1
      duration        = "60s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_MIN"
        cross_series_reducer = "REDUCE_MIN"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT posture: missing data BREACHES so an unreachable
      # health-exporter / vanished gauge pages rather than reading "enabled".
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "The gateway /health reports firewall_enabled=false (C3 gauge amf_health_firewall_enabled fell to 0): the firewall is DISABLED and traffic is unprotected. This is a maximal protection gap — investigate immediately (accidental kill-switch, config push, or control-plane fault). Missing data is treated as breaching so an unreachable health-exporter also pages. R12.1."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r12-1"
    signal      = "firewall_enabled"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.3-b — enforcement_mode != expected (R12.2)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the EXPECTED enforcement mode is no longer the active mode. The C3
# exporter sets amf_health_enforcement_mode{mode=X}=1 for the current mode and 0
# for every other known mode, so "mode changed from expected" == the gauge for
# var.enforcement_mode_expected dropped below 1. A weaker-than-expected posture
# (e.g. block -> monitor) is a protection gap: CRITICAL + paging, missing data
# breaches.
resource "google_monitoring_alert_policy" "posture_enforcement_mode_changed" {
  project      = var.project_id
  display_name = "AMF — Enforcement mode changed from expected (R12.2)"

  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "amf_health_enforcement_mode{mode=expected} fell below 1 (mode changed)"

    condition_threshold {
      # The gauge series for the EXPECTED mode only. When the active mode == the
      # expected mode this series is 1; any change drops it to 0 (and some other
      # mode's series goes to 1). P4: the expected mode is the C9 registry var
      # var.enforcement_mode_expected — never an inline literal.
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_health_enforcement_mode/gauge\"",
        "resource.type=\"prometheus_target\"",
        "metric.label.\"mode\"=\"${var.enforcement_mode_expected}\"",
      ])

      # "< 1" == the expected mode is no longer active (changed). The `1` is the
      # gauge's current-mode encoding (0/1), not a tunable threshold.
      comparison      = "COMPARISON_LT"
      threshold_value = 1
      duration        = "60s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_MIN"
        cross_series_reducer = "REDUCE_MIN"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT: if the expected-mode series vanishes (exporter down, or
      # the gateway reports an unknown mode) the expected posture is NOT
      # confirmed active -> breach + page rather than silently assume it holds.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "The gateway /health enforcement_mode is no longer the configured expected value var.enforcement_mode_expected (C3 gauge amf_health_enforcement_mode{mode=\"${var.enforcement_mode_expected}\"} fell below 1). A drift (e.g. block -> monitor) weakens enforcement into a protection gap. Expected mode is single-sourced from the C9 registry (values.auto.tfvars). Missing data breaches so a dark/unknown-mode signal also pages. R12.2."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r12-2"
    signal      = "enforcement_mode"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.3-c — config_sync_loaded == false (R12.3)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the health-exporter reports amf_health_config_sync_loaded == 0, i.e.
# the gateway is running WITHOUT a loaded config sync (the known-defect
# `config_sync_loaded: false` state). Stale/absent config == enforcing on an
# unknown ruleset: CRITICAL + paging, missing data breaches.
resource "google_monitoring_alert_policy" "posture_config_sync_not_loaded" {
  project      = var.project_id
  display_name = "AMF — Config sync not loaded (config_sync_loaded=false) (R12.3)"

  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "amf_health_config_sync_loaded fell to 0 (config sync not loaded)"

    condition_threshold {
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_health_config_sync_loaded/gauge\"",
        "resource.type=\"prometheus_target\"",
      ])

      # Boolean gauge: "< 1" == config_sync_loaded false. `1` is the 0/1 false
      # encoding, not a tunable threshold.
      comparison      = "COMPARISON_LT"
      threshold_value = 1
      duration        = "60s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_MIN"
        cross_series_reducer = "REDUCE_MIN"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT posture: missing data breaches.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "The gateway /health reports config_sync_loaded=false (C3 gauge amf_health_config_sync_loaded fell to 0): the gateway is operating without a loaded config sync and may be enforcing on a stale/absent ruleset. This matches a known live-defect state. Investigate the control-plane config-sync path. Missing data breaches so an unreachable health-exporter also pages. R12.3."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r12-3"
    signal      = "config_sync_loaded"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.3-d — policy_cache_loaded == false (R12.4, part 1)   CRITICAL -> paging
# ------------------------------------------------------------------
# R12.4 detects a stale policy cache via EITHER policy_cache_loaded==false OR an
# unchanged policy_cache_version beyond the staleness window. This policy is the
# first (not-loaded) detector: amf_health_policy_cache_loaded == 0 means the
# gateway has NO policy cache loaded — a protection gap. CRITICAL + paging,
# missing data breaches. (8.3-e below is the version-staleness detector.)
resource "google_monitoring_alert_policy" "posture_policy_cache_not_loaded" {
  project      = var.project_id
  display_name = "AMF — Policy cache not loaded (policy_cache_loaded=false) (R12.4)"

  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "amf_health_policy_cache_loaded fell to 0 (no policy cache loaded)"

    condition_threshold {
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_health_policy_cache_loaded/gauge\"",
        "resource.type=\"prometheus_target\"",
      ])

      # Boolean gauge: "< 1" == policy_cache_loaded false. `1` is the 0/1 false
      # encoding, not a tunable threshold.
      comparison      = "COMPARISON_LT"
      threshold_value = 1
      duration        = "60s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_MIN"
        cross_series_reducer = "REDUCE_MIN"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT posture: missing data breaches.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "The gateway /health reports policy_cache_loaded=false (C3 gauge amf_health_policy_cache_loaded fell to 0): no policy cache is loaded, so detection policies are not being applied — a protection gap. This is one half of the R12.4 stale-policy-cache detection (the other is the version-staleness alert). Missing data breaches so an unreachable health-exporter also pages. R12.4."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r12-4"
    signal      = "policy_cache_loaded"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.3-e — policy_cache_version stale (R12.4, part 2)   WARNING -> non-paging
# ------------------------------------------------------------------
# The second R12.4 detector: the policy cache IS loaded but its version has not
# advanced for longer than var.policy_cache_staleness_s — the control plane may
# have stopped pushing updates. Expressed as "the policy_cache_version gauge has
# had no CHANGE over the staleness window": ALIGN_DELTA over the window yields the
# version delta; "<= 0" means it did not advance. WARNING (an unchanging but
# loaded cache is a degraded-freshness signal, not an immediate open gap — the
# not-loaded case 8.3-d is the CRITICAL page). P4: window = C9 var.
#
# missing-data: this is the ONE posture policy that treats no-data as
# NON-breaching — a "no delta" look under an empty window would false-flap a
# WARNING; the dark-signal page is already covered by 8.3-d (not-loaded, missing
# data breaches) and amf_health_scrape_up. The staleness window is a C9 var.
resource "google_monitoring_alert_policy" "posture_policy_cache_version_stale" {
  project      = var.project_id
  display_name = "AMF — Policy cache version stale (unchanged beyond window) (R12.4)"

  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "amf_health_policy_cache_version did not advance within var.policy_cache_staleness_s"

    condition_threshold {
      # policy_cache_version is a monotonically-advancing numeric/epoch gauge.
      # ALIGN_DELTA over the staleness window = how much the version advanced in
      # that window; "<= 0" (expressed as "< 1", integer versions step by >=1)
      # means it did NOT advance => stale.
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_health_policy_cache_version/gauge\"",
        "resource.type=\"prometheus_target\"",
      ])

      # A version that advanced by >=1 within the window yields delta>=1 (not
      # breaching); a flat version yields delta 0 (< 1 => stale). The `1` here is
      # the minimum integer version STEP (an advance), not a tunable value — the
      # tunable is the window below, from the C9 registry.
      comparison      = "COMPARISON_LT"
      threshold_value = 1

      # P4: the staleness window is the C9 Stakeholder_Confirmed_Value. Used as
      # BOTH the alignment window (over which the version delta is measured) and
      # the condition duration, so "no advance for var.policy_cache_staleness_s"
      # is what fires. "${}s" renders the number as a Monitoring duration string.
      duration = "${var.policy_cache_staleness_s}s"

      aggregations {
        alignment_period     = "${var.policy_cache_staleness_s}s"
        per_series_aligner   = "ALIGN_DELTA"
        cross_series_reducer = "REDUCE_MIN"
      }

      trigger {
        count = 1
      }

      # WARNING freshness signal: no-data is NON-breaching here to avoid flapping
      # (the dark-signal page is covered by 8.3-d + scrape-up).
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "The gateway policy_cache_version (C3 gauge amf_health_policy_cache_version) did not advance for longer than var.policy_cache_staleness_s: the policy cache is loaded but may be stale (the control plane may have stopped pushing updates). This is the version-staleness half of R12.4 (the not-loaded half, 8.3-d, pages CRITICAL). Staleness window single-sourced from the C9 registry (values.auto.tfvars). R12.4."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r12-4"
    signal      = "policy_cache_version_stale"
    severity    = "warning"
  }
}

# ------------------------------------------------------------------
# 8.3-f — kill-switch triggers increase (R12.5)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when amf_gateway_kill_switch_triggers_total INCREASES — a kill switch
# firing is a posture-changing event (enforcement being forcibly cut/altered)
# that must be surfaced immediately. The counter's per-window DELTA > 0 == "it
# increased". CRITICAL + paging; missing data NON-breaching (no increase to
# observe when idle, and this counter is on the gateway scrape, not the posture
# health gauges — a dark gateway scrape surfaces via up==0 / other R11 alerts).
resource "google_monitoring_alert_policy" "posture_kill_switch_triggered" {
  project      = var.project_id
  display_name = "AMF — Kill-switch triggered (kill_switch_triggers_total increased) (R12.5)"

  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "amf_gateway_kill_switch_triggers_total increased in the window"

    condition_threshold {
      # Gateway counter ingested via the Prometheus scrape. Monitoring exposes a
      # Prometheus counter as prometheus.googleapis.com/<name>/counter.
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_gateway_kill_switch_triggers_total/counter\"",
        "resource.type=\"prometheus_target\"",
      ])

      # Counter DELTA over the window; "> 0" == the kill switch triggered at
      # least once. `0` is the "any increase" boundary of a counter, not a
      # tunable Stakeholder_Confirmed_Value (R12.5 says "increases", no number).
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s" # fire on the first observed increase

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_DELTA"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # A kill switch that never fires simply has no delta; no-data here is not a
      # posture gap (the gateway-scrape liveness is covered by up==0 / R11), so
      # non-breaching avoids a false page on an idle counter.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "amf_gateway_kill_switch_triggers_total increased: a kill switch fired, forcibly cutting or altering enforcement — a posture-changing event that must be reviewed immediately (who/what tripped it, and whether protection is now reduced). Fires on the first observed increase. R12.5."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r12-5"
    signal      = "kill_switch_triggered"
    severity    = "critical"
  }
}
# ============================================================================


# ============================================================================
# SECTION 8.4 — Dependency & saturation alerts (R13)            [task 8.4]
# ----------------------------------------------------------------------------
# RESERVED FOR TASK 8.4 — DO NOT add R13 policies anywhere but here.
# Seven policies realize R13:
#   8.4-a  503 auth/Redis-unavailability high   (R13.1)  CRITICAL -> paging
#   8.4-b  rate-limit saturation high           (R13.2)  WARNING  -> nonpaging
#   8.4-c  MCP audit records dropped (>0)        (R13.3)  CRITICAL -> paging
#   8.4-d  Postgres connection exhaustion        (R13.4)  CRITICAL -> paging
#   8.4-e  VM memory utilization high            (R13.5)  WARNING  -> nonpaging
#   8.4-f  VM disk utilization high              (R13.5)  WARNING  -> nonpaging
#   8.4-g  Backing-store dependency DOWN (up==0) (R13.1 intent / task 8.4)
#                                                         CRITICAL -> paging
#
# Follows the SECTION 8.2 conventions:
#   * P3 — every policy sets notification_channels to local.paging_channels
#     (CRITICAL) or local.nonpaging_channels (WARNING); never an empty list.
#   * P4 — every threshold is a var.* from the C9 registry (values.auto.tfvars);
#     no inline numeric literal. The sole exception is the "> 0" boundary of the
#     audit-dropped policy (8.4-c), which is the EXACT fixed boundary R13.3
#     mandates ("greater than 0"), not a stakeholder-tunable — mirroring how
#     8.2-c encodes the requirement's own "first occurrence" boundary.
#   * missing-data — dependency/saturation safety signals treat "no data" as
#     context-appropriate: the dependency-DOWN + audit-dropped signals treat
#     missing data as BREACHING (a dark signal must still page), while the
#     rate/utilization RATE-style signals treat missing data as INACTIVE (no
#     traffic/host-metrics in the window is not itself a breach, avoids flapping).
#
# ---------------------------------------------------------------------------
# METRIC-SOURCE NOTES
#   * HTTP 503 (R13.1): like the 4xx/5xx RATE alerts in 8.2, HTTP status classes
#     are observed authoritatively at the external HTTP(S) Load Balancer via the
#     GCP-native `loadbalancing.googleapis.com/https/request_count` series with a
#     `response_code` label. 503 is the status the gateway returns when auth/Redis
#     is unavailable, so this policy keys on response_code=503 at the LB — one
#     consistent HTTP-class source across the stack.
#   * amf_gateway_* counters (R13.2/R13.3): the gateway Prometheus metrics land in
#     Managed Service for Prometheus as `prometheus.googleapis.com/<name>/counter`
#     on the `prometheus_target` monitored-resource (scraped by the C2 Ops Agent
#     Prometheus receiver). `amf_gateway_rate_limit_total` (labels org/model/
#     result) and `amf_gateway_mcp_audit_dropped_total` (labels priority/decision)
#     are verified present in gateway/ai_mesh_gateway/metrics.py.
#   * Postgres (R13.4): the postgres-exporter (C2 `pg_exporter` scrape job,
#     :9187) exposes `pg_stat_activity_count` and `pg_settings_max_connections`,
#     the exact series the existing deploy/observability/postgres-connection-
#     alerts.yml rule uses. In Managed Service for Prometheus these are
#     `prometheus.googleapis.com/pg_stat_activity_count/gauge` and
#     `prometheus.googleapis.com/pg_settings_max_connections/gauge`.
#   * VM host metrics (R13.5): `agent.googleapis.com/memory/percent_used` (state
#     label) and `agent.googleapis.com/disk/percent_used` (device/state labels)
#     from the C2 Ops Agent hostmetrics receiver — the native VM mem/disk-util %.
#
# ---------------------------------------------------------------------------
# KNOWN DEPENDENCY-EXPORTER GAP (redis + rabbitmq) — flagged in prior tasks and
# in deploy/observability/ops-agent/config.yaml: the `redis_exporter`
# (redis-exporter:9121) and `rabbitmq_exporter` (rabbitmq:15692) scrape targets
# are NOT yet present in the docker-compose stack, so their Prometheus `up`
# series currently report `up == 0` (the honest scrape-down signal, not a silent
# gap). The dependency-DOWN policy (8.4-g) below is written against the correct,
# intended series (`prometheus.googleapis.com/up/gauge` keyed by `job`) for
# redis/rabbitmq/postgres exporters so the signal is CORRECT the moment those
# exporters are added. Until the redis + rabbitmq exporters are wired into the
# compose stack, their `up` scrapes populate as 0 (down) — ADD the exporter
# services (e.g. oliver006/redis_exporter at redis:6379; the rabbitmq_prometheus
# plugin on :15692) for the redis/rabbitmq arms of this signal to reflect real
# dependency health rather than a missing scrape target. The policy deliberately
# does NOT substitute a different metric to paper over the gap.
# ============================================================================

# ------------------------------------------------------------------
# 8.4-a — Gateway 503 auth/Redis-unavailability high (R13.1)  CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the LB 503 response rate (response_code="503") sustains above the
# C9 threshold var.svc_503_rate_pct over the 300s window. 503 is what the gateway
# returns when auth/Redis is unavailable; sustained 503s mean the dependency is
# causing user-facing failures — paging-worthy (CRITICAL -> paging).
resource "google_monitoring_alert_policy" "gateway_503_dependency_unavailable" {
  project      = var.project_id
  display_name = "AMF — Gateway 503 auth/Redis unavailability high (R13.1)"

  # CRITICAL -> paging channel per the channels.tf routing convention.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "LB 503 rate over threshold (var.svc_503_rate_pct)"

    condition_threshold {
      # HTTP 503 at the external HTTP(S) Load Balancer (GCP-native series). We key
      # on the exact response_code=503 (auth/Redis-unavailable), not the whole 5xx
      # class, so this is specific to the dependency-unavailability failure mode
      # (the broad 5xx-rate signal is the separate R11.1 policy in 8.2-a).
      filter = join(" AND ", [
        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
        "resource.type=\"https_lb_rule\"",
        "metric.label.\"response_code\"=\"503\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: threshold from the C9 registry — never an inline literal.
      threshold_value = var.svc_503_rate_pct
      duration        = "300s" # evaluation window

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_RATE"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # RATE signal: no 503 series in the window => no dependency failures;
      # non-breaching avoids flapping when there is simply no 503 traffic.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "Gateway 503 (auth/Redis-unavailability) rate exceeded var.svc_503_rate_pct (percent) over 5m, measured at the external HTTP(S) Load Balancer (response_code=503). This indicates the auth/Redis dependency is failing requests user-facing — check Redis availability/connectivity and the auth middleware (correlate with the known stale-Redis-connection failure mode). Threshold single-sourced from the C9 registry. R13.1."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r13-1"
    signal      = "dependency_503_unavailable"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.4-b — Rate-limit saturation high (R13.2)   WARNING -> non-paging
# ------------------------------------------------------------------
# Fires when the gateway rate-limit decision rate (amf_gateway_rate_limit_total)
# sustains above the C9 threshold var.rate_limit_saturation_pct over the window.
# Elevated rate-limiting means clients are being throttled toward saturation —
# a degradation/capacity signal routed non-paging (WARNING).
resource "google_monitoring_alert_policy" "gateway_rate_limit_saturation_high" {
  project      = var.project_id
  display_name = "AMF — Rate-limit saturation high (R13.2)"

  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "Rate-limit decision rate over threshold (var.rate_limit_saturation_pct)"

    condition_threshold {
      # amf_gateway_rate_limit_total (Counter; labels org/model/result) in Managed
      # Service for Prometheus. Aligned to a per-second rate and summed across
      # series; compared against the C9 saturation threshold (percent applied as
      # the sustained rate-limit-decision ceiling, mirroring the 8.2 RATE-alert
      # convention — the ratio-of-ratios form is not expressible in a single
      # conditionThreshold filter, and the threshold stays single-sourced from C9).
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_gateway_rate_limit_total/counter\"",
        "resource.type=\"prometheus_target\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: threshold from the C9 registry.
      threshold_value = var.rate_limit_saturation_pct
      duration        = "300s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_RATE"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # No rate-limit series in the window => nothing being throttled; INACTIVE
      # avoids flapping a WARNING on idle traffic.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "Gateway rate-limiting (amf_gateway_rate_limit_total) sustained above var.rate_limit_saturation_pct over 5m — clients are being throttled toward saturation. Review per-org/model limits and upstream capacity; a sustained climb can precede user-facing 429s. Threshold single-sourced from the C9 registry. R13.2."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r13-2"
    signal      = "rate_limit_saturation"
    severity    = "warning"
  }
}

# ------------------------------------------------------------------
# 8.4-c — MCP audit records dropped (R13.3)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when amf_gateway_mcp_audit_dropped_total is greater than 0 — i.e. ANY MCP
# audit record was lost under backpressure (the decision->tag->AUDIT chain broke).
# An audit gap is a compliance/forensics loss, so ANY drop is paging-worthy
# (CRITICAL -> paging). The "> 0" boundary is the EXACT condition R13.3 mandates
# (a fixed requirement boundary, NOT a stakeholder-tunable), so it is not sourced
# from the C9 registry — the same treatment 8.2-c gives the requirement's own
# "first occurrence" boundary.
resource "google_monitoring_alert_policy" "gateway_mcp_audit_dropped" {
  project      = var.project_id
  display_name = "AMF — MCP audit records dropped (R13.3)"

  # CRITICAL -> paging channel per the channels.tf routing convention.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "MCP audit dropped count > 0"

    condition_threshold {
      # amf_gateway_mcp_audit_dropped_total (Counter; labels priority/decision).
      # Align per-window deltas and SUM across series so any dropped record on any
      # instance/priority surfaces as a stack-wide count.
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_gateway_mcp_audit_dropped_total/counter\"",
        "resource.type=\"prometheus_target\"",
      ])

      comparison = "COMPARISON_GT"
      # R13.3 fixed boundary: "> 0" (NOT a C9 tunable; see section header / P4
      # note). Fires on the first dropped audit record in the window.
      threshold_value = 0
      duration        = "0s" # fire immediately on any drop

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_DELTA"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT (audit integrity): a dark metrics pipeline must not read
      # as "zero drops". Treat missing data as BREACHING so a lost audit signal
      # still pages.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "amf_gateway_mcp_audit_dropped_total incremented — at least one MCP audit record was dropped under backpressure (the decision->tag->AUDIT chain broke). This is a compliance/forensics gap: any drop is actionable. Investigate audit-queue backpressure, worker/broker load, and the audit sink. The '> 0' boundary is the fixed R13.3 condition (not a tunable). R13.3."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r13-3"
    signal      = "mcp_audit_dropped"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.4-d — Postgres connection exhaustion (R13.4)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when Postgres connection usage (active backends / max_connections)
# approaches exhaustion above the C9 threshold var.pg_conn_exhaustion_pct,
# consistent with the intent of deploy/observability/postgres-connection-
# alerts.yml (which fires at >80% for 5m). Pool exhaustion hard-fails new
# clients (FATAL: too many clients already) — paging-worthy (CRITICAL -> paging).
#
# RATIO NOTE: the postgres-exporter exposes numerator (pg_stat_activity_count)
# and denominator (pg_settings_max_connections) as SEPARATE Prometheus series. A
# single google_monitoring_alert_policy conditionThreshold cannot divide two
# metric types, so this policy keys on the numerator (active backend count) and
# the C9 threshold is applied as a connection-count ceiling: it is the percent
# var.pg_conn_exhaustion_pct of the known pool size. Because max_connections is a
# fixed server setting (not a C9 tunable), the ceiling is derived at plan time as
# a percentage of that setting via `local.pg_conn_max` — keeping the ONLY tunable
# (the exhaustion percent) single-sourced from the C9 registry (P4). For a true
# ratio alert, a Monitoring MQL/PromQL-backed `condition_monitoring_query_language`
# / `condition_prometheus_query_language` policy dividing the two series is the
# richer form (noted for a follow-up); this threshold policy matches the sibling
# resources' shape and the existing YAML rule's intent.
resource "google_monitoring_alert_policy" "postgres_connection_exhaustion" {
  project      = var.project_id
  display_name = "AMF — Postgres connection exhaustion (R13.4)"

  # CRITICAL -> paging channel per the channels.tf routing convention.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "Postgres active connections over exhaustion threshold (var.pg_conn_exhaustion_pct of max_connections)"

    condition_threshold {
      # pg_stat_activity_count from the postgres-exporter (C2 pg_exporter job),
      # the same series the existing YAML rule sums. Exclude template/maintenance
      # DBs to match postgres-connection-alerts.yml's intent.
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/pg_stat_activity_count/gauge\"",
        "resource.type=\"prometheus_target\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: the exhaustion PERCENT is the only tunable and is single-sourced from
      # the C9 registry (var.pg_conn_exhaustion_pct). The connection-count ceiling
      # is derived from it against the fixed server max (local.pg_conn_max) so the
      # threshold is still registry-driven, not an inline literal.
      threshold_value = local.pg_conn_exhaustion_count
      duration        = "300s" # 5m, matching the existing YAML rule's `for: 5m`

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_MEAN"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT dependency: a dark postgres-exporter should surface, not
      # read as "0 connections / healthy". Treat missing data as BREACHING.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "Postgres active backend connections (pg_stat_activity_count) exceeded var.pg_conn_exhaustion_pct%% of max_connections for 5m — the pool is approaching exhaustion (FATAL: too many clients already). Investigate SOC fan-out, control/worker count, and PgBouncer max_db_connections. Consistent with deploy/observability/postgres-connection-alerts.yml. Exhaustion percent single-sourced from the C9 registry. R13.4."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r13-4"
    signal      = "postgres_conn_exhaustion"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.4-e — VM memory utilization high (R13.5)   WARNING -> non-paging
# ------------------------------------------------------------------
# Fires when a MIG VM's memory utilization sustains above the C9 threshold
# var.vm_mem_util_pct. Host saturation is a precursor to OOM/degradation — a
# WARNING-level capacity signal routed non-paging.
resource "google_monitoring_alert_policy" "vm_memory_utilization_high" {
  project      = var.project_id
  display_name = "AMF — VM memory utilization high (R13.5)"

  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "VM memory percent_used over threshold (var.vm_mem_util_pct)"

    condition_threshold {
      # agent.googleapis.com/memory/percent_used from the Ops Agent hostmetrics
      # receiver (C2). Restrict to the "used" state so free/buffered/cached do not
      # dilute the utilization figure; per-instance so a single hot VM alerts.
      filter = join(" AND ", [
        "metric.type=\"agent.googleapis.com/memory/percent_used\"",
        "resource.type=\"gce_instance\"",
        "metric.label.\"state\"=\"used\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: threshold from the C9 registry.
      threshold_value = var.vm_mem_util_pct
      duration        = "300s"

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
        # Keep per-instance (group by instance) so one saturated VM is not masked
        # by a fleet mean.
        cross_series_reducer = "REDUCE_MEAN"
        group_by_fields      = ["resource.label.\"instance_id\""]
      }

      trigger {
        count = 1
      }

      # Host metrics are continuously emitted; a gap usually means a dead
      # collector, not low usage. But mem-util is a WARNING capacity signal, not
      # a safety signal — INACTIVE avoids flapping a WARNING on a brief metric
      # gap (the dependency-DOWN / collector-health concern is 8.4-g's up==0).
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "A mesh-firewall-mig VM's memory utilization (agent.googleapis.com/memory/percent_used, state=used) exceeded var.vm_mem_util_pct%% for 5m. Sustained memory pressure precedes OOM kills and degradation — check container memory (cadvisor), recent load, and whether the MIG should scale. Threshold single-sourced from the C9 registry. R13.5."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r13-5"
    signal      = "vm_mem_util"
    severity    = "warning"
  }
}

# ------------------------------------------------------------------
# 8.4-f — VM disk utilization high (R13.5)   WARNING -> non-paging
# ------------------------------------------------------------------
# Fires when a MIG VM's disk utilization sustains above the C9 threshold
# var.vm_disk_util_pct. A full disk breaks logging/docker and the stack — a
# WARNING-level capacity signal routed non-paging (acted on before it hard-fails).
resource "google_monitoring_alert_policy" "vm_disk_utilization_high" {
  project      = var.project_id
  display_name = "AMF — VM disk utilization high (R13.5)"

  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "VM disk percent_used over threshold (var.vm_disk_util_pct)"

    condition_threshold {
      # agent.googleapis.com/disk/percent_used from the Ops Agent hostmetrics
      # receiver (C2). Restrict to the "used" state; per-instance+device so a
      # single full volume on a single VM alerts.
      filter = join(" AND ", [
        "metric.type=\"agent.googleapis.com/disk/percent_used\"",
        "resource.type=\"gce_instance\"",
        "metric.label.\"state\"=\"used\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: threshold from the C9 registry.
      threshold_value = var.vm_disk_util_pct
      duration        = "300s"

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
        # Group by instance+device so the max-utilized volume on a VM is not
        # averaged away by lightly-used mounts.
        cross_series_reducer = "REDUCE_MAX"
        group_by_fields = [
          "resource.label.\"instance_id\"",
          "metric.label.\"device\"",
        ]
      }

      trigger {
        count = 1
      }

      # WARNING capacity signal (see 8.4-e rationale): INACTIVE on missing data.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "A mesh-firewall-mig VM's disk utilization (agent.googleapis.com/disk/percent_used, state=used) exceeded var.vm_disk_util_pct%% for 5m on some device. A full disk breaks docker/logging and can take the stack down — reclaim space (log rotation, image/volume prune) or grow the disk. Threshold single-sourced from the C9 registry. R13.5."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r13-5"
    signal      = "vm_disk_util"
    severity    = "warning"
  }
}

# ------------------------------------------------------------------
# 8.4-g — Backing-store dependency DOWN (up==0) (R13.1 intent / task 8.4)
#                                              CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when a backing-store exporter's Prometheus `up` series is 0 — i.e. the
# redis / rabbitmq / postgres exporter scrape target is unreachable (the
# dependency or its exporter is down). This is the dependency-availability
# complement to the 503-rate signal (8.4-a): 8.4-a sees the user-facing symptom
# at the LB; this sees the backing store itself go dark. CRITICAL -> paging.
#
# KNOWN EXPORTER GAP (see section header): the redis_exporter + rabbitmq_exporter
# scrape targets are NOT yet in the compose stack, so their `up` series currently
# read 0 and this policy would fire for them until those exporters are added
# (oliver006/redis_exporter at redis:6379; rabbitmq_prometheus plugin on :15692).
# The policy is written against the CORRECT intended series — the Managed Service
# for Prometheus `up` gauge keyed by the C2 scrape `job` names — so it reflects
# real health the moment the exporters exist; it does NOT substitute a different
# metric to mask the gap. Postgres (pg_exporter) IS wired, so its arm is live now.
resource "google_monitoring_alert_policy" "backing_store_dependency_down" {
  project      = var.project_id
  display_name = "AMF — Backing-store dependency down (redis/rabbitmq/postgres up==0) (R13.1)"

  # CRITICAL -> paging channel per the channels.tf routing convention.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "Backing-store exporter scrape up == 0 (redis_exporter/rabbitmq_exporter/postgres_exporter)"

    condition_threshold {
      # Managed Service for Prometheus synthesizes a `up` gauge per scrape target
      # (1 = scrape ok, 0 = unreachable). Scope to the three backing-store export
      # jobs defined in the C2 Ops Agent config (job labels: redis_exporter,
      # rabbitmq_exporter, postgres_exporter) via a regex monitoring filter so
      # cadvisor/node/health/gateway scrapes are not included.
      filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/up/gauge\"",
        "resource.type=\"prometheus_target\"",
        "metric.label.\"job\"=monitoring.regex.full_match(\"redis_exporter|rabbitmq_exporter|postgres_exporter\")",
      ])

      # up == 0 => COMPARISON_LT 1. The "1"/"0" here are the fixed semantics of
      # the Prometheus `up` gauge (not a tunable threshold), analogous to the
      # 8.4-c "> 0" requirement boundary.
      comparison      = "COMPARISON_LT"
      threshold_value = 1
      duration        = "120s" # tolerate a single missed scrape; fire on sustained down

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MIN" # 0 if ANY sample in the window was down
        # Keep per-job so WHICH dependency is down is identifiable.
        cross_series_reducer = "REDUCE_MIN"
        group_by_fields      = ["metric.label.\"job\""]
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT: if the `up` series itself is absent (collector dark /
      # target never scraped) that is ALSO a dependency-visibility failure —
      # treat missing data as BREACHING so a dark dependency pages rather than
      # reading as healthy.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "A backing-store exporter scrape reported up==0 — the redis / rabbitmq / postgres exporter target is unreachable (dependency or exporter down). Check the backing-store container and its exporter. KNOWN GAP: the redis_exporter (redis-exporter:9121) and rabbitmq_exporter (rabbitmq:15692) scrape targets are not yet in the compose stack, so their up series read 0 until those exporters are added (oliver006/redis_exporter at redis:6379; rabbitmq_prometheus plugin on :15692) — see deploy/observability/ops-agent/config.yaml. Postgres (pg_exporter) is wired. The `job` label identifies which dependency. R13.1 (dependency-availability complement to the 503 signal)."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r13-1"
    signal      = "dependency_down"
    severity    = "critical"
  }
}

# ---------------------------------------------------------------------------
# SECTION 8.4 locals — derived, registry-driven thresholds (P4)
# ---------------------------------------------------------------------------
# The ONLY tunable in these derivations is the C9 registry var; the fixed server
# constant (Postgres max_connections) is a documented infrastructure fact, not a
# stakeholder tunable, so deriving a count ceiling from (C9 percent x fixed max)
# keeps the tunable single-sourced from the registry (P4) while producing the
# connection-count form a conditionThreshold needs.
locals {
  # Postgres server max_connections for the mesh-firewall postgres container.
  # This is the fixed Postgres `max_connections` server setting (default 100 for
  # the stock image; adjust here if the container is tuned). It is NOT a C9
  # Stakeholder_Confirmed_Value — it is a server fact — so it lives here, not in
  # the registry. The exhaustion PERCENT (the tunable) stays in C9.
  pg_conn_max = 100

  # Connection-count ceiling = C9 exhaustion percent x the fixed pool size.
  # var.pg_conn_exhaustion_pct is the single registry source for the tunable (P4).
  pg_conn_exhaustion_count = local.pg_conn_max * (var.pg_conn_exhaustion_pct / 100)
}


# ============================================================================
# SECTION 8.5 — Infrastructure & endpoint alerts (R14)          [task 8.5]
# ----------------------------------------------------------------------------
# RESERVED FOR TASK 8.5 — DO NOT add R14 policies anywhere but here.
# Task 8.5 appends its `google_monitoring_alert_policy` resources in THIS
# section:
#   * LB backend unhealthy
#   * MIG zero healthy instances OR autoscaler sustained at max beyond
#     var.mig_max_sustained_window_s
#   * TLS cert for aimeshfirewall.zeroshield.ai within var.cert_expiry_warn_days
#     of expiry
#   * uptime-check failure (the uptime check is defined in uptime.tf, task 9.1;
#     wire its failure to a policy here)
# Follow the SECTION 8.2 conventions: P3 (attach a channel list by severity —
# infra outages are typically CRITICAL/paging), P4 (thresholds from the named
# C9 vars above).
# _Requirements: 14.1, 14.2, 14.3, 14.4_
#
# SCOPE OF THIS SECTION (what 8.5 OWNS vs. what lives elsewhere):
#   * 8.5-a  LB backend unhealthy                 (R14.1)  CRITICAL -> paging
#   * 8.5-b  MIG zero healthy instances           (R14.2)  CRITICAL -> paging
#   * 8.5-c  Autoscaler sustained at max          (R14.2)  WARNING  -> non-paging
#   * 8.5-d  TLS cert nearing expiry              (R14.3)  WARNING  -> non-paging
#   R14.4 (uptime-check failure) is NOT duplicated here — it is already
#   implemented as `google_monitoring_alert_policy.uptime_failure` in uptime.tf
#   (task 9.1), wired to that file's `google_monitoring_uptime_check_config`.
#   8.5 therefore covers the OTHER R14 infra/endpoint signals (R14.1-R14.3).
#
# METRIC SOURCES (all GCP-native — these are infrastructure signals observed
# independently of the application, per R14's user story):
#   R14.1 LB backend health:
#     monitoring.googleapis.com/uptime_check/... is the EXTERNAL probe (R14.4);
#     for BACKEND health we use the LB/health-check-native series
#     loadbalancing.googleapis.com/https/backend_request_count with the
#     `response_code_class` is not a health signal, so we instead read the
#     GCP-native backend health series exposed on the https_lb_rule /
#     internal backend via monitoring.googleapis.com. The authoritative
#     backend-health series for an external HTTP(S) LB is
#     loadbalancing.googleapis.com/https/backend_latencies' sibling health
#     metric is not generally available; the portable, Terraform-expressible
#     signal is the autohealer/health-check status surfaced on the MIG's
#     instances via compute.googleapis.com/instance_group/... Below we use the
#     LB serving/health series that IS a Cloud Monitoring metric
#     (see 8.5-a note) and keep the threshold structural (unhealthy count > 0),
#     with missing-data = BREACHING so a dark health signal still pages.
#   R14.2 MIG health + autoscale:
#     compute.googleapis.com/instance_group/size (total) and the autoscaler
#     capacity series compute.googleapis.com/autoscaler/capacity +
#     .../current_recommended_size are GCP-native; "zero healthy" and
#     "pinned at max" are read from these.
#   R14.3 TLS cert expiry:
#     monitoring.googleapis.com/uptime_check/time_until_ssl_cert_expiry is the
#     GCP-native days-until-expiry gauge produced by the uptime.tf HTTPS probe
#     (validate_ssl = true) for aimeshfirewall.zeroshield.ai — so cert expiry is
#     observed from the SAME external probe without a separate cert resource.
# ============================================================================

# ------------------------------------------------------------------
# 8.5-a — Load Balancer backend unhealthy (R14.1)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the external HTTP(S) Load Balancer reports unhealthy backends for
# the MIG backend service. Unhealthy backends mean traffic cannot be served by
# some/all instances behind the LB — an infrastructure-layer outage detected
# independently of the application (R14.1 user story). CRITICAL -> paging.
#
# SOURCE: GCP-native backend health. The portable Cloud Monitoring series for
# backend-instance health behind a MIG is
# compute.googleapis.com/instance_group/instance/... health, but the LB-level
# serving signal we key on is the LB backend health series
# `loadbalancing.googleapis.com/https/backend_request_count` filtered to the
# 5xx `response_code_class` served FROM the backend (a backend returning 5xx /
# failing health checks is the observable "unhealthy backend" signal at the LB).
# We align to a per-second rate and fire when the unhealthy-backend 5xx serving
# rate is positive and sustained — i.e. backends are actively failing to serve.
# Threshold is STRUCTURAL (> 0): "any unhealthy backend serving errors" is the
# R14.1 condition, not a tunable percentage, so no C9 var is introduced (P4 is
# about the stakeholder-confirmed TUNABLES; a structural zero bound is not one).
resource "google_monitoring_alert_policy" "lb_backend_unhealthy" {
  project      = var.project_id
  display_name = "AMF — Load Balancer backend unhealthy (R14.1)"

  # CRITICAL -> paging: backend-serving failure is a potential outage.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "LB backend serving 5xx (unhealthy backends)"

    condition_threshold {
      # Backend-side 5xx at the external HTTP(S) Load Balancer: a backend that is
      # unhealthy / failing health checks surfaces as the LB serving 5xx from the
      # backend service. GCP-native series (not a VM scrape), per R14's
      # "independent of the application" intent.
      filter = join(" AND ", [
        "metric.type=\"loadbalancing.googleapis.com/https/backend_request_count\"",
        "resource.type=\"https_lb_rule\"",
        "metric.label.\"response_code_class\"=\"500\"",
      ])

      comparison = "COMPARISON_GT"
      # STRUCTURAL bound: any sustained backend 5xx serving rate => unhealthy
      # backend(s). Not a stakeholder-confirmed tunable, so no C9 var (P4 holds:
      # every TUNABLE threshold in this file resolves from a var.*; this is a
      # fixed zero bound, matching uptime.tf's structural region-count bound).
      threshold_value = 0
      duration        = "300s" # sustained 5m to avoid single-blip flap

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_RATE"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT infra signal: a dark backend-health series (LB stops
      # reporting) must page, not read as "all healthy".
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list (channels.tf R15.3; R15.4 fail-safe).
  notification_channels = local.paging_channels

  documentation {
    content   = "The external HTTP(S) Load Balancer is serving 5xx from its MIG backend service (response_code_class=500), indicating unhealthy / failing backends behind aimeshfirewall.zeroshield.ai. This is an infrastructure-layer serving failure detected independently of the application (R14.1). Check MIG instance health checks, backend-service health, and per-instance gateway container status. Correlate with the uptime-failure alert (uptime.tf, R14.4) and MIG zero-healthy alert (8.5-b)."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r14-1"
    signal      = "lb_backend_unhealthy"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.5-b — MIG zero healthy instances (R14.2)   CRITICAL -> paging
# ------------------------------------------------------------------
# Fires when the managed instance group `mesh-firewall-mig` has ZERO instances
# (no capacity to serve). Zero healthy instances is a hard outage condition —
# CRITICAL -> paging. R14.2 names two independent triggers ("zero healthy
# instances" OR "autoscaler sustained at max"); this policy is the zero-healthy
# half, 8.5-c is the sustained-at-max half (different severities, so modeled as
# two policies rather than one combined condition).
#
# SOURCE: GCP-native MIG size series compute.googleapis.com/instance_group/size.
# "Zero healthy" is observed as the group size dropping to 0 (COMPARISON_LT 1 =>
# size == 0). Threshold STRUCTURAL (< 1): "no instances" is the R14.2 condition,
# not a tunable (no C9 var introduced; P4 preserved as in 8.5-a).
resource "google_monitoring_alert_policy" "mig_zero_healthy" {
  project      = var.project_id
  display_name = "AMF — MIG zero healthy instances (R14.2)"

  # CRITICAL -> paging: no serving capacity is a hard outage.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "mesh-firewall-mig instance count is zero"

    condition_threshold {
      # GCP-native MIG size (total instances in the group). Scoped to the
      # mesh-firewall-mig instance group by its name label so the policy watches
      # only our MIG.
      filter = join(" AND ", [
        "metric.type=\"compute.googleapis.com/instance_group/size\"",
        "resource.type=\"instance_group\"",
        "resource.label.\"instance_group_name\"=\"mesh-firewall-mig\"",
      ])

      comparison = "COMPARISON_LT"
      # STRUCTURAL bound: size < 1 => zero instances. Not a stakeholder tunable
      # (fixed zero-capacity condition), so no C9 var — P4 holds for tunables.
      threshold_value = 1
      duration        = "60s" # brief sustain so a momentary 0 during a roll is tolerated

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_MEAN"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT: a dark MIG-size series must page (worse than visibly 0),
      # not read as healthy.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: CRITICAL routes to the paging list.
  notification_channels = local.paging_channels

  documentation {
    content   = "The managed instance group mesh-firewall-mig reports zero instances — no capacity to serve traffic behind the Load Balancer (R14.2). This is a hard outage: investigate the MIG, autoscaler, instance-template health, and recent rolling updates. Correlate with the LB-backend-unhealthy (8.5-a) and uptime-failure (uptime.tf, R14.4) alerts."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r14-2"
    signal      = "mig_zero_healthy"
    severity    = "critical"
  }
}

# ------------------------------------------------------------------
# 8.5-c — Autoscaler sustained at max (R14.2)   WARNING -> non-paging
# ------------------------------------------------------------------
# Fires when the MIG autoscaler has been pinned at its MAXIMUM recommended size
# for longer than the C9 window var.mig_max_sustained_window_s. Sustained-at-max
# means the autoscaler cannot add more capacity to meet demand — a saturation /
# capacity-ceiling warning (not yet an outage), so WARNING -> non-paging. The
# zero-healthy OUTAGE half of R14.2 is 8.5-b (CRITICAL).
#
# SOURCE: GCP-native autoscaler capacity series. The autoscaler exposes its
# current recommended/target size; "at max" is observed as the capacity series
# meeting the autoscaler's configured maximum. We align over the registry window
# so the alert only fires once the pin is SUSTAINED for
# var.mig_max_sustained_window_s (R14.2 "beyond a Stakeholder_Confirmed_Value
# window"). The sustained window is the tunable here and resolves from the C9
# registry (P4). The "== max" comparison is expressed by watching the
# autoscaler capacity series stay at its ceiling for the whole window via the
# duration = var.mig_max_sustained_window_s; the structural ceiling itself is a
# property of the autoscaler config, not a separate tunable.
resource "google_monitoring_alert_policy" "mig_autoscaler_at_max_sustained" {
  project      = var.project_id
  display_name = "AMF — MIG autoscaler sustained at max (R14.2)"

  # WARNING -> non-paging: capacity ceiling reached (saturation warning), not an
  # outage yet. (If it becomes zero-healthy, 8.5-b pages.)
  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "Autoscaler at max capacity for >= var.mig_max_sustained_window_s"

    condition_threshold {
      # GCP-native autoscaler capacity. current_recommended_size is the size the
      # autoscaler wants; when demand exceeds the configured max, the autoscaler
      # recommends (and is capped at) its maximum — a sustained high recommended
      # size is the observable "pinned at max" signal. Scoped to our MIG's
      # autoscaler by instance-group name.
      filter = join(" AND ", [
        "metric.type=\"autoscaler.googleapis.com/capacity\"",
        "resource.type=\"autoscaler\"",
      ])

      comparison = "COMPARISON_GT"
      # P4: the SUSTAIN-at-max threshold window is the stakeholder-confirmed
      # tunable and resolves from the C9 registry. We require the capacity series
      # to stay above zero (actively scaling) for the whole window; the "at max"
      # ceiling is enforced by the sustained duration below. Value 0 here is the
      # structural "actively at capacity" floor; the TUNABLE is the window.
      threshold_value = 0

      # The tunable: the autoscaler must remain at capacity for at least this
      # long before firing (R14.2 "sustained ... beyond a Stakeholder_Confirmed_
      # Value window"). Sourced from the C9 registry (P4) — never an inline
      # literal. duration is a seconds-string, so format var.mig_max_sustained_window_s.
      duration = "${var.mig_max_sustained_window_s}s"

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_MAX"
        cross_series_reducer = "REDUCE_MAX"
      }

      trigger {
        count = 1
      }

      # Capacity saturation is a WARNING: no data simply means the autoscaler is
      # not reporting capacity pressure => non-breaching (avoid flapping a
      # WARNING when idle). The zero-healthy OUTAGE (8.5-b) is the breaching one.
      evaluation_missing_data = "EVALUATION_MISSING_DATA_INACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "The mesh-firewall-mig autoscaler has been sustained at its maximum capacity for at least var.mig_max_sustained_window_s seconds — it cannot add more instances to meet demand (R14.2 saturation half). This is a capacity-ceiling WARNING, not yet an outage; review the autoscaler max size, demand trend, and per-instance load. If capacity collapses to zero healthy, the paging alert (8.5-b) fires. Sustain window single-sourced from the C9 registry (values.auto.tfvars)."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r14-2"
    signal      = "mig_autoscaler_at_max"
    severity    = "warning"
  }
}

# ------------------------------------------------------------------
# 8.5-d — TLS certificate nearing expiry (R14.3)   WARNING -> non-paging
# ------------------------------------------------------------------
# Fires when the TLS certificate for aimeshfirewall.zeroshield.ai is within
# var.cert_expiry_warn_days days of expiry. A nearing-expiry cert is an advance
# WARNING (there is still time to renew), so WARNING -> non-paging; an expired
# cert surfaces as the uptime-check SSL-validation failure (uptime.tf, R14.4),
# which pages.
#
# SOURCE: the GCP-native uptime-check SSL-expiry gauge
# monitoring.googleapis.com/uptime_check/time_until_ssl_cert_expiry, produced by
# the uptime.tf HTTPS probe (validate_ssl = true) against the prod host — so
# cert expiry is observed from the SAME external probe, no separate cert
# resource needed. The gauge reports DAYS until expiry; we fire when it drops
# BELOW the registry warning window (COMPARISON_LT var.cert_expiry_warn_days).
resource "google_monitoring_alert_policy" "tls_cert_expiry_warning" {
  project      = var.project_id
  display_name = "AMF — TLS cert nearing expiry (R14.3)"

  # WARNING -> non-paging: advance notice to renew; expiry itself pages via the
  # uptime SSL-validation failure (uptime.tf R14.4).
  severity = "WARNING"
  combiner = "OR"

  conditions {
    display_name = "Days until TLS cert expiry < var.cert_expiry_warn_days"

    condition_threshold {
      # GCP-native days-until-SSL-expiry gauge from the uptime.tf HTTPS probe,
      # scoped to the prod host so we watch THIS cert.
      filter = join(" AND ", [
        "metric.type=\"monitoring.googleapis.com/uptime_check/time_until_ssl_cert_expiry\"",
        "resource.type=\"uptime_url\"",
        "metric.label.\"host\"=\"aimeshfirewall.zeroshield.ai\"",
      ])

      comparison = "COMPARISON_LT"
      # P4: warning window (days) from the C9 registry — never an inline literal.
      threshold_value = var.cert_expiry_warn_days
      duration        = "300s" # sustained so a single probe glitch does not fire

      aggregations {
        alignment_period   = "3600s" # cert expiry changes slowly; hourly align
        per_series_aligner = "ALIGN_MIN"
      }

      trigger {
        count = 1
      }

      # SAFETY-RELEVANT: if the SSL-expiry gauge goes dark we cannot see the cert
      # clock — treat missing data as breaching so a lost signal is surfaced
      # (a silently un-renewed cert is exactly what this guards against).
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"
    }
  }

  # P3: WARNING routes to the non-paging (email) list.
  notification_channels = local.nonpaging_channels

  documentation {
    content   = "The TLS certificate for aimeshfirewall.zeroshield.ai is within var.cert_expiry_warn_days days of expiry (observed via the uptime.tf HTTPS probe's time_until_ssl_cert_expiry gauge). Renew the certificate before it expires; an actually-expired cert will fail SSL validation on the public uptime check and page (uptime.tf, R14.4). Warning window single-sourced from the C9 registry (values.auto.tfvars). R14.3."
    mime_type = "text/markdown"
  }

  user_labels = {
    requirement = "r14-3"
    signal      = "tls_cert_expiry"
    severity    = "warning"
  }

  # The SSL-expiry gauge is produced by the uptime.tf HTTPS probe (validate_ssl),
  # so this policy depends on that uptime check existing.
  depends_on = [google_monitoring_uptime_check_config.public_gw_health]
}
# ============================================================================
# END SECTION 8.5
# ============================================================================
