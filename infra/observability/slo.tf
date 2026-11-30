# slo.tf — Service-Level Objectives with error-budget windows (Component C8, R10)
#
# This file defines the ONE monitored service for the AI Mesh Firewall gateway
# and the THREE SLOs the spec requires (availability R10.1, latency R10.2,
# security-pipeline R10.3). Each SLO:
#   * records its 30-day rolling error-budget window (R10.4) via rolling_period_days,
#   * resolves its goal from the C9 Stakeholder_Confirmed_Value registry var
#     (never an inline literal — Correctness Property P4 / R10.5),
#   * computes its SLI from an ingested Cloud Monitoring metric (R10.4).
#
# ---------------------------------------------------------------------------
# WHY a google_monitoring_custom_service (C8 + the design's SLO data model)
# ---------------------------------------------------------------------------
# A GCP SLO (google_monitoring_slo) MUST attach to a monitored
# `google_monitoring_service`. The AI Mesh Firewall gateway is a docker-compose
# service on the MIG (not an App Engine / Cloud Run / GKE service GCP
# auto-discovers), so there is no built-in Service resource to target. We
# therefore declare a CUSTOM service representing the gateway and attach all
# three SLOs to it via `service = google_monitoring_custom_service.amf_gateway.service_id`.
#
# ---------------------------------------------------------------------------
# SLI FORMS & THE HONEST METRIC-SOURCE CHOICES (design D2: Managed Service for
# Prometheus; see metrics_scrape.tf for the stable metric-type catalog)
# ---------------------------------------------------------------------------
# The gateway's amf_gateway_* Prometheus series arrive via the Ops Agent
# Prometheus receiver into Managed Service for Prometheus (MSP) and are
# addressable in Cloud Monitoring FILTER syntax by their auto-registered type
# `prometheus.googleapis.com/<series>/<kind>`. google_monitoring_slo SLIs use
# Cloud Monitoring FILTER syntax (NOT PromQL — PromQL is only available in the
# dashboard `prometheusQuery` widget, which SLOs do not support), so each SLI
# below is a `request_based` SLI whose filters select the MSP (or GCP-native)
# metric type.
#
#  * Availability (R10.1) — request-based goodTotalRatio.
#      HONEST SOURCE NOTE: R10.1's SLI is "fraction of successful (non-5xx)
#      gateway requests". The gateway's amf_gateway_requests_total carries a
#      `decision` label (the FIREWALL decision allow/block/...), NOT an HTTP
#      status class — so it CANNOT express "non-5xx". HTTP status classes are
#      observed authoritatively at the GCP external HTTP(S) Load Balancer, which
#      emits loadbalancing.googleapis.com/https/request_count with a
#      `response_code_class` label (200/400/500). This is the SAME source the
#      golden-signals dashboard (dashboards.tf R6.3) uses for 4xx/5xx. We
#      therefore compute availability as (requests whose response_code_class !=
#      500) / (all requests) at the LB. good_service_filter excludes the 500
#      class; total_service_filter is unfiltered by class.
#
#  * Latency (R10.2) — request-based distributionCut.
#      SLI = fraction of requests whose end-to-end latency is under the bound,
#      computed as a distribution cut over the MSP-ingested
#      amf_gateway_request_latency_seconds HISTOGRAM (buckets preserved on
#      ingest per R4.6; 2.0s is an exact bucket boundary in metrics.py, so the
#      cut is exact). The cut RANGE max is var.latency_slo_p95_seconds (the C9
#      registry bound). "p95 of 2s" means 95% of requests must be under the
#      bound, so the SLO GOAL is the 0.95 that is the definition of the 95th
#      percentile — derived in locals.latency_slo_goal from the "p95" SLI
#      semantics (NOT a separate hidden tunable). The registry value the SLO
#      resolves (P4) is var.latency_slo_p95_seconds, which sets the cut range.
#
#  * Security-pipeline (R10.3) — request-based goodTotalRatio.
#      SLI = fraction of enforcement decisions produced WITHOUT pipeline failure.
#      Source: amf_gateway_chat_completions_total{outcome} (metrics.py
#      record_chat_completion) — the terminal outcome of each chat-pipeline
#      invocation. good = outcome NOT in the failure set (we exclude the
#      error/capacity-failure outcomes); total = all outcomes. A clean
#      enforcement decision (allow/block/redact/...) counts as a success; a
#      pipeline failure (error/capacity) consumes the error budget. Goal =
#      var.security_pipeline_slo.
#
# Reproducibility: all three are plain google_monitoring_slo HCL (no gcloud/JSON
# fallback needed). Requirements: R10.1, R10.2, R10.3, R10.4, R10.5.

locals {
  # 30-day rolling error-budget window shared by all three SLOs (R10.4).
  slo_rolling_period_days = 30

  # Latency SLO goal (R10.2): the fraction of requests that must fall under the
  # p95 latency bound. "p95" is by definition the 95th percentile, so the
  # fraction-good target that expresses "p95 <= bound" is 0.95. The TUNABLE part
  # of the latency SLO — the latency BOUND itself — is sourced from the C9
  # registry (var.latency_slo_p95_seconds); this 0.95 is the fixed semantic
  # meaning of a p95 SLI, derived here (and documented) rather than inlined at a
  # resource so the SLO definition stays single-sourced and reviewable (P4).
  latency_slo_goal = 0.95

  # Compliance-pipeline FAILURE outcomes recorded by record_chat_completion /
  # record_capacity_fail. A decision produced with one of these outcomes is a
  # pipeline FAILURE (consumes the security-pipeline error budget, R10.3); every
  # other terminal outcome is a successfully-produced enforcement decision.
  security_pipeline_failure_outcomes = ["error", "capacity_fail", "exception"]
}

# ---------------------------------------------------------------------------
# C8 — the monitored service the three SLOs attach to.
# A custom service standing in for the AMF gateway (no GCP-native Service exists
# for a docker-compose workload on the MIG). All SLOs below reference its
# service_id.
# ---------------------------------------------------------------------------
resource "google_monitoring_custom_service" "amf_gateway" {
  project      = var.project_id
  service_id   = "amf-gateway"
  display_name = "AI Mesh Firewall — Gateway"

  # Telemetry comes from the gateway containers on the mesh-firewall-mig VMs;
  # record the backing resource for operator context.
  user_labels = {
    component = "gateway"
    workload  = "mesh-firewall-mig"
  }
}

# ===========================================================================
# SLO 1 — AVAILABILITY (R10.1)
# ---------------------------------------------------------------------------
# SLI  : fraction of successful (non-5xx) gateway requests, observed at the LB.
# Goal : var.availability_slo (C9 registry; default 0.999).  <-- P4
# Window: 30-day rolling error budget (R10.4).
# Form : request-based goodTotalRatio
#          good  = LB requests whose response_code_class != 500
#          total = all LB requests
# ===========================================================================
resource "google_monitoring_slo" "availability" {
  project      = var.project_id
  service      = google_monitoring_custom_service.amf_gateway.service_id
  slo_id       = "amf-gateway-availability"
  display_name = "AMF Gateway availability (non-5xx fraction, 30d)"

  # R10.1: goal resolved from the C9 registry var (never inline — P4).
  goal = var.availability_slo

  # R10.4: 30-day rolling error-budget window.
  rolling_period_days = local.slo_rolling_period_days

  request_based_sli {
    good_total_ratio {
      # good = non-5xx responses at the external HTTP(S) Load Balancer.
      good_service_filter = join(" AND ", [
        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
        "resource.type=\"https_lb_rule\"",
        "metric.label.\"response_code_class\"!=\"500\"",
      ])
      # total = all responses at the LB (any class).
      total_service_filter = join(" AND ", [
        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
        "resource.type=\"https_lb_rule\"",
      ])
    }
  }
}

# ===========================================================================
# SLO 2 — LATENCY (R10.2)
# ---------------------------------------------------------------------------
# SLI  : fraction of requests whose end-to-end latency is under the p95 bound.
# Goal : local.latency_slo_goal (0.95 = the definition of "p95"); the BOUND is
#        var.latency_slo_p95_seconds (C9 registry; default 2s).  <-- P4
# Window: 30-day rolling error budget (R10.4).
# Form : request-based distributionCut over the MSP-ingested
#        amf_gateway_request_latency_seconds histogram, range (-inf, bound].
# ===========================================================================
resource "google_monitoring_slo" "latency" {
  project      = var.project_id
  service      = google_monitoring_custom_service.amf_gateway.service_id
  slo_id       = "amf-gateway-latency"
  display_name = "AMF Gateway latency (fraction under p95 bound, 30d)"

  # R10.2: 95% of requests under the C9 bound. The bound (var.latency_slo_p95_seconds)
  # is the single-sourced registry value; the 0.95 is the fixed p95 semantics.
  goal = local.latency_slo_goal

  # R10.4: 30-day rolling error-budget window.
  rolling_period_days = local.slo_rolling_period_days

  request_based_sli {
    distribution_cut {
      # MSP auto-registers the gateway histogram under this metric type
      # (see metrics_scrape.tf). Buckets preserved on ingest (R4.6).
      distribution_filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_gateway_request_latency_seconds/histogram\"",
        "resource.type=\"prometheus_target\"",
      ])
      range {
        # "under the bound": everything at or below var.latency_slo_p95_seconds.
        # min omitted => unbounded below (-inf); max = the C9 registry bound (P4).
        max = var.latency_slo_p95_seconds
      }
    }
  }
}

# ===========================================================================
# SLO 3 — SECURITY-PIPELINE (R10.3)
# ---------------------------------------------------------------------------
# SLI  : fraction of enforcement decisions produced WITHOUT pipeline failure.
# Goal : var.security_pipeline_slo (C9 registry; default 0.9995).  <-- P4
# Window: 30-day rolling error budget (R10.4).
# Form : request-based goodTotalRatio over amf_gateway_chat_completions_total
#          good  = terminal outcomes NOT in the failure set
#          total = all terminal outcomes
# ===========================================================================
resource "google_monitoring_slo" "security_pipeline" {
  project      = var.project_id
  service      = google_monitoring_custom_service.amf_gateway.service_id
  slo_id       = "amf-gateway-security-pipeline"
  display_name = "AMF Gateway security pipeline (enforcement-success fraction, 30d)"

  # R10.3: goal resolved from the C9 registry var (never inline — P4).
  goal = var.security_pipeline_slo

  # R10.4: 30-day rolling error-budget window.
  rolling_period_days = local.slo_rolling_period_days

  request_based_sli {
    good_total_ratio {
      # good = chat-pipeline invocations whose terminal `outcome` is NOT a
      # pipeline failure (i.e. an enforcement decision WAS produced). The
      # failure outcomes are enumerated in locals.security_pipeline_failure_outcomes.
      good_service_filter = join(" AND ", concat(
        [
          "metric.type=\"prometheus.googleapis.com/amf_gateway_chat_completions_total/counter\"",
          "resource.type=\"prometheus_target\"",
        ],
        [for o in local.security_pipeline_failure_outcomes : "metric.label.\"outcome\"!=\"${o}\""]
      ))
      # total = all chat-pipeline terminal outcomes.
      total_service_filter = join(" AND ", [
        "metric.type=\"prometheus.googleapis.com/amf_gateway_chat_completions_total/counter\"",
        "resource.type=\"prometheus_target\"",
      ])
    }
  }
}
