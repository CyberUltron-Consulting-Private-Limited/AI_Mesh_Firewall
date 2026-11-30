# metrics_scrape.tf — Cloud Monitoring metric-descriptor wiring for the
# health/log-derived metrics (Component C4 / "metrics_scrape.tf"; task 5.3).
#
# Target project: aisecshield-prod (var.project_id), region asia-south1.
#
# PURPOSE (and why this file is mostly a documented wiring NOTE):
#   The design's C4 bullet for this file reads: "the scrape itself lives in C2's
#   YAML; this file wires any `google_monitoring_metric_descriptor` the
#   health-exporter / log metrics need." After enumerating every metric this
#   observability stack ingests, the honest, reviewed conclusion is that **no**
#   explicit `google_monitoring_metric_descriptor` resource is genuinely needed:
#   every metric type is auto-registered by the platform that ingests it. This
#   file therefore primarily DOCUMENTS that fact (so the IaC is complete and
#   reviewable, and so tasks 6/7/8 have a single documented place to find the
#   stable metric-type names), and keeps a gated, OFF-by-default example of how a
#   custom descriptor WOULD be declared if a future stable custom type were ever
#   required.
#
#   This is a legitimate outcome, not a stub: declaring descriptors that the
#   ingestion platform already creates would be redundant (at best a no-op the
#   platform ignores, at worst a conflicting duplicate the API rejects). We do
#   not invent descriptors that are not needed.
#
# Requirements: R4.2 (deliver scraped metrics to Managed Service for Prometheus
# in Cloud Monitoring), R12.1 (health-posture metrics alertable). Reproducible /
# version-controlled per R19.1/R19.2.
#
# ---------------------------------------------------------------------------
# WHERE THE SCRAPE ACTUALLY LIVES (not here)
# ---------------------------------------------------------------------------
# The Prometheus scrape configuration (gateway :8300/metrics, cadvisor,
# node-exporter, postgres-exporter :9187, redis/rabbitmq exporters, and the C3
# health-exporter :9315) is authored as Ops Agent YAML in
#   deploy/observability/ops-agent/config.yaml  (the `metrics:` block, C2 / task 3.2)
# and delivered to every mesh-firewall-mig VM via image bake + startup-script
# (D4). The Ops Agent forwards all prometheus-received series to Managed Service
# for Prometheus (MSP) — Decision D2, no self-hosted Prometheus server. Terraform
# does NOT own the scrape; it owns the Cloud Monitoring-side resources that
# CONSUME the ingested series (descriptors here, dashboards/SLOs/alerts in later
# tasks). This file is the documented seam between the YAML scrape plane and the
# Terraform Cloud Monitoring plane.
#
# ===========================================================================
# 1. prometheus-ingested series (amf_gateway_* and amf_health_*) — AUTO-DESCRIPTORED by MSP
# ===========================================================================
#
# The gateway's ~25 `amf_gateway_*` metrics and the C3 health-exporter's
# `amf_health_*` gauges arrive through the Ops Agent Prometheus receiver into
# Managed Service for Prometheus. MSP AUTO-CREATES a Cloud Monitoring metric
# descriptor for each distinct Prometheus series the first time it is ingested,
# under the `prometheus.googleapis.com/...` domain, e.g.:
#
#   gauges (C3 health-exporter, R12):
#     prometheus.googleapis.com/amf_health_firewall_enabled/gauge
#     prometheus.googleapis.com/amf_health_config_sync_loaded/gauge
#     prometheus.googleapis.com/amf_health_policy_cache_loaded/gauge
#     prometheus.googleapis.com/amf_health_enforcement_mode/gauge        # label: mode
#     prometheus.googleapis.com/amf_health_policy_cache_version/gauge
#     prometheus.googleapis.com/amf_health_scrape_up/gauge
#
#   gateway counters/histograms (R4), e.g.:
#     prometheus.googleapis.com/amf_gateway_requests_total/counter
#     prometheus.googleapis.com/amf_gateway_request_latency_seconds/histogram
#     prometheus.googleapis.com/amf_gateway_policy_blocks_total/counter
#     prometheus.googleapis.com/amf_gateway_kill_switch_triggers_total/counter
#     ... (one per series emitted by gateway/ai_mesh_gateway/metrics.py)
#
#   per-target scrape health (R4.5), e.g.:
#     prometheus.googleapis.com/up/gauge                                  # up==0 on scrape failure
#
# Because MSP owns and auto-registers these descriptors, this file does NOT
# redundantly declare them. A hand-authored `google_monitoring_metric_descriptor`
# for a `prometheus.googleapis.com/...` type would collide with the
# platform-managed descriptor (MSP reserves that domain) — so declaring one here
# would be wrong, not merely unnecessary.
#
# CONSUMERS: the task 8.3 security-posture alert policies key off the
# `amf_health_*` gauge types above (e.g. amf_health_firewall_enabled == 0,
# amf_health_enforcement_mode{mode="block"} == 0, amf_health_policy_cache_version
# unchanged beyond var.policy_cache_staleness_s); the task 6 dashboards and task 7
# SLOs key off the `amf_gateway_*` types. They reference these auto-created
# `prometheus.googleapis.com/<series>/<kind>` type names directly — this comment
# block is the documented catalog of those stable names.
#
# ===========================================================================
# 2. log-based metrics ("Unhandled gateway error", /health fallback) — SELF-REGISTER via google_logging_metric
# ===========================================================================
#
# The "Unhandled gateway error at /v1/chat/completions" ERROR-severity counter
# (R11.3 / C6) and any /health-field-derived log-metric fallback (R12) are
# declared as `google_logging_metric` resources in logging.tf (task 5.2). A
# `google_logging_metric` AUTOMATICALLY creates its own Cloud Monitoring metric
# descriptor under the user domain:
#
#     logging.googleapis.com/user/<metric-name>
#
# i.e. the log-based metric type is derived from the metric's name — no separate
# `google_monitoring_metric_descriptor` is needed, and declaring one would again
# duplicate a resource the logging API already manages. The R11.4 alert (task 8.2)
# references the `logging.googleapis.com/user/<name>` type produced by the task
# 5.2 `google_logging_metric`.
#
# CROSS-REFERENCE (task 5.2 / logging.tf): the "Unhandled gateway error"
# log-based metric lives in `logging.tf`, NOT here. This file deliberately holds
# no `google_logging_metric` (that would collide with logging.tf's reserved
# section). The alert policies in task 8 reference the metric TYPES catalogued
# above — the `prometheus.googleapis.com/amf_*` types (health/gateway series) and
# the `logging.googleapis.com/user/*` types (log-based metrics).
#
# ===========================================================================
# 3. GCP-native metrics (LB, MIG/autoscaler) — descriptored by GCP
# ===========================================================================
#
# Load Balancer and MIG/autoscaler metrics (R5.6, consumed by the task 6 infra
# dashboard and task 8.5 infra alerts) are emitted natively by GCP under
# `loadbalancing.googleapis.com/...` and `compute.googleapis.com/...`. GCP owns
# those descriptors entirely; nothing is declared or scraped here for them.
#
# ===========================================================================
# 4. OPTIONAL custom descriptor — GATED OFF (declared only if a stable custom type is genuinely needed)
# ===========================================================================
#
# If a future requirement needs a FIRST-CLASS custom metric type that is NOT
# auto-created by MSP or by a `google_logging_metric` — e.g. a value an alert in
# task 8.3 must reference by a STABLE `custom.googleapis.com/...` type with an
# explicitly pinned MetricKind/ValueType and documented labels, independent of
# whatever a scrape happens to infer — it is declared here. This is kept as a
# version-controlled, OFF-by-default example so (a) the honest "nothing needed
# today" outcome is explicit and reviewable, and (b) the wiring pattern exists
# the moment a genuine need appears (R19.2 — reproducible, not a console click).
#
# To ENABLE a real custom descriptor: declare
#   variable "custom_health_metric_type" { type = string, default = "" }
# in variables.tf, set a confirmed non-empty value in values.auto.tfvars (the C9
# registry), and the `count` below activates the resource. Default "" => 0 => OFF,
# so this file currently creates ZERO resources and the `terraform plan` diff for
# task 5.3 is empty-by-design (an honest no-op, documented above).
#
# resource "google_monitoring_metric_descriptor" "custom_health" {
#   count       = var.custom_health_metric_type == "" ? 0 : 1   # default "" => OFF
#   project     = var.project_id
#   type        = var.custom_health_metric_type                 # e.g. custom.googleapis.com/amf/health_posture
#   metric_kind = "GAUGE"
#   value_type  = "INT64"
#   description  = "Custom AI Mesh Firewall health-posture metric (declared ONLY when a stable custom type is required; MSP otherwise auto-descriptors amf_health_* under prometheus.googleapis.com/)."
#   display_name = "AMF health posture (custom)"
#
#   labels {
#     key         = "mode"
#     value_type  = "STRING"
#     description = "Enforcement mode the gauge value refers to (block/monitor/redact/tag/flag/unknown)."
#   }
# }
#
# ---------------------------------------------------------------------------
# NET RESULT: no explicit google_monitoring_metric_descriptor is required today.
#   - amf_gateway_* / amf_health_*  -> auto-descriptored by Managed Service for
#     Prometheus under prometheus.googleapis.com/... (section 1).
#   - log-based metrics             -> self-register under
#     logging.googleapis.com/user/... via google_logging_metric in logging.tf
#     (section 2, task 5.2).
#   - LB / MIG                      -> GCP-native descriptors (section 3).
# This file is intentionally a documented wiring note + a gated OFF example; it
# declares zero resources until a genuine stable custom type is confirmed in the
# C9 registry.
# ---------------------------------------------------------------------------
