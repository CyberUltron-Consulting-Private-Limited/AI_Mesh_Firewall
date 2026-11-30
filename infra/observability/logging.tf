# logging.tf — Cloud Logging buckets, retention, and log router sinks (Component C4 / C6)
#
# Target project: aisecshield-prod (var.project_id), region asia-south1.
# This file owns the LOGGING-PLANE Terraform for the observability stack:
#   1. log bucket retention                (google_logging_project_bucket_config)  — R18.1
#   2. log router sink(s)                   (google_logging_project_sink)           — R11.3 routing / long-term export
#
# Everything here is version-controlled and reproducible (R19.1 — every
# observability resource as Terraform; R19.2 — reproducible IaC). No value is an
# inline literal: the retention period resolves from `var.log_retention_days`,
# whose single source of truth is the C9 registry `values.auto.tfvars`
# (Correctness Property P4 — single-registry resolution). Changing retention is a
# one-line edit in the registry, never here.
#
# ---------------------------------------------------------------------------
# >>> RESERVED FOR TASK 5.2 / 5.3 — DO NOT add log-based metrics in THIS section <<<
# The `google_logging_metric` resources (the "Unhandled gateway error at
# /v1/chat/completions" ERROR counter per R11.3/C6, task 5.2, and any
# /health-field-derived log-metric fallback per R12, plus the
# `google_monitoring_metric_descriptor` wiring in metrics_scrape.tf, task 5.3)
# are added by their own tasks. Append them AFTER the sinks below under a
# clearly-labelled "LOG-BASED METRICS (task 5.2/5.3)" header so there is no
# resource-name collision with the bucket/sink resources defined here.
# ---------------------------------------------------------------------------

# ===========================================================================
# 1. Log bucket retention — R18.1
# ===========================================================================
#
# Requirement R18.1: configure Cloud Logging retention for aisecshield-prod to
# `var.log_retention_days`. We manage the project's built-in `_Default` log
# bucket (where ingested logs land unless a sink diverts them) rather than
# minting a parallel bucket, so the retention policy applies to the logs the
# gateway/containers actually produce. `google_logging_project_bucket_config`
# with bucket_id = "_Default" adopts and reconfigures that existing bucket.
#
# COST / FORENSICS TRADEOFF (R18.1, documented per task):
#   Cloud Logging bills retained log *storage* roughly linearly in the retention
#   window. The 30-day default (C9 registry) balances incident-forensics depth
#   (enough history to investigate slow-burn incidents such as the stale-Redis
#   400 that tasks 5.2/8.2 surface) against storage billing. Raising retention
#   to 90/180/365 days multiplies retained-log storage cost ~proportionally;
#   dropping below ~30 days risks losing the window needed to root-cause an
#   incident. Because the value lives in the C9 registry, the tradeoff is tuned
#   in exactly one place with a stakeholder `confirmed` marker.
#
# NOTE: the `_Default` and `_Required` buckets are special — `_Required` has a
# fixed 400-day retention and cannot be modified; only `_Default` (and custom
# buckets) accept a configurable retention, which is why we target `_Default`.
resource "google_logging_project_bucket_config" "default_retention" {
  project = var.project_id

  # Log buckets live in the "global" location unless a regional bucket is
  # explicitly created; the auto-provisioned `_Default` bucket is global.
  location  = "global"
  bucket_id = "_Default"

  # R18.1 — retention resolved from the C9 registry, never a literal (P4).
  retention_days = var.log_retention_days

  description = "AI Mesh Firewall default log bucket; retention managed by Terraform (R18.1), value from the C9 registry var.log_retention_days."
}

# ===========================================================================
# 2. Log router sink(s) — route structured gateway/container logs to retention
# ===========================================================================
#
# R11.3 / R19.1: a version-controlled log router sink. The gateway and its
# compose containers emit structured (jsonPayload) logs collected by the Ops
# Agent (C1). This sink keeps those routed into the retained `_Default` bucket
# so the retention policy above governs them and they remain queryable for the
# forensic window. Using the logging bucket URI as the sink destination keeps
# the primary path self-contained (no extra GCS/BQ cost by default).
#
# `unique_writer_identity = true` makes the sink mint a dedicated writer SA
# (best practice; required for non-_Default destinations and harmless here).
resource "google_logging_project_sink" "gateway_structured_to_bucket" {
  project = var.project_id
  name    = "amf-gateway-structured-to-default-bucket"

  # Destination: the project's _Default log bucket (the retained bucket above).
  # Format per the logging API: logging.googleapis.com/projects/<p>/locations/<loc>/buckets/<id>
  destination = "logging.googleapis.com/projects/${var.project_id}/locations/global/buckets/_Default"

  # Route the gateway / structured container logs. Container logs collected by
  # the Ops Agent arrive with jsonPayload fields (service/component/request_id).
  # This filter keeps structured application logs (and anything at WARNING+) in
  # the retained bucket while leaving the broader router defaults intact.
  filter = <<-EOT
    resource.type="gce_instance"
    (jsonPayload.service:* OR jsonPayload.component:* OR severity>=WARNING)
  EOT

  description = "Routes structured gateway/container logs into the retained _Default bucket (R11.3/R18.1)."

  unique_writer_identity = true
}

# ---------------------------------------------------------------------------
# OPTIONAL long-term export sink — GATED OFF by default to keep cost bounded.
# ---------------------------------------------------------------------------
#
# Long-term/compliance export to GCS (or BigQuery) is available but intentionally
# NOT created by default: it adds standing storage/egress + (for BQ) streaming
# cost. It is gated behind a variable that defaults to disabled, so turning it on
# is a deliberate, confirmed registry change (R18 cost guardrail; R19.2 keeps the
# option reproducible/version-controlled rather than a console click).
#
# To ENABLE: declare `variable "log_export_bucket" { type = string, default = "" }`
# in variables.tf + a confirmed value in values.auto.tfvars (the GCS bucket URI),
# then this sink activates via count. Left here as a version-controlled, OFF path.
#
# resource "google_logging_project_sink" "long_term_export" {
#   count       = var.log_export_bucket == "" ? 0 : 1   # default "" => 0 => OFF
#   project     = var.project_id
#   name        = "amf-logs-long-term-export"
#   destination = "storage.googleapis.com/${var.log_export_bucket}"
#   filter      = "severity>=WARNING"
#   unique_writer_identity = true
#   description = "OPTIONAL long-term log export to GCS; disabled unless var.log_export_bucket is set (R18 cost guardrail)."
# }

# ===========================================================================
# LOG-BASED METRICS (task 5.2/5.3) — Component C6
# ===========================================================================
#
# These `google_logging_metric` counters are derived from Cloud Logging filters
# (R11.3). They are appended here, AFTER the bucket/retention + sink resources
# above, per the "RESERVED FOR TASK 5.2 / 5.3" pointer at the top of this file —
# no resource-name collision with the bucket/sink resources.

# ---------------------------------------------------------------------------
# C6 — "Unhandled gateway error" ERROR counter (R11.3)
# ---------------------------------------------------------------------------
#
# Requirement R11.3: define a Log_Based_Metric that counts Cloud_Logging entries
# matching the `Unhandled gateway error at /v1/chat/completions` signature at
# ERROR severity.
#
# WHAT THIS SURFACES (not fixes): the gateway's catch-all exception handler
# (`ai_mesh_gateway/main.py` `_unhandled_handler`) logs
#   `LOG.exception("Unhandled gateway error at %s", request.url.path)`
# at ERROR whenever an exception escapes a /v1 handler. The known
# stale-Redis-connection RuntimeError in the auth middleware surfaces exactly
# this signature as an intermittent `POST /v1/chat/completions` 400/500. This
# metric is the SURFACING mechanism only — fixing the stale-Redis bug is an
# explicitly out-of-scope, separate effort (requirements "Out of Scope").
#
# FILTER PRECISION: we match the gateway's structured JSON log shape
# (`jsonPayload.message` + `jsonPayload.component`/`module`) OR the textPayload
# equivalent, scoped to ERROR+ and the `/v1/chat/completions` path, so this
# counts the real signature rather than every ERROR in the project.
#
# COUNTER SHAPE: metric_kind = DELTA, value_type = INT64 (a Cloud Monitoring
# counter — the delta number of matching entries per sampling window).
#
# CONSUMED BY: task 8.2 (R11.4) defines the `google_monitoring_alert_policy`
# that fires when this metric's count over a 5m window exceeds the C9-registry
# threshold `var.unhandled_error_count_5m` (default 1).
#
# Reproducible Terraform (R19.1/R19.2): version-controlled, re-appliable; no
# console-only resource.
resource "google_logging_metric" "amf_gateway_unhandled_error" {
  project = var.project_id
  name    = "amf_gateway_unhandled_error"

  description = "Counts Cloud Logging entries matching the gateway's 'Unhandled gateway error at /v1/chat/completions' signature at ERROR severity (R11.3). SURFACES the known stale-Redis-connection 400/500 bug on POST /v1/chat/completions (does NOT fix it). Consumed by the R11.4 failure-signature alert (task 8.2) via var.unhandled_error_count_5m."

  # Match the gateway's emitted signature precisely:
  #   - severity >= ERROR (R11.3)
  #   - the structured gateway log (jsonPayload.message carries the catch-all
  #     handler text; component="gateway" / module="main" per the gateway's
  #     structured JSON log shape) OR the textPayload equivalent (non-JSON lines
  #     delivered as textPayload per the Ops Agent C1 contract)
  #   - the message names the "/v1/chat/completions" path (the handler logs the
  #     request path, so the known stale-Redis signature always carries it)
  filter = <<-EOT
    severity>=ERROR
    jsonPayload.message:"Unhandled gateway error"
    (jsonPayload.component="gateway" OR jsonPayload.module="main" OR jsonPayload.service="gateway")
    jsonPayload.message:"/v1/chat/completions"
    OR
    (severity>=ERROR AND textPayload:"Unhandled gateway error at /v1/chat/completions")
  EOT

  metric_descriptor {
    metric_kind  = "DELTA"
    value_type   = "INT64"
    unit         = "1"
    display_name = "AMF gateway unhandled error (/v1/chat/completions)"
  }
}
