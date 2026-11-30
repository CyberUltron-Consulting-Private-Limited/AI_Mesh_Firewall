# variables.tf — typed input variables for the GCP observability stack (Component C4)
#
# Every tunable the rest of the spec consumes is declared here exactly ONCE. The
# values are NOT literals here: defaults mirror the design's Stakeholder_Confirmed_Value
# registry (Component C9) and are overridden/confirmed from the single source of truth
# `values.auto.tfvars` (task 1.2). Downstream resources (SLOs, alerts, retention,
# uptime, IAM) reference `var.*` — never an inline literal — so Property 4
# (single-registry resolution) holds.
#
# Variable NAMES here are the CANONICAL C9 registry names (per VALUES.md) and MUST
# match the keys assigned in `values.auto.tfvars` 1:1: `*.auto.tfvars` is
# auto-loaded, so an assignment to an undeclared variable is an error and a
# declared-but-unassigned variable silently keeps its default. This file declares
# the full registry superset the tfvars assigns (plus project/region/zone).
#
# Requirements: R19.1, R19.2; registry/confirmation per R10.5, R18.*, R11.*,
# R12.*, R13.*, R14.*, R16.2, R17.4.

# ---------------------------------------------------------------------------
# Project / location (requirements "Current State": aisecshield-prod / asia-south1)
# ---------------------------------------------------------------------------

variable "project_id" {
  description = "GCP project hosting the AI Mesh Firewall and its observability stack."
  type        = string
  default     = "aisecshield-prod"
}

variable "region" {
  description = "Primary GCP region for regional observability resources."
  type        = string
  default     = "asia-south1"
}

variable "zone" {
  description = "GCP zone of the mesh-firewall-mig VMs."
  type        = string
  default     = "asia-south1-c"
}

# ---------------------------------------------------------------------------
# Service-Level Objective goals and error-budget bounds (R10)
# ---------------------------------------------------------------------------

variable "availability_slo" {
  description = "Availability SLO goal (fraction non-5xx / total) over a 30d rolling window. R10.1."
  type        = number
  default     = 0.999 # 99.9%
}

variable "latency_slo_p95_seconds" {
  description = "p95 latency bound (seconds) for the latency SLO distribution cut over amf_gateway_request_latency_seconds. R10.2."
  type        = number
  default     = 2
}

variable "security_pipeline_slo" {
  description = "Security-pipeline enforcement-success SLO goal (fraction) over a 30d rolling window. R10.3."
  type        = number
  default     = 0.9995 # 99.95%
}

# ---------------------------------------------------------------------------
# Error-rate / failure-signature alert thresholds (R11)
# ---------------------------------------------------------------------------

variable "err_5xx_rate_pct" {
  description = "5xx error-rate alert threshold (percent, over 5m). R11.1."
  type        = number
  default     = 1
}

variable "err_4xx_rate_pct" {
  description = "4xx error-rate alert threshold (percent, over 5m). R11.2."
  type        = number
  default     = 5
}

variable "unhandled_error_count_5m" {
  description = "Minimum count of 'Unhandled gateway error' log-metric hits in 5m that fires the failure-signature alert (surfaces the stale-Redis 400). R11.4."
  type        = number
  default     = 1
}

variable "latency_burn_rate_1h" {
  description = "Fast error-budget burn-rate multiplier (x) over 1h that fires the latency SLO burn alert. R11.5 (task-prompt alias: burn_rate_fast)."
  type        = number
  default     = 10
}

# ---------------------------------------------------------------------------
# Retention / cost guardrails (R18)
# ---------------------------------------------------------------------------

variable "log_retention_days" {
  description = "Cloud Logging bucket retention in days. R18.1."
  type        = number
  default     = 30
}

variable "metric_retention_note" {
  description = "Cloud Monitoring metric retention note; 'default' uses GCP's built-in retention (no custom retention resource). R18.2."
  type        = string
  default     = "default"
}

variable "cost_ceiling_usd_month" {
  description = "Monthly observability cost ceiling in USD for the cost guardrail. R18.3 (task-prompt alias: cost_ceiling_usd)."
  type        = number
  default     = 200
}

# ---------------------------------------------------------------------------
# Infrastructure / endpoint / uptime bounds (R14, R16)
# ---------------------------------------------------------------------------

variable "cert_expiry_warn_days" {
  description = "Warn when the LB TLS cert for aimeshfirewall.zeroshield.ai is within this many days of expiry. R14.3 (task-prompt alias: cert_expiry_days)."
  type        = number
  default     = 14
}

variable "uptime_latency_bound_s" {
  description = "Uptime-check latency/timeout bound in seconds for the public /gw-health probe. R16.2."
  type        = number
  default     = 5
}

variable "synthetic_check_period_s" {
  description = "Execution period (seconds) at which the C5 synthetic allow+block monitor runs. The synthetic-failure alert evaluates one period per window, so this is the single registry-sourced threshold the synthetic.tf monitor + alert resolve (P4). R16.5/R16.7."
  type        = number
  default     = 300
}

variable "mig_max_sustained_window_s" {
  description = "Window (seconds) the MIG autoscaler must stay pinned at max before firing the sustained-at-max alert. R14.2."
  type        = number
  default     = 1800
}

# ---------------------------------------------------------------------------
# Dependency / saturation thresholds (R12, R13)
# ---------------------------------------------------------------------------

variable "vm_mem_util_pct" {
  description = "Per-VM memory-utilization alert threshold (percent). R13.5 (task-prompt alias: mem_util_pct)."
  type        = number
  default     = 85
}

variable "vm_disk_util_pct" {
  description = "Per-VM disk-utilization alert threshold (percent). R13.5 (task-prompt alias: disk_util_pct)."
  type        = number
  default     = 85
}

variable "svc_503_rate_pct" {
  description = "503 auth/Redis-unavailability alert threshold (percent of requests, over the evaluation window) measured at the external HTTP(S) Load Balancer. Surfaces the known stale-Redis-connection failure mode when it degrades to 503s. R13.1."
  type        = number
  default     = 1
}

variable "rate_limit_saturation_pct" {
  description = "Rate-limit saturation alert threshold (percent). R13.2."
  type        = number
  default     = 80
}

variable "pg_conn_exhaustion_pct" {
  description = "Postgres connection-pool exhaustion alert threshold (percent). R13.4."
  type        = number
  default     = 90
}

variable "policy_cache_staleness_s" {
  description = "Max age (seconds) before an unchanged policy_cache_version is treated as stale. R12.4."
  type        = number
  default     = 3600
}

variable "enforcement_mode_expected" {
  description = "The configured EXPECTED gateway enforcement mode (the value /health.enforcement_mode should report, surfaced by the C3 health-exporter gauge amf_health_enforcement_mode{mode=...}). The R12.2 posture alert fires when this mode is no longer the active mode (the gauge for this mode drops below 1), i.e. enforcement_mode changed from its configured expected value. Must be one of the exporter's known modes (block/monitor/redact/tag/flag). Defaults to the strongest posture, 'block'. R12.2."
  type        = string
  default     = "block"
}

# ---------------------------------------------------------------------------
# Tracing decision (R17, D5)
# ---------------------------------------------------------------------------

variable "tracing_enabled" {
  description = "Whether OTEL->Cloud Trace is enabled. Deferred by decision D5; request_id log-correlation is the interim mechanism. Gates roles/cloudtrace.agent on the VM SA. R17.4."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# IAM principals — least-privilege observability access (R18.4, R18.5, D6)
# ---------------------------------------------------------------------------

variable "vm_service_account" {
  description = "VM service account that runs mesh-firewall-mig / the Ops Agent; granted writer roles so it can ship logs/metrics (+ traces when tracing_enabled). Defaults to the known compute SA (see requirements 'Observed gaps'); its instance scopes are write-only and require operator confirmation to elevate. R18.4."
  type        = string
  default     = "494699027989-compute@developer.gserviceaccount.com"
}

variable "observability_reader_principals" {
  description = "IAM members granted DISTINCT read-only roles (roles/logging.viewer + roles/monitoring.viewer) — for viewing logs/metrics only. Each entry must be a fully-qualified IAM member, e.g. 'user:alice@cyberultron.com' or 'group:oncall@cyberultron.com'. Default [] => no reader binding until a stakeholder confirms principals (C9 registry pattern; operator action). R18.5."
  type        = list(string)
  default     = []
}

variable "observability_alert_manager_principals" {
  description = "IAM members granted the DISTINCT alert-manager role (roles/monitoring.alertPolicyEditor — narrower than monitoring.editor) for managing Alert_Policies only. Each entry must be a fully-qualified IAM member, e.g. 'group:sre-leads@cyberultron.com'. Kept separate from reader principals so no single broad grant exists. Default [] => no binding until confirmed. R18.5."
  type        = list(string)
  default     = []
}

# ---------------------------------------------------------------------------
# Notification channels (R15)
# ---------------------------------------------------------------------------

variable "alert_email" {
  description = "Email address for the non-paging notification channel. R15.1."
  type        = string
  default     = ""
}

variable "pagerduty_service_key" {
  description = "PagerDuty integration/service key for the paging notification channel. R15.2. Secret: supply via a non-VCS tfvars or environment; empty => paging channel left unconfigured."
  type        = string
  default     = ""
  sensitive   = true
}

variable "slack_webhook_url" {
  description = "Slack (or generic) webhook URL for a paging/alternate notification channel. R15.2. Secret: supply via a non-VCS tfvars or environment; empty => channel left unconfigured."
  type        = string
  default     = ""
  sensitive   = true
}
