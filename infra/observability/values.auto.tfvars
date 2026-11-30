# =============================================================================
# C9 — Stakeholder_Confirmed_Value registry (SINGLE SOURCE OF TRUTH)
# =============================================================================
# Design: gcp-observability, Component C9; Correctness Property P4 (R10.5).
#
# This file is the ONE place every tunable observability number is defined.
# Terraform auto-loads `*.auto.tfvars`, so each assignment below BINDS to the
# matching `variable` declared in variables.tf (task 1.1), whose names are the
# canonical C9 registry names. Every downstream resource (alert policy, SLO,
# uptime check, retention, IAM/tracing) MUST resolve its number from a `var.*`
# backed by an entry below — never an inline literal elsewhere (P4). Do NOT
# redefine any of these numbers in another .tf.
#
# CONFIRMATION MARKER: each entry carries an inline `confirmed = <true|false>`
# comment so the value is testable against a single source of truth (R10.5).
# `confirmed = false` => the DEFAULT is in effect and no stakeholder has signed
# off yet. Who/when confirmation is tracked in the companion VALUES.md.
#
# Every key below MUST match a declared variable name 1:1 — Terraform errors on
# an `*.auto.tfvars` assignment to an undeclared variable, so the binding is
# self-checking.
# =============================================================================

# --- Service-Level Objectives (R10) --------------------------------------------
availability_slo           = 0.999   # fraction non-5xx, 30d rolling      (R10.1)  confirmed = false
latency_slo_p95_seconds    = 2       # p95 end-to-end latency bound, 30d  (R10.2)  confirmed = false
security_pipeline_slo      = 0.9995  # enforcement-success ratio, 30d     (R10.3)  confirmed = false

# --- Error-rate & failure-signature alerts (R11) -------------------------------
err_5xx_rate_pct           = 1       # 5xx rate > 1% over 5m              (R11.1)  confirmed = false
err_4xx_rate_pct           = 5       # 4xx rate > 5% over 5m              (R11.2)  confirmed = false
unhandled_error_count_5m   = 1       # >=1 "Unhandled gateway error"/5m   (R11.4)  confirmed = false
latency_burn_rate_1h       = 10      # latency-SLO error-budget burn 10x/1h (R11.5) confirmed = false

# --- Retention & cost guardrails (R18) -----------------------------------------
# log_retention_days: 30d default balances incident-forensics depth against
# Cloud Logging storage cost. COST TRADEOFF: raising this (e.g. 90/180/365d)
# multiplies retained-log storage billing roughly linearly; lowering it below
# ~30d risks losing the window needed to investigate slow-burn incidents.
log_retention_days         = 30      # standard-log retention days        (R18.1)  confirmed = false
metric_retention_note      = "default" # Cloud Monitoring default retention (R18.2) confirmed = false
# cost_ceiling_usd_month: monthly ingestion+storage ceiling for the cost
# guardrail (R18.3). Non-zero default so the guardrail is live rather than
# disabled; MUST be confirmed by the budget owner before being relied upon.
cost_ceiling_usd_month     = 200     # monthly cost ceiling (USD)         (R18.3)  confirmed = false

# --- Infrastructure & endpoint alerts (R14, R16) -------------------------------
cert_expiry_warn_days      = 14      # TLS cert expiry warning window (d) (R14.3)  confirmed = false
uptime_latency_bound_s     = 5       # uptime-check latency bound (s)     (R16.2)  confirmed = false
mig_max_sustained_window_s = 1800    # autoscaler-at-max sustain (s)      (R14.2)  confirmed = false
synthetic_check_period_s   = 300     # C5 synthetic monitor run period (s)(R16.5)  confirmed = false

# --- Dependency & saturation alerts (R12, R13) ---------------------------------
svc_503_rate_pct           = 1       # 503 auth/Redis-unavail rate %      (R13.1)  confirmed = false
vm_mem_util_pct            = 85      # VM memory utilization alert %      (R13.5)  confirmed = false
vm_disk_util_pct           = 85      # VM disk utilization alert %        (R13.5)  confirmed = false
rate_limit_saturation_pct  = 80      # rate-limit saturation alert %      (R13.2)  confirmed = false
pg_conn_exhaustion_pct     = 90      # Postgres conn exhaustion alert %   (R13.4)  confirmed = false
policy_cache_staleness_s   = 3600    # policy-cache staleness window (s)  (R12.4)  confirmed = false
enforcement_mode_expected  = "block" # expected /health enforcement_mode   (R12.2)  confirmed = false

# --- Tracing decision (R17, D5) ------------------------------------------------
# OTEL->Cloud Trace is deliberately deferred (design Decision D5); request_id
# log-correlation is the interim mechanism. This is an explicit, confirmed
# version-controlled DECISION (not a pending tunable), hence confirmed = true.
tracing_enabled            = false   # OTEL->Cloud Trace deferred (D5)     (R17.4)  confirmed = true

# --- Notification channels (R15) -----------------------------------------------
# alert_email: non-paging email channel (R15.1). PLACEHOLDER — replace with the
# real stakeholder-confirmed address and flip confirmed before apply.
alert_email           = "observability-alerts@example.com" # non-paging email channel (R15.1) confirmed = false
# Paging-channel secrets (R15.2). Left EMPTY here on purpose: these are secrets
# and MUST be supplied via a non-VCS tfvars / environment, not committed. Empty
# => the paging channel resource stays unconfigured until a destination is set.
pagerduty_service_key = ""  # PagerDuty integration key (supply out-of-band) (R15.2) confirmed = false
slack_webhook_url     = ""  # Slack/webhook URL (supply out-of-band)         (R15.2) confirmed = false
