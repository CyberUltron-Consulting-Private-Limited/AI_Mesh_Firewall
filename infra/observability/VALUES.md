# Stakeholder_Confirmed_Value registry — single source of truth (C9)

**Design reference:** gcp-observability Component **C9**; Correctness Property **P4** (R10.5).

This document is the human-readable companion to [`values.auto.tfvars`](./values.auto.tfvars),
which is the **single source of truth** for every tunable observability number
(SLO targets, alert thresholds, retention, cost ceiling, uptime/cert windows,
tracing decision, notification destinations).

**The rule (Correctness Property P4 / R10.5):** every alert policy, SLO, uptime
check, retention policy, and IAM/tracing resource MUST resolve its number from a
Terraform `var.*` backed by an entry in `values.auto.tfvars`. **No inline
literals anywhere else.** [`variables.tf`](./variables.tf) declares the typed
variables; this registry assigns their values; everything downstream references
`var.<name>`.

Because Terraform auto-loads `*.auto.tfvars`, each assignment key must equal a
declared variable name 1:1 (Terraform errors on an assignment to an undeclared
variable), so the binding is self-checking.

Each value carries an inline `confirmed = <true|false>` marker in
`values.auto.tfvars`. The **"Confirmed by stakeholder?"** column below is the
authoritative record of who signed off and when. All values start **N**
(unconfirmed default) except the tracing decision, which is a confirmed
version-controlled decision (design Decision D5).

> To confirm a value: update the number (if changed) in `values.auto.tfvars`,
> flip its inline `confirmed = true`, and fill this table's confirmation cell
> with `Y — <name>, <YYYY-MM-DD>`.

## Values

| Name | Default | Unit | Consumed by (requirement / alert / SLO) | Confirmed by stakeholder? (Y/N + who/when) |
|------|---------|------|-----------------------------------------|---------------------------------------------|
| `availability_slo` | `0.999` | fraction (99.9%) | Availability SLO goal, 30d rolling window (**R10.1**) | N |
| `latency_slo_p95_seconds` | `2` | seconds | Latency SLO p95 bound + latency-burn alert, 30d (**R10.2**) | N |
| `security_pipeline_slo` | `0.9995` | fraction (99.95%) | Security-pipeline SLO goal, 30d rolling window (**R10.3**) | N |
| `err_5xx_rate_pct` | `1` | percent | Alert: gateway 5xx error rate over 5m (**R11.1**) | N |
| `err_4xx_rate_pct` | `5` | percent | Alert: gateway 4xx error rate over 5m (**R11.2**) | N |
| `unhandled_error_count_5m` | `1` | count / 5m | Alert: "Unhandled gateway error" log-metric count (**R11.4**) | N |
| `latency_burn_rate_1h` | `10` | multiplier (x) | Alert: latency-SLO error-budget burn rate / 1h (**R11.5**) | N |
| `log_retention_days` | `30` | days | Cloud Logging bucket retention (**R18.1**) — see cost note | N |
| `metric_retention_note` | `"default"` | note | Metric retention record; GCP default retention (**R18.2**) | N |
| `cost_ceiling_usd_month` | `200` | USD / month | Cost guardrail monthly ceiling (**R18.3**) — budget-owner sign-off | N |
| `cert_expiry_warn_days` | `14` | days | Alert: TLS cert for `aimeshfirewall.zeroshield.ai` near expiry (**R14.3**) | N |
| `uptime_latency_bound_s` | `5` | seconds | Uptime check latency bound (**R16.2**) | N |
| `mig_max_sustained_window_s` | `1800` | seconds | Alert: MIG autoscaler sustained at max size (**R14.2**) | N |
| `vm_mem_util_pct` | `85` | percent | Alert: per-VM memory utilization (**R13.5**) | N |
| `vm_disk_util_pct` | `85` | percent | Alert: per-VM disk utilization (**R13.5**) | N |
| `rate_limit_saturation_pct` | `80` | percent | Alert: `amf_gateway_rate_limit_total` saturation (**R13.2**) | N |
| `pg_conn_exhaustion_pct` | `90` | percent | Alert: Postgres connection exhaustion (**R13.4**) | N |
| `policy_cache_staleness_s` | `3600` | seconds | Alert: policy-cache staleness window (**R12.4**) | N |
| `tracing_enabled` | `false` | boolean | Tracing decision — OTEL→Cloud Trace deferred, D5 (**R17.4**) | Y — design decision D5 (version-controlled), initial spec |
| `alert_email` | `observability-alerts@example.com` | email (placeholder) | Non-paging email notification channel (**R15.1**) | N |
| `pagerduty_service_key` | `""` (supply out-of-band) | key / secret | Paging notification channel (**R15.2 / R15.3**) | N |
| `slack_webhook_url` | `""` (supply out-of-band) | URL / secret | Paging / alternate notification channel (**R15.2 / R15.3**) | N |

## Notes

### Retention cost tradeoff (`log_retention_days`, R18.1)
`30` days is the default — enough window for slow-burn incident forensics while
keeping Cloud Logging storage cost bounded. Raising retention (e.g. 90/180/365d)
multiplies retained-log storage billing roughly linearly; lowering it below ~30d
risks losing the window needed to investigate the known stale-Redis 400 pattern
and similar slow signatures. Confirm with the budget owner alongside
`cost_ceiling_usd_month`.

### Cost ceiling (`cost_ceiling_usd_month`, R18.3)
Set to a non-zero `200` USD/month so the cost guardrail is live by default rather
than disabled. This is a placeholder for the real budget — the budget owner must
confirm the figure before the guardrail is relied upon.

### Tracing decision (`tracing_enabled`, R17.4 / D5)
`false` is a **confirmed** version-controlled decision, not a pending tunable:
OpenTelemetry→Cloud Trace is deferred and `request_id` log-correlation is the
interim cross-service correlation mechanism (design Decision D5). Task 11.1
records the full rationale; enabling later is a flag flip + application wiring.

### Notification placeholders & secrets (R15)
`alert_email` is a placeholder and MUST be replaced with the real
stakeholder-confirmed address (and its `confirmed` marker flipped) before
`terraform apply`. `pagerduty_service_key` and `slack_webhook_url` are **secrets**
and are intentionally left empty here — supply them via a **non-VCS** tfvars file
or environment variable, never commit a real key/URL to this registry. Both
variables are declared `sensitive = true` in `variables.tf`.
