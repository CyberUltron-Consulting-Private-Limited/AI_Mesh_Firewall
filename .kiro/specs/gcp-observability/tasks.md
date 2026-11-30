# Implementation Plan: GCP Observability

## Overview

This plan builds the GCP observability stack for the AI Mesh Firewall entirely as version-controlled Infrastructure-as-Code + configuration (R19). It is **not** application-feature code: deliverables are Terraform HCL (`infra/observability/`), Ops Agent YAML, dashboard/alert/SLO/uptime/synthetic JSON, a tiny health-exporter, a synthetic allow+block checker, and a redaction test fixture (`deploy/observability/`). File locations follow the design's Components (C1–C9); design Decisions (D1–D7) are referenced where they drive a task.

The work is ordered so that shared foundations land first: the Terraform root (providers/backend/variables) and the C9 `Stakeholder_Confirmed_Value` registry, which every policy/SLO/retention/uptime resource resolves against (P4). Collection config (Ops Agent logging + redaction, then metrics + health-exporter) follows, then image/startup delivery (D4), then the consuming Cloud Monitoring resources (log-based metrics, dashboards, SLOs, alerts, channels, uptime, synthetic), then IAM least-privilege, the tracing decision record, and a final validate/plan/dry-run/staging gate.

The only PBT-suitable deliverable is the redaction invariant (design Property 1) — implemented as a Hypothesis test against a local mirror of the Ops Agent redaction rules, placed early as a self-contained unit. Properties P2–P6 are static-IaC / idempotency / mapping invariants, expressed here as validation (plan-diff, schema, attachment, registry-resolution, histogram-bucket, synthetic-mapping) tasks rather than Hypothesis property tests.

**Repo gate:** existing gateway tests run via `cd gateway && ./.venv/bin/python -m pytest ai_mesh_gateway/tests -q`. IaC validation (`cd infra/observability && terraform fmt -check && terraform validate && terraform plan`) is **new** and is added as the gate for this feature (R19.7). **Applying to the live `aisecshield-prod` project is an operator action, not an agent coding task** — the gate tasks below stop at validate / plan / idempotency dry-run / schema-validate / staging.

## Tasks

- [x] 1. Scaffold the Terraform root and the C9 values registry (foundation everything references)
  - [x] 1.1 Create the Terraform providers/backend/variables root (C4)
    - Create `infra/observability/providers.tf` pinning the `google` and `google-beta` providers to `project = aisecshield-prod`, `region = asia-south1`
    - Create `infra/observability/backend.tf` configuring a remote **GCS state backend** with an `infra/observability` prefix so state is shared and re-appliable (no local-only state)
    - Create `infra/observability/variables.tf` declaring one typed `variable` per tunable, each sourced (not literal) from the C9 registry
    - _Requirements: 19.1, 19.2_
  - [x] 1.2 Create the Stakeholder_Confirmed_Value registry (C9, single source of truth)
    - Create `infra/observability/values.auto.tfvars` with every tunable default and a `confirmed = true|false` marker per entry: `availability_slo`, `latency_slo_p95_seconds`, `security_pipeline_slo`, `err_5xx_rate_pct`, `err_4xx_rate_pct`, `unhandled_error_count_5m`, `latency_burn_rate_1h`, `log_retention_days`, `metric_retention_note`, `cost_ceiling_usd_month`, `cert_expiry_warn_days`, `uptime_latency_bound_s`, `vm_mem_util_pct`, `vm_disk_util_pct`, `rate_limit_saturation_pct`, `pg_conn_exhaustion_pct`, `mig_max_sustained_window_s`, `policy_cache_staleness_s`, `tracing_enabled`
    - Create `infra/observability/VALUES.md` documenting each value, its requirement clause, its default, and its confirmation state
    - _Requirements: 10.5, 18.1, 18.2, 18.3, 11.1, 11.2, 11.4, 11.5, 12.4, 13.2, 13.4, 13.5, 14.2, 14.3, 16.2, 17.4_

- [x] 2. Ops Agent logging config, sensitive-field list, and the redaction fixture + property test (C1, R1/R2/R3)
  - [x] 2.1 Author the Ops Agent `logging:` block (C1)
    - Create/extend `deploy/observability/ops-agent/config.yaml` with the `logging:` block: a `docker_logs` files receiver tailing `/var/lib/docker/containers/*/*-json.log` (covers every compose container incl. per-org sandboxes), a `vm_syslog` systemd_journald receiver, a `parse_json` processor (line → `jsonPayload`), a `map_severity` modify_fields processor mapping `level`→`Severity` (DEBUG→DEBUG … CRITICAL/FATAL→CRITICAL), and the `default` pipeline wiring receivers → processors
    - Preserve `timestamp`, `service`, `component`, `module`, `lineno`, `message`, `request_id` as queryable `jsonPayload` fields; deliver non-JSON lines as `textPayload` without dropping; add container-name + GCP resource labels
    - _Requirements: 1.2, 1.4, 1.5, 1.6, 1.7, 2.1, 2.2, 2.3, 2.5_
  - [x] 2.2 Author the documented sensitive-field list and the redaction processor (C1, D-defense-in-depth)
    - Create `deploy/observability/ops-agent/sensitive-fields.yaml` with the seed field set (`prompt`, `messages`, `completion`, `input_text`, `output_text`, `authorization`, `api_key`, `metrics_scraper_key`, `secret`, `password`, `pii`, `rule_internal`) and `redact_mode`
    - Add the `redact_sensitive` exclude/mask processor to the `config.yaml` logging pipeline so every listed field is excluded/masked before delivery; add NO processor that reconstructs an app-redacted field (preserves the Redaction_Invariant)
    - _Requirements: 3.1, 3.2, 3.3, 3.4_
  - [x] 2.3 Create the redaction test fixture (C1)
    - Create `deploy/observability/ops-agent/test/redaction_fixtures.jsonl` with representative sensitive inputs placing a sensitive value in each listed field plus nested and lookalike-named positions, alongside benign fields that must survive
    - _Requirements: 3.4_
  - [x] 2.4 Write the redaction-invariant property test (Hypothesis, ≥100 iters) — design Property 1
    - **Feature: gcp-observability, Property 1: Redaction invariant — no sensitive value survives collection**
    - Implement a local Python mirror of the Ops Agent exclude/mask rules (reading `sensitive-fields.yaml`); generate records placing a sensitive value in each listed field + nested/lookalike positions; assert the value is absent from both `jsonPayload` and `textPayload` of the delivered output and from any emitted metric label, while benign fields survive; feed `redaction_fixtures.jsonl` as seed cases
    - **Validates: Requirements 3.1, 3.4, 3.5**

- [x] 3. Ops Agent metrics config and the health-field exporter (C2, C3, R4/R5/R12)
  - [x] 3.1 Build the health-field exporter (C3, D7)
    - Create `deploy/observability/health-exporter/` (Python): read `GET /gw-health` (fallback `GET /health`) on a short interval and expose Prometheus gauges `amf_health_firewall_enabled`, `amf_health_config_sync_loaded`, `amf_health_policy_cache_loaded`, `amf_health_enforcement_mode` (label `mode`), `amf_health_policy_cache_version`, and `amf_health_scrape_up`
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5_
  - [x] 3.2 Author the Ops Agent `metrics:` block (C2)
    - Add the `metrics:` block to `deploy/observability/ops-agent/config.yaml`: a `hostmetrics` receiver (CPU/mem/disk/network per VM); a `gateway_scrape` Prometheus receiver targeting `gateway:8300/metrics` with `authorization: Bearer ${METRICS_SCRAPER_KEY}`, multiprocess-aggregated registry (so per-worker counters sum), bounded labels only (no content/PII-derived labels), and histogram buckets preserved for `amf_gateway_request_latency_seconds`, `amf_gateway_mcp_call_seconds`, `amf_gateway_chat_request_duration_seconds`, `amf_gateway_pipeline_stage_seconds`, `amf_gateway_stream_ttft_seconds`; Prometheus receivers for cadvisor, node-exporter, postgres-exporter `:9187`, redis + rabbitmq exporters, and the C3 health-exporter; `host` and `prom` service pipelines
    - Ensure a non-200/timeout scrape yields the `up == 0` scrape-failure series (do not suppress it)
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 5.1, 5.2, 5.3, 5.4, 5.5, 3.5_
  - [x] 3.3 Write unit tests for the health-exporter (C3)
    - Test gauge mapping for each `/health` field (true/false, enforcement_mode label, version epoch) and `amf_health_scrape_up == 0` when `/gw-health` is unreachable
    - _Requirements: 12.1, 12.3, 12.4, 12.5_

- [x] 4. Image bake + startup-script delivery so scale-out VMs auto-enroll (D4, R1.1/R1.2)
  - [x] 4.1 Author the version-controlled startup-script (D4)
    - Create `deploy/observability/ops-agent/startup-script.sh` that, idempotently on every boot, ensures `google-cloud-ops-agent` is installed, re-asserts the repo `config.yaml` + `sensitive-fields.yaml` to `/etc/google-cloud-ops-agent/`, and restarts the agent so a newly scaled-out VM auto-enrolls without manual steps
    - Document the image-bake path (install agent + copy `config.yaml` into `mesh-firewall-image`) and that a config change is a reproducible template roll, not a hand edit
    - _Requirements: 1.1, 1.2, 19.3, 19.5_

- [x] 5. Log buckets, retention, log-based metrics, and log router sinks (logging.tf, C6, R11.3/R18.1)
  - [x] 5.1 Create `logging.tf` buckets, retention, and sinks
    - Create `infra/observability/logging.tf` with `google_logging_project_bucket_config` (retention from `var.log_retention_days`) and `google_logging_project_sink` log router sinks
    - _Requirements: 18.1, 19.1_
  - [x] 5.2 Define the "Unhandled gateway error" log-based metric (C6)
    - Add a `google_logging_metric` counter matching the `Unhandled gateway error at /v1/chat/completions` signature at ERROR severity (this metric SURFACES the stale-Redis 400 signature — it does not fix the bug), plus any `/health`-field-derived log-metric fallback referenced by R12
    - _Requirements: 11.3, 12.1_
  - [x] 5.3 Wire metric descriptors for health/log-derived metrics (metrics_scrape.tf)
    - Create `infra/observability/metrics_scrape.tf` declaring any `google_monitoring_metric_descriptor` the health-exporter gauges / log-based metrics require (the scrape itself lives in the C2 YAML; this file wires the Cloud Monitoring side)
    - _Requirements: 4.2, 12.1_

- [x] 6. The four Cloud Monitoring dashboards (dashboards.tf, C7, R6–R9)
  - [x] 6.1 Golden-signals dashboard (R6)
    - Add a `google_monitoring_dashboard` in `infra/observability/dashboards.tf` with tiles: request rate `amf_gateway_requests_total` by decision; 4xx/5xx error rate; p50/p95/p99 of `amf_gateway_request_latency_seconds` (via `_bucket` + `histogram_quantile`); `amf_gateway_pipeline_stage_seconds` by stage; `amf_gateway_active_connections`
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6_
  - [x] 6.2 Security + guardrail dashboard (R7)
    - Add a `google_monitoring_dashboard` with tiles: `amf_gateway_policy_blocks_total` by reason; `amf_gateway_mcp_scan_decisions_total` by block/redact/allow; `amf_gateway_mcp_compliance_tags_total` by tag; `amf_gateway_kill_switch_triggers_total` + `amf_gateway_rate_limit_total`; `amf_gateway_mcp_audit_dropped_total`
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6_
  - [x] 6.3 Infrastructure dashboard (R8)
    - Add a `google_monitoring_dashboard` with tiles: MIG health/instance-count/autoscale; LB 4xx/5xx + backend latency + health-check status; postgres/pgbouncer connections + pool saturation; redis + rabbitmq health; per-VM CPU/mem/disk (LB + MIG from GCP-native metrics, not VM scrape)
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 5.6_
  - [x] 6.4 Streaming dashboard (R9)
    - Add a `google_monitoring_dashboard` with tiles: `amf_gateway_stream_ttft_seconds` p50/p95 (via `_bucket`); `amf_gateway_stream_duration_seconds`; `amf_gateway_stream_provider_errors_total`; `amf_gateway_stream_finalize_failures_total` (use the verified `_total` counter names)
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5_

- [x] 7. Service-Level Objectives with error-budget windows (C8, R10)
  - [x] 7.1 Define the three SLOs
    - Add `google_monitoring_slo` resources: availability (good=non-5xx / total, goal `var.availability_slo`, 30d rolling), latency (distributionCut over `amf_gateway_request_latency_seconds` under `var.latency_slo_p95_seconds`, goal `var.latency_slo_p95_...`, 30d), security-pipeline (enforcement-success ratio, goal `var.security_pipeline_slo`, 30d); each records its `rolling_period_days` error-budget window and computes its SLI from an ingested `amf_gateway_*` or log-based metric
    - All goals/bounds sourced from the C9 registry (no inline literals)
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5_

- [x] 8. Notification channels and alert policies R11–R14 (channels.tf, alerts.tf, C4)
  - [x] 8.1 Define notification channels + severity routing (R15)
    - Create `infra/observability/channels.tf` with a `google_monitoring_notification_channel` email channel (non-paging) and one paging channel (PagerDuty/Slack/webhook); establish the severity→channel routing convention consumed by every alert policy
    - _Requirements: 15.1, 15.2, 15.3, 15.4_
  - [x] 8.2 Error-rate and failure-signature alerts (R11)
    - Create `infra/observability/alerts.tf` `google_monitoring_alert_policy` resources: 5xx-rate > `var.err_5xx_rate_pct`; 4xx-rate > `var.err_4xx_rate_pct`; `Unhandled gateway error` log-metric count > `var.unhandled_error_count_5m`; latency SLO error-budget burn > `var.latency_burn_rate_1h`; each with condition/threshold (from C9)/duration/severity and ≥1 attached channel; set per-policy missing-data behavior (safety-relevant → breach)
    - _Requirements: 11.1, 11.2, 11.4, 11.5, 15.3_
  - [x] 8.3 Security-posture and configuration alerts (R12)
    - Add alert policies on the C3 health gauges / log fallback: `firewall_enabled` false; `enforcement_mode` != expected; `config_sync_loaded` false; policy-cache stale (`policy_cache_loaded` false or `policy_cache_version` unchanged beyond `var.policy_cache_staleness_s`); `amf_gateway_kill_switch_triggers_total` increase; health-signal missing-data treated as breaching
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5_
  - [x] 8.4 Dependency and saturation alerts (R13)
    - Add alert policies: 503 auth/Redis-unavailability above threshold; `amf_gateway_rate_limit_total` saturation > `var.rate_limit_saturation_pct`; `amf_gateway_mcp_audit_dropped_total` > 0; Postgres connection exhaustion > `var.pg_conn_exhaustion_pct` (consistent with `postgres-connection-alerts.yml`); VM disk/mem > `var.vm_disk_util_pct`/`var.vm_mem_util_pct`
    - _Requirements: 13.1, 13.2, 13.3, 13.4, 13.5_
  - [x] 8.5 Infrastructure and endpoint alerts (R14)
    - Add alert policies: LB backend unhealthy; MIG zero healthy instances or autoscaler sustained at max beyond `var.mig_max_sustained_window_s`; TLS cert for `aimeshfirewall.zeroshield.ai` within `var.cert_expiry_warn_days` of expiry; uptime-check failure (wired in task 9)
    - _Requirements: 14.1, 14.2, 14.3, 14.4_
  - [x] 8.6 Static IaC validation — channel attachment (design Property 3)
    - Parse all `google_monitoring_alert_policy`; assert each has a non-empty `notification_channels` list and every entry resolves to a channel defined in `channels.tf`
    - **Validates: Requirements 15.3, 15.4**
  - [x] 8.7 Static IaC validation — registry resolution (design Property 4)
    - Assert every policy/SLO/uptime/retention threshold references a `var.*` sourced from `values.auto.tfvars` (no inline literals) and every registry entry carries a `confirmed` marker
    - **Validates: Requirements 10.5**

- [x] 9. Uptime check and synthetic allow+block checker (uptime.tf, synthetic.tf, C5, R16)
  - [x] 9.1 Uptime check (R16.1/16.2)
    - Create `infra/observability/uptime.tf` with a `google_monitoring_uptime_check_config` probing the public LB `/gw-health` (or `/health`) over SSL:443 from GCP regions, asserting HTTP 2xx + a healthy body content-match within `var.uptime_latency_bound_s`; connect its failure to the R14.4 alert policy
    - _Requirements: 16.1, 16.2, 14.4_
  - [x] 9.2 Synthetic allow+block checker + fixtures (C5)
    - Create `deploy/observability/synthetic/` (Python): submit an authenticated allow request and assert an allow outcome; submit a known block request and assert the block == HTTP 400 with `code == content_filter`; read only non-sensitive inputs from `fixtures/allow.json` and `fixtures/block.json` (no real prompt/PII/secret)
    - _Requirements: 16.3, 16.4, 16.6_
  - [x] 9.3 Wire the synthetic monitor + its alert via Terraform with the D3 fallback (synthetic.tf)
    - Create `infra/observability/synthetic.tf`: a `google_monitoring_uptime_check_config` of synthetic type where supported, otherwise a `null_resource` + `local-exec` applying a version-controlled `gcloud monitoring` / Monitoring-API JSON payload (`infra/observability/synthetic/monitor.json`) per D3; attach an alert policy that fires on synthetic assertion failure
    - _Requirements: 16.5, 16.7, 16.8, 19.2_
  - [x] 9.4 Synthetic mapping validation (design Property 6)
    - Run the C5 checker against a staging gateway: assert allow fixture → allowed and block fixture → HTTP 400 `code == content_filter`, and that a non-matching outcome is an assertion failure that would fire the policy
    - **Validates: Requirements 16.3, 16.4, 16.5, 16.6**

- [x] 10. Least-privilege IAM (iam.tf, R18)
  - [x] 10.1 Grant VM-SA writer roles and distinct human reader/manager roles
    - Create `infra/observability/iam.tf` with `google_project_iam_member`: VM SA `494699027989-compute@developer.gserviceaccount.com` → `roles/logging.logWriter` + `roles/monitoring.metricWriter` (+ `roles/cloudtrace.agent` guarded by `var.tracing_enabled`); distinct human principals → `roles/logging.viewer`, `roles/monitoring.viewer`, `roles/monitoring.alertPolicyEditor` (never one broad grant); a `locals`/comment note recording the write-only-scope limitation requiring confirmation
    - _Requirements: 18.4, 18.5_

- [x] 11. Record the tracing decision as version-controlled config (R17, D5)
  - [x] 11.1 Record `tracing_enabled = false` + the interim correlation decision
    - Confirm `tracing_enabled = false` in `values.auto.tfvars` (confirmed) and document in `VALUES.md`/`decision.md` that OTEL→Cloud Trace is deferred (D5) and `request_id` log-correlation is the interim mechanism, queryable across all stack services' logs; note how OTEL spans would later carry the same `request_id` so enabling is a flag flip + app wiring
    - _Requirements: 17.3, 17.4, 17.1, 17.2_

- [x] 12. Final verification gate (validate / plan / dry-run / schema / tests — no prod apply)
  - [x] 12.1 Terraform fmt / validate / plan gate (R19.7)
    - From `infra/observability`: run `terraform fmt -check && terraform validate && terraform plan`; add this as the new repo IaC gate alongside the existing `cd gateway && ./.venv/bin/python -m pytest ai_mesh_gateway/tests -q`
    - _Requirements: 19.7, 19.1_
  - [x] 12.2 Idempotency dry-run (design Property 2)
    - On a throwaway/sandbox project: `terraform apply`, then `terraform plan` asserts `No changes`; assert no resource depends on a console-only resource
    - **Validates: Requirements 19.3, 19.4, 19.5**
  - [x] 12.3 Schema-validate dashboards / alerts / SLOs / uptime / channels / synthetic JSON
    - JSON-schema-validate every dashboard, alert policy, SLO, uptime check, channel, and synthetic monitor payload; assert each required resource and its key fields (source metric, condition, goal, severity, channel, IAM role, retention) are present
    - _Requirements: 6.1, 7.1, 8.1, 9.1, 10.1, 11.1, 14.1, 16.1, 18.1_
  - [x] 12.4 Histogram-bucket validation (design Property 5)
    - Assert each of the five `amf_gateway_*` histogram `_bucket` series is in the scrape set and every percentile widget queries the `_bucket` series so `histogram_quantile` yields a numeric result
    - **Validates: Requirements 4.6, 6.4, 9.2**
  - [x] 12.5 Run the redaction property test and a staging synthetic dry-run
    - Run the Property 1 Hypothesis test (task 2.4) to green; run the C5 synthetic check against staging (dry/no-prod) to confirm allow→allowed, block→HTTP 400 `code==content_filter`
    - _Requirements: 3.4, 16.3, 16.4_
  - [x] 12.6 Checkpoint — ensure all gate tasks pass
    - Ensure Terraform validate/plan is clean, schema validation passes, the redaction property test is green, and the staging synthetic dry-run passes; ask the user if questions arise. **The actual `terraform apply` to `aisecshield-prod` is an operator action, not an agent coding task.**

## Notes

- Tasks marked with `*` are optional (tests / verification / gate steps) and can be skipped for a faster MVP; core IaC + config tasks are never optional.
- Each task references specific requirement sub-clauses for traceability and names the design Components (C1–C9) / Decisions (D1–D7) it realizes.
- The redaction invariant (design **Property 1**) is the single property-based (Hypothesis, ≥100 iters) test. Properties **P2–P6** are static-IaC / idempotency / mapping invariants verified by plan-diff, schema validation, attachment/registry-resolution checks, histogram-bucket checks, and the synthetic check — expressed as validation tasks (8.6, 8.7, 9.4, 12.2, 12.4), not Hypothesis tests.
- Everything is reproducible and version-controlled (R19); no console-only resources. Terraform-coverage gaps (synthetic monitors) use the version-controlled `gcloud`/JSON fallback via `null_resource` + `local-exec` (D3).
- There is **no task to fix the stale-Redis 400 bug** — only the log-based metric (5.2) + alert (8.2) that surface its signature. There is **no required prod-apply task** — the gate stops at validate/plan/dry-run/staging; applying to `aisecshield-prod` is the operator's call.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2", "2.1", "2.3", "3.1"] },
    { "id": 1, "tasks": ["2.2", "3.2", "4.1", "5.1", "9.2", "10.1", "11.1"] },
    { "id": 2, "tasks": ["2.4", "3.3", "5.2", "5.3", "6.1", "6.2", "6.3", "6.4", "7.1", "8.1", "9.1"] },
    { "id": 3, "tasks": ["8.2", "8.3", "8.4", "8.5", "9.3"] },
    { "id": 4, "tasks": ["8.6", "8.7", "9.4", "12.1"] },
    { "id": 5, "tasks": ["12.2", "12.3", "12.4", "12.5"] }
  ]
}
```
