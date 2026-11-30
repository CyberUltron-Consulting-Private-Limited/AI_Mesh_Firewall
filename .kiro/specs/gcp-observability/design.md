# Design Document

## Overview

This feature builds a production-grade GCP observability stack for the AI Mesh Firewall and captures the entire configuration as version-controlled Infrastructure-as-Code (`Observability_IaC`). It closes the gap between the signals the application already emits and what is actually collected, visualized, alerted on, and retained in GCP.

Concretely, the system delivers:

1. **Collection — Google Cloud Ops Agent on every `mesh-firewall-mig` VM** that collects (a) Docker container stdout/stderr for the whole docker-compose stack, (b) VM syslog/journald, (c) host metrics, and (d) scraped Prometheus metrics (the gateway's `amf_gateway_*` endpoint plus cadvisor / node-exporter / postgres-exporter / redis / rabbitmq), shipping logs to **Cloud Logging** and metrics to **Managed Service for Prometheus** inside **Cloud Monitoring** (R1, R2, R4, R5).
2. **Visualization — four Cloud Monitoring dashboards** (golden-signals, security, infra, streaming) sourced from the exact `amf_gateway_*` metrics plus GCP-native LB/MIG metrics (R6–R9).
3. **Reliability targets — SLOs/SLIs** for availability, latency, and the security pipeline with recorded error-budget windows (R10).
4. **Alerting — alert policies** for error rates, the stale-Redis 400 failure signature, security-posture/config staleness, dependency saturation, and infrastructure/endpoint failures, routed to **notification channels** by severity (R11–R15).
5. **External verification — uptime checks and a synthetic allow+block checker** that exercise the public endpoint and core enforcement behavior from outside the stack (R16).
6. **Correlation — `request_id` log-correlation now, with an explicitly version-controlled decision on whether OpenTelemetry→Cloud Trace is enabled or deferred** (R17).
7. **Guardrails — retention, a cost ceiling, and least-privilege IAM** (R18), all expressed as reproducible Terraform with a documented gcloud / Monitoring-API-JSON fallback for resource types Terraform cannot express (R19).

The build is **infrastructure + configuration work**, not application-feature code. The only "code-ish" deliverables are (a) a small synthetic allow+block checker and (b) a redaction test fixture that asserts the Ops Agent processor pipeline strips sensitive fields. Everything else is Terraform HCL, Ops Agent YAML, dashboard/alert/SLO JSON, and a single source-of-truth values file.

### Scope

**In scope** (traces to requirements):

- Install + configure the Ops Agent on every MIG VM; collect container logs, VM logs, host/container/backing-store metrics, and the gateway Prometheus scrape (R1, R4, R5).
- Structured-log fidelity in Cloud Logging: severity mapping, `request_id`/`component` queryability, lossy-field tolerance (R2).
- Log hygiene: preserve the `Redaction_Invariant`, a documented sensitive-field list, an exclusion/redaction processor, and a verifying test fixture (R3).
- Four dashboards (R6–R9); three SLOs with error budgets (R10).
- Alert policies R11–R14 and the `Unhandled gateway error` log-based metric; notification channels + severity routing (R15); uptime + synthetic checks (R16).
- Tracing decision recorded as version-controlled config (R17).
- Retention, cost guardrail, VM-SA writer roles + the scope-elevation note, least-privilege reader/manager roles (R18).
- Everything as Terraform-first IaC with a gcloud/JSON fallback; idempotent re-apply; no console-only resources (R19).

**Out of scope** (per the requirements' Out of Scope section):

- **Fixing the stale-Redis-connection 400 bug.** This design only *surfaces* the signature via a log-based metric + alert (R11.3, R11.4). The bug fix is a separate effort.
- Redesigning the already-emitted `amf_gateway_*` metrics (consumed as-is; the design MAY add a few log-based metrics only).
- Migrating off docker-compose or re-architecting the MIG / Load Balancer.
- A third-party SaaS observability integration, except as one optional notification channel (R15.2).

### Key Design Decisions

| # | Decision | Rationale | Requirement |
|---|----------|-----------|-------------|
| D1 | **Ops Agent (single collector) rather than a per-container logging sidecar.** | The stack is a docker-compose deployment on managed VMs; the Ops Agent natively tails the Docker JSON log files on the host, collects host/syslog, and runs a Prometheus receiver — one agent covers logs + metrics + scrape with no change to the compose stack. A sidecar per container would multiply footprint and require editing the compose file (an app change we want to avoid). | R1.1, R1.2, R4, R5 |
| D2 | **Managed Service for Prometheus (MSP), not a self-hosted Prometheus server.** | The gateway already speaks Prometheus; MSP ingests the `amf_gateway_*` scrape with bucket boundaries preserved and makes them queryable/alertable in Cloud Monitoring with no server to operate. The repo's existing `prometheus-scrape.example.yml` becomes the Ops Agent scrape definition rather than a standalone Prometheus. | R4.2, R4.6 |
| D3 | **Terraform is the IaC; gcloud / Monitoring-API-JSON is the documented fallback.** | Terraform's `google`/`google-beta` providers cover dashboards, alert policies, SLOs, uptime checks, log-based metrics, notification channels, log buckets/sinks, and IAM. Where a resource type lacks Terraform coverage (notably **Cloud Monitoring Synthetic Monitors** and some newer **log-scoped** constructs), the design specifies a `gcloud`/`google_monitoring_*` JSON payload applied via a Terraform `null_resource` + `local-exec` wrapper or an `apply.sh` script, so the fallback remains version-controlled and re-appliable. | R19.1, R19.2 |
| D4 | **Bake the Ops Agent + its config into the MIG image/template, backed by a startup-script.** | R1.1 requires the agent on *every* VM including scale-out instances. The Ops Agent + a pinned `config.yaml` are baked into `mesh-firewall-image` (consumed by `mesh-firewall-template`); a startup-script re-asserts/refreshes the config and restarts `google-cloud-ops-agent` on boot so a newly scaled-out VM auto-enrolls without manual steps (R1.2). The config lives in the repo and is delivered via image bake **and** startup-script metadata so a config change is a reproducible image/template roll, not a hand edit. | R1.1, R1.2, R19.3 |
| D5 | **`request_id` log-correlation is the shipped mechanism; OTEL→Cloud Trace is explicitly deferred and recorded as a version-controlled decision.** | The gateway already threads `request_id` (`zs-xxxx`) through logs; wiring the unused OpenTelemetry dependency into real spans is an application change beyond this infra spec. The design records `tracing_enabled = false` in the values registry with a documented rationale and makes `request_id` queryable across all services' logs as the interim correlation path (R17.3, R17.4). The OTEL path is designed-for (how spans would carry the same `request_id`) so enabling it later is a flag flip + app wiring, not a redesign. | R17.1–R17.4 |
| D6 | **Least-privilege IAM: grant the VM SA only writer roles (+ document the scope elevation); grant humans separate reader/manager roles.** | The VM SA `494699027989-compute@developer.gserviceaccount.com` currently has write-only API *scopes* but lacks the *roles*. The design grants `roles/logging.logWriter` + `roles/monitoring.metricWriter` (+ `roles/cloudtrace.agent` if/when tracing is enabled) to the SA and records that the write-only scopes are the current limiter requiring confirmation. Reading logs/metrics and managing alert policies are granted as distinct roles (`roles/logging.viewer`, `roles/monitoring.viewer`, `roles/monitoring.alertPolicyEditor`) to distinct human principals, never a single broad grant. | R18.4, R18.5 |
| D7 | **Health-field alerting via a tiny health-exporter scrape (option a), chosen over a log-based metric or uptime content-match.** | `/health` JSON fields (`firewall_enabled`, `enforcement_mode`, `config_sync_loaded`, `policy_cache_version`) must become alertable (R12). A log-based metric (option b) only works if the gateway logs these fields on a schedule (it does not today, and we must not change the app beyond scope); an uptime content-match (option c) can only express a single boolean match, not `enforcement_mode` change-detection or `policy_cache_version` staleness. A tiny, reproducible health-exporter — a sidecar-free scrape target that reads `/gw-health`/`/health` and exposes gauges `amf_health_firewall_enabled`, `amf_health_config_sync_loaded`, `amf_health_enforcement_mode_expected`, `amf_health_policy_cache_version` — turns every field into a first-class Cloud Monitoring metric the Ops Agent Prometheus receiver already knows how to collect, giving full alerting fidelity while staying reproducible. The exporter is a thin deliverable (a few lines) and its scrape config lives in the Ops Agent metrics config. | R12.1–R12.5 |

---

## Architecture

### Data flow

The observability stack has two collection planes (logs and metrics) that converge in Cloud Monitoring/Logging, where dashboards, SLOs, alert policies, uptime/synthetic checks, and log-based metrics consume the data and fan out to notification channels.

```mermaid
flowchart TB
  subgraph VM["mesh-firewall-mig VM (ARM64 c4a-standard-8) — image bake + startup-script deliver Ops Agent config"]
    subgraph compose["docker-compose stack"]
      GW["gateway-1\nstdout JSON logs + /metrics:8300 + /health"]
      OTHERS["control-1, nginx-1, workers-1, workers-beat-1,\npostgres-1, pgbouncer-1, redis-1, rabbitmq-1,\nvector-retrieval-1, guardrails-1, demo-1,\nmcp_broker + per-org MCP sandboxes"]
      CADV["cadvisor"]
      NODE["node-exporter"]
      PGEXP["postgres-exporter :9187\n(--profile observability)"]
      HEXP["health-exporter\n(reads /gw-health → gauges)"]
    end
    SYS["VM syslog / journald"]
    OA["Google Cloud Ops Agent\nlogging: docker-container receiver + json parser + redaction/exclusion processors\nmetrics: host receiver + prometheus receiver (bearer scrape)"]
  end

  GW -- "docker json log files" --> OA
  OTHERS -- "docker json log files" --> OA
  SYS -- "systemd_journald / syslog receiver" --> OA
  GW -- "scrape :8300/metrics (METRICS_SCRAPER_KEY bearer, multiproc-aware)" --> OA
  CADV --> OA
  NODE --> OA
  PGEXP --> OA
  HEXP --> OA

  OA -- "logs (jsonPayload: level→severity, request_id, component)" --> CL["Cloud Logging\nlog buckets + retention + log-based metrics + log router sinks"]
  OA -- "metrics (buckets preserved)" --> MSP["Managed Service for Prometheus / Cloud Monitoring metrics"]

  LB["External HTTP(S) LB\n34.110.253.110 / aimeshfirewall.zeroshield.ai"] -- "GCP-native LB metrics (4xx/5xx, backend latency, health-check status, cert)" --> CM
  MIGAS["MIG + autoscaler"] -- "GCP-native MIG metrics (healthy count, autoscale)" --> CM

  CL -- "log-based metrics (Unhandled gateway error, etc.)" --> CM["Cloud Monitoring\nDashboards (golden/security/infra/streaming)\nSLOs + error budgets\nAlert policies\nUptime checks"]
  MSP --> CM

  SYN["Synthetic check (allow + known block)\nnon-sensitive fixtures"] --> CM
  UP["Uptime check → /health or /gw-health"] --> LB

  CM -- "severity routing" --> NC["Notification channels\nemail (low) + PagerDuty/Slack/webhook (paging)"]
```

### Collection-plane detail

**Logging plane (R1, R2, R3).** The Ops Agent's `logging` block defines a Docker-container receiver that tails the host's Docker JSON log files (so every container in the compose stack — gateway, control, nginx, workers, workers-beat, postgres, pgbouncer, redis, rabbitmq, mcp_broker, and per-org sandbox containers — is covered without touching the compose file, R1.2) plus a `systemd_journald`/syslog receiver (R1.4). A JSON parser processor parses each container line into `jsonPayload`, maps `level`→`Severity` (R2.1), and keeps `timestamp`, `service`, `component`, `module`, `lineno`, `message`, `request_id` queryable (R1.5, R2.2, R2.3). A non-JSON line is delivered as `textPayload` and never dropped (R1.6). A redaction/exclusion processor applies the documented sensitive-field list before delivery (R3.3). The agent labels each entry with container name + GCP resource (project, zone, instance) (R1.7). Delivery buffers and retries when Cloud Logging is unreachable (R1.10 → Error Handling).

**Metrics plane (R4, R5).** The Ops Agent's `metrics` block defines: a host receiver (CPU/memory/disk/network per VM, R5.1); a Prometheus receiver scraping `gateway:8300/metrics` with the `METRICS_SCRAPER_KEY` Bearer credential (R4.1), reading the aggregated multiprocess registry so per-worker counters sum (`PROMETHEUS_MULTIPROC_DIR`, R4.3), preserving the bounded label set (R4.4) and the histogram buckets of `amf_gateway_request_latency_seconds`, `amf_gateway_mcp_call_seconds`, `amf_gateway_chat_request_duration_seconds`, `amf_gateway_pipeline_stage_seconds`, `amf_gateway_stream_ttft_seconds` so percentiles compute (R4.6); plus Prometheus scrapes of cadvisor (R5.2), node-exporter (R5.3), postgres-exporter `:9187` (R5.4), and redis/rabbitmq exporters (R5.5). A `/metrics` non-200 or timeout produces a scrape-failure signal (`up == 0`) observable in Cloud Monitoring (R4.5 → Error Handling). The health-exporter scrape (D7) adds the `/health`-field gauges (R12). LB and MIG/autoscaler metrics come from GCP-native integrations, not the VM (R5.6).

### Where the Ops Agent config lives and how it reaches every VM (R1.1, R1.2, R19.3)

The authoritative Ops Agent config is a repo file (`deploy/observability/ops-agent/config.yaml`). It reaches every MIG VM — including scale-out instances — by two reinforcing mechanisms:

1. **Image bake.** The `mesh-firewall-image` build installs the `google-cloud-ops-agent` package and copies the repo `config.yaml` to `/etc/google-cloud-ops-agent/config.yaml`. `mesh-firewall-template` consumes this image, so any instance the MIG creates already has the agent + config.
2. **Startup-script metadata.** `mesh-firewall-template` carries a `startup-script` (version-controlled under `deploy/observability/ops-agent/startup-script.sh`) that, on every boot, re-asserts the config file content (idempotent write), ensures the package is installed, and restarts `google-cloud-ops-agent`. This guarantees enrollment even if an image predates a config change, and makes a config change a reproducible template roll.

A config change therefore flows: edit repo `config.yaml` → rebuild `mesh-firewall-image` and/or bump the template's startup-script → `terraform apply` rolls the template → MIG rolling-update re-creates VMs with the new config. No console step, no SSH hand-edit (R19.3, R19.5).

---

## Components and Interfaces

Each deliverable is a component with an explicit interface/contract and the requirement it satisfies. File paths are proposals under `deploy/observability/` (Ops Agent + exporters + synthetic) and `infra/observability/` (Terraform).

### C1 — Ops Agent logging config (`deploy/observability/ops-agent/config.yaml`, `logging:` block)

**Contract:** parse, label, and redact container + VM logs on their way to Cloud Logging.

- **Docker-container-log receiver** — tails host Docker JSON log files; covers every compose container incl. per-org sandboxes (R1.2); emits container name + GCP resource labels (R1.7). Non-JSON lines → `textPayload`, never dropped (R1.6).
- **JSON parser processor** — parses the line into `jsonPayload`; maps `level`→`Severity` (DEBUG→DEBUG … CRITICAL/FATAL→CRITICAL, R2.1); preserves `timestamp`, `service`, `component`, `module`, `lineno`, `message`, `request_id` as queryable fields (R1.5, R2.2, R2.3); a missing field does not reject the entry (R2.5).
- **Sensitive-field exclusion/redaction processor** — drops/masks every field in the documented sensitive-field list (Data Models) before delivery (R3.3); adds **no** processor that reconstructs an app-redacted field (R3.2); preserves the `Redaction_Invariant` (R3.1).
- **syslog/journald receiver** — collects VM syslog + journald (R1.4).

### C2 — Ops Agent metrics config (`deploy/observability/ops-agent/config.yaml`, `metrics:` block)

**Contract:** collect host + exporter + gateway-scrape metrics into Managed Service for Prometheus with buckets and bounded labels preserved.

- **Host receiver** — CPU/mem/disk/network per VM (R5.1).
- **Prometheus receiver — gateway scrape** — target `gateway:8300/metrics`; `authorization: Bearer ${METRICS_SCRAPER_KEY}` (R4.1); multiprocess-aggregated registry so counters sum (R4.3); keep bounded labels, add none derived from content/PII (R4.4, R3.5); preserve histogram buckets for the five named histograms (R4.6); scrape timeout/non-200 → `up==0` scrape-failure series (R4.5).
- **Prometheus receiver — exporters** — cadvisor (R5.2), node-exporter (R5.3), postgres-exporter `:9187` (R5.4), redis + rabbitmq exporters (R5.5), health-exporter (R12 via D7).

### C3 — Health-field exporter (`deploy/observability/health-exporter/`) (R12, D7)

**Contract:** turn `/health` JSON fields into Prometheus gauges so Cloud Monitoring can alert on them.

- Reads `GET /gw-health` (same-origin proxy) or `GET /health` on a short interval.
- Exposes gauges: `amf_health_firewall_enabled` (1/0), `amf_health_config_sync_loaded` (1/0), `amf_health_policy_cache_loaded` (1/0), `amf_health_enforcement_mode` (label `mode`, value 1 for the current mode), `amf_health_policy_cache_version` (numeric/epoch of the current version), plus `amf_health_scrape_up`.
- Scraped by the Ops Agent Prometheus receiver (C2). Scrape-unreachable → `amf_health_scrape_up==0` → alert (R12 → Error Handling).

### C4 — Terraform root + modules (`infra/observability/`)

**Contract:** every observability resource as Terraform (R19.1, R19.2), idempotent (R19.4), clean-apply complete (R19.3), no console-only dependency (R19.5).

- **`providers.tf` / `backend.tf` / `variables.tf`** — `google` + `google-beta` providers pinned to `project = aisecshield-prod`, `region = asia-south1`; a remote **GCS state backend** (`infra/observability` prefix) so state is shared and re-appliable; variables sourced from the `Stakeholder_Confirmed_Value` registry (C9).
- **`logging.tf`** — `google_logging_project_bucket_config` (retention, R18.1), `google_logging_metric` log-based metrics incl. the `Unhandled gateway error at /v1/chat/completions` ERROR counter (R11.3) and any `/health`-field-derived log metric fallback (R12), `google_logging_project_sink` log router sinks.
- **`metrics_scrape.tf`** — the Managed Service for Prometheus / Ops Agent scrape wiring references (the scrape itself lives in C2's YAML; this file wires any `google_monitoring_metric_descriptor` the health-exporter/log metrics need).
- **`dashboards.tf`** — four `google_monitoring_dashboard` resources, each a `dashboard_json` referencing the exact source metrics:
  - golden-signals (R6): `amf_gateway_requests_total` by decision; 4xx/5xx error rate; p50/p95/p99 of `amf_gateway_request_latency_seconds`; `amf_gateway_pipeline_stage_seconds` by stage; `amf_gateway_active_connections`.
  - security (R7): `amf_gateway_policy_blocks_total` by reason; `amf_gateway_mcp_scan_decisions_total` by block/redact/allow; `amf_gateway_mcp_compliance_tags_total` by tag; `amf_gateway_kill_switch_triggers_total` + `amf_gateway_rate_limit_total`; `amf_gateway_mcp_audit_dropped_total`.
  - infra (R8): MIG health/instance-count/autoscale; LB 4xx/5xx, backend latency, health-check status; postgres/pgbouncer connections + pool saturation; redis + rabbitmq health; per-VM CPU/mem/disk.
  - streaming (R9): `amf_gateway_stream_ttft_seconds` p50/p95; `amf_gateway_stream_duration_seconds`; `amf_gateway_stream_provider_errors_total`; `amf_gateway_stream_finalize_failures_total`. *(Note: the requirements name `amf_gateway_stream_provider_errors` / `amf_gateway_stream_finalize_failures`; the live metrics are `_total` counters — the dashboard uses the `_total` names verified in `gateway/ai_mesh_gateway/metrics.py`.)*
  - SLOs (R10): `google_monitoring_slo` availability (fraction non-5xx, 99.9% / 30d), latency (fraction under p95 2s / 30d), security-pipeline (99.95% / 30d), each recording the `rolling_period_days` error-budget window; SLI metrics from ingested `amf_gateway_*` or a log-based metric (R10.4).
- **`alerts.tf`** — `google_monitoring_alert_policy` for R11–R14 (see Data Models for the condition/threshold/duration/severity/channel shape); every policy references a `Stakeholder_Confirmed_Value` from C9 and attaches ≥1 notification channel (R15.3).
- **`channels.tf`** — `google_monitoring_notification_channel` email (R15.1) + one of PagerDuty/Slack/webhook (R15.2); severity→channel routing encoded on each alert policy (R15.3, R15.4).
- **`uptime.tf`** — `google_monitoring_uptime_check_config` probing the public LB `/health` or `/gw-health` from GCP locations, asserting HTTP 200 + healthy body within the latency bound (R16.1, R16.2); an alert policy fires on uptime failure (R16 → R14.4).
- **`iam.tf`** — `google_project_iam_member` grants: VM SA `roles/logging.logWriter` + `roles/monitoring.metricWriter` (+ `roles/cloudtrace.agent` guarded by `var.tracing_enabled`) (R18.4); distinct human reader/manager roles (R18.5). A comment/`locals` note records the write-only-scope limitation requiring confirmation (R18.4).
- **`synthetic.tf`** — the C5 synthetic monitor + its alert policy; because Cloud Monitoring Synthetic Monitors have thin/absent Terraform coverage, this uses a `google_monitoring_uptime_check_config` of type synthetic where supported, otherwise a `null_resource` + `local-exec` applying a `gcloud monitoring` / Monitoring-API-JSON payload checked into `infra/observability/synthetic/monitor.json` (R19.2, D3).

### C5 — Synthetic check (`deploy/observability/synthetic/`) (R16.3–R16.8)

**Contract:** exercise core enforcement end-to-end from outside and alert on assertion failure.

- A small script (Node or Python Cloud-Functions-style handler packaged as a Cloud Monitoring Synthetic Monitor, or a scheduled check) that:
  - submits an **authenticated allow** request and asserts an allow outcome (R16.3);
  - submits a **known block** request and asserts a block outcome — on this gateway a block is **HTTP 400 with `code=content_filter`** (R16.4, mapped by P6);
  - uses only **non-sensitive, fixture-defined inputs** so no real prompt/PII/secret is transmitted (R16.6); fixtures live in `fixtures/allow.json` + `fixtures/block.json`.
- On any assertion failure the associated alert policy fires (R16.5).

### C6 — Log-based metrics (in `logging.tf`) (R11.3, R12 fallback)

**Contract:** `google_logging_metric` counters derived from Cloud Logging filters — the `Unhandled gateway error at /v1/chat/completions` ERROR-severity counter (R11.3) that drives the R11.4 alert, surfacing the known stale-Redis 400 signature without fixing it.

### C7 — Dashboards (in `dashboards.tf`) — see C4; R6–R9.

### C8 — SLOs (in `alerts.tf`/`dashboards.tf`) — see C4; R10.

### C9 — Stakeholder_Confirmed_Value registry (`infra/observability/values.auto.tfvars` + `infra/observability/VALUES.md`) (R10.5, R18)

**Contract:** a single source of truth for every tunable default, consumed by Terraform variables so each policy/SLO/retention/uptime resource resolves its number from exactly one place, each carrying a confirmation marker. Detailed in Data Models.

---

## Data Models

These are the config schemas/shapes the IaC produces. They are declarative; no application data model changes.

### Ops Agent config structure (C1 + C2)

```yaml
logging:
  receivers:
    docker_logs:        { type: files, include_paths: [/var/lib/docker/containers/*/*-json.log] }
    vm_syslog:          { type: systemd_journald }         # + syslog on non-journald hosts
  processors:
    parse_json:         { type: parse_json }               # line → jsonPayload
    map_severity:       { type: modify_fields, fields: { severity: { move_from: jsonPayload.level } } }
    redact_sensitive:   { type: exclude_logs | modify_fields }  # applies sensitive-field list
  service:
    pipelines:
      default: { receivers: [docker_logs, vm_syslog], processors: [parse_json, map_severity, redact_sensitive] }
metrics:
  receivers:
    hostmetrics:        { type: hostmetrics, collection_interval: 60s }
    gateway_scrape:     { type: prometheus, config: { scrape_configs: [ { job_name: amf_gateway, scheme: http,
                          authorization: { type: Bearer, credentials: ${METRICS_SCRAPER_KEY} },
                          static_configs: [{ targets: ["gateway:8300"] }] } ] } }
    cadvisor_scrape:    { type: prometheus, ... }
    node_exporter:      { type: prometheus, ... }
    pg_exporter:        { type: prometheus, targets: ["localhost:9187"] }
    redis_exporter:     { type: prometheus, ... }
    rabbitmq_exporter:  { type: prometheus, ... }
    health_exporter:    { type: prometheus, ... }           # C3 gauges
  service:
    pipelines:
      host: { receivers: [hostmetrics] }
      prom: { receivers: [gateway_scrape, cadvisor_scrape, node_exporter, pg_exporter, redis_exporter, rabbitmq_exporter, health_exporter] }
```

### Sensitive-field list (`deploy/observability/ops-agent/sensitive-fields.yaml`) (R3.3, R3.4)

A documented, version-controlled list of `jsonPayload` field names / patterns the redaction processor excludes or masks before delivery. Seed set (the app already redacts most content; this is defense-in-depth so centralizing logs adds no leakage surface):

```yaml
sensitive_fields:
  - prompt            # raw request/response text
  - messages
  - completion
  - input_text
  - output_text
  - authorization     # bearer / API keys
  - api_key
  - metrics_scraper_key
  - secret
  - password
  - pii               # any field the app tags PII
  - rule_internal     # detection-rule internals
redact_mode: exclude   # or: mask
```

The test fixture (`deploy/observability/ops-agent/test/redaction_fixtures.jsonl`) feeds representative sensitive inputs through the processor pipeline and asserts none of the sensitive values appear in the delivered output (R3.4 → Testing Strategy, P1).

### Dashboard JSON model (R6–R9)

```jsonc
{
  "displayName": "AMF — Golden Signals",
  "mosaicLayout": { "tiles": [
    { "widget": { "title": "Request rate by decision",
      "xyChart": { "dataSets": [{ "timeSeriesQuery": {
        "prometheusQuery": "sum by (decision) (rate(amf_gateway_requests_total[1m]))" }}] } } },
    { "widget": { "title": "Latency p50/p95/p99",
      "xyChart": { "dataSets": [{ "timeSeriesQuery": {
        "prometheusQuery": "histogram_quantile(0.95, sum by (le) (rate(amf_gateway_request_latency_seconds_bucket[5m])))" }}] } } }
    /* ... one tile per acceptance criterion metric ... */
  ]}
}
```

Each widget maps a dashboard acceptance criterion to a concrete metric query; histogram widgets use `_bucket` series so `histogram_quantile` is computable (depends on P5 / R4.6).

### Alert-policy model (R11–R14, R15)

```jsonc
{
  "displayName": "AMF — Gateway 5xx error rate high",
  "severity": "CRITICAL",                      // drives channel routing (R15.3)
  "conditions": [{
    "displayName": "5xx rate over threshold",
    "conditionThreshold": {
      "filter": "metric 5xx-rate series",
      "comparison": "COMPARISON_GT",
      "thresholdValue": "${var.err_5xx_rate_pct}",   // from C9 registry (P4)
      "duration": "300s",                             // evaluation window
      "trigger": { "count": 1 }
    }
  }],
  "notificationChannels": ["${channel.paging}"],   // ≥1 required (P3 / R15)
  "alertStrategy": { "notificationRateLimit": {...} }
}
```

Every policy carries: a condition (metric/log filter), a threshold = a `Stakeholder_Confirmed_Value`, a duration/evaluation window, a severity, and ≥1 notification channel.

### SLO model (R10)

```jsonc
{
  "displayName": "AMF — Gateway availability",
  "goal": 0.999,                               // Stakeholder_Confirmed_Value
  "rollingPeriod": "2592000s",                 // 30 days → error-budget window (R10.4)
  "serviceLevelIndicator": {
    "requestBased": {
      "goodTotalRatio": {
        "goodServiceFilter": "non-5xx gateway requests",
        "totalServiceFilter": "all gateway requests"
      }
    }
  }
}
```

Latency SLO uses a `distributionCut` over `amf_gateway_request_latency_seconds` under the p95 bound; security-pipeline SLO uses the enforcement-success ratio.

### Notification-channel model (R15)

```jsonc
{ "type": "email",    "labels": { "email_address": "${var.alert_email}" }, "displayName": "AMF alerts (email, non-paging)" }
{ "type": "pagerduty"|"slack"|"webhook_tokenauth", "labels": { ... }, "displayName": "AMF paging" }
```

### Uptime-check model (R16.1, R16.2)

```jsonc
{
  "displayName": "AMF public /health",
  "httpCheck": { "path": "/gw-health", "port": 443, "useSsl": true,
                 "acceptedResponseStatusCodes": [{ "statusClass": "STATUS_CLASS_2XX" }] },
  "monitoredResource": { "type": "uptime_url", "labels": { "host": "aimeshfirewall.zeroshield.ai" } },
  "contentMatchers": [{ "content": "\"status\"", "matcher": "CONTAINS_STRING" }],
  "timeout": "${var.uptime_latency_bound_s}s",
  "period": "60s",
  "selectedRegions": ["USA", "EUROPE", "ASIA_PACIFIC"]
}
```

### Stakeholder_Confirmed_Value registry (C9) (R10.5, R18)

A single file maps every tunable default; every policy/SLO/retention/uptime resource references a variable sourced here (P4). Each value carries a `confirmed:` marker so it is testable against one source of truth.

```hcl
# infra/observability/values.auto.tfvars  (companion doc: VALUES.md)
availability_slo            = 0.999   # 99.9%, 30d   (R10.1)   confirmed = false
latency_slo_p95_seconds     = 2       # p95 2s, 30d  (R10.2)   confirmed = false
security_pipeline_slo       = 0.9995  # 99.95%, 30d  (R10.3)   confirmed = false
err_5xx_rate_pct            = 1       # 5xx >1% / 5m (R11.1)   confirmed = false
err_4xx_rate_pct            = 5       # 4xx >5% / 5m (R11.2)   confirmed = false
unhandled_error_count_5m    = 1       # ≥1 / 5m      (R11.4)   confirmed = false
latency_burn_rate_1h        = 10      # 10x / 1h     (R11.5)   confirmed = false
log_retention_days          = 30      #              (R18.1)   confirmed = false
metric_retention_note       = "default" #            (R18.2)   confirmed = false
cost_ceiling_usd_month      = 0       # set at confirm (R18.3) confirmed = false
cert_expiry_warn_days       = 14      #              (R14.3)   confirmed = false
uptime_latency_bound_s      = 5       #              (R16.2)   confirmed = false
vm_mem_util_pct             = 90      #              (R13.5)   confirmed = false
vm_disk_util_pct            = 85      #              (R13.5)   confirmed = false
rate_limit_saturation_pct   = 80      #              (R13.2)   confirmed = false
pg_conn_exhaustion_pct      = 90      #              (R13.4)   confirmed = false
mig_max_sustained_window_s  = 1800    #              (R14.2)   confirmed = false
policy_cache_staleness_s    = 3600    #              (R12.4)   confirmed = false
tracing_enabled             = false   # OTEL deferred (R17.4)  confirmed = true
```

---
## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

This feature is predominantly Infrastructure-as-Code and configuration. Property-based testing applies in full strength to exactly one deliverable — the **log-redaction pipeline** (P1), where behavior varies meaningfully with input and 100+ generated inputs find edge cases (nested fields, lookalike names, mixed JSON/text) that a few examples miss. The remaining properties (P2–P6) are **static-IaC / idempotency / mapping invariants** — universally quantified over the resource set, config, or fixtures, and validated by parsing the IaC, by a `terraform plan` idempotency check, or by the synthetic check rather than by random-input generation. They are stated as universal properties for traceability and are verified as described in the Testing Strategy.

### Property 1: Redaction invariant — no sensitive value survives collection

*For all* records containing a value in any field named by the documented sensitive-field list (in any position: top-level, nested, or a lookalike field name), after the record passes through the Ops Agent redaction/exclusion processor pipeline, that sensitive value *shall not* appear in the delivered Cloud Logging entry (neither `jsonPayload` nor `textPayload`) nor in any ingested metric label, while benign non-sensitive fields are preserved.

**Validates: Requirements 3.4, 3.1, 3.5**

### Property 2: IaC idempotency and reproducibility

*For all* observability resources defined in the `Observability_IaC`, applying from a clean project state creates every resource with no manual console step, applying a second time with no source change reports zero added/changed/destroyed resources, and no defined resource depends on a resource that exists only in the GCP console.

**Validates: Requirements 19.3, 19.4, 19.5**

### Property 3: Every alert policy is attached to at least one notification channel

*For all* `Alert_Policy` resources in the `Observability_IaC`, the policy's `notificationChannels` list is non-empty and every entry resolves to a `Notification_Channel` defined in the same version-controlled configuration.

**Validates: Requirements 15.3, 15.4**

### Property 4: Every stakeholder-confirmed value resolves to the single registry source

*For all* numeric thresholds, SLO goals, retention periods, and bounds referenced by an alert policy, SLO, uptime check, or retention resource, the value is sourced from a variable defined in the single `Stakeholder_Confirmed_Value` registry file (never an inline literal), and each registry entry carries a documented confirmation marker.

**Validates: Requirements 10.5**

### Property 5: Dashboard histograms preserve buckets so percentiles compute

*For all* `amf_gateway_*` histogram metrics used by a dashboard percentile widget (`amf_gateway_request_latency_seconds`, `amf_gateway_mcp_call_seconds`, `amf_gateway_chat_request_duration_seconds`, `amf_gateway_pipeline_stage_seconds`, `amf_gateway_stream_ttft_seconds`), the metric's `_bucket` series is present in the ingested scrape set and the widget's query uses that `_bucket` series so that `histogram_quantile` yields a numeric percentile.

**Validates: Requirements 4.6, 6.4, 9.2**

### Property 6: The synthetic block fixture maps to an HTTP 400 content_filter outcome

*For all* runs of the `Synthetic_Check` against the gateway using the fixed non-sensitive fixtures, the allow fixture produces an allow outcome and the block fixture produces an HTTP 400 response with `code == content_filter`; a run where the block fixture does not produce that outcome (or the allow fixture is blocked) is an assertion failure that fires the associated alert policy.

**Validates: Requirements 16.6, 16.3, 16.4, 16.5**

---

## Error Handling

| Failure | Behavior | Requirement |
|---------|----------|-------------|
| Cloud Logging unreachable | The Ops Agent logging pipeline **buffers to its on-disk retry buffer and retries** with backoff; the config sets a bounded buffer so logs are not silently dropped during a transient outage, and resumes delivery when Cloud Logging recovers. Buffer-full behavior is documented. | R1.10 |
| Gateway `/metrics` returns non-200 or times out | The Prometheus receiver records the standard **`up == 0`** scrape-failure series for the `amf_gateway` job (plus a scrape-duration spike), observable in Cloud Monitoring; a dependent alert policy can fire on sustained `up == 0`. The scrape failure never crashes the agent or the other receivers. | R4.5 |
| Health-exporter unreachable | `amf_health_scrape_up == 0` → alert; the firewall-posture alerts (R12) treat missing data per the alert's missing-data policy so an unreachable health signal is itself surfaced, not silently "healthy". | R12, D7 |
| Alert evaluation has no data | Each posture/error alert policy sets an explicit **missing-data behavior**: safety-relevant policies (firewall posture, config staleness, uptime) treat missing data as *breaching* (so a dark signal pages), while noisy/low-severity policies treat missing data as non-breaching to avoid flapping. The choice is recorded per policy. | R11.6 |
| `terraform apply` fails partway | Terraform's default behavior leaves already-applied resources in place and records them in state; the design relies on this **last-good partial-apply** semantics (no destroy-on-failure), so a failed apply is re-runnable and converges on the next apply (idempotency, P2). The run surfaces the error and the specific failed resource. | R19.8 |
| Synthetic check assertion fails | The allow/block assertion failure (P6) raises a failed-check result that **fires the associated alert policy** routed by severity. | R16.5 |
| Scrape adds no PII under failure | Error/failure paths never introduce a content-derived label (the bounded-label contract holds even on the `up==0`/error series). | R3.5 |

Fail-safe posture: collection failures degrade to *observable gaps* (scrape-failure series, missing-data breaches, uptime failures) rather than silent success, so an observability outage is itself alertable.

---

## Testing Strategy

The guiding constraint: verify as much as possible **without a live production apply**. The repo's existing gate style is Python/pytest for the gateway (`cd gateway && ./.venv/bin/python -m pytest ai_mesh_gateway/tests -q`); IaC validation is **new** and is added as a repo gate.

### Dual approach

- **Property tests** — the one PBT-suitable deliverable (P1 redaction invariant) uses a property-based testing library for the harness language (Python → **Hypothesis**; configured for a minimum of **100 iterations**). Each property test is tagged referencing its design property, e.g. `# Feature: gcp-observability, Property 1: Redaction invariant — no sensitive value survives collection`.
- **Unit / schema / static-analysis tests** — the IaC invariants (P2–P5) and presence/shape criteria are verified by parsing the Terraform/JSON, by `terraform validate`/`plan`, and by JSON-schema validation — not by random input.
- **Integration tests** — a small number (1–3 examples) against a staging gateway / sandbox project for the GCP-service-behavior criteria.

### Verification method per requirement

| Requirement(s) | Verification method |
|----------------|---------------------|
| R3.4, R3.1, R3.5 (P1) | **Property test (Hypothesis, ≥100 iters):** generate records placing a sensitive value in each listed field + nested/lookalike positions, run through a faithful local mirror of the Ops Agent exclude/mask rules (and, on staging, through the real agent), assert the value is absent from the delivered output and benign fields survive. Main code-ish test. |
| R19.3, R19.4, R19.5 (P2) | **Dry-run / sandbox-project apply + plan:** `terraform apply` on a throwaway project, then `terraform plan` asserts `No changes`; a repo-vs-live diff asserts no console-only dependency. |
| R15.3, R15.4 (P3) | **Static IaC test:** parse all `google_monitoring_alert_policy`; assert each has ≥1 `notification_channels` entry resolving to a defined channel. |
| R10.5 (P4) | **Static IaC test:** assert every policy/SLO threshold references a `var.*` from `values.auto.tfvars` (no inline literals) and every registry entry has a `confirmed` marker. |
| R4.6, R6.4, R9.2 (P5) | **Static + optional live:** assert each of the 5 histogram `_bucket` metrics is in the scrape set and every percentile widget queries `_bucket`; optionally query a percentile on staging and assert a numeric result. |
| R16.6, R16.3, R16.4 (P6) | **Synthetic check against staging gateway:** assert allow→allowed, block→HTTP 400 `code==content_filter`. |
| R19.7 | **Repo gate:** `terraform validate` + `terraform plan` run in CI as a new gate (alongside the gateway pytest gate). |
| R6–R9, R10, R11–R14, R16.1, R18 | **JSON-schema validation + plan + presence assertions:** schema-validate every dashboard/alert/SLO/uptime/channel JSON; assert each required resource and its key fields (source metric, condition, goal, severity, channel, IAM role, retention) are present; sandbox resource-exists checks on apply. |
| R1.3 | **Integration (1–2 examples):** emit a marker log on staging, query Cloud Logging, assert arrival < 120s. |
| R2.1 | **Table test (finite domain):** one record per `level` → assert mapped `Severity` via the processor-mirror harness. |
| R2.2–R2.5 | **Static + integration:** assert the parser preserves `request_id`/`component`; a staging query by one `request_id` returns the request's entries; a field-missing record ingests without rejection. |
| R1.1, R1.2 | **Static + sandbox:** assert the image/template bake + startup-script install+configure the agent; a scaled-out sandbox VM auto-enrolls (agent running, config present). |
| R4.1, R4.3, R5.1–R5.6 | **Static config assertions + 1–2 staging scrapes:** assert the bearer scrape, multiproc-aware target, exporter receivers; confirm a staging scrape returns `amf_gateway_*` and exporter series. |
| R1.10, R4.5, R11.6, R19.8, R12 | **Config assertions + staged-failure examples:** assert the retry buffer config, that a non-200 scrape yields `up==0`, that posture alerts set missing-data=breach, and that a deliberately-failed `terraform apply` leaves applied resources in last-good state. |
| R17.3, R17.4 | **Static:** assert `tracing_enabled=false` recorded in the registry with the documented interim `request_id`-correlation rationale, and that `request_id` is queryable across services' logs. |

### Notes on testability honesty

- **Live-apply-dependent criteria** (actual GCP ingestion, LB/MIG native metrics, 120s delivery, real agent enrollment) require a staging/sandbox project; they are specified as integration examples, not blockers for the repo gate. Where a full prod apply is unavailable, the design states this and relies on `terraform validate`/`plan` + schema validation + the local redaction-processor mirror for pre-apply confidence.
- **Terraform-coverage gaps** (Cloud Monitoring Synthetic Monitors, newer log-scoped constructs) are applied via the version-controlled `gcloud`/Monitoring-API-JSON fallback (D3); their validation is JSON-schema + a sandbox apply of the `apply.sh`/`null_resource` wrapper rather than `terraform plan` alone.
- Temporary artifacts created during verification (sandbox-project state, marker logs) are cleaned up after each run.
