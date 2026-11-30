# Requirements Document

## Introduction

This feature delivers a production-grade logging, monitoring, and alerting capability for the AI Mesh Firewall running on Google Cloud Platform (GCP). The goal is to close the gap between the observability signals the application already emits and what is actually collected, visualized, alerted on, and retained in GCP, and to capture the whole configuration as reviewable Infrastructure-as-Code.

### Current State (verified live, 2026)

**GCP infrastructure.** The firewall runs in GCP project `aisecshield-prod` (org cyberultron.com), region `asia-south1`, zone `asia-south1-c`. Compute is a Managed Instance Group `mesh-firewall-mig` (template `mesh-firewall-template`, boot image `mesh-firewall-image`) of ARM64 `c4a-standard-8` VMs (8 vCPU / 32 GB; e.g. instance `mesh-firewall-mig-nws9`, internal IP 10.160.0.5, VPC `cyberultron-aisecshield-vpc`). A GCP external HTTP(S) Load Balancer fronts the MIG; the prod domain `aimeshfirewall.zeroshield.ai` resolves to LB IP 34.110.253.110. The frontend is served on :8180 and the gateway API on :8300, both behind the LB, with GCP health-check source ranges `130.211.0.0/22` and `35.191.0.0/16` allowlisted in firewall rules `allow-guardx-healthcheck` (:8180) and `allow-mesh-gateway-8300` (:8300). SSH to the MIG is restricted by the `mesh-firewall-restricted-ssh` tag to a small admin IP allowlist.

**Application topology.** The whole application runs as a docker-compose stack on the MIG VM(s). Verified running containers: `ai_mesh_firewall-gateway-1`, `ai_mesh_firewall-control-1`, `ai_mesh_firewall-nginx-1`, `ai_mesh_firewall-workers-1`, `ai_mesh_firewall-workers-beat-1`, `ai_mesh_firewall-postgres-1`, `ai_mesh_firewall-pgbouncer-1`, `ai_mesh_firewall-redis-1`, `ai_mesh_firewall-rabbitmq-1`, `ai_mesh_firewall-vector-retrieval-1`, `ai_mesh_firewall-guardrails-1`, `ai_mesh_firewall-demo-1`, `ai_mesh_mcp_broker`, plus `cadvisor` and `node-exporter`, and per-org gVisor/runc MCP sandbox containers spawned by the broker. The master runbook references managed Cloud SQL (HA) and Valkey/Redis (HA) as possible targets, but the live stack currently runs Postgres, Redis, and RabbitMQ as containers.

**Application observability already present (in code).** The gateway (`gateway/ai_mesh_gateway/`) emits structured JSON logs to stdout (fields: `timestamp`, `level`, `service`, `component`, `module`, `lineno`, `message`, `exc_info`) with a request correlation id `request_id` (`zs-xxxx`, honored from inbound `X-Request-ID`) threaded through audit events, and `pipeline_trace` telemetry carrying per-stage latency and decisions. It exposes Prometheus metrics at `GET /metrics` (auth-gated by `METRICS_SCRAPER_KEY`; `METRICS_ALLOW_OPEN=false`): ~25 metrics in `gateway/ai_mesh_gateway/metrics.py`, all prefixed `amf_gateway_`, with label values bounded to non-PII (org slug, model name, coarse reason/decision) — e.g. `amf_gateway_requests_total`, `amf_gateway_request_latency_seconds` (histogram), `amf_gateway_active_connections`, `amf_gateway_policy_blocks_total`, `amf_gateway_rate_limit_total`, `amf_gateway_kill_switch_triggers_total`, `amf_gateway_mcp_scan_decisions_total`, `amf_gateway_mcp_compliance_tags_total`, `amf_gateway_mcp_call_seconds`, `amf_gateway_mcp_audit_dropped_total`, `amf_gateway_stream_*`, `amf_gateway_chat_completions_total`, `amf_gateway_pipeline_stage_seconds`, `amf_gateway_capacity_fail_total`, `amf_gateway_embedding_vault_errors_total`. The gateway supports a multiprocess Prometheus registry via `PROMETHEUS_MULTIPROC_DIR`. A `GET /health` endpoint returns JSON (`status`, `agent_id`, `policy_cache_loaded`, `policy_cache_version`, `policy_count`, `config_sync_loaded`, `firewall_enabled`, `enforcement_mode`, `vector_policy_*`, `telemetry_queue_depth`); the control plane and broker also expose `/health`, and a same-origin `/gw-health` is proxied. The repo already contains `deploy/observability/prometheus-scrape.example.yml` (scrape gateway `:8300/metrics` with a Bearer key plus a postgres-exporter on `:9187`) and `deploy/observability/postgres-connection-alerts.yml` (Prometheus alert rules); a docker-compose `--profile observability` can start postgres-exporter. A sampled OpenTelemetry dependency exists but distributed tracing is not wired (documented gap).

**Observed gaps.** The VM service account `494699027989-compute@developer.gserviceaccount.com` has write-only API scopes (Stackdriver Logging = WRITE only, Monitoring = WRITE only, Trace = WRITE only, Storage = read-only, Pub/Sub enabled), so the VM can write logs/metrics/traces but the roles/permissions for shipping container logs are not fully wired. Only `gce_instance` logs with logName `.../logs/syslog` and `OSConfigAgent` currently reach Cloud Logging; container stdout (the gateway's structured JSON) is NOT reaching Cloud Logging — the Google Cloud Ops Agent is either not installed or not configured to collect Docker container logs. There are also NO Cloud Monitoring alert policies, NO notification channels, NO dashboards, NO uptime checks, NO log-based metrics, and NO SLOs defined.

**Known live defect (context only, out of scope to fix here).** Intermittent `POST /v1/chat/completions` 400s are caused by an uncaught RuntimeError (stale Redis connection in auth middleware) that surfaces as a generic 400 and logs `Unhandled gateway error at /v1/chat/completions` at ERROR; gateway health has also shown `config_sync_loaded: false`. These are precisely the kinds of signals the monitoring and alerting must surface.

### Scope

This spec describes the target observability system and the gaps it must close: centralizing all container and VM logs into Cloud Logging, ingesting the existing `amf_gateway_*` and host/container/backing-store metrics into Cloud Monitoring, building dashboards, defining SLOs/SLIs, creating alert policies and notification channels, adding uptime/synthetic checks, optionally wiring tracing, setting retention/cost/IAM guardrails, and capturing all of it as version-controlled IaC.

### Out of Scope

- Fixing the stale-Redis-connection 400 bug — this is a separate bugfix. This spec only requires that monitoring SURFACES the signature.
- Redesigning the application metrics already emitted — they are consumed as-is; this spec MAY add a few log-based metrics only.
- Migrating the stack off docker-compose or re-architecting the MIG / Load Balancer.
- Building a third-party SaaS observability integration, except as an explicitly optional notification channel.

## Glossary

- **AI_Mesh_Firewall**: The complete application under observation — the docker-compose stack (gateway, control plane, nginx, workers, backing stores, MCP broker, sandboxes) running on the `mesh-firewall-mig` VMs.
- **Gateway**: The `ai_mesh_firewall-gateway-1` service exposing the chat/MCP API on `:8300`, the `/metrics` endpoint, and the `/health` endpoint.
- **Ops_Agent**: The Google Cloud Ops Agent (or an equivalent GCP-supported collector) installed on each MIG VM to collect Docker container logs, VM syslog/journald, host metrics, and scraped Prometheus metrics.
- **Cloud_Logging**: GCP's centralized log store (Google Cloud Observability / Stackdriver Logging) where collected logs are ingested, queried, and routed.
- **Cloud_Monitoring**: GCP's metrics, dashboards, SLO, uptime-check, and alerting service.
- **Managed_Service_For_Prometheus**: GCP's managed Prometheus-compatible metric ingestion and query service, used to receive the `amf_gateway_*` and exporter metrics via the Ops_Agent Prometheus receiver.
- **Structured_Log**: A single log record emitted as JSON with the defined fields (`timestamp`, `level`, `service`, `component`, `module`, `lineno`, `message`, `exc_info`, and `request_id` where present).
- **jsonPayload**: The Cloud_Logging field holding a Structured_Log's parsed JSON object, enabling field-level queries and label extraction.
- **Severity**: The Cloud_Logging severity level (e.g. DEBUG, INFO, WARNING, ERROR, CRITICAL) derived from the Structured_Log `level` field.
- **Correlation_Id**: The request correlation id `request_id` (`zs-xxxx`) threaded through gateway logs and audit events, used to correlate a single request across services and (where enabled) traces.
- **Golden_Signals**: The four core SRE service signals — request rate (traffic), error rate, latency, and saturation.
- **SLI (Service_Level_Indicator)**: A measured quantity describing service quality (e.g. the fraction of successful requests, or the fraction of requests under a latency threshold).
- **SLO (Service_Level_Objective)**: A target value or range for an SLI over a stated window (e.g. 99.9% availability over 30 days).
- **Error_Budget**: The allowed amount of SLO non-compliance over the SLO window (1 − SLO target), consumed as the SLI misses its target.
- **Log_Based_Metric**: A Cloud_Monitoring metric derived by counting or extracting values from Cloud_Logging log entries that match a filter (e.g. a counter of `Unhandled gateway error` log lines).
- **Alert_Policy**: A Cloud_Monitoring policy that evaluates one or more conditions over metrics/logs and opens an incident / notifies channels when conditions are met.
- **Notification_Channel**: A Cloud_Monitoring destination for alert notifications (e.g. email, PagerDuty, Slack, or a generic webhook).
- **Uptime_Check**: A Cloud_Monitoring synthetic probe that periodically requests a public endpoint from GCP-managed locations and reports availability/latency.
- **Synthetic_Check**: A scripted check that exercises an end-to-end behavior (e.g. an authenticated allow and a known block) and asserts the expected outcome.
- **Dashboard**: A Cloud_Monitoring dashboard presenting a curated set of charts for a signal domain (golden signals, security, infra, streaming).
- **Redaction_Invariant**: The property that no raw prompt text, PII, secret, or detection-rule internal is ever written to Cloud_Logging or Cloud_Monitoring; preserved by the application's existing redaction and bounded-label contracts.
- **Observability_IaC**: The version-controlled Infrastructure-as-Code (preferably Terraform; gcloud/API JSON scripts acceptable) in the repository that defines every observability resource (Ops_Agent config, dashboards, alert policies, SLOs, uptime checks, log-based metrics, notification channels, IAM, retention).
- **Load_Balancer**: The GCP external HTTP(S) Load Balancer fronting the MIG at `34.110.253.110` for `aimeshfirewall.zeroshield.ai`.
- **MIG**: The Managed Instance Group `mesh-firewall-mig`, including its autoscaler.
- **Backing_Store**: A stateful dependency of the stack — Postgres (via pgbouncer), Redis, or RabbitMQ.
- **Postgres_Exporter**: The Prometheus `postgres-exporter` (on `:9187`) that exposes Postgres/pgbouncer connection and pool metrics.
- **Stakeholder_Confirmed_Value**: A numeric target (SLO %, latency bound, retention days, cost ceiling, paging threshold) recorded in the Observability_IaC with a documented default, pending or carrying explicit stakeholder confirmation.

## Requirements

### Requirement 1: Container and VM log centralization

**User Story:** As a platform operator, I want every container's stdout and the VM system logs to reach GCP Cloud Logging, so that I can query and correlate logs for the whole stack in one place.

#### Acceptance Criteria

1. THE Ops_Agent SHALL be installed on every running MIG VM in `mesh-firewall-mig`.
2. THE Ops_Agent SHALL be configured to collect Docker container stdout and stderr for every container in the docker-compose stack, including `ai_mesh_firewall-gateway-1`, `ai_mesh_firewall-control-1`, `ai_mesh_firewall-nginx-1`, `ai_mesh_firewall-workers-1`, `ai_mesh_firewall-workers-beat-1`, `ai_mesh_firewall-postgres-1`, `ai_mesh_firewall-pgbouncer-1`, `ai_mesh_firewall-redis-1`, `ai_mesh_firewall-rabbitmq-1`, `ai_mesh_mcp_broker`, and the per-org MCP sandbox containers.
3. WHEN the Gateway writes a Structured_Log to stdout, THE Ops_Agent SHALL deliver the corresponding log entry to Cloud_Logging within 120 seconds of emission.
4. THE Ops_Agent SHALL collect the VM syslog and journald entries and deliver them to Cloud_Logging.
5. WHERE a container log line is valid JSON, THE Ops_Agent SHALL parse it into the Cloud_Logging `jsonPayload` field preserving the `timestamp`, `level`, `service`, `component`, `module`, `lineno`, `message`, and `request_id` fields.
6. WHERE a container log line is not valid JSON, THE Ops_Agent SHALL deliver the line as a `textPayload` entry without dropping the entry.
7. THE Ops_Agent SHALL label each container log entry with the originating container name and the GCP resource identifiers (project, zone, instance).

### Requirement 2: Structured-log fidelity and queryability in Cloud Logging

**User Story:** As an on-call engineer, I want structured gateway logs to be queryable by level, request id, org, and pipeline stage in Cloud Logging, so that I can trace an incident quickly.

#### Acceptance Criteria

1. WHEN a Structured_Log with a `level` field is ingested, THE Cloud_Logging pipeline SHALL set the entry `Severity` mapped from the `level` value (DEBUG→DEBUG, INFO→INFO, WARNING→WARNING, ERROR→ERROR, CRITICAL/FATAL→CRITICAL).
2. WHEN a Structured_Log carries a `request_id`, THE Cloud_Logging pipeline SHALL expose the `request_id` as a queryable `jsonPayload` field or label.
3. THE Cloud_Logging pipeline SHALL expose the `component` and pipeline-stage fields of a Structured_Log as queryable `jsonPayload` fields or labels.
4. WHEN an engineer queries Cloud_Logging by a single `request_id` value, THE Cloud_Logging pipeline SHALL return all gateway log entries emitted for that request across the ingestion window.
5. IF a Structured_Log is missing an expected field, THEN THE Cloud_Logging pipeline SHALL ingest the entry with the remaining fields populated and SHALL NOT reject the entry.

### Requirement 3: Log hygiene and redaction invariant

**User Story:** As a security owner, I want the observability pipeline to never expose raw prompts, PII, secrets, or detection-rule internals, so that centralizing logs does not create a new leakage surface.

#### Acceptance Criteria

1. THE Observability_IaC SHALL preserve the Redaction_Invariant: no raw prompt text, PII, secret, or detection-rule internal is written to Cloud_Logging or Cloud_Monitoring by the collection pipeline.
2. THE Ops_Agent configuration SHALL NOT add any processor that reconstructs or un-redacts a field already redacted by the application.
3. WHERE a log field is identified as sensitive by a documented sensitive-field list, THE Ops_Agent configuration SHALL exclude or mask that field before delivery to Cloud_Logging.
4. THE Observability_IaC SHALL define an exclusion or redaction filter asserting that the sensitive-field list is applied, and SHALL include a test fixture of representative sensitive inputs that verifies none of the sensitive values appear in the delivered log entries.
5. THE metric collection configuration SHALL preserve the application's bounded-label contract and SHALL NOT introduce any label whose value is derived from raw request content, PII, or a secret.

### Requirement 4: Gateway metric ingestion into Cloud Monitoring

**User Story:** As an SRE, I want the existing `amf_gateway_*` Prometheus metrics ingested into GCP Cloud Monitoring, so that I can chart and alert on them without maintaining a separate Prometheus server.

#### Acceptance Criteria

1. THE Ops_Agent SHALL scrape the Gateway `GET /metrics` endpoint on `:8300` using the `METRICS_SCRAPER_KEY` Bearer credential.
2. THE Ops_Agent SHALL deliver the scraped `amf_gateway_*` metrics to Managed_Service_For_Prometheus in Cloud_Monitoring.
3. WHEN the Gateway runs with a multiprocess Prometheus registry (`PROMETHEUS_MULTIPROC_DIR` set), THE scrape configuration SHALL read the aggregated registry so that per-worker counters are summed and not under-reported.
4. THE scrape configuration SHALL preserve the bounded label set (org slug, model name, coarse reason/decision) of each `amf_gateway_*` metric without adding unbounded or sensitive labels.
5. IF the Gateway `/metrics` scrape returns a non-200 response or times out, THEN THE Ops_Agent SHALL record a scrape-failure signal observable in Cloud_Monitoring.
6. THE scrape configuration SHALL ingest the histogram metrics `amf_gateway_request_latency_seconds`, `amf_gateway_mcp_call_seconds`, `amf_gateway_chat_request_duration_seconds`, `amf_gateway_pipeline_stage_seconds`, and `amf_gateway_stream_ttft_seconds` with their bucket boundaries preserved so that percentile queries are computable.

### Requirement 5: Host, container, and backing-store metric collection

**User Story:** As an SRE, I want VM, container, and backing-store metrics in Cloud Monitoring, so that I can see saturation and dependency health alongside gateway signals.

#### Acceptance Criteria

1. THE Ops_Agent SHALL collect VM host metrics for CPU utilization, memory utilization, disk utilization, and network throughput for each MIG VM.
2. THE metric collection SHALL ingest per-container CPU and memory metrics using the existing `cadvisor` endpoint.
3. THE metric collection SHALL ingest VM-level process/host metrics using the existing `node-exporter` endpoint.
4. THE metric collection SHALL ingest Postgres and pgbouncer connection and pool metrics using the Postgres_Exporter on `:9187`.
5. THE metric collection SHALL ingest Redis metrics and RabbitMQ metrics for the running `ai_mesh_firewall-redis-1` and `ai_mesh_firewall-rabbitmq-1` containers.
6. THE Observability_IaC SHALL rely on GCP-native integrations for Load_Balancer metrics and MIG/autoscaler metrics rather than scraping them from the VM.

### Requirement 6: Golden-signals dashboard

**User Story:** As an on-call engineer, I want a golden-signals dashboard for the firewall, so that I can assess request rate, errors, latency, and saturation at a glance.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define a Cloud_Monitoring Dashboard presenting the firewall Golden_Signals.
2. THE golden-signals Dashboard SHALL chart request rate from `amf_gateway_requests_total` broken down by decision.
3. THE golden-signals Dashboard SHALL chart the error rate derived from gateway responses, distinguishing 4xx and 5xx classes.
4. THE golden-signals Dashboard SHALL chart end-to-end request latency at the p50, p95, and p99 percentiles from `amf_gateway_request_latency_seconds`.
5. THE golden-signals Dashboard SHALL chart per-pipeline-stage latency from `amf_gateway_pipeline_stage_seconds`.
6. THE golden-signals Dashboard SHALL chart `amf_gateway_active_connections` as a saturation indicator.

### Requirement 7: Security and guardrail dashboard

**User Story:** As a security owner, I want a dashboard of the firewall's security decisions, so that I can monitor policy enforcement, scan outcomes, and audit health.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define a Cloud_Monitoring Dashboard presenting security and guardrail signals.
2. THE security Dashboard SHALL chart policy blocks from `amf_gateway_policy_blocks_total` broken down by reason.
3. THE security Dashboard SHALL chart MCP scan decisions from `amf_gateway_mcp_scan_decisions_total` broken down into block, redact, and allow outcomes.
4. THE security Dashboard SHALL chart the compliance-tag distribution from `amf_gateway_mcp_compliance_tags_total` broken down by tag.
5. THE security Dashboard SHALL chart kill-switch activity from `amf_gateway_kill_switch_triggers_total` and rate-limit activity from `amf_gateway_rate_limit_total`.
6. THE security Dashboard SHALL chart MCP audit drops from `amf_gateway_mcp_audit_dropped_total`.

### Requirement 8: Infrastructure dashboard

**User Story:** As an SRE, I want an infrastructure dashboard, so that I can see VM/MIG, load balancer, and backing-store health in one view.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define a Cloud_Monitoring Dashboard presenting infrastructure signals.
2. THE infra Dashboard SHALL chart MIG health, instance count, and autoscaling activity for `mesh-firewall-mig`.
3. THE infra Dashboard SHALL chart Load_Balancer 4xx and 5xx response counts, backend request latency, and backend health-check status.
4. THE infra Dashboard SHALL chart Postgres and pgbouncer connection counts and pool saturation.
5. THE infra Dashboard SHALL chart Redis and RabbitMQ health and saturation indicators.
6. THE infra Dashboard SHALL chart per-VM CPU, memory, and disk utilization.

### Requirement 9: Streaming dashboard

**User Story:** As an on-call engineer, I want a streaming-focused dashboard, so that I can monitor streaming response quality and provider reliability.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define a Cloud_Monitoring Dashboard presenting streaming signals.
2. THE streaming Dashboard SHALL chart time-to-first-token from `amf_gateway_stream_ttft_seconds` at p50 and p95.
3. THE streaming Dashboard SHALL chart stream duration from `amf_gateway_stream_duration_seconds`.
4. THE streaming Dashboard SHALL chart streaming provider errors from the `amf_gateway_stream_provider_errors` metric.
5. THE streaming Dashboard SHALL chart stream finalize failures from the `amf_gateway_stream_finalize_failures` metric.

### Requirement 10: Service-Level Objectives and Indicators

**User Story:** As a service owner, I want defined SLOs for availability, latency, and the security pipeline, so that we can measure reliability against explicit targets and track error budget.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define a Gateway availability SLO with an SLI equal to the fraction of successful (non-5xx) gateway requests and a Stakeholder_Confirmed_Value defaulting to 99.9% over a 30-day rolling window.
2. THE Observability_IaC SHALL define a Gateway latency SLO with an SLI equal to the fraction of requests whose end-to-end latency is under a Stakeholder_Confirmed_Value defaulting to a p95 of 2 seconds over a 30-day rolling window.
3. THE Observability_IaC SHALL define a security-pipeline SLO expressing that enforcement decisions are produced without pipeline failure, with a Stakeholder_Confirmed_Value defaulting to 99.95% over a 30-day rolling window.
4. THE Observability_IaC SHALL compute each SLI from an ingested Cloud_Monitoring metric or a Log_Based_Metric and SHALL record the Error_Budget window for each SLO.
5. WHERE a numeric SLO target is a Stakeholder_Confirmed_Value, THE Observability_IaC SHALL record the default value together with a documented confirmation marker so the value is testable against a single source of truth.

### Requirement 11: Error-rate and failure-signature alerting

**User Story:** As an on-call engineer, I want alerts on elevated error rates and known failure signatures, so that I am paged when the gateway degrades, including the stale-Redis 400 pattern.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the gateway 5xx error rate exceeds a Stakeholder_Confirmed_Value over a defined evaluation window.
2. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the gateway 4xx error rate exceeds a Stakeholder_Confirmed_Value over a defined evaluation window.
3. THE Observability_IaC SHALL define a Log_Based_Metric that counts Cloud_Logging entries matching the `Unhandled gateway error at /v1/chat/completions` signature at ERROR severity.
4. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the `Unhandled gateway error` Log_Based_Metric count exceeds a Stakeholder_Confirmed_Value over a defined evaluation window.
5. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the gateway latency SLO error budget burn rate exceeds a Stakeholder_Confirmed_Value.

### Requirement 12: Security-posture and configuration alerting

**User Story:** As a security owner, I want alerts when firewall enforcement weakens or configuration becomes stale, so that a protection gap is surfaced immediately.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the Gateway `/health` reports `firewall_enabled` as false.
2. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the Gateway `/health` `enforcement_mode` changes from its configured expected value.
3. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the Gateway `/health` reports `config_sync_loaded` as false.
4. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the policy cache is stale, detected via `policy_cache_loaded` false or an unchanged `policy_cache_version` beyond a Stakeholder_Confirmed_Value staleness window.
5. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN `amf_gateway_kill_switch_triggers_total` increases.

### Requirement 13: Dependency and saturation alerting

**User Story:** As an SRE, I want alerts on dependency unavailability and saturation, so that I can act before backing stores or rate limits cause user-facing failures.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the gateway returns 503 responses indicating auth/Redis unavailability above a Stakeholder_Confirmed_Value.
2. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN `amf_gateway_rate_limit_total` saturation exceeds a Stakeholder_Confirmed_Value.
3. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN `amf_gateway_mcp_audit_dropped_total` is greater than 0.
4. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN Postgres connection usage approaches exhaustion, consistent with the intent of the existing `deploy/observability/postgres-connection-alerts.yml` rules.
5. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN VM disk utilization or memory utilization exceeds a Stakeholder_Confirmed_Value.

### Requirement 14: Infrastructure and endpoint alerting

**User Story:** As an SRE, I want alerts on load balancer, MIG, and public-endpoint failures, so that outages at the infrastructure layer are detected independently of the application.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN Load_Balancer backend health-check status reports unhealthy backends.
2. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the MIG has zero healthy instances or the autoscaler is sustained at its maximum size beyond a Stakeholder_Confirmed_Value window.
3. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN the TLS certificate for `aimeshfirewall.zeroshield.ai` is within a Stakeholder_Confirmed_Value number of days of expiry.
4. THE Observability_IaC SHALL define an Alert_Policy that fires WHEN an Uptime_Check against the public endpoint fails.

### Requirement 15: Notification channels and severity routing

**User Story:** As an incident manager, I want alerts routed to the right people by severity, so that pages reach on-call while informational alerts go to a lower-urgency channel.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define an email Notification_Channel.
2. THE Observability_IaC SHALL define at least one of a PagerDuty, Slack, or generic webhook Notification_Channel.
3. THE Observability_IaC SHALL assign each Alert_Policy a severity and route high-severity Alert_Policies to the paging Notification_Channel and lower-severity Alert_Policies to a non-paging Notification_Channel.
4. THE Observability_IaC SHALL define every Notification_Channel and routing assignment as version-controlled configuration rather than console-created resources.

### Requirement 16: Uptime and synthetic checks

**User Story:** As an SRE, I want external uptime and synthetic checks of the public endpoint, so that availability and core enforcement behavior are verified from outside the stack.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define an Uptime_Check that probes the public Load_Balancer endpoint `/health` or `/gw-health` from GCP-managed locations.
2. THE Uptime_Check SHALL assert an HTTP 200 response and a healthy status body within a Stakeholder_Confirmed_Value latency bound.
3. THE Observability_IaC SHALL define a Synthetic_Check that submits an authenticated request expected to be allowed and asserts an allow outcome.
4. THE Synthetic_Check SHALL submit a request expected to be blocked and SHALL assert a block outcome.
5. WHEN a Synthetic_Check assertion fails, THE associated Alert_Policy SHALL fire.
6. THE Synthetic_Check SHALL use non-sensitive, fixture-defined inputs so that running it does not transmit real prompts, PII, or secrets.

### Requirement 17: Request tracing or correlation

**User Story:** As an on-call engineer, I want to follow a single request across the gateway, broker, and sandbox, so that I can diagnose cross-service failures.

#### Acceptance Criteria

1. WHERE OpenTelemetry tracing to Cloud_Trace is enabled, THE Gateway SHALL emit spans for the gateway→broker→sandbox request chain correlated by the `request_id`.
2. WHERE OpenTelemetry tracing to Cloud_Trace is enabled, THE trace for a request SHALL carry the same `request_id` value that appears in that request's Cloud_Logging entries.
3. IF full OpenTelemetry tracing is deferred, THEN THE Observability_IaC SHALL document request_id log-correlation as the interim mechanism and the Cloud_Logging pipeline SHALL make the `request_id` queryable across all stack services' logs.
4. THE Observability_IaC SHALL record whether tracing is enabled or deferred as an explicit, version-controlled decision.

### Requirement 18: Retention, cost, and least-privilege access

**User Story:** As a platform owner, I want defined retention, a cost guardrail, and least-privilege access to observability data, so that observability is affordable, compliant, and does not over-grant permissions.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define a Cloud_Logging retention policy with a Stakeholder_Confirmed_Value retention period defaulting to 30 days for standard logs.
2. THE Observability_IaC SHALL define metric retention consistent with Cloud_Monitoring defaults and SHALL record any extended retention as a Stakeholder_Confirmed_Value.
3. THE Observability_IaC SHALL record a cost estimate for log and metric ingestion and SHALL define a cost guardrail against a Stakeholder_Confirmed_Value monthly ceiling.
4. THE Observability_IaC SHALL grant the VM service account `494699027989-compute@developer.gserviceaccount.com` the Logging writer, Monitoring metric writer, and Trace writer roles required to ship container logs, metrics, and traces, and SHALL document that current VM scopes are write-only and require role confirmation.
5. THE Observability_IaC SHALL define least-privilege IAM so that reading logs/metrics and managing Alert_Policies are granted as distinct roles to distinct principals rather than a single broad grant.

### Requirement 19: Observability-as-code and reproducibility

**User Story:** As a reviewer, I want the entire observability configuration captured as version-controlled IaC, so that it is reviewable, diffable, and re-appliable without click-ops.

#### Acceptance Criteria

1. THE Observability_IaC SHALL define the Ops_Agent configuration, dashboards, alert policies, SLOs, uptime checks, log-based metrics, notification channels, and IAM bindings as version-controlled files in the repository.
2. THE Observability_IaC SHALL be expressed as Terraform where available and MAY use gcloud or Monitoring API JSON scripts where Terraform coverage is unavailable.
3. WHEN the Observability_IaC is applied to a clean project state, THE apply SHALL create every defined observability resource without manual console steps.
4. WHEN the Observability_IaC is applied a second time with no changes, THE apply SHALL report no resource changes (idempotent re-apply).
5. THE Observability_IaC SHALL NOT depend on any observability resource that exists only in the GCP console and is not represented in the repository.
