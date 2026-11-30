# Tracing decision record — OTEL→Cloud Trace deferred, `request_id` log-correlation is the interim mechanism

**Status:** Decided (version-controlled). **Decision:** `tracing_enabled = false`.
**Spec:** `gcp-observability` — Requirement **R17** (R17.1–R17.4), design Decision **D5**.
**Realized by task:** 11.1.

This is the authoritative decision record referenced by R17.4 ("record whether
tracing is enabled or deferred as an explicit, version-controlled decision").
The machine-readable form of this decision lives in
[`values.auto.tfvars`](./values.auto.tfvars) as `tracing_enabled = false`
(`confirmed = true`) and is declared as a typed variable in
[`variables.tf`](./variables.tf); see [VALUES.md](./VALUES.md) for the registry
entry. This file is the narrative companion.

## Decision

OpenTelemetry → Cloud Trace distributed tracing is **DEFERRED**.
`request_id` (`zs-xxxx`) **log-correlation** is the shipped interim mechanism for
following a single request across the gateway → broker → sandbox chain.

## Rationale (D5)

- The gateway **already threads `request_id` (`zs-xxxx`)** through its structured
  stdout logs and audit events (honored from inbound `X-Request-ID`). That
  correlation signal exists today at zero application cost.
- A **sampled OpenTelemetry dependency exists but distributed tracing is not
  wired** into real spans (a documented gap in the current state). Wiring it is an
  **application change** — emitting and propagating spans across gateway/broker/
  sandbox — which is **beyond the scope of this infrastructure spec**. This spec
  delivers version-controlled observability IaC + collection config, not gateway
  application-feature code.
- Enabling tracing without the app-side span wiring would grant an unused
  permission (`roles/cloudtrace.agent`) and ship no traces, so deferring is the
  honest, least-privilege choice.

## Interim mechanism — `request_id` log-correlation (R17.3)

- The Cloud Logging collection pipeline (Ops Agent `parse_json`) preserves
  `request_id` as a queryable `jsonPayload` field on every structured log entry,
  and keeps it queryable **across all stack services' logs** (gateway, control,
  broker, sandboxes) ingested through the same pipeline — see R2.2/R2.4 and the
  C1 logging config.
- An on-call engineer follows one request end-to-end by querying Cloud Logging
  for a single `request_id` value, which returns all entries emitted for that
  request across the ingestion window — the cross-service correlation R17.3
  requires in the absence of full tracing.

## Forward path — enabling later is a flag flip + app wiring, not a redesign

When distributed tracing is adopted, enabling it is additive:

1. **Flip the flag:** set `tracing_enabled = true` in
   [`values.auto.tfvars`](./values.auto.tfvars) (the single source of truth).
2. **Grant the role:** the IAM task (10.1, `iam.tf`) conditionally grants the VM
   service account `roles/cloudtrace.agent` **guarded by `var.tracing_enabled`**,
   so flipping the flag is what elevates the write scope — `var.tracing_enabled`
   is the single gating reference; no second source of truth is introduced here.
3. **Wire the app spans:** connect the existing OpenTelemetry dependency to emit
   and propagate real spans across the gateway → broker → sandbox chain.

Because the gateway already carries `request_id`, OTEL spans would be made to
**carry the same `request_id`** value that appears in that request's Cloud
Logging entries (R17.1, R17.2) — so logs and traces join on the identifier that
is already in place. Enabling tracing is therefore a flag flip + IAM grant + app
span wiring, **not a redesign** of the observability stack.

## Requirement traceability

| Clause | Where satisfied |
|--------|-----------------|
| **R17.1** — spans correlated by `request_id` *where tracing is enabled* | Forward path above; conditional on `tracing_enabled = true` (not shipped now). |
| **R17.2** — trace carries the same `request_id` as the logs *where enabled* | Forward path above; `request_id` already threaded through logs today. |
| **R17.3** — if tracing deferred, document `request_id` log-correlation as interim + keep `request_id` queryable across all services' logs | "Interim mechanism" section above + C1 Cloud Logging pipeline (`jsonPayload.request_id`). |
| **R17.4** — record enabled/deferred as an explicit, version-controlled decision | This file + `tracing_enabled = false (confirmed = true)` in `values.auto.tfvars` + `variable "tracing_enabled"` in `variables.tf`. |
