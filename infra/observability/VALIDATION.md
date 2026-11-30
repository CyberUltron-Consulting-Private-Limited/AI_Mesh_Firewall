# infra/observability — Terraform validation gate (R19.7)

This is the **new repo IaC gate** for the `gcp-observability` spec (task 12.1,
R19.7). It runs alongside the existing gateway gate:

```sh
cd gateway && ./.venv/bin/python -m pytest ai_mesh_gateway/tests -q
```

The static Terraform gate below (`fmt -check` → `init` → `validate` → `plan`)
is **operator / CI-run**. It is scoped to the `infra/observability/` module and
must **never** apply anything or mutate GCP prod — the gate stops at `plan`.
Applying to `aisecshield-prod` is a separate, deliberate operator action
(see README.md "Applying is an operator action").

---

## Why this is operator-run (environment honesty)

The `terraform` (and `tofu`) binary is **not installed** in the coding/agent
environment, and there is **no GCP credential or network** available for a real
`plan`. So the canonical `terraform fmt -check -recursive` / `terraform validate`
/ `terraform plan` steps are gated here as operator-run. What *can* be checked
offline without the binary is checked offline (see "Offline pre-checks" below)
and currently passes; the authoritative Terraform-binary checks are the
operator's responsibility before any apply.

---

## Operator commands (run from `infra/observability/`)

### 1. Format check — safe, offline, no credentials

```sh
cd infra/observability
terraform fmt -check -recursive
```

`fmt -check` exits non-zero if any file is not canonically formatted; drop
`-check` to auto-format in place (`terraform fmt -recursive`). This needs only
the `terraform` binary — no cloud access.

### 2. Init without the backend — offline provider/validate prep

```sh
terraform init -backend=false
```

`-backend=false` skips contacting the GCS state backend (no bucket/credentials
needed) while still installing the pinned `google` / `google-beta` provider
plugins so `validate` can run. Use this for a credential-free syntax/type pass.

> For a **real** init against the shared state (required before `plan`), the GCS
> state bucket must pre-exist and you must be authenticated (see README.md
> "Prerequisite: the GCS state bucket must pre-exist"):
> ```sh
> terraform init \
>   -backend-config="bucket=<STATE_BUCKET>" \
>   -backend-config="prefix=infra/observability"
> ```

### 3. Validate — offline type/consistency check

```sh
terraform validate
```

Validates syntax, variable/type consistency, and resource/attribute correctness
against the installed providers. Runs offline after `init -backend=false` — no
GCP API calls, no credentials.

### 4. Plan — dry-run only, NO apply, NO prod mutation

```sh
terraform plan -var-file=values.auto.tfvars
```

(`values.auto.tfvars` is auto-loaded, so `-var-file` is optional; shown for
explicitness. Supply paging secrets via a non-VCS tfvars/env, e.g.
`-var="pagerduty_service_key=…"`, only if you want the paging channel to appear
in the plan.)

**Expectations for the plan (greenfield / no prod mutation):**

- `plan` **reads** state + GCP API to compute a diff; it **does not apply**
  anything. It is a dry-run. It never calls `apply`.
- On a clean project this is a **greenfield** plan: it should show
  **only `+ create`** resources (dashboards, SLOs, alert policies, channels,
  log bucket/retention, log-based metric, uptime check, IAM bindings) and
  **no `~ update` / `- destroy`** of pre-existing prod resources — i.e. the plan
  does not mutate anything already running in `aisecshield-prod`.
  - Exception: `google_logging_project_bucket_config._Default` *adopts and
    reconfigures* the existing `_Default` log bucket's retention (R18.1); on a
    project whose `_Default` retention already differs it may show a single
    retention `~ update`. That is the one intended in-place change and it does
    not destroy data.
- The `null_resource.synthetic_monitor` (D3 gcloud fallback) is **count-gated
  off by default** (`synthetic_apply_enabled = false`), so a default `plan`
  does **not** shell out to `gcloud` against prod.
- Human IAM reader/manager bindings and the paging channels are **empty by
  default** (empty principal lists / empty secrets), so the default plan creates
  no placeholder human grants and no half-configured channels.

**Do NOT run `terraform apply` as part of this gate.** Apply to
`aisecshield-prod` is an operator decision made after reviewing the plan
(task 12.6; the spec has no required prod-apply task).

---

## Offline pre-checks (what the agent environment CAN verify, and did)

Because the `terraform` binary is unavailable, the following binary-free static
checks stand in for the parse-level portion of `fmt`/`validate`. They were run
against this module and **passed**:

- **Delimiter balance** (`{} [] ()`), HCL-comment/string/heredoc-aware, across
  all 12 `.tf` files → balanced.
- **Every live `var.*` reference resolves to a declared `variable` block** → all
  resolve. (The only `var.*` tokens that are *not* declared appear exclusively
  inside `#`-commented example blocks — `custom_health_metric_type`,
  `log_export_bucket`, `slack_auth_token` — so they are documentation, not live
  HCL.)
- **Every `values.auto.tfvars` assignment binds to a declared variable** (an
  `*.auto.tfvars` assignment to an undeclared variable is a Terraform error) →
  all 25 bind.
- **Whitespace hygiene** (no tabs, no trailing whitespace, no CRLF, final
  newline present) consistent with `terraform fmt` output → clean.

Two declared registry variables (`cost_ceiling_usd_month` R18.3,
`metric_retention_note` R18.2) are intentionally not consumed by a resource —
they are C9 cost/retention-note registry entries carried for documentation and
future use, not dead code.

These offline checks are a pre-apply confidence signal, **not** a replacement
for `terraform validate` / `terraform plan`, which remain the operator-run
authority (R19.7).
