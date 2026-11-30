# infra/observability — GCP Observability (Terraform-first IaC)

Version-controlled Infrastructure-as-Code for the AI Mesh Firewall's GCP
observability stack: Cloud Logging buckets/retention/log-based-metrics, Managed
Service for Prometheus wiring, Cloud Monitoring dashboards, SLOs, alert policies,
notification channels, uptime + synthetic checks, and least-privilege IAM.

This is the **Terraform root** for Component **C4** of the `gcp-observability`
spec. Collection-plane config (Ops Agent YAML, health-exporter, synthetic checker,
redaction fixtures) lives separately under `deploy/observability/`.

Target project: **`aisecshield-prod`**, region **`asia-south1`**, zone
**`asia-south1-c`** (org cyberultron.com). Decision **D3**: Terraform is the IaC;
a version-controlled `gcloud`/Monitoring-API-JSON fallback (via `null_resource` +
`local-exec`) is used only where Terraform lacks provider coverage (e.g. Cloud
Monitoring Synthetic Monitors). There are **no console-only resources** (R19.5).

## Layout

| File | Purpose |
|------|---------|
| `providers.tf` | Pins `google` + `google-beta` providers; binds project/region/zone. |
| `backend.tf` | Remote **GCS** state backend (prefix `infra/observability`). |
| `variables.tf` | Typed input variables for every tunable (sourced from the C9 registry). |
| `values.auto.tfvars` | **C9 Stakeholder_Confirmed_Value registry** — the single source of truth for defaults + `confirmed` markers (added in task 1.2). |
| `VALUES.md` | Human doc for each registry value, its requirement clause, default, and confirmation state (task 1.2). |
| `logging.tf` | Log buckets, retention, log router sinks, log-based metrics (task 5). |
| `metrics_scrape.tf` | Metric descriptors the health-exporter / log-based metrics need (task 5). |
| `dashboards.tf` | Four Cloud Monitoring dashboards: golden-signals, security, infra, streaming (task 6). |
| `channels.tf` / `alerts.tf` | Notification channels + alert policies R11–R15 (task 8). |
| `uptime.tf` / `synthetic.tf` | Uptime check + synthetic allow/block monitor (task 9). |
| `iam.tf` | Least-privilege IAM: VM-SA writer roles + distinct human reader/manager roles (task 10). |

(Files beyond `providers.tf` / `backend.tf` / `variables.tf` are created by later
tasks; this entry documents the intended root layout.)

## Ops Agent self-enrollment on every MIG VM (D4 — operator / image-build wiring)

So that **every** `mesh-firewall-mig` VM — including scale-out instances created
by the autoscaler (R1.1/R1.2) — enrolls in the Ops Agent with the repo config
and **no manual/console/SSH step** (R19.3), the version-controlled startup-script
`deploy/observability/ops-agent/startup-script.sh` is delivered via two
reinforcing mechanisms (design Decision **D4**):

1. **Image bake (`mesh-firewall-image` build).** The image build installs the
   `google-cloud-ops-agent` package and copies the two repo files to a known
   staging path baked into the image:
   - `deploy/observability/ops-agent/config.yaml` → `/opt/observability/ops-agent-config.yaml`
   - `deploy/observability/ops-agent/sensitive-fields.yaml` → `/opt/observability/ops-agent-sensitive-fields.yaml`
2. **Startup-script metadata (`mesh-firewall-template`).** The template carries
   `startup-script.sh` as its `startup-script` metadata. On every boot the
   script idempotently: installs the agent only if missing, copies the staged
   config/sensitive-fields to the live paths
   (`/etc/google-cloud-ops-agent/config.yaml` + `.../sensitive-fields.yaml`)
   only when the content differs, and restarts the agent when something changed
   (or it is not active). It is safe to re-run, logs what it does, and never
   fails the boot on a non-critical step (errors are surfaced to the serial
   console log).

**Config-delivery contract:** the startup-script does **not** fetch config over
the network or embed its own copy — it copies the image-baked staging files to
the live path. The image build is the single place that reads the repo, so the
config stays version-controlled and pinned, while a startup-script bump can
re-assert config even on an image that predates a config change.

**A config change is a reproducible template roll, not a hand edit:**

```
edit deploy/observability/ops-agent/config.yaml
  -> rebuild mesh-firewall-image  AND/OR  bump the template startup-script
  -> terraform apply rolls mesh-firewall-template
  -> MIG rolling-update re-creates VMs with the new config
```

> **Operator / image-build action (NOT delivered by the spec's coding tasks):**
> wiring the script into `mesh-firewall-template`'s `startup-script` metadata and
> baking the agent + the two config files into `mesh-firewall-image` are
> image-build / Terraform-template actions performed by the operator. The
> `gcp-observability` task 4.1 delivers only the version-controlled
> `startup-script.sh` itself; the header comment block of that file documents the
> same contract and the D4 / R1.1 / R1.2 / R19.3 mapping.

## Prerequisite: the GCS state bucket must pre-exist (operator action)

The GCS backend cannot bootstrap the bucket that holds its own state, so the
state bucket is created once, out-of-band, by an operator **before**
`terraform init`:

```sh
gcloud storage buckets create gs://<STATE_BUCKET> \
  --project=aisecshield-prod \
  --location=asia-south1 \
  --uniform-bucket-level-access
gcloud storage buckets update gs://<STATE_BUCKET> --versioning
```

Then initialize with a partial backend config (keeps the environment-specific
bucket name out of VCS):

```sh
terraform init \
  -backend-config="bucket=<STATE_BUCKET>" \
  -backend-config="prefix=infra/observability"
```

See `backend.tf` for details.

## Values come from one place (C9)

No resource hard-codes a threshold. Every SLO goal, alert threshold, retention
period, and bound is a `var.*` whose default is defined in `variables.tf` and
confirmed in `values.auto.tfvars` (the C9 registry), so a tunable changes in
exactly one file (design Property 4). Each registry entry carries a `confirmed`
marker pending stakeholder sign-off.

## Applying is an operator action — CI does not `terraform apply` to prod

CI runs the **validation gate only** (R19.7):

```sh
cd infra/observability
terraform fmt -check
terraform validate
terraform plan        # requires init against the real backend + credentials
```

**`terraform apply` against `aisecshield-prod` is a deliberate operator action,
never run by CI or by an agent.** The spec's gate stops at
validate / plan / idempotency-dry-run / schema-validate / staging. A prod apply
is the operator's call after reviewing the plan.

### Local syntax check (no cloud credentials)

`terraform fmt` and `terraform validate` can be run offline for a syntax check
(`terraform init -backend=false` installs the provider plugins so `validate`
runs without the GCS backend or GCP credentials). Note that a real
`terraform init`/`plan` needs the GCS backend and GCP credentials and the
provider plugins; a fully offline environment can run `fmt`/`validate` but
cannot `init` the real backend or `plan` — that is expected.

The exact operator-run gate commands (`fmt -check -recursive` → `init
-backend=false` → `validate` → `plan`) and the greenfield / no-prod-mutation
plan expectations are documented in **[`VALIDATION.md`](./VALIDATION.md)**
(task 12.1 / R19.7). Where the `terraform` binary is unavailable, VALIDATION.md
also records the binary-free static pre-checks (delimiter balance, var
declared/bound/used consistency, whitespace hygiene) that stand in for the
parse-level portion of the gate.
