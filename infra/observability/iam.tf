# iam.tf — least-privilege IAM for the observability stack (Component C4, Decision D6)
#
# Target project: aisecshield-prod (var.project_id).
# This file owns the IAM-PLANE Terraform for observability:
#   1. VM service-account WRITER roles so the Ops Agent can ship logs/metrics
#      (+ traces when tracing is enabled)                          — R18.4
#   2. DISTINCT human reader / alert-manager roles to DISTINCT principals,
#      never one broad grant (least privilege)                     — R18.5
#
# Everything here is version-controlled and reproducible (R19.1 — every
# observability resource as Terraform; R19.2 — reproducible IaC). Principals
# resolve from `var.*` (the C9 registry pattern), never inline literals.
#
# ---------------------------------------------------------------------------
# WHY google_project_iam_MEMBER (not google_project_iam_policy):
# `google_project_iam_member` is ADDITIVE / member-level — it adds exactly the
# one (role, member) binding it declares and leaves every other existing project
# binding untouched. `google_project_iam_policy` is AUTHORITATIVE — it would make
# Terraform the sole owner of the entire project IAM policy and CLOBBER any
# binding not enumerated here (e.g. the many default-SA and operator grants on
# aisecshield-prod). We deliberately use member-level grants so this spec adds
# only the observability permissions it needs and never rewrites project IAM.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# R18.4 — write-only-SCOPE limitation requiring confirmation (locals note).
#
# The VM service account below currently has write-only API *scopes* on the MIG
# VMs (Stackdriver Logging = WRITE only, Monitoring = WRITE only, Trace = WRITE
# only, Storage = read-only, Pub/Sub enabled) but LACKS the project *roles* that
# actually authorize shipping container logs/metrics. Scopes bound the ceiling of
# what a role can do; without the roles granted below the Ops Agent cannot ship.
# Granting these writer roles is the honest fix. The remaining limiter — that the
# VM's instance SCOPES are write-only — is an instance/template property, not an
# IAM binding, so flipping it is an OPERATOR action (recreate/update the MIG
# template with cloud-platform or the logging/monitoring write scopes) that must
# be CONFIRMED out-of-band. This note records that limitation per R18.4.
# ---------------------------------------------------------------------------
locals {
  # The VM service account that runs the mesh-firewall-mig instances / Ops Agent.
  # Defaults to the known compute SA (see var.vm_service_account); referenced via
  # the "serviceAccount:" IAM member prefix.
  vm_sa_member = "serviceAccount:${var.vm_service_account}"

  # R18.4 — recorded, machine-readable reminder that the VM instance scopes are
  # write-only and require operator confirmation to elevate (template rebuild).
  vm_scope_limitation_note = "VM instance API scopes are WRITE-only (logging/monitoring/trace write, storage read-only); granting roles here authorizes shipping, but the write-only *scope* ceiling is a MIG-template property an operator must confirm/elevate separately. R18.4."
}

# ===========================================================================
# 1. VM service-account WRITER roles — R18.4
# ===========================================================================
# Least privilege (D6): the VM SA gets ONLY writer roles — enough to SHIP
# logs/metrics/traces, never to READ or MANAGE observability data.

# R18.4 — Logging writer: lets the Ops Agent ship container stdout to Cloud Logging.
resource "google_project_iam_member" "vm_sa_log_writer" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = local.vm_sa_member
}

# R18.4 — Monitoring metric writer: lets the Ops Agent ship Prometheus/system metrics.
resource "google_project_iam_member" "vm_sa_metric_writer" {
  project = var.project_id
  role    = "roles/monitoring.metricWriter"
  member  = local.vm_sa_member
}

# R18.4 / D5 — Trace writer (roles/cloudtrace.agent): CONDITIONAL on var.tracing_enabled.
#
# R18.4 names the Trace writer role among the writer roles the VM SA "requires",
# but Decision D5 / TRACING_DECISION.md DEFERS OTEL->Cloud Trace (tracing_enabled
# = false): with no app-side span wiring, granting this role would be an unused
# permission and violate least privilege. So we gate it on var.tracing_enabled —
# `var.tracing_enabled` is the SINGLE gating reference (TRACING_DECISION.md step 2).
# count=0 while deferred => no binding created; flip the flag => the grant appears.
resource "google_project_iam_member" "vm_sa_trace_agent" {
  count   = var.tracing_enabled ? 1 : 0
  project = var.project_id
  role    = "roles/cloudtrace.agent"
  member  = local.vm_sa_member
}

# ===========================================================================
# 2. DISTINCT human reader / alert-manager roles to DISTINCT principals — R18.5
# ===========================================================================
# Least privilege (D6): reading logs/metrics and MANAGING alert policies are
# granted as SEPARATE roles to SEPARATE principal lists, never one broad grant.
# Principals resolve from var.* (C9 registry pattern); defaults are empty lists
# so no human binding is created until a stakeholder confirms concrete principals
# (operator action), keeping the committed plan free of placeholder grants.

# R18.5 — READER principals: view-only on logs AND metrics (two narrow viewer
# roles, no edit/manage). for_each over the confirmed reader principal list.
resource "google_project_iam_member" "observability_reader_logging" {
  for_each = toset(var.observability_reader_principals)
  project  = var.project_id
  role     = "roles/logging.viewer"
  member   = each.value
}

resource "google_project_iam_member" "observability_reader_monitoring" {
  for_each = toset(var.observability_reader_principals)
  project  = var.project_id
  role     = "roles/monitoring.viewer"
  member   = each.value
}

# R18.5 — ALERT-MANAGER principals: a DISTINCT, narrower manage role on alert
# policies only. We prefer roles/monitoring.alertPolicyEditor (manage Alert
# Policies) over the broad roles/monitoring.editor — the narrower role is
# sufficient for "managing Alert_Policies" (R18.5) and avoids over-granting. This
# is a different role granted to a different principal list than the readers
# above, satisfying "distinct roles to distinct principals rather than a single
# broad grant".
resource "google_project_iam_member" "observability_alert_manager" {
  for_each = toset(var.observability_alert_manager_principals)
  project  = var.project_id
  role     = "roles/monitoring.alertPolicyEditor"
  member   = each.value
}
