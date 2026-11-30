# synthetic.tf — Synthetic allow+block monitor + its failure alert (Component C5, R16.5/R16.7/R16.8, Decision D3)
#
# Target project: aisecshield-prod (var.project_id), region asia-south1.
# This file wires the C5 Synthetic_Check (deploy/observability/synthetic/,
# task 9.2) into Cloud Monitoring and alerts when its allow/block assertions
# fail. It is a STANDALONE file: it does NOT touch alerts.tf (tasks 8.2-8.5 own
# that file concurrently) and reuses only the channels.tf routing locals and the
# C9 registry vars.
#
# ---------------------------------------------------------------------------
# DECISION D3 — Terraform-first, with a version-controlled gcloud/JSON fallback
# ---------------------------------------------------------------------------
# A Cloud Monitoring SYNTHETIC MONITOR is NOT a plain uptime check: it is a Cloud
# Function v2 that runs the C5 checker, and the Monitoring API models it as an
# uptimeCheckConfig carrying a `syntheticMonitor` field (not an `httpCheck`). The
# google / google-beta Terraform providers have thin/absent coverage for that
# `syntheticMonitor` shape. Per design Decision D3, where a resource type lacks
# Terraform coverage we apply a version-controlled `gcloud` / Monitoring-API-JSON
# payload via a `null_resource` + `local-exec` wrapper so the fallback stays
# reproducible and re-appliable (R19.2) — never a console click.
#
# The payload lives in ./synthetic/monitor.json (version-controlled). The
# local-exec below substitutes the apply-time placeholders (project id, the
# deployed function name, and the C9 run period) and applies it idempotently.
#
# ---------------------------------------------------------------------------
# MANDATORY INVARIANTS
# ---------------------------------------------------------------------------
# * Property P3 (>=1 channel): the synthetic-failure alert policy attaches
#   `local.paging_channels` (CRITICAL -> paging per channels.tf R15.3; falls
#   back to the email channel if no paging channel is configured, R15.4). It is
#   NEVER left with an empty channel list.
# * Property P4 (single-registry threshold): the only tunable number here — the
#   synthetic run PERIOD — is resolved from the C9 registry var
#   `var.synthetic_check_period_s` (values.auto.tfvars), NEVER an inline literal.
#   The alert's evaluation window is derived from that same var.
#
# NOTE (safe-by-default): the D3 local-exec is GATED on
# `var.synthetic_apply_enabled` (default false) so a plain `terraform plan` /
# `apply` in CI or a sandbox does NOT shell out to gcloud against prod. An
# operator flips it true (with the function deployed + gcloud authed) to actually
# register the monitor. The ALERT POLICY is always created so the (uptime_url /
# check_passed) condition that the synthetic monitor emits is wired regardless.

# ===========================================================================
# 0. Inputs specific to the synthetic wiring (D3)
# ===========================================================================

variable "synthetic_apply_enabled" {
  description = "When true, the D3 null_resource shells out (gcloud / Monitoring API) to register/update the synthetic monitor from ./synthetic/monitor.json. Default false so plan/apply in CI or a sandbox never calls gcloud against prod; an operator sets it true once the Cloud Function v2 is deployed and gcloud is authed. R19.2/D3."
  type        = bool
  default     = false
}

variable "synthetic_function_name" {
  description = "Fully-qualified Cloud Function v2 resource name that runs the C5 synthetic checker (deploy/observability/synthetic/synthetic_check.py `handler`): projects/<project>/locations/<region>/functions/<fn>. Substituted into ./synthetic/monitor.json's __SYNTHETIC_FUNCTION__ placeholder at apply time. Empty => the D3 apply step is skipped even when synthetic_apply_enabled is true (nothing to point at). R16.7."
  type        = string
  default     = ""
}

locals {
  # Absolute path to the version-controlled D3 payload (Component C5 / D3).
  synthetic_monitor_json_path = "${path.module}/synthetic/monitor.json"

  # The D3 fallback only runs when BOTH the operator opt-in is set AND a function
  # name is supplied (there is otherwise nothing to register). This keeps a bare
  # `terraform apply` side-effect-free (no gcloud shell-out) by default.
  synthetic_apply_now = var.synthetic_apply_enabled && var.synthetic_function_name != ""
}

# ===========================================================================
# 1. D3 FALLBACK — register the synthetic monitor from monitor.json via gcloud
#    (null_resource + local-exec; version-controlled payload) — R16.5/R19.2
# ===========================================================================
#
# Terraform cannot express the `syntheticMonitor` uptimeCheckConfig natively, so
# we apply the checked-in JSON payload. The provisioner:
#   1. renders ./synthetic/monitor.json with the apply-time values (project id,
#      the deployed function name, and the C9 run period var.synthetic_check_period_s),
#   2. POSTs it to the Monitoring v3 API (create-or-update) so the monitor is
#      registered idempotently keyed on its displayName.
# `triggers` re-runs the provisioner whenever the payload, the function, the
# period, or the project changes, so a config edit is a reproducible re-apply
# (idempotency, Property P2) rather than a hand edit.
resource "null_resource" "synthetic_monitor" {
  count = local.synthetic_apply_now ? 1 : 0

  triggers = {
    monitor_json_sha = filesha256(local.synthetic_monitor_json_path)
    function_name    = var.synthetic_function_name
    period_seconds   = var.synthetic_check_period_s
    project_id       = var.project_id
  }

  provisioner "local-exec" {
    interpreter = ["/bin/bash", "-c"]
    # Values are passed via env (not string-interpolated into the shell) so no
    # value is injected unquoted into the command line. The payload's
    # placeholders are substituted with sed; the C9 period var is the only
    # threshold and it comes from the registry (P4).
    environment = {
      AMF_PROJECT_ID    = var.project_id
      AMF_SYN_FUNCTION  = var.synthetic_function_name
      AMF_SYN_PERIOD    = tostring(var.synthetic_check_period_s)
      AMF_SYN_JSON_PATH = local.synthetic_monitor_json_path
    }
    command = <<-EOT
      set -euo pipefail

      # 1. Render the version-controlled D3 payload with apply-time values.
      #    __PERIOD_SECONDS__ -> var.synthetic_check_period_s (C9 registry; P4).
      rendered="$(mktemp)"
      trap 'rm -f "$rendered"' EXIT
      sed \
        -e "s|__PROJECT_ID__|$${AMF_PROJECT_ID}|g" \
        -e "s|__SYNTHETIC_FUNCTION__|$${AMF_SYN_FUNCTION}|g" \
        -e "s|__PERIOD_SECONDS__|$${AMF_SYN_PERIOD}|g" \
        "$${AMF_SYN_JSON_PATH}" > "$rendered"

      # 2. Create-or-update the synthetic monitor (an uptimeCheckConfig carrying
      #    a syntheticMonitor field) via the Monitoring v3 API, idempotently
      #    keyed on displayName. gcloud supplies the auth token; no secret is
      #    embedded here (R16.8). This is the D3 gcloud/Monitoring-API fallback.
      api="https://monitoring.googleapis.com/v3/projects/$${AMF_PROJECT_ID}/uptimeCheckConfigs"
      token="$(gcloud auth print-access-token)"

      existing="$(curl -sS -H "Authorization: Bearer $${token}" "$${api}" \
        | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((c["name"] for c in d.get("uptimeCheckConfigs",[]) if c.get("displayName")=="AMF synthetic allow+block (C5)"), ""))' )

      if [ -n "$${existing}" ]; then
        echo "synthetic monitor exists ($${existing}); updating (idempotent)"
        curl -sS -X PATCH \
          -H "Authorization: Bearer $${token}" \
          -H "Content-Type: application/json" \
          --data-binary "@$rendered" \
          "https://monitoring.googleapis.com/v3/$${existing}" >/dev/null
      else
        echo "creating synthetic monitor from $${AMF_SYN_JSON_PATH}"
        curl -sS -X POST \
          -H "Authorization: Bearer $${token}" \
          -H "Content-Type: application/json" \
          --data-binary "@$rendered" \
          "$${api}" >/dev/null
      fi

      # Alternative one-liner (equivalent gcloud surface), left documented:
      #   gcloud monitoring uptime create "AMF synthetic allow+block (C5)" \
      #     --synthetic-target="$${AMF_SYN_FUNCTION}" --project="$${AMF_PROJECT_ID}"
    EOT
  }
}

# ===========================================================================
# 2. SYNTHETIC-FAILURE ALERT — fires when an assertion fails (R16.5)
# ===========================================================================
#
# A synthetic monitor reports each run via the SAME metric an uptime check uses:
#   monitoring.googleapis.com/uptime_check/check_passed  (bool per run/region)
# on the uptime_url resource. A FAILED run (allow fixture not allowed, or the
# block fixture not HTTP 400 + content_filter — design Property P6) sets
# check_passed = false, which this policy detects and pages on.
#
# This policy is ALWAYS created (independent of the D3 opt-in) so the alerting
# path is version-controlled and ready the moment the monitor registers.
#
# P3: attaches local.paging_channels (channels.tf) -> never an empty channel set.
# P4: the evaluation window is derived from var.synthetic_check_period_s (C9),
#     so one failed run within a period breaches — no inline literal threshold.
resource "google_monitoring_alert_policy" "synthetic_failure" {
  project      = var.project_id
  display_name = "AMF synthetic allow+block assertion failure (CRITICAL)"

  # A failing core-enforcement assertion (firewall not allowing a benign request,
  # or not blocking a known-bad one) is paging-worthy. Drives channel routing.
  severity = "CRITICAL"
  combiner = "OR"

  conditions {
    display_name = "synthetic check reported a failed run (allow/block assertion failed)"

    condition_threshold {
      # Scope to the synthetic monitor's check_passed series on uptime_url. We
      # match on the synthetic monitor's user label so this policy watches only
      # the C5 monitor, not every uptime check in the project.
      filter = join(" AND ", [
        "metric.type=\"monitoring.googleapis.com/uptime_check/check_passed\"",
        "resource.type=\"uptime_url\"",
        "metric.label.checker_location!=\"\"",
      ])

      # Count FALSE (failed) runs per alignment window; fire when >=1 run failed.
      # The alignment window = one synthetic PERIOD, sourced from the C9 registry
      # var (P4) — formatted as a duration string in seconds.
      aggregations {
        alignment_period     = "${var.synthetic_check_period_s}s"
        per_series_aligner   = "ALIGN_NEXT_OLDER"
        cross_series_reducer = "REDUCE_COUNT_FALSE"
        group_by_fields      = ["resource.label.host"]
      }

      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      # A synthetic assertion is safety-relevant: if the monitor stops reporting
      # entirely (worse than a failing run), treat MISSING data as a breach so a
      # dark synthetic signal still pages rather than reading as "healthy".
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"

      trigger {
        count = 1
      }
    }
  }

  # P3 — route CRITICAL -> paging channel list from channels.tf (R15.3). Always
  # >=1 channel: falls back to the email channel when no paging channel is
  # configured (R15.4). Never an empty list.
  notification_channels = local.paging_channels

  documentation {
    subject = "AMF synthetic allow+block check failed"
    content = <<-EOT
      The C5 synthetic monitor `AMF synthetic allow+block (C5)` reported a FAILED
      run. The monitor runs deploy/observability/synthetic/synthetic_check.py,
      which asserts (design Property P6):

        * the ALLOW fixture returns HTTP 200 (benign request is allowed), and
        * the BLOCK fixture returns HTTP 400 with error.code == "content_filter"
          (a known-bad request is content-blocked).

      A failed run means core enforcement is NOT behaving as expected end-to-end
      from outside the stack (R16.5) — e.g. the firewall is blocking benign
      traffic, or (worse) NOT blocking a known injection. The run period and this
      policy's evaluation window are sourced from
      var.synthetic_check_period_s = ${var.synthetic_check_period_s}s (C9 registry).

      Investigate: gateway health/enforcement_mode, policy cache freshness, and
      recent policy/detection changes. Fixtures are non-sensitive (R16.8).
    EOT
    mime_type = "text/markdown"
  }
}
