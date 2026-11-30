# uptime.tf — External uptime check + uptime-failure alert (Component C4/C5, R16.1/R16.2, R14.4)
#
# Target project: aisecshield-prod (var.project_id), region asia-south1.
# This file owns the EXTERNAL-VERIFICATION Terraform for the public endpoint:
#   1. a google_monitoring_uptime_check_config that probes the public Load
#      Balancer endpoint for aimeshfirewall.zeroshield.ai from GCP-managed
#      regions over HTTPS, asserting HTTP 2xx + a healthy status body within the
#      latency bound                                              — R16.1, R16.2
#   2. a google_monitoring_alert_policy that FIRES when the uptime check fails
#      (check_passed == false), routed CRITICAL to the paging channel          — R14.4
#
# Everything here is version-controlled and reproducible (R19.1 — every
# observability resource as Terraform; R19.2 — reproducible IaC). The uptime
# check probes the SAME-ORIGIN gateway-proxied health endpoint /gw-health (per
# the design's uptime-check model, Component C4) rather than scraping an internal
# target, so availability is verified from OUTSIDE the stack (R16).
#
# PROPERTY P4 (single-registry resolution): the latency/timeout bound is resolved
# from the C9 Stakeholder_Confirmed_Value registry var `var.uptime_latency_bound_s`
# (values.auto.tfvars) — NEVER an inline literal. The alert policy's channel list
# comes from channels.tf's `local.paging_channels` (R15.3 severity routing), so
# it carries >=1 channel (Property P3) with the R15.4 email fail-safe fallback.

# ===========================================================================
# 1. UPTIME CHECK — public /gw-health over HTTPS from GCP regions (R16.1, R16.2)
# ===========================================================================
#
# Design "Uptime-check model" (Component C4):
#   httpCheck: path /gw-health, port 443, useSsl true, accept STATUS_CLASS_2XX
#   monitoredResource: uptime_url, host aimeshfirewall.zeroshield.ai
#   contentMatchers: CONTAINS_STRING "\"status\"" (the gateway /health JSON
#     always carries a "status" field — see requirements "Current State": GET
#     /health returns JSON {status, agent_id, policy_cache_loaded, ...})
#   timeout: var.uptime_latency_bound_s seconds (R16.2 latency bound)
#   period: 60s (R16.1 — probe cadence ~1 minute)
#   selectedRegions: multiple GCP-managed regions (R16.1 — "from GCP-managed
#     locations", plural, so a single-region network blip does not false-page)
#
# We prefer /gw-health (the same-origin gateway-proxied health per the design)
# over the bare /health so the probe exercises the public LB -> gateway path end
# to end on the production hostname.
resource "google_monitoring_uptime_check_config" "public_gw_health" {
  project      = var.project_id
  display_name = "AMF public /gw-health (uptime)"

  # Probe cadence ~60s (R16.1). GCP accepts "60s", "300s", "600s", "900s".
  period = "60s"

  # R16.2 latency bound: the probe must get a healthy 2xx + body within this many
  # seconds or the attempt is a failure. Sourced from the C9 registry var (P4) —
  # NOT an inline literal. google uptime `timeout` is a duration string in
  # seconds; var.uptime_latency_bound_s is a number, so format it as "<n>s".
  timeout = "${var.uptime_latency_bound_s}s"

  # --- HTTP(S) probe definition (R16.1, R16.2) ---------------------------
  http_check {
    # Same-origin gateway-proxied health endpoint (design C4; falls back
    # conceptually to /health which returns the same {status,...} JSON).
    path = "/gw-health"

    # HTTPS on the public LB (443 + SSL). R16.1 — probe the public endpoint.
    port         = 443
    use_ssl      = true
    validate_ssl = true

    # Request GET (default) with a 2xx assertion. R16.2 — assert HTTP 2xx.
    request_method = "GET"
    accepted_response_status_codes {
      status_class = "STATUS_CLASS_2XX"
    }
  }

  # --- Monitored resource: the public hostname (R16.1) -------------------
  # type "uptime_url" + host label is the GCP contract for probing an arbitrary
  # public URL/host (the LB-fronted prod domain), independent of the VM/MIG.
  monitored_resource {
    type = "uptime_url"
    labels = {
      project_id = var.project_id
      host       = "aimeshfirewall.zeroshield.ai"
    }
  }

  # --- Healthy-body content match (R16.2) --------------------------------
  # Assert the /health JSON body contains "status" (always present in the
  # gateway health payload). This confirms a HEALTHY status BODY, not merely a
  # 2xx shell, within the latency bound. CONTAINS_STRING is the design's matcher.
  content_matchers {
    content = "\"status\""
    matcher = "CONTAINS_STRING"
  }

  # Probe from MULTIPLE GCP-managed regions (R16.1 "GCP-managed locations"): a
  # single-region hiccup should not alone fail the check / page on-call.
  selected_regions = [
    "USA",
    "EUROPE",
    "ASIA_PACIFIC",
  ]
}

# ===========================================================================
# 2. UPTIME-FAILURE ALERT — fires when the check fails (R14.4, R16 -> R14.4)
# ===========================================================================
#
# Design: "an alert policy fires on uptime failure (R16 -> R14.4)". This is the
# R14.4 Alert_Policy ("fires WHEN an Uptime_Check against the public endpoint
# fails"). An endpoint-down is paging-worthy, so:
#   severity              = CRITICAL
#   notification_channels = local.paging_channels   (channels.tf R15.3 routing;
#                           union of configured PagerDuty/webhook, with the
#                           R15.4 email fail-safe fallback — Property P3)
#
# Condition shape (Cloud Monitoring uptime failure):
#   metric  monitoring.googleapis.com/uptime_check/check_passed
#   resource type uptime_url, filtered to THIS check via its check_id label so
#     the policy is scoped to our probe (not every uptime check in the project)
#   aligner  ALIGN_NEXT_OLDER, reducer COUNT_FALSE across checker regions over a
#     300s window: COUNT_FALSE > 1 means the probe reported NOT-passed from more
#     than one checker region in the window (multi-region failure, not a single
#     flaky probe) -> fire. duration 60s requires the breach to persist.
resource "google_monitoring_alert_policy" "uptime_failure" {
  project      = var.project_id
  display_name = "AMF public endpoint uptime failure (CRITICAL)"

  # CRITICAL — endpoint-down is paging-worthy (R14.4). Drives channel routing.
  severity = "CRITICAL"

  # Any failing condition opens the incident.
  combiner = "OR"

  conditions {
    display_name = "/gw-health uptime check failing from multiple regions"

    condition_threshold {
      # Scope to THIS uptime check via its generated check_id so the policy only
      # watches our probe. google exposes the id via `uptime_check_id`.
      filter = join(" AND ", [
        "metric.type=\"monitoring.googleapis.com/uptime_check/check_passed\"",
        "resource.type=\"uptime_url\"",
        "metric.label.check_id=\"${google_monitoring_uptime_check_config.public_gw_health.uptime_check_id}\"",
      ])

      # Count the FALSE (not-passed) results across checker regions in each 300s
      # alignment window; fire when more than one region reports failure.
      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_NEXT_OLDER"
        cross_series_reducer = "REDUCE_COUNT_FALSE"
        group_by_fields      = ["resource.label.host"]
      }

      comparison      = "COMPARISON_GT"
      threshold_value = 1
      duration        = "60s"

      # Safety-relevant endpoint probe: treat MISSING data as a breach so a probe
      # that stops reporting entirely (worse than a 2xx) still pages (R14.4).
      evaluation_missing_data = "EVALUATION_MISSING_DATA_ACTIVE"

      trigger {
        count = 1
      }
    }
  }

  # Route CRITICAL -> paging channel (channels.tf, R15.3). >=1 channel (P3);
  # falls back to the email channel if no paging channel is configured (R15.4).
  notification_channels = local.paging_channels

  documentation {
    subject = "AMF public endpoint uptime check failing"
    content = <<-EOT
      The Cloud Monitoring uptime check `AMF public /gw-health (uptime)` reported
      a NOT-passed result for https://aimeshfirewall.zeroshield.ai/gw-health from
      more than one GCP checker region within the evaluation window.

      This means the public Load Balancer -> gateway path is failing an external
      HTTP 2xx + "status" body probe within the ${var.uptime_latency_bound_s}s
      latency bound (R16.1/R16.2). Treat as a potential public-endpoint outage
      (R14.4). Check: LB backend health, MIG healthy-instance count, gateway
      container, and TLS cert validity.
    EOT
    mime_type = "text/markdown"
  }
}
