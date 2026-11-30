# channels.tf — Cloud Monitoring notification channels + severity→channel routing
# (Component C4; Requirement R15)
#
# Target project: aisecshield-prod (var.project_id), region asia-south1.
# This file owns the NOTIFICATION-PLANE Terraform for the observability stack:
#   1. a non-paging EMAIL channel      (google_monitoring_notification_channel)  — R15.1
#   2. >=1 PAGING channel              (PagerDuty and/or Slack/webhook)           — R15.2
#   3. the severity->channel routing   (exposed as `locals` for alerts.tf)        — R15.3/R15.4
#
# Everything here is version-controlled and reproducible (R19.1 — every
# observability resource as Terraform; R19.2 — reproducible IaC). NO channel is
# created in the console (R15.4): the alert policies in alerts.tf (tasks 8.2-8.5)
# attach channels by referencing the `locals` published at the bottom of this
# file, so each policy satisfies Property P3 (>=1 attached channel).
#
# SECRETS NEVER HARD-CODED (R15.4): the PagerDuty service key and Slack/webhook
# URL arrive via the `sensitive` vars declared in variables.tf
# (var.pagerduty_service_key, var.slack_webhook_url), which are supplied from a
# non-VCS tfvars / environment — never a literal in this file. The email address
# arrives via var.alert_email.
#
# COUNT-GATING (fail-safe, R15.4): each channel is gated with `count` on its
# backing var being non-empty. An UNCONFIGURED secret (the empty default) leaves
# that channel UNCREATED rather than minting a broken/half-configured channel.
# This is why every channel resource below is a 0-or-1 list and the `locals`
# use `[*]` splat + `try(...)` so an absent channel contributes nothing to the
# routing lists.

# ===========================================================================
# 1. EMAIL channel — non-paging (R15.1)
# ===========================================================================
#
# Requirement R15.1: an email notification channel for low-severity / non-paging
# alerts. type = "email", labels.email_address = var.alert_email.
#
# Gated so it is created ONLY when an email address is configured
# (var.alert_email != ""; the empty default => count 0 => not created). This
# avoids a channel with an empty email_address that GCP would reject / that would
# silently drop notifications.
resource "google_monitoring_notification_channel" "email" {
  count = var.alert_email == "" ? 0 : 1

  project      = var.project_id
  display_name = "AMF alerts (email, non-paging)"
  type         = "email"

  labels = {
    email_address = var.alert_email
  }

  description = "Non-paging notification channel for WARNING/low-severity AMF alerts (R15.1). Address from var.alert_email (C9 registry); created only when configured."
}

# ===========================================================================
# 2. PAGING channels — at least one required (R15.2)
# ===========================================================================
#
# Requirement R15.2: at least ONE paging channel. We provide BOTH a PagerDuty and
# a Slack/webhook option, each independently gated on its secret var so an org can
# wire up whichever paging path it uses. As long as EITHER secret is configured,
# the `local.paging_channels` list below is non-empty and every high-severity
# alert policy can attach >=1 channel (Property P3).
#
# OPERATOR NOTE (R15.2): configure AT LEAST ONE of var.pagerduty_service_key or
# var.slack_webhook_url (via a non-VCS tfvars / env) so paging is live. If BOTH
# are empty, no paging channel exists — the task-8 alert-attachment validation
# (task 8.6, Property P3) will flag any high-severity policy left with an empty
# channel list, surfacing the misconfiguration rather than shipping a silent gap.

# --- 2a. PagerDuty paging channel (R15.2) --------------------------------
#
# type = "pagerduty", labels.service_key = var.pagerduty_service_key (sensitive).
# Gated: unconfigured key (empty default) => count 0 => not created (no broken
# channel). The service key is a secret var, never a literal here (R15.4).
resource "google_monitoring_notification_channel" "pagerduty" {
  count = var.pagerduty_service_key == "" ? 0 : 1

  project      = var.project_id
  display_name = "AMF paging (PagerDuty)"
  type         = "pagerduty"

  # PagerDuty integration/service key is secret -> delivered via sensitive labels
  # so it is not rendered in plan output / state diffs in plaintext.
  sensitive_labels {
    service_key = var.pagerduty_service_key
  }

  description = "Paging notification channel for CRITICAL/high-severity AMF alerts (R15.2). Service key from the sensitive var.pagerduty_service_key; created only when configured."
}

# --- 2b. Slack / generic webhook paging channel (R15.2) ------------------
#
# A second paging path. GCP exposes "slack" (OAuth-token flow, heavier setup) and
# "webhook_tokenauth" (a generic token-auth webhook that accepts an arbitrary
# URL). We use "webhook_tokenauth" so ANY incoming-webhook URL — a Slack
# incoming webhook, a generic receiver, etc. — works from a single secret var,
# matching the design's "PagerDuty/Slack/webhook" option without requiring the
# Slack OAuth app install.
#
# type = "webhook_tokenauth", labels.url = var.slack_webhook_url. Gated:
# unconfigured URL (empty default) => count 0 => not created. The URL is sourced
# from a `sensitive` var (var.slack_webhook_url) so it is never a literal here
# and is masked in plan output (R15.4).
#
# SCHEMA NOTE: the google provider's `sensitive_labels` block only accepts
# `auth_token`, `password`, and `service_key`. The webhook endpoint `url` is a
# regular NotificationChannelDescriptor label, so it MUST go in the `labels` map
# (not `sensitive_labels`). Secrecy is still preserved end-to-end because
# var.slack_webhook_url is declared `sensitive` in variables.tf — Terraform
# redacts it from CLI/plan output; the url label itself is partially populated on
# retrieval by the Monitoring API. If an incoming-webhook URL embeds a token, use
# the Slack OAuth "slack" type with sensitive_labels.auth_token instead (noted
# below) to keep the token in a dedicated sensitive label.
resource "google_monitoring_notification_channel" "webhook" {
  count = var.slack_webhook_url == "" ? 0 : 1

  project      = var.project_id
  display_name = "AMF paging (Slack/webhook)"
  type         = "webhook_tokenauth"

  # `url` is the webhook endpoint. It is a non-sensitive descriptor label per the
  # provider schema; the value comes from the sensitive var (redacted in plan).
  labels = {
    url = var.slack_webhook_url
  }

  description = "Paging/alternate notification channel for CRITICAL/high-severity AMF alerts via a token-auth webhook (Slack incoming webhook or generic receiver) (R15.2). URL from the sensitive var.slack_webhook_url; created only when configured."
}

# --- 2c. (ALTERNATIVE) native Slack channel ------------------------------
#
# If you prefer the first-class Slack integration over a generic webhook, swap
# the "webhook" resource above for the native "slack" type, which carries the
# bot/auth token in a dedicated sensitive label (auth_token) and posts to a
# named channel. This requires installing the Cloud Monitoring Slack app and
# supplying the OAuth token (reuse var.slack_webhook_url to hold the token, or
# add a dedicated `var.slack_auth_token`). Left COMMENTED so the default path
# (generic webhook) stays single and the alternative is version-controlled, not
# a console click (R15.4):
#
# resource "google_monitoring_notification_channel" "slack" {
#   count        = var.slack_webhook_url == "" ? 0 : 1
#   project      = var.project_id
#   display_name = "AMF paging (Slack)"
#   type         = "slack"
#   labels       = { channel_name = "#amf-alerts" }
#   sensitive_labels {
#     auth_token = var.slack_webhook_url # or a dedicated var.slack_auth_token
#   }
#   description = "Native Slack paging channel (alternative to webhook_tokenauth); token via sensitive_labels.auth_token (R15.2/R15.4)."
# }

# ===========================================================================
# 3. SEVERITY -> CHANNEL ROUTING CONVENTION (R15.3, R15.4)
# ===========================================================================
#
# The alert policies in alerts.tf (tasks 8.2-8.5) do NOT re-derive channels; they
# reference the two published lists below. This is the single routing convention
# every alert policy follows, encoding the severity->channel mapping of R15.3:
#
#   SEVERITY (alert policy `severity` field)   ->  CHANNEL LIST to attach
#   ------------------------------------------     ----------------------------
#   CRITICAL / high  (paging-worthy incidents)  ->  local.paging_channels
#   WARNING  / low   (non-paging, FYI)          ->  local.nonpaging_channels
#
# How an alert policy applies it (consumed by tasks 8.2-8.5):
#   - A CRITICAL policy (e.g. 5xx-rate breach, firewall_enabled=false, LB
#     backend unhealthy, MIG zero-healthy) sets:
#         severity              = "CRITICAL"
#         notification_channels = local.paging_channels
#   - A WARNING policy (e.g. 4xx-rate elevated, cert-expiry warning, VM mem/disk
#     nearing threshold) sets:
#         severity              = "WARNING"
#         notification_channels = local.nonpaging_channels
#
# FAIL-SAFE FALLBACK (R15.4 — never ship an alert with no channel): if NO paging
# channel is configured, `paging_channels` falls back to the non-paging (email)
# list so a CRITICAL alert still reaches a human instead of silently having zero
# channels. If email is ALSO unconfigured, both lists are empty and the task-8.6
# attachment validation (Property P3) fails loudly — the intended signal that a
# channel must be configured, not a silent gap.
#
# The `[*]` splat yields the resource id of each 0-or-1 channel (empty list when
# count==0), so an unconfigured channel contributes nothing. `compact()` strips
# any empty strings defensively.

locals {
  # Raw channel-id lists per channel kind (empty when that channel is not created).
  _email_channel_ids     = google_monitoring_notification_channel.email[*].id
  _pagerduty_channel_ids = google_monitoring_notification_channel.pagerduty[*].id
  _webhook_channel_ids   = google_monitoring_notification_channel.webhook[*].id

  # Non-paging channel list (R15.3 WARNING/low -> email). Email-only by design.
  nonpaging_channels = compact(local._email_channel_ids)

  # Paging channel list (R15.3 CRITICAL/high -> PagerDuty and/or Slack/webhook).
  # Union of whichever paging channels are configured.
  _configured_paging_channels = compact(concat(
    local._pagerduty_channel_ids,
    local._webhook_channel_ids,
  ))

  # R15.4 fail-safe: if no paging channel is configured, fall back to the
  # non-paging (email) channel so a CRITICAL alert still has >=1 channel rather
  # than zero. If email is also unconfigured this is [] and Property P3 (task
  # 8.6) fails loudly on purpose.
  paging_channels = length(local._configured_paging_channels) > 0 ? local._configured_paging_channels : local.nonpaging_channels

  # Convenience: every channel this stack defined (for an all-channels fan-out
  # if a policy ever needs it; not used by the default routing).
  all_channels = distinct(compact(concat(
    local._email_channel_ids,
    local._pagerduty_channel_ids,
    local._webhook_channel_ids,
  )))
}

# ===========================================================================
# 4. OUTPUTS — let other modules / operators read the routing lists (R15.3)
# ===========================================================================
#
# alerts.tf is in the SAME root module, so it references `local.paging_channels`
# / `local.nonpaging_channels` directly. These outputs additionally expose the
# routing lists for operator inspection (`terraform output`) and for any wrapper
# module, and serve as the documented, discoverable names the alert tasks attach.

output "paging_channels" {
  description = "Notification-channel IDs for CRITICAL/high-severity (paging) alerts. alerts.tf attaches this to high-severity policies (R15.3). Union of configured PagerDuty + Slack/webhook channels; falls back to the email channel if no paging channel is configured (R15.4 fail-safe)."
  value       = local.paging_channels
}

output "nonpaging_channels" {
  description = "Notification-channel IDs for WARNING/low-severity (non-paging) alerts. alerts.tf attaches this to low-severity policies (R15.3). The email channel (empty if var.alert_email is unset)."
  value       = local.nonpaging_channels
}

output "all_notification_channels" {
  description = "All notification-channel IDs defined by channels.tf (email + any paging channels), de-duplicated. Convenience for an all-channels fan-out or inventory."
  value       = local.all_channels
}
