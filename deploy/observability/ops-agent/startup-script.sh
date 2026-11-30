#!/usr/bin/env bash
# =============================================================================
# GCE startup-script — Google Cloud Ops Agent self-enrollment
# AI Mesh Firewall :: gcp-observability spec
#
# WHAT / WHY (traceability)
#   Decision D4  — "Bake the Ops Agent + its config into the MIG image/template,
#                   backed by a startup-script." The repo Ops Agent config
#                   (deploy/observability/ops-agent/config.yaml) reaches every
#                   mesh-firewall-mig VM via TWO reinforcing mechanisms:
#                     1. Image bake   — mesh-firewall-image installs the
#                        google-cloud-ops-agent package and bakes the repo
#                        config + sensitive-fields list to a known staging path
#                        (see "CONFIG-DELIVERY CONTRACT" below).
#                     2. Startup-script metadata — THIS script, carried by
#                        mesh-firewall-template as the `startup-script`
#                        metadata, runs on EVERY boot to (re)assert the live
#                        config and (re)install the agent if absent, then
#                        restart it.
#   R1.1 — the Ops Agent is on EVERY running MIG VM.
#   R1.2 — scale-out instances created by the MIG/autoscaler auto-enroll with
#          the repo config, with NO manual/console/SSH step.
#   R19.3 — a clean boot yields a fully enrolled agent; no console-only step.
#   R19.5 — a config change is a reproducible template roll, not a hand edit:
#               edit repo config.yaml
#            -> rebuild mesh-firewall-image AND/OR bump this startup-script in
#               the template
#            -> terraform apply rolls mesh-firewall-template
#            -> MIG rolling-update re-creates VMs with the new config.
#
# ---------------------------------------------------------------------------
# CONFIG-DELIVERY CONTRACT (how this script OBTAINS the authoritative config)
#   The authoritative content of the Ops Agent config and the sensitive-field
#   list are the repo files:
#       deploy/observability/ops-agent/config.yaml
#       deploy/observability/ops-agent/sensitive-fields.yaml
#   The CHOSEN delivery mechanism (per design D4, preferred option) is:
#
#       The mesh-firewall-image BUILD bakes those two repo files into the image
#       at a known staging path:
#               /opt/observability/ops-agent-config.yaml       (<- config.yaml)
#               /opt/observability/ops-agent-sensitive-fields.yaml
#       and THIS startup-script COPIES them from that staging path to the live
#       Ops Agent locations:
#               /etc/google-cloud-ops-agent/config.yaml
#               /etc/google-cloud-ops-agent/sensitive-fields.yaml
#       then restarts the agent so the config takes effect.
#
#   Rationale: the image build is the single place that reads the repo, so the
#   config is version-controlled and pinned to the image; the startup-script
#   needs no network fetch and no embedded copy that could drift from the repo.
#   The staging-path copy is what lets a startup-script bump (template roll)
#   re-assert config even on an image that predates a config change — combined
#   with the "install if missing" re-assert, a VM always converges to an
#   enrolled state.
#
#   OPERATOR / IMAGE-BUILD ACTIONS (NOT delivered by this task — this task
#   delivers only this version-controlled script):
#     - mesh-firewall-image build: install google-cloud-ops-agent, and copy the
#       two repo files to /opt/observability/ (the staging path this script
#       reads). See infra/observability/README.md for the operator note.
#     - mesh-firewall-template: set this file as the `startup-script` metadata
#       (e.g. metadata_startup_script / metadata { startup-script = file(...) }).
#   Both are image-build / Terraform-template wiring, done by the operator.
#
# ---------------------------------------------------------------------------
# SAFETY / IDEMPOTENCY
#   - Safe to run on every boot: install only if the agent is missing; copy
#     config only when the staged content differs from the live content;
#     restart only when something changed (or the service is not active).
#   - Does NOT fail the boot on a non-critical error: `set -u` + `set -o
#     pipefail` are on, but NOT `set -e`; each step logs and surfaces its exit
#     status, and the script always exits 0 so a transient failure (e.g. a
#     slow apt mirror) does not wedge instance creation. Errors are surfaced to
#     the serial console / Ops Agent install log for operator triage.
#   - Target host: ARM64 Ubuntu/Debian (c4a). Uses the official Ops Agent
#     bootstrap (add-google-cloud-ops-agent-repo.sh), guarded to run only when
#     the agent is absent.
#   - shellcheck-clean bash.
# =============================================================================

set -u
set -o pipefail

# --- Tunables (overridable via instance metadata env if ever needed) ---------
readonly OPS_AGENT_PACKAGE="google-cloud-ops-agent"
readonly OPS_AGENT_SERVICE="google-cloud-ops-agent"
readonly OPS_AGENT_REPO_BOOTSTRAP_URL="https://dl.google.com/cloudagents/add-google-cloud-ops-agent-repo.sh"

# Live Ops Agent locations (where the agent reads config at runtime).
readonly LIVE_CONFIG="/etc/google-cloud-ops-agent/config.yaml"
readonly LIVE_SENSITIVE="/etc/google-cloud-ops-agent/sensitive-fields.yaml"

# Image-baked staging path (where mesh-firewall-image placed the repo files).
readonly STAGED_CONFIG="/opt/observability/ops-agent-config.yaml"
readonly STAGED_SENSITIVE="/opt/observability/ops-agent-sensitive-fields.yaml"

# --- Logging helper -----------------------------------------------------------
# Prefix every line so it is easy to grep in the serial console / syslog.
log() {
  echo "[amf-ops-agent-startup] $(date -u '+%Y-%m-%dT%H:%M:%SZ') $*"
}

# Track whether any non-critical step failed so we can surface a summary while
# still exiting 0 (never fail the boot).
STARTUP_HAD_ERROR=0
note_error() {
  STARTUP_HAD_ERROR=1
  log "ERROR: $*"
}

# --- 1. Ensure the Ops Agent package is installed (idempotent) ---------------
# Install ONLY if absent. The agent is also baked into mesh-firewall-image; this
# re-assert covers an image that predates the agent, or a drifted VM. We detect
# presence by the systemd unit OR the package, so a baked image is not
# needlessly re-bootstrapped.
ops_agent_present() {
  if systemctl list-unit-files 2>/dev/null | grep -q "^${OPS_AGENT_SERVICE}"; then
    return 0
  fi
  if command -v dpkg-query >/dev/null 2>&1 &&
    dpkg-query -W -f='${Status}' "${OPS_AGENT_PACKAGE}" 2>/dev/null | grep -q "install ok installed"; then
    return 0
  fi
  return 1
}

install_ops_agent() {
  if ops_agent_present; then
    log "Ops Agent already present (baked into image or previously installed); skipping install."
    return 0
  fi

  log "Ops Agent NOT present; installing via official bootstrap (ARM64 Ubuntu/Debian)."

  local bootstrap
  bootstrap="$(mktemp /tmp/add-google-cloud-ops-agent-repo.XXXXXX.sh)" || {
    note_error "could not create temp file for Ops Agent bootstrap"
    return 1
  }

  # Fetch the official repo-bootstrap script. --fail so an HTTP error is a
  # non-zero curl exit (not a 0-byte "success").
  if ! curl -fsSL --retry 3 --retry-delay 5 "${OPS_AGENT_REPO_BOOTSTRAP_URL}" -o "${bootstrap}"; then
    note_error "failed to download Ops Agent bootstrap from ${OPS_AGENT_REPO_BOOTSTRAP_URL}"
    rm -f "${bootstrap}"
    return 1
  fi

  # The official method: `bash add-google-cloud-ops-agent-repo.sh --also-install`
  # adds Google's apt repo and installs the agent. It handles the ARM64
  # Ubuntu/Debian apt wiring itself.
  if bash "${bootstrap}" --also-install; then
    log "Ops Agent installed."
  else
    note_error "Ops Agent bootstrap --also-install returned non-zero"
    rm -f "${bootstrap}"
    return 1
  fi

  rm -f "${bootstrap}"
  return 0
}

# --- 2. Assert the repo config into the live Ops Agent path (idempotent) -----
# Copy a staged file to its live location ONLY if the live content differs (or
# is missing). Returns 0 and sets the named "changed" flag via stdout "changed"
# so the caller can decide whether a restart is needed.
#
# Usage: assert_file <staged> <live> <human-label>
# Echoes "changed" on stdout if it wrote the live file; otherwise echoes
# "unchanged". Non-fatal: a missing staged source is logged + surfaced.
assert_file() {
  local staged="$1" live="$2" label="$3"

  if [[ ! -f "${staged}" ]]; then
    note_error "staged ${label} not found at ${staged} (image-bake step missing?); leaving live ${live} as-is"
    echo "unchanged"
    return 1
  fi

  # Ensure the live config directory exists (the package normally creates it;
  # create defensively so a fresh/odd image still works).
  local live_dir
  live_dir="$(dirname "${live}")"
  if [[ ! -d "${live_dir}" ]]; then
    if ! mkdir -p "${live_dir}"; then
      note_error "could not create ${live_dir} for ${label}"
      echo "unchanged"
      return 1
    fi
  fi

  # Idempotent write: only copy when content differs (cmp -s is a byte compare).
  if [[ -f "${live}" ]] && cmp -s "${staged}" "${live}"; then
    log "${label}: live ${live} already matches staged content; no change."
    echo "unchanged"
    return 0
  fi

  # Atomic-ish install: copy to a temp sibling then move into place.
  local tmp
  tmp="$(mktemp "${live}.XXXXXX")" || {
    note_error "could not create temp file next to ${live} for ${label}"
    echo "unchanged"
    return 1
  }
  if cp "${staged}" "${tmp}" && chmod 0644 "${tmp}" && mv -f "${tmp}" "${live}"; then
    log "${label}: wrote ${live} from staged ${staged}."
    echo "changed"
    return 0
  fi

  note_error "failed to write ${label} to ${live}"
  rm -f "${tmp}"
  echo "unchanged"
  return 1
}

# --- 3. Restart / enable the agent so the new config takes effect ------------
restart_ops_agent() {
  log "Enabling + restarting ${OPS_AGENT_SERVICE} so the asserted config takes effect."
  # enable (persist across reboots) is idempotent; restart applies new config.
  if ! systemctl enable "${OPS_AGENT_SERVICE}" >/dev/null 2>&1; then
    log "WARN: systemctl enable ${OPS_AGENT_SERVICE} returned non-zero (may already be enabled)."
  fi
  if systemctl restart "${OPS_AGENT_SERVICE}"; then
    log "${OPS_AGENT_SERVICE} restarted."
    return 0
  fi
  note_error "systemctl restart ${OPS_AGENT_SERVICE} failed"
  return 1
}

ops_agent_active() {
  systemctl is-active --quiet "${OPS_AGENT_SERVICE}"
}

# =============================================================================
# main
# =============================================================================
main() {
  log "Starting Ops Agent self-enrollment (D4; R1.1/R1.2/R19.3)."

  # 1. Install the agent if missing (baked image usually already has it).
  install_ops_agent

  # 2. Assert repo config + sensitive-field list from the image-baked staging
  #    path into the live Ops Agent locations. Track whether anything changed.
  local changed=0
  local cfg_result sens_result
  cfg_result="$(assert_file "${STAGED_CONFIG}" "${LIVE_CONFIG}" "ops-agent config.yaml")"
  [[ "${cfg_result}" == "changed" ]] && changed=1
  sens_result="$(assert_file "${STAGED_SENSITIVE}" "${LIVE_SENSITIVE}" "ops-agent sensitive-fields.yaml")"
  [[ "${sens_result}" == "changed" ]] && changed=1

  # 3. Restart only when config changed OR the agent is not currently active
  #    (so a freshly installed / crashed agent is brought up). This keeps the
  #    common no-change boot cheap while guaranteeing convergence.
  if [[ "${changed}" -eq 1 ]]; then
    log "Config changed on this boot; restarting agent."
    restart_ops_agent
  elif ! ops_agent_active; then
    log "Config unchanged but agent not active; starting agent."
    restart_ops_agent
  else
    log "Config unchanged and agent already active; nothing to do."
  fi

  # Final honest status line (surfaces errors without failing the boot).
  if ops_agent_active; then
    log "RESULT: ${OPS_AGENT_SERVICE} is active."
  else
    note_error "RESULT: ${OPS_AGENT_SERVICE} is NOT active after enrollment attempt"
  fi

  if [[ "${STARTUP_HAD_ERROR}" -eq 1 ]]; then
    log "Completed WITH non-critical errors (see ERROR lines above). Not failing boot."
  else
    log "Completed cleanly."
  fi

  # Never fail the boot: always exit 0 (errors are surfaced in the log above).
  return 0
}

main "$@"
exit 0
