# AI Mesh Firewall — Health-field exporter (C3 / D7)

A tiny Prometheus exporter that turns the gateway `/health` JSON into gauges so
Cloud Monitoring can **alert on firewall security posture and configuration
staleness** (Requirement R12). It is the deliverable chosen in design
**Decision D7**: a log-based metric would need the gateway to log these fields
on a schedule (it does not), and an uptime content-match can only express a
single boolean — not `enforcement_mode` change-detection or `policy_cache_version`
staleness. A dedicated scrape target gives every field full alerting fidelity
while staying reproducible.

It is **dependency-light**: `prometheus_client` plus the Python standard-library
HTTP client (`urllib`). No framework, no async runtime.

## What it does

On a short, configurable interval it fetches the gateway health JSON
(`GET /gw-health` same-origin proxy, or `GET /health`), maps the fields to
Prometheus gauges, and serves them on `/metrics`. A failed or timed-out scrape
sets `amf_health_scrape_up` to `0` and **never crashes the exporter** (R12.5),
so "health-scrape-unreachable" is itself alertable.

## Metrics

| Metric | Type | Source `/health` field | Meaning |
|---|---|---|---|
| `amf_health_firewall_enabled` | gauge | `firewall_enabled` | 1 = firewall enabled, 0 = disabled (R12.1) |
| `amf_health_config_sync_loaded` | gauge | `config_sync_loaded` | 1 = org config loaded, 0 = stale/not loaded (R12.3) |
| `amf_health_policy_cache_loaded` | gauge | `policy_cache_loaded` | 1 = policy cache loaded, 0 = not loaded (R12.4) |
| `amf_health_enforcement_mode{mode="block\|monitor\|…"}` | gauge | `enforcement_mode` | 1 for the current mode, 0 for every other known mode — so a change is a detectable `1→0`/`0→1` flip (R12.2) |
| `amf_health_policy_cache_version` | gauge | `policy_cache_version` | numeric version (-1 if unparseable); alert on "unchanged beyond staleness window" (R12.4) |
| `amf_health_vector_policy_count` | gauge | `vector_policy_count` | numeric passthrough (optional) |
| `amf_health_telemetry_queue_depth` | gauge | `telemetry_queue_depth` | numeric passthrough (optional; -1 means the gateway could not read it) |
| `amf_health_scrape_up` | gauge | — | 1 if the last `/health` scrape succeeded, 0 otherwise (R12.5) |

`enforcement_mode` labels are pre-declared for the common modes
(`block`, `monitor`, `redact`, `tag`, `flag`, `unknown`) and any new mode the
gateway reports is added on first sight, so an operator can alert on
`amf_health_enforcement_mode{mode="block"} == 0` to catch a weakening of
enforcement.

## Configuration (environment variables)

| Variable | Default | Description |
|---|---|---|
| `GATEWAY_HEALTH_URL` | `http://localhost:8300/health` | Gateway health URL. Prefer the same-origin `/gw-health` proxy where reachable. |
| `SCRAPE_INTERVAL` | `15` | Seconds between `/health` polls. |
| `SCRAPE_TIMEOUT` | `5` | Per-request timeout (seconds) for the `/health` fetch. |
| `EXPORTER_PORT` | `9315` | Port the `/metrics` endpoint is served on. |
| `EXPORTER_ADDR` | `0.0.0.0` | Bind address for the `/metrics` endpoint. |
| `LOG_LEVEL` | `INFO` | Log level (`DEBUG`/`INFO`/`WARNING`/…). |

## Run locally

```bash
pip install -r requirements.txt
GATEWAY_HEALTH_URL=http://localhost:8300/health python health_exporter.py
# scrape it:
curl -s http://localhost:9315/metrics | grep amf_health_
```

## Run as a container / compose service

```bash
docker build -t amf-health-exporter deploy/observability/health-exporter
docker run --rm -p 9315:9315 \
  -e GATEWAY_HEALTH_URL=http://gateway:8300/health \
  amf-health-exporter
```

As a docker-compose service (illustrative — add to the stack's compose file):

```yaml
  health-exporter:
    build: ./deploy/observability/health-exporter
    environment:
      GATEWAY_HEALTH_URL: "http://gateway:8300/gw-health"
      SCRAPE_INTERVAL: "15"
    # No published port needed; the in-VM Ops Agent scrapes it over the
    # compose network. Expose only if you scrape it from elsewhere.
```

## How it is scraped

The in-VM **Google Cloud Ops Agent Prometheus receiver** scrapes this
exporter's `/metrics` and ships the `amf_health_*` gauges to Managed Service
for Prometheus in Cloud Monitoring. That scrape wiring is added to the Ops
Agent `metrics:` config in **task 3.2** (Component C2); the alert policies that
consume these gauges (`firewall_enabled` false, `enforcement_mode` changed,
`config_sync_loaded` false, policy-cache stale) are defined in task 8.3.

Unit tests for the field→gauge mapping and the scrape-down behavior are added
in **task 3.3**.
