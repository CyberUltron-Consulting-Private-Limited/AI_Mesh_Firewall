# dashboards.tf — Cloud Monitoring dashboards (Component C4 / C7)
#
# This file hosts the four `google_monitoring_dashboard` resources the spec
# requires (R6 golden-signals, R7 security, R8 infra, R9 streaming). Each
# dashboard is authored as a self-contained section below, delimited by the
# ===================== DASHBOARD: <name> ===================== markers so the
# sibling dashboard tasks (6.2 security, 6.3 infra, 6.4 streaming) can APPEND
# their own `google_monitoring_dashboard` resource into its reserved section
# without colliding with this one.
#
# Query type: the `amf_gateway_*` metrics arrive via the Ops Agent Prometheus
# receiver into Managed Service for Prometheus (Decision D2), so every widget
# that reads an `amf_gateway_*` series uses the Managed-Service-for-Prometheus
# `prometheusQuery` widget type (PromQL). MSP auto-registers each series under
# `prometheus.googleapis.com/<series>/<kind>` (see metrics_scrape.tf), and the
# PromQL layer addresses them by their bare Prometheus names
# (`amf_gateway_requests_total`, ...), which is what `prometheusQuery` expects.
#
# Metric names below are VERIFIED against gateway/ai_mesh_gateway/metrics.py:
#   - amf_gateway_requests_total          Counter   labels: org, decision
#   - amf_gateway_request_latency_seconds Histogram labels: org, decision
#                                         buckets preserved (R4.6) -> _bucket/_sum/_count
#   - amf_gateway_pipeline_stage_seconds  Histogram labels: org, stage
#   - amf_gateway_active_connections      Gauge     (no labels)
#
# Requirements: R6.1–R6.6 (this file: golden-signals), R4.6 (histogram buckets).

# ============================================================================
# DASHBOARD: Golden Signals (R6)  — task 6.1
# ----------------------------------------------------------------------------
# The four SRE golden signals for the firewall gateway: traffic (request rate),
# errors (4xx/5xx), latency (p50/p95/p99), and saturation (active connections +
# per-stage pipeline latency). Every tile is comment-mapped to its R6 sub-clause.
# ============================================================================

resource "google_monitoring_dashboard" "golden_signals" {
  project = var.project_id

  dashboard_json = jsonencode({
    displayName = "AMF — Golden Signals"
    # mosaicLayout is a 12-column grid; tiles are placed in a 2-wide layout.
    mosaicLayout = {
      columns = 12
      tiles = [
        # ------------------------------------------------------------------
        # R6.2 — Request rate from amf_gateway_requests_total, by `decision`.
        # Traffic signal. sum by (decision) rate() over a 1m window.
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R6.2 Request rate by decision (req/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (decision) (rate(amf_gateway_requests_total[1m]))"
                }
                plotType   = "LINE"
                legendTemplate = "{{decision}}"
              }]
              yAxis = { label = "requests/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R6.3 — Error rate distinguishing 4xx vs 5xx classes.
        #
        # DERIVATION NOTE: the gateway `amf_gateway_*` metrics do NOT carry an
        # HTTP status-code/class label — `amf_gateway_requests_total.decision`
        # is the FIREWALL decision (allow/block/...), not an HTTP status class,
        # so it cannot distinguish 4xx vs 5xx. HTTP status classes are observed
        # authoritatively at the GCP external HTTP(S) Load Balancer, which emits
        # the GCP-native metric `loadbalancing.googleapis.com/https/request_count`
        # with a `response_code_class` label (400 / 500). We therefore chart the
        # 4xx and 5xx request rate from the LB metric (consistent with R8.3 /
        # the infra dashboard, which uses the same LB series). This is a
        # Cloud-Monitoring (MQL/filter) series, NOT a `prometheusQuery` series.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R6.3 Error rate — LB 4xx vs 5xx (req/s)"
            xyChart = {
              dataSets = [
                {
                  # 5xx class
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
                        "resource.type=\"https_lb_rule\"",
                        "metric.label.\"response_code_class\"=\"500\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_RATE"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "5xx"
                },
                {
                  # 4xx class
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
                        "resource.type=\"https_lb_rule\"",
                        "metric.label.\"response_code_class\"=\"400\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_RATE"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "4xx"
                },
              ]
              yAxis = { label = "responses/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R6.4 — End-to-end request latency p50 / p95 / p99 from the
        # amf_gateway_request_latency_seconds HISTOGRAM. Percentiles are
        # computed with histogram_quantile over the _bucket series (depends on
        # bucket boundaries being preserved on ingest — R4.6).
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R6.4 Request latency p50/p95/p99 (s)"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.50, sum by (le) (rate(amf_gateway_request_latency_seconds_bucket[5m])))"
                  }
                  plotType       = "LINE"
                  legendTemplate = "p50"
                },
                {
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.95, sum by (le) (rate(amf_gateway_request_latency_seconds_bucket[5m])))"
                  }
                  plotType       = "LINE"
                  legendTemplate = "p95"
                },
                {
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.99, sum by (le) (rate(amf_gateway_request_latency_seconds_bucket[5m])))"
                  }
                  plotType       = "LINE"
                  legendTemplate = "p99"
                },
              ]
              yAxis = { label = "seconds", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R6.5 — Per-pipeline-stage latency from amf_gateway_pipeline_stage_seconds
        # (histogram, label `stage`: auth/policy/tier1/tier2/upstream/telemetry).
        # p95 per stage via histogram_quantile over the _bucket series grouped by
        # (le, stage). Shows where latency is spent inside the chat pipeline.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R6.5 Pipeline stage latency p95 by stage (s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "histogram_quantile(0.95, sum by (le, stage) (rate(amf_gateway_pipeline_stage_seconds_bucket[5m])))"
                }
                plotType       = "LINE"
                legendTemplate = "{{stage}}"
              }]
              yAxis = { label = "seconds", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R6.6 — Saturation indicator: amf_gateway_active_connections (Gauge of
        # in-flight requests currently being processed). multiprocess_mode is
        # livesum, so the scraped value is already the fleet-wide live sum.
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "R6.6 Active connections (saturation)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum(amf_gateway_active_connections)"
                }
                plotType       = "LINE"
                legendTemplate = "in-flight requests"
              }]
              yAxis = { label = "connections", scale = "LINEAR" }
            }
          }
        },
      ]
    }
  })
}

# ============================================================================
# DASHBOARD: Security + Guardrail (R7)  — task 6.2  (RESERVED — append here)
# ----------------------------------------------------------------------------
# Task 6.2 adds its `google_monitoring_dashboard "security"` resource in THIS
# section: policy blocks by reason, MCP scan decisions, compliance tags,
# kill-switch + rate-limit, MCP audit drops. Do not edit the golden-signals
# resource above.
#
# Metric names below are VERIFIED against gateway/ai_mesh_gateway/metrics.py:
#   - amf_gateway_policy_blocks_total      Counter labels: org, reason
#   - amf_gateway_mcp_scan_decisions_total Counter labels: org, decision
#                                          (block/redact/allow/monitor/
#                                           scan_skipped/rate_limited/error)
#   - amf_gateway_mcp_compliance_tags_total Counter labels: org, tag
#                                          (SECRET/PII/INFRA/HIPAA/PCI-DSS/...)
#   - amf_gateway_kill_switch_triggers_total Counter labels: model, action
#   - amf_gateway_rate_limit_total         Counter labels: org, model, result
#   - amf_gateway_mcp_audit_dropped_total  Counter labels: priority, decision
#
# All series arrive via MSP (Decision D2) so every tile uses `prometheusQuery`.
# ============================================================================

resource "google_monitoring_dashboard" "security" {
  project = var.project_id

  dashboard_json = jsonencode({
    displayName = "AMF — Security & Guardrails"
    # mosaicLayout is a 12-column grid; tiles are placed in a 2-wide layout.
    mosaicLayout = {
      columns = 12
      tiles = [
        # ------------------------------------------------------------------
        # R7.2 — Policy blocks from amf_gateway_policy_blocks_total, by the
        # high-level `reason` category. sum by (reason) rate() over 1m shows
        # which policy reasons are driving blocks (the firewall's enforcement
        # signal).
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R7.2 Policy blocks by reason (blocks/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (reason) (rate(amf_gateway_policy_blocks_total[1m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{reason}}"
              }]
              yAxis = { label = "blocks/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R7.3 — MCP tool-call scan decisions from
        # amf_gateway_mcp_scan_decisions_total, split by the `decision` label.
        # The 1.4 guardrail outcomes (block/redact/allow and the rest of the
        # bounded set: monitor/scan_skipped/rate_limited/error). sum by
        # (decision) rate() surfaces the block vs redact vs allow mix.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R7.3 MCP scan decisions block/redact/allow (dec/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (decision) (rate(amf_gateway_mcp_scan_decisions_total[1m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{decision}}"
              }]
              yAxis = { label = "decisions/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R7.4 — Compliance-tag distribution from
        # amf_gateway_mcp_compliance_tags_total, by `tag`
        # (SECRET/PII/INFRA/HIPAA/PCI-DSS/SOC2/GDPR/...). sum by (tag) rate()
        # shows which regulated-data categories the MCP scanner is hitting.
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R7.4 Compliance-tag distribution by tag (hits/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (tag) (rate(amf_gateway_mcp_compliance_tags_total[1m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{tag}}"
              }]
              yAxis = { label = "tag hits/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R7.5 (a) — Kill-switch activity from
        # amf_gateway_kill_switch_triggers_total, by `model` and `action`.
        # Each firing is a kill-switch evaluation that tripped; sum by
        # (model, action) rate() shows which model+action pairs are being
        # killed.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R7.5 Kill-switch triggers by model/action (trips/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (model, action) (rate(amf_gateway_kill_switch_triggers_total[1m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{model}}/{{action}}"
              }]
              yAxis = { label = "trips/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R7.5 (b) — Rate-limit activity from amf_gateway_rate_limit_total, by
        # the `result` label (per-model rate-limit decisions per org). sum by
        # (result) rate() shows the allowed vs throttled/limited mix; a rising
        # limited rate is a saturation / abuse signal.
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "R7.5 Rate-limit decisions by result (dec/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (result) (rate(amf_gateway_rate_limit_total[1m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{result}}"
              }]
              yAxis = { label = "decisions/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R7.6 — MCP audit drops from amf_gateway_mcp_audit_dropped_total, by
        # `priority` and `decision`. A non-zero priority="high" series means a
        # SECURITY decision (block/redact/rate_limited/error) was made but its
        # audit record was shed under backpressure — the ...->tag->AUDIT chain
        # broke under load. sum by (priority, decision) rate() surfaces it.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "R7.6 MCP audit drops by priority/decision (drops/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (priority, decision) (rate(amf_gateway_mcp_audit_dropped_total[1m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{priority}}/{{decision}}"
              }]
              yAxis = { label = "drops/s", scale = "LINEAR" }
            }
          }
        },
      ]
    }
  })
}

# ============================================================================
# DASHBOARD: Infrastructure (R8)  — task 6.3  (RESERVED — append here)
# ----------------------------------------------------------------------------
# Task 6.3 adds its `google_monitoring_dashboard "infra"` resource in THIS
# section: MIG health/count/autoscale, LB 4xx/5xx + backend latency +
# health-check status, postgres/pgbouncer, redis/rabbitmq, per-VM CPU/mem/disk.
# ============================================================================
#
# Metric-source strategy for this dashboard (R8 / Component C4, Decision D2):
# this dashboard MIXES two widget/query types, chosen per the metric's origin:
#
#   * GCP-NATIVE metrics (LB, MIG/autoscaler, Ops Agent host) → `timeSeriesFilter`
#     (Cloud Monitoring MQL/filter). These series are NOT scraped from the VM
#     (R5.6) — GCP emits them natively — so they are addressed by their
#     `metric.type` (e.g. loadbalancing.googleapis.com/..., compute.googleapis.com/...,
#     autoscaler.googleapis.com/..., agent.googleapis.com/...), NOT by PromQL.
#
#   * EXPORTER metrics (postgres-exporter, redis/rabbitmq exporters) → `prometheusQuery`
#     (PromQL), because these arrive via the Ops Agent Prometheus receiver into
#     Managed Service for Prometheus (D2), exactly like the `amf_gateway_*`
#     series on the golden-signals dashboard, and are addressed by their bare
#     Prometheus names.
#
# Metric names are sourced as follows (honest provenance per R8):
#   - LB            loadbalancing.googleapis.com/https/request_count
#                   (label response_code_class = 400/500 — SAME series the
#                   golden-signals R6.3 tile derives 4xx/5xx from),
#                   loadbalancing.googleapis.com/https/backend_latencies,
#                   loadbalancing.googleapis.com/https/backend/request_count
#                   (by backend_response_code_class) — GCP-native LB metric types.
#   - MIG health    compute.googleapis.com/instance_group/size (instance count)
#                   + autoscaler.googleapis.com/capacity (serving capacity) +
#                   autoscaler.googleapis.com/recommended_size (autoscale activity)
#                   — GCP-native MIG/autoscaler metric types.
#   - Postgres      pg_stat_activity_count / pg_settings_max_connections
#                   (postgres-exporter standard names — VERIFIED: these are the
#                   exact series deploy/observability/postgres-connection-alerts.yml
#                   already alerts on) + pgbouncer_pools_* (postgres_exporter's
#                   pgbouncer collector pool metrics).
#   - Redis/RabbitMQ redis_up / redis_connected_clients (oliver006/redis_exporter
#                   standard) and rabbitmq_up / rabbitmq_queue_messages_ready
#                   (rabbitmq_prometheus plugin standard). *** DEPENDENCY (honest
#                   gap): neither a redis exporter nor a rabbitmq exporter is in
#                   the docker-compose stack TODAY — see
#                   deploy/observability/ops-agent/config.yaml, whose
#                   redis_exporter (redis-exporter:9121) and rabbitmq_exporter
#                   (rabbitmq:15692) receivers are BOTH documented as "NOT yet in
#                   the compose stack". The metric NAMES below are the
#                   exporter-STANDARD names those exporters emit once added;
#                   until then those scrapes report `up==0`. ***
#   - Per-VM host   agent.googleapis.com/cpu/utilization,
#                   agent.googleapis.com/memory/percent_used,
#                   agent.googleapis.com/disk/percent_used — the Ops Agent
#                   hostmetrics (C2 `hostmetrics` receiver, R5.1) GCP host
#                   metric types, read via timeSeriesFilter (NOT scraped PromQL).

resource "google_monitoring_dashboard" "infra" {
  project = var.project_id

  dashboard_json = jsonencode({
    displayName = "AMF — Infrastructure"
    # 12-column mosaic, 2-wide layout to match the golden-signals dashboard.
    mosaicLayout = {
      columns = 12
      tiles = [
        # ------------------------------------------------------------------
        # R8.2 — MIG instance count for mesh-firewall-mig.
        # GCP-NATIVE (timeSeriesFilter): compute.googleapis.com/instance_group/size
        # charts the current MIG size (the instance-count signal). Not a VM
        # scrape (R5.6).
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R8.2 MIG instance count (mesh-firewall-mig)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = join(" AND ", [
                      "metric.type=\"compute.googleapis.com/instance_group/size\"",
                      "resource.type=\"instance_group\"",
                      "resource.label.\"instance_group_name\"=\"mesh-firewall-mig\"",
                    ])
                    aggregation = {
                      alignmentPeriod    = "60s"
                      perSeriesAligner   = "ALIGN_MEAN"
                      crossSeriesReducer = "REDUCE_SUM"
                    }
                  }
                }
                plotType       = "LINE"
                legendTemplate = "instances"
              }]
              yAxis = { label = "instances", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.2 — MIG autoscaling activity for mesh-firewall-mig.
        # GCP-NATIVE (timeSeriesFilter) autoscaler metrics: capacity (current
        # serving capacity) and recommended_size (what the autoscaler wants)
        # side-by-side show autoscale activity + whether it is pinned at max
        # (feeds the R14.2 "sustained at max" alert). The MIG HEALTH aspect
        # (healthy-vs-failing backend volume) is observed at the LB backend
        # health tile (R8.3) below.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R8.2 MIG autoscaler capacity vs recommended size"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"autoscaler.googleapis.com/capacity\"",
                        "resource.type=\"autoscaler\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_MEAN"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "capacity"
                },
                {
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"autoscaler.googleapis.com/recommended_size\"",
                        "resource.type=\"autoscaler\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_MEAN"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "recommended_size"
                },
              ]
              yAxis = { label = "instances", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.3 — Load Balancer 4xx and 5xx response counts.
        # GCP-NATIVE (timeSeriesFilter): loadbalancing.googleapis.com/https/
        # request_count by response_code_class — the SAME LB series the
        # golden-signals R6.3 tile uses (consistent LB derivation).
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R8.3 LB response counts — 4xx vs 5xx (req/s)"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
                        "resource.type=\"https_lb_rule\"",
                        "metric.label.\"response_code_class\"=\"500\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_RATE"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "5xx"
                },
                {
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"loadbalancing.googleapis.com/https/request_count\"",
                        "resource.type=\"https_lb_rule\"",
                        "metric.label.\"response_code_class\"=\"400\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_RATE"
                        crossSeriesReducer = "REDUCE_SUM"
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "4xx"
                },
              ]
              yAxis = { label = "responses/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.3 — Load Balancer backend request latency (p95).
        # GCP-NATIVE DELTA DISTRIBUTION (timeSeriesFilter):
        # loadbalancing.googleapis.com/https/backend_latencies, aligned to the
        # 95th percentile via ALIGN_PERCENTILE_95 for backend-side latency.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R8.3 LB backend request latency p95 (ms)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = join(" AND ", [
                      "metric.type=\"loadbalancing.googleapis.com/https/backend_latencies\"",
                      "resource.type=\"https_lb_rule\"",
                    ])
                    aggregation = {
                      alignmentPeriod    = "60s"
                      perSeriesAligner   = "ALIGN_PERCENTILE_95"
                      crossSeriesReducer = "REDUCE_MEAN"
                    }
                  }
                }
                plotType       = "LINE"
                legendTemplate = "backend p95"
              }]
              yAxis = { label = "milliseconds", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.3 — Load Balancer backend health-check status.
        # GCP-NATIVE (timeSeriesFilter): loadbalancing.googleapis.com/https/
        # backend/request_count grouped by backend_response_code_class gives
        # serving-vs-failing backend request volume as the backend-health
        # visibility signal (the R14.1 alert keys off backend health directly).
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "R8.3 LB backend request count by response class (health)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = join(" AND ", [
                      "metric.type=\"loadbalancing.googleapis.com/https/backend/request_count\"",
                      "resource.type=\"https_lb_rule\"",
                    ])
                    aggregation = {
                      alignmentPeriod    = "60s"
                      perSeriesAligner   = "ALIGN_RATE"
                      crossSeriesReducer = "REDUCE_SUM"
                      groupByFields      = ["metric.label.\"backend_response_code_class\""]
                    }
                  }
                }
                plotType       = "LINE"
                legendTemplate = "backend {{metric.label.backend_response_code_class}}"
              }]
              yAxis = { label = "requests/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.4 — Postgres connection count + pool saturation.
        # EXPORTER (prometheusQuery) postgres-exporter standard names:
        #   pg_stat_activity_count       = active backends (connection count)
        #   pg_settings_max_connections  = configured ceiling
        # Saturation = used/ceiling. VERIFIED: these are the exact series
        # deploy/observability/postgres-connection-alerts.yml alerts on.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "R8.4 Postgres connections + pool saturation"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    # Active connection count (exclude template/postgres dbs,
                    # mirroring the postgres-connection-alerts.yml expression).
                    prometheusQuery = "sum(pg_stat_activity_count{datname!~\"template.*|postgres\"})"
                  }
                  plotType       = "LINE"
                  legendTemplate = "active connections"
                },
                {
                  timeSeriesQuery = {
                    # Pool saturation fraction = used / max_connections.
                    prometheusQuery = "sum(pg_stat_activity_count{datname!~\"template.*|postgres\"}) / max(pg_settings_max_connections)"
                  }
                  plotType       = "LINE"
                  legendTemplate = "pool saturation (fraction)"
                },
              ]
              yAxis = { label = "connections / fraction", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.4 — pgbouncer pool connection counts + saturation.
        # EXPORTER (prometheusQuery): postgres_exporter's pgbouncer collector
        # pool metrics. pgbouncer_pools_server_active_connections (in-use server
        # conns) and pgbouncer_pools_client_waiting_connections (clients queued
        # for a server conn = pool saturation / exhaustion pressure).
        # DEPENDENCY: requires the postgres-exporter run with its pgbouncer
        # collector enabled (pointed at pgbouncer's stats DB); these are the
        # exporter-standard pgbouncer_pools_* names.
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 12
          width  = 6
          height = 4
          widget = {
            title = "R8.4 pgbouncer pool — active vs waiting connections"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    prometheusQuery = "sum(pgbouncer_pools_server_active_connections)"
                  }
                  plotType       = "LINE"
                  legendTemplate = "server active"
                },
                {
                  timeSeriesQuery = {
                    prometheusQuery = "sum(pgbouncer_pools_client_waiting_connections)"
                  }
                  plotType       = "LINE"
                  legendTemplate = "clients waiting (saturation)"
                },
              ]
              yAxis = { label = "connections", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.5 — Redis health + saturation.
        # EXPORTER (prometheusQuery) oliver006/redis_exporter standard names:
        #   redis_up                 = 1 when the exporter can reach Redis (health)
        #   redis_connected_clients  = client connections (saturation)
        # *** DEPENDENCY (honest gap): a redis exporter is NOT in the compose
        # stack today (ops-agent config redis_exporter receiver: "NOT yet in the
        # compose stack"; target redis-exporter:9121). Until added, these series
        # are absent and that scrape `up==0`. Names here are the exporter-
        # STANDARD names redis_exporter emits once wired. ***
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 12
          width  = 6
          height = 4
          widget = {
            title = "R8.5 Redis health (redis_up) + connected clients"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    prometheusQuery = "max(redis_up)"
                  }
                  plotType       = "LINE"
                  legendTemplate = "redis_up (1=healthy)"
                },
                {
                  timeSeriesQuery = {
                    prometheusQuery = "sum(redis_connected_clients)"
                  }
                  plotType       = "LINE"
                  legendTemplate = "connected clients"
                },
              ]
              yAxis = { label = "up / clients", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.5 — RabbitMQ health + saturation.
        # EXPORTER (prometheusQuery) rabbitmq_prometheus plugin standard names:
        #   rabbitmq_up                   = 1 when scrapeable (health)
        #   rabbitmq_queue_messages_ready = ready-but-unacked backlog (saturation)
        # *** DEPENDENCY (honest gap): the rabbitmq exporter / built-in
        # rabbitmq_prometheus plugin (:15692) is NOT enabled in the compose
        # stack today (ops-agent config rabbitmq_exporter receiver: "NOT yet in
        # the compose stack"; target rabbitmq:15692). Until enabled, these
        # series are absent and that scrape `up==0`. Names here are the
        # rabbitmq_prometheus-STANDARD names emitted once the plugin is on. ***
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 16
          width  = 6
          height = 4
          widget = {
            title = "R8.5 RabbitMQ health (rabbitmq_up) + ready backlog"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    prometheusQuery = "max(rabbitmq_up)"
                  }
                  plotType       = "LINE"
                  legendTemplate = "rabbitmq_up (1=healthy)"
                },
                {
                  timeSeriesQuery = {
                    prometheusQuery = "sum(rabbitmq_queue_messages_ready)"
                  }
                  plotType       = "LINE"
                  legendTemplate = "messages ready (backlog)"
                },
              ]
              yAxis = { label = "up / messages", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.6 — Per-VM CPU utilization.
        # GCP-NATIVE (timeSeriesFilter): the Ops Agent hostmetrics (C2
        # `hostmetrics` receiver, R5.1) publish this under
        # agent.googleapis.com/cpu/utilization — NOT a VM Prometheus scrape
        # (R5.6 keeps infra signals on GCP-native paths). Grouped by instance so
        # each MIG VM is a distinct line.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 16
          width  = 6
          height = 4
          widget = {
            title = "R8.6 Per-VM CPU utilization (Ops Agent host)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter = join(" AND ", [
                      "metric.type=\"agent.googleapis.com/cpu/utilization\"",
                      "resource.type=\"gce_instance\"",
                    ])
                    aggregation = {
                      alignmentPeriod    = "60s"
                      perSeriesAligner   = "ALIGN_MEAN"
                      crossSeriesReducer = "REDUCE_SUM"
                      groupByFields      = ["resource.label.\"instance_id\""]
                    }
                  }
                }
                plotType       = "LINE"
                legendTemplate = "cpu {{resource.label.instance_id}}"
              }]
              yAxis = { label = "utilization", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R8.6 — Per-VM memory + disk utilization.
        # GCP-NATIVE (timeSeriesFilter): agent.googleapis.com/memory/percent_used
        # and agent.googleapis.com/disk/percent_used, grouped by instance. These
        # are the series the R13.5 VM mem/disk saturation alerts also consume.
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 20
          width  = 6
          height = 4
          widget = {
            title = "R8.6 Per-VM memory + disk utilization (Ops Agent host)"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"agent.googleapis.com/memory/percent_used\"",
                        "resource.type=\"gce_instance\"",
                        "metric.label.\"state\"=\"used\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_MEAN"
                        crossSeriesReducer = "REDUCE_MEAN"
                        groupByFields      = ["resource.label.\"instance_id\""]
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "mem% {{resource.label.instance_id}}"
                },
                {
                  timeSeriesQuery = {
                    timeSeriesFilter = {
                      filter = join(" AND ", [
                        "metric.type=\"agent.googleapis.com/disk/percent_used\"",
                        "resource.type=\"gce_instance\"",
                        "metric.label.\"state\"=\"used\"",
                      ])
                      aggregation = {
                        alignmentPeriod    = "60s"
                        perSeriesAligner   = "ALIGN_MEAN"
                        crossSeriesReducer = "REDUCE_MEAN"
                        groupByFields      = ["resource.label.\"instance_id\""]
                      }
                    }
                  }
                  plotType       = "LINE"
                  legendTemplate = "disk% {{resource.label.instance_id}}"
                },
              ]
              yAxis = { label = "percent used", scale = "LINEAR" }
            }
          }
        },
      ]
    }
  })
}

# ============================================================================
# DASHBOARD: Streaming (R9)  — task 6.4  (RESERVED — append here)
# ----------------------------------------------------------------------------
# Task 6.4 adds its `google_monitoring_dashboard "streaming"` resource in THIS
# section: stream_ttft_seconds p50/p95, stream_duration_seconds,
# stream_provider_errors_total, stream_finalize_failures_total.
# ============================================================================
#
# Metric names below are VERIFIED against gateway/ai_mesh_gateway/metrics.py:
#   - amf_gateway_stream_ttft_seconds              Histogram labels: org, model
#       buckets (R4.6): 0.05,0.1,0.25,0.5,1,2.5,5,10,30 -> _bucket/_sum/_count
#   - amf_gateway_stream_duration_seconds          Histogram labels: org, model, decision
#       buckets (R4.6): 0.1,0.5,1,2.5,5,10,30,60,120 -> _bucket/_sum/_count
#   - amf_gateway_stream_provider_errors_total     Counter   labels: org, model
#   - amf_gateway_stream_finalize_failures_total   Counter   labels: org, reason
#   - amf_gateway_stream_requests_total            Counter   labels: org, decision   (supporting)
#   - amf_gateway_stream_blocks_total              Counter   labels: org, action     (supporting)
#
# NAME NOTE (R9.4 / R9.5): Requirement R9.4 literally names the metric
# `amf_gateway_stream_provider_errors` and R9.5 names
# `amf_gateway_stream_finalize_failures` (no `_total` suffix). The LIVE gateway
# only exposes these as Prometheus COUNTERS, whose on-the-wire series carry the
# conventional `_total` suffix: `amf_gateway_stream_provider_errors_total` and
# `amf_gateway_stream_finalize_failures_total` (verified in metrics.py). The
# tiles below therefore query the VERIFIED `_total` names (per the task
# directive) rather than the requirement's bare names, which do not exist as
# ingestible series. All `amf_gateway_*` tiles use the Managed-Service-for-
# Prometheus `prometheusQuery` widget type (Decision D2), as in golden-signals.

resource "google_monitoring_dashboard" "streaming" {
  project = var.project_id

  dashboard_json = jsonencode({
    displayName = "AMF — Streaming"
    # mosaicLayout is a 12-column grid; tiles are placed in a 2-wide layout.
    mosaicLayout = {
      columns = 12
      tiles = [
        # ------------------------------------------------------------------
        # R9.2 — Time-to-first-token p50 / p95 from the
        # amf_gateway_stream_ttft_seconds HISTOGRAM. Percentiles computed with
        # histogram_quantile over the _bucket series grouped by (le) (depends
        # on bucket boundaries being preserved on ingest — R4.6).
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R9.2 Time-to-first-token p50/p95 (s)"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.50, sum by (le) (rate(amf_gateway_stream_ttft_seconds_bucket[5m])))"
                  }
                  plotType       = "LINE"
                  legendTemplate = "p50"
                },
                {
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.95, sum by (le) (rate(amf_gateway_stream_ttft_seconds_bucket[5m])))"
                  }
                  plotType       = "LINE"
                  legendTemplate = "p95"
                },
              ]
              yAxis = { label = "seconds", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R9.3 — Stream duration p50 / p95 from the
        # amf_gateway_stream_duration_seconds HISTOGRAM (total stream time
        # until completion or error). histogram_quantile over the _bucket
        # series grouped by (le) — R4.6 buckets preserved on ingest.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "R9.3 Stream duration p50/p95 (s)"
            xyChart = {
              dataSets = [
                {
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.50, sum by (le) (rate(amf_gateway_stream_duration_seconds_bucket[5m])))"
                  }
                  plotType       = "LINE"
                  legendTemplate = "p50"
                },
                {
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.95, sum by (le) (rate(amf_gateway_stream_duration_seconds_bucket[5m])))"
                  }
                  plotType       = "LINE"
                  legendTemplate = "p95"
                },
              ]
              yAxis = { label = "seconds", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R9.4 — Streaming provider errors. The requirement names the metric
        # `amf_gateway_stream_provider_errors`, but the LIVE gateway exposes it
        # ONLY as the counter `amf_gateway_stream_provider_errors_total`
        # (labels org, model) — so we chart the VERIFIED `_total` series as a
        # rate, summed by `model` to show which provider is erroring.
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R9.4 Provider errors by model (err/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (model) (rate(amf_gateway_stream_provider_errors_total[5m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{model}}"
              }]
              yAxis = { label = "errors/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # R9.5 — Stream finalize failures (post-stream finalize hook timeout /
        # exception). The requirement names `amf_gateway_stream_finalize_failures`,
        # but the LIVE gateway exposes it ONLY as the counter
        # `amf_gateway_stream_finalize_failures_total` (labels org, reason) — so
        # we chart the VERIFIED `_total` series as a rate, summed by `reason`.
        # ------------------------------------------------------------------
        {
          xPos   = 6
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "R9.5 Finalize failures by reason (fail/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (reason) (rate(amf_gateway_stream_finalize_failures_total[5m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{reason}}"
              }]
              yAxis = { label = "failures/s", scale = "LINEAR" }
            }
          }
        },

        # ------------------------------------------------------------------
        # SUPPORTING (R9.1 context) — Stream request rate by terminal decision
        # from amf_gateway_stream_requests_total (labels org, decision) and the
        # stream output-block/redaction rate from amf_gateway_stream_blocks_total
        # (labels org, action). Not required by R9.2–R9.5, but included so the
        # streaming dashboard shows stream VOLUME + guardrail activity alongside
        # the quality/reliability signals (R9.1 "presenting streaming signals").
        # ------------------------------------------------------------------
        {
          xPos   = 0
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "R9.1 Stream requests by decision (req/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (decision) (rate(amf_gateway_stream_requests_total[5m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{decision}}"
              }]
              yAxis = { label = "streams/s", scale = "LINEAR" }
            }
          }
        },

        {
          xPos   = 6
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "R9.1 Stream output blocks by action (block/s)"
            xyChart = {
              dataSets = [{
                timeSeriesQuery = {
                  prometheusQuery = "sum by (action) (rate(amf_gateway_stream_blocks_total[5m]))"
                }
                plotType       = "LINE"
                legendTemplate = "{{action}}"
              }]
              yAxis = { label = "blocks/s", scale = "LINEAR" }
            }
          }
        },
      ]
    }
  })
}
