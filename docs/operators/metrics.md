# Metrics

datactl gives numbers about the installation as OpenMetrics text, for Prometheus or a similar system.

## Turn it on

The metrics have a listener of their own. It is off by default.

```yaml
metrics:
  listen: 127.0.0.1:8490
  token_file: /etc/datactl/secrets/metrics-token   # required if other hosts can reach the address
```

The variables are `DATACTL_METRICS_LISTEN` and `DATACTL_METRICS_TOKEN_FILE`. The token is at least 16 characters. A scraper sends it as `Authorization: Bearer <token>`. The server does not start if the address is not loopback and no token is set.

The listener speaks plain HTTP. For another host, put it behind a TLS proxy or keep it in a network that you trust.

## What is in them

All numbers are sums over all organisations. No metric and no label names an organisation, a source, a person, a file or a value. Labels have fixed values only.

| Metric | Meaning |
|---|---|
| `datactl_build_info` | The version |
| `datactl_database_up`, `datactl_database_size_bytes` | The database answers; its size |
| `datactl_jobs`, `datactl_jobs_oldest_queued_seconds` | Background work by state; how long the oldest due job of each kind waits |
| `datactl_sources`, `datactl_sources_stale`, `datactl_sources_never_listed`, `datactl_sources_alerting` | Scan freshness |
| `datactl_objects` | Coverage: objects by inspection state |
| `datactl_gateway_added_latency_seconds`, `datactl_gateway_decisions_5m` | Time that gateways added, as they reported it, over the last 5 minutes. Absent without records. |
| `datactl_gateway_spool_records`, `datactl_gateway_spool_records_max` | Records that gateways still held at their last report |
| `datactl_gateway_copies`, `datactl_gateway_record_gaps` | Gateway processes and gaps in their records |
| `datactl_backup_succeeded`, `datactl_backup_age_seconds` | Backups. The age is absent without a backup. |
| `datactl_export_streams`, `datactl_export_lag_seconds`, `datactl_export_waiting_events`, `datactl_export_dropped_events` | [Export](siem.md) |
| `datactl_cases_open`, `datactl_cases_overdue` | Cases |
| `datactl_exposure_sources_waiting` | Sources whose [exposure](exposure.md) ranks are behind |

The numbers are collected at most every 30 seconds. When the database does not answer, only `datactl_database_up 0` and the version are given.

Gateways on other hosts report to the server. Their latency and spool are what they last reported, so a gateway that cannot reach the server shows old numbers and then as lost.

## Alerts and a dashboard

[`deploy/monitoring/alerts.yaml`](../../deploy/monitoring/alerts.yaml) holds alert rules for Prometheus. [`deploy/monitoring/dashboard.json`](../../deploy/monitoring/dashboard.json) is a dashboard for Grafana. Both assume a scrape job named `datactl`:

```yaml
scrape_configs:
  - job_name: datactl
    authorization:
      credentials_file: /etc/prometheus/datactl-token
    static_configs:
      - targets: ["datactl.internal:8490"]
```

A test checks that every metric that these files name exists. The files were not loaded into a running Prometheus or Grafana.
