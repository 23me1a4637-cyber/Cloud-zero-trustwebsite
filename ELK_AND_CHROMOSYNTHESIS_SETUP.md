# ELK Stack & Chromosynthesis Integration Guide

## 1. Architecture Overview (Vercel Serverless Compatible)

Vercel runs Python Flask inside stateless serverless functions (`@vercel/python`). Persistent ELK services (**Elasticsearch**, **Logstash**, **Kibana**) cannot run inside a Vercel function, so Cloud ZTA connects to external ELK services (Elastic Cloud or self-hosted Docker/VM) via environment variables.

When ELK environment variables are not configured or unreachable, the dashboard and APIs gracefully report **`Not Configured`** or **`Offline`** and continue serving local/SQLite security telemetry without throwing 500 errors.

---

## 2. Environment Variables (Vercel Project Settings)

Configure these in **Vercel → Project Settings → Environment Variables** (never commit secrets):

| Variable | Required | Description |
|---|---|---|
| `SECRET_KEY` | Recommended | Flask session signing key |
| `ELASTICSEARCH_URL` | For ES | External Elasticsearch HTTPS endpoint (e.g. `https://my-cluster.es.us-east-1.aws.found.io:9243`) |
| `ELASTICSEARCH_API_KEY` | Optional | Elastic Cloud API key (preferred) |
| `ELASTICSEARCH_USER` | Optional | Basic auth username if not using API key |
| `ELASTICSEARCH_PASSWORD` | Optional | Basic auth password if not using API key |
| `ELASTICSEARCH_INDEX` | Optional | Target index name (default: `cloud-zta-logs`) |
| `LOGSTASH_URL` | Optional | External Logstash HTTP input / health endpoint |
| `KIBANA_URL` | Optional | External Kibana URL (enables direct Kibana dashboard link) |

---

## 3. Running Logstash & Kibana Externally

1. Use the provided pipeline config at `elk/logstash.conf`:
   ```bash
   export ELASTICSEARCH_URL="https://your-elasticsearch-host:9243"
   export ELASTICSEARCH_API_KEY="your-api-key"
   logstash -f elk/logstash.conf
   ```
2. In **Kibana → Stack Management → Data Views**, create a Data View matching `cloud-zta-logs*` with timestamp field `@timestamp`.
3. Create Kibana visualizations for:
   - `event.category`: `authentication_authorization`, `security_posture`
   - `event.action`: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `ALLOW`, `DENY`, `QUARANTINE_DEVICE`, `CHALLENGE_MFA`
   - `cloud.provider`: `AWS`, `Azure`, `GCP`
   - `zero_trust.risk_level`: `Critical`, `High`, `Medium`, `Low`

---

## 4. Chromosynthesis Analytics Module

Implemented in `modules/chromosynthesis.py` and exposed at `/api/chromosynthesis`:

- Synthesizes multi-cloud signals across **authentication logs** (`auth_logs`), **Zero-Trust PDP decisions** (`zero_trust_logs`), and **active cloud misconfigurations** (`misconfigurations`).
- Produces a time-series anomaly index (`0–100`), peak/average index, and an automated **Anomaly Detection** verdict (`No Threats Found` vs synthesized threat signals).

---

## 5. New / Updated Backend Endpoints

- `GET /api/elk/status` — Returns sanitized health & configuration status for Elasticsearch, Logstash, and Kibana.
- `GET /api/elk/logs?q=...&category=...&cloud=...&severity=...` — Searchable & filterable security logs combining Elasticsearch (when online) and SQLite `auth_logs`, `zero_trust_logs`, and `misconfigurations`.
- `GET /api/chromosynthesis` — Returns Chromosynthesis time-series anomaly wave data and threat signals.
- `GET /api/dashboard-summary` — Aggregated KPIs, Access Trends, Multi-Cloud Security Events, Event Severity, Top Threat Sources, Global Access Map coordinates, and Recent Security Logs.
