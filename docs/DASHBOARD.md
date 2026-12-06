# SentinelAgent Security Operations Dashboard (`docs/DASHBOARD.md`)

SentinelAgent exposes an interactive, dark-mode **Security Operations Center (SOC) Dashboard** served directly from `src/sentinelagent/static/dashboard.html` via `dashboard.py` (`create_server`) and `runtime_server.py` (`create_runtime_server`).

## 1. Access & Session Authentication

- **Web UI:** `http://127.0.0.1:8765/` (or the configured host/port in `docker-compose.yml`).
- **Health Check (Unauthenticated):** `GET /health` -> `{"status": "ok", "service": "sentinelagent-dashboard"}`.
- **Content Security Policy:** Strict `default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:` with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Zero external CDN assets are loaded.
- **Role-Based Access Control (Bearer Tokens):**
  - **Reader Token (`SENTINEL_API_TOKEN`):** Authorizes read-only telemetry endpoints (`GET /api/snapshot`, `/api/metrics`, `/api/security`, `/api/workers`, `/api/recovery`, `/api/alerts`, `/api/kafka`, `/api/audit`, `/api/benchmarks`) and submitting edge tests via `POST /api/edge-requests`.
  - **Admin Token (`SENTINEL_ADMIN_TOKEN`):** Required for privileged state mutations (`POST /api/admin/resume-recovery`, `POST /api/admin/run-benchmarks`). Reader tokens receive `403 forbidden`; missing/invalid tokens receive `401 unauthorized` and are audited as `HTTP_REQUEST_REJECTED`.
  - **Browser Storage:** Tokens entered via **Auth Tokens** are kept only in browser `sessionStorage` for the current tab (`sentinelagent_bearer_token`, `sentinelagent_admin_token`) and are cleared immediately with **Sign Out / Clear**. No tokens, AES keys, or `credentials_reference` strings ever appear in rendered HTML or JSON API responses.

## 2. Telemetry Endpoints

| Method | Route | Role | Purpose |
|---|---|---|---|
| `GET` | `/health` | Public | Container/runtime liveness check |
| `GET` | `/` | Public | 14-section SOC HTML dashboard |
| `GET` | `/api/snapshot` | Reader | Complete hydrated runtime, 5D risk, Kafka, worker, OPA, graph, alert, and audit snapshot |
| `GET` | `/api/metrics` | Reader | Pipeline counter & batch latency summary |
| `GET` | `/api/security` | Reader | Agent status, 5D risk, collusion alerts, policy decisions, quarantine/recovery |
| `GET` | `/api/workers` | Reader | Registered workers, queue counts, coordinator status, recent coordinated batches |
| `GET` | `/api/recovery` | Reader | Active recovery state and history |
| `GET` | `/api/alerts` | Reader | Derived alerts feed (`risk_engine`, `policy_engine`, `audit_trail`) + collusion alerts |
| `GET` | `/api/kafka` | Reader | Kafka publish/consume counters, `sentinel.events.dlq` status, and quarantined poison messages |
| `GET` | `/api/audit` | Reader | Recent tamper-evident SQLite audit log events |
| `GET` | `/api/benchmarks` | Reader | Saved 6-scenario security benchmark evaluation results |
| `POST` | `/api/edge-requests` | Reader | Submit JSON `EdgeRequest` through `SentinelEdge` |
| `POST` | `/api/admin/resume-recovery` | Admin | Resume pending agent replacement recovery workflows |
| `POST` | `/api/admin/run-benchmarks` | Admin | Execute all 6 benchmark scenarios and persist metrics |

## 3. All 14 Dashboard Sections

- **A. Executive Security Overview (`#sec-overview`):** Threat posture pill (`NORMAL` / `ELEVATED` / `CRITICAL`), 8 live KPI cards, risk classification stacked bar, and infrastructure readiness badges (Kafka, FalkorDB, OPA, Workers, Audit DB, AES-256-GCM, Token Auth).
- **B. Agent Registry & Lifecycle (`#sec-agents`):** Searchable, status-filterable table of all registered runtimes (`ACTIVE`, `SUSPICIOUS`, `QUARANTINED`, `REGISTERED`), allowed targets, permissions, and replacement lineage with click-to-inspect drawer.
- **C. 5-Dimensional Anomaly Detection & Risk Scoring (`#sec-risk-5d`):** Interactive inline SVG pentagon radar chart per agent across `behavioral`, `temporal`, `graph`, `policy`, and `data_impact`, plus confidence scores and triggered reasons.
- **D. Interaction Graph & Collusion Topology (`#sec-graph`):** Live inline SVG directed graph of inter-agent edge counts colored by agent lifecycle state, FalkorDB/local backend health badge, and collusion assessment details.
- **E. Sentinel Edge Gateway & Inter-Agent Interactions (`#sec-edge`):** Metadata-only log of `EDGE_AUTHORIZATION` and `APPROVAL_VERIFICATION` events (encrypted message payloads remain sealed) plus an interactive `POST /api/edge-requests` simulator form.
- **F. LangGraph Agent Orchestrator Workflows (`#sec-orchestration`):** Workflow execution timeline showing `workflow_id`, `trace_id`, resolved `edge_id`, and `orchestrator_backend` (`langgraph` vs `local`).
- **G. Kafka Event Stream & Dead-Letter Quarantine (`#sec-kafka`):** Publish/consume telemetry, DLQ topic (`sentinel.events.dlq`), local vs worker queue depths, and inspectable table of quarantined poison/conflicting Kafka messages (`partition:offset`, `category`, `reason`).
- **H. Distributed Workers & Micro-Batch Pipeline (`#sec-workers`):** Registered workers, heartbeat freshness, coordinator ID & startup `hydrated_batches` counter, SVG batch latency bar chart, and recent worker batches.
- **I. OPA Policy Engine & Enforcement Decisions (`#sec-opa`):** OPA endpoint, fail-closed flag, audited `OPA_POLICY_EVALUATION` vs `OPA_EVALUATION_FAILED` counts, and per-runtime policy decision table (`MONITOR`, `MARK_SUSPICIOUS`, `QUARANTINE`, `DENY`).
- **J. Quarantine, Replacement Lineage & Recovery (`#sec-recovery`):** Quarantined agents, old-to-replacement runtime mappings, recovery attempts/states, and confirmed Admin recovery resume trigger.
- **K. Alerts & Incident Feed (`#sec-alerts`):** Severity-filterable (`CRITICAL`/`HIGH`/`MEDIUM`) and searchable incident feed.
- **L. Tamper-Evident Audit Trail (`#sec-audit`):** Searchable `PersistentAuditTrail` viewer with JSON detail drawer.
- **M. Security Benchmarks & Detection Evaluation (`#sec-benchmarks`):** Scenario precision, recall, F1, FPR, throughput, and p50 latency table + SVG chart + Admin trigger (`POST /api/admin/run-benchmarks`).
- **N. System Health, Encryption & Configuration (`#sec-system`):** Non-secret diagnostic flags (encryption enabled + `key_id` only, auth flags, coordinator/OPA/FalkorDB flags) and `DetectionConfig`/`RiskConfig` threshold viewer.

## 4. Controls & Troubleshooting

- **Polling & Refresh:** Adjust the top-bar polling interval (`2s`, `5s`, `10s`, `30s`), pause/resume background updates, or click **Refresh Now**.
- **If `401` / `403` appears in the alert banner:** Click **Configure Token**, enter your `SENTINEL_API_TOKEN` (and optionally `SENTINEL_ADMIN_TOKEN`), then click **Apply Tokens**.
- **If running behind a host HTTP proxy on Windows:** Ensure `NO_PROXY=127.0.0.1,localhost` is set when querying `http://127.0.0.1:8765` from local scripts or browsers.
