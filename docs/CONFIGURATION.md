# SentinelAgent Configuration Reference

All sensitive credentials (encryption keys, API tokens, SASL/TLS passwords) must be supplied via environment variables or secret managers and never committed to source control. See [.env.example](../.env.example).

## 1. Orchestration & Runtime

| Variable | Default | Description |
|---|---|---|
| `SENTINEL_ORCHESTRATOR_BACKEND` | `langgraph` | Orchestration engine: `langgraph` (`StateGraph` + SQLite checkpointing) or `local` (`LocalAgentOrchestrator`). |
| `SENTINEL_STATE_DIR` | `~/.sentinelagent/runtime` | Directory for SQLite databases (`agent-registry.sqlite3`, `audit-trail.sqlite3`, `interactions.sqlite3`, `recovery.sqlite3`, `orchestrator-checkpoints.sqlite3`). |
| `SENTINEL_INTERACTION_ENCRYPTION_KEY` | *(unset)* | 64 hex characters (32 bytes) AES-256-GCM key for `InteractionStore`. |
| `SENTINEL_INTERACTION_KEY_ID` | `local-dev-key-1` | Key identifier bound into AES-GCM AAD. |
| `SENTINEL_DASHBOARD_HOST` | `127.0.0.1` | HTTP bind host for dashboard/API. |
| `SENTINEL_DASHBOARD_PORT` | `8765` | HTTP bind port for dashboard/API. |
| `SENTINEL_API_TOKEN` | *(unset)* | Optional Bearer token protecting `/api/snapshot`, `/api/metrics`, `/api/security`, `/api/workers`, `/api/recovery`, and `POST /api/edge-requests`. |
| `SENTINEL_ADMIN_TOKEN` | *(unset)* | Bearer token required for privileged admin endpoints (`POST /api/admin/resume-recovery`). |
| `SENTINEL_COORDINATION_DB` | `.sentinel-state/coordination.sqlite3` | Shared SQLite WAL database path for distributed workers. |
| `SENTINEL_WORKER_DISPATCH` | `false` | When `true`, `run_audited_runtime.py` dispatches events to `SharedCoordinationStore` for external `SentinelWorker` processes and applies completed worker batch results through OPA/recovery. |
| `SENTINEL_WORKER_ID` | `worker-<pid>` | Unique identifier for a distributed worker process. |

## 2. Kafka (`KafkaConfig.from_env`)

| Variable | Default | Description |
|---|---|---|
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Comma-separated broker addresses. |
| `KAFKA_TOPIC` | `sentinel.events` | Event stream topic name. |
| `KAFKA_CONSUMER_GROUP` | `sentinelagent-coordinator` | Consumer group ID. |
| `KAFKA_SECURITY_PROTOCOL` | `PLAINTEXT` | `PLAINTEXT`, `SSL`, `SASL_PLAINTEXT`, or `SASL_SSL`. |
| `KAFKA_PARTITIONS` | `3` | Default partition count when ensuring topic. |
| `KAFKA_REPLICATION_FACTOR` | `1` | Replication factor when creating topic. |
| `KAFKA_AUTO_OFFSET_RESET` | `earliest` | Consumer offset reset behavior. |
| `KAFKA_CLIENT_ID` | `sentinelagent` | Producer client ID. |
| `KAFKA_SASL_MECHANISM` / `KAFKA_SASL_USERNAME` / `KAFKA_SASL_PASSWORD` / `KAFKA_SSL_CA_LOCATION` | *(unset)* | Optional broker authentication / TLS settings. |

## 3. FalkorDB (`FalkorDBConfig.from_env`)

| Variable | Default | Description |
|---|---|---|
| `FALKORDB_HOST` | `localhost` | FalkorDB hostname. |
| `FALKORDB_PORT` | `6379` | FalkorDB port. |
| `FALKORDB_GRAPH` | `sentinelagent` | Graph name selected in FalkorDB. |
| `FALKORDB_PASSWORD` | *(unset)* | Optional password. |
| `FALKORDB_SSL` | `false` | Enable TLS (`true`/`false`). |
| `FALKORDB_TIMEOUT_SECONDS` | `5.0` | Socket/connect timeout. |

## 4. Open Policy Agent (`OPAConfig.from_env`)

| Variable | Default | Description |
|---|---|---|
| `OPA_URL` | `http://127.0.0.1:8181` | Base OPA server URL. |
| `OPA_POLICY_PATH` | `v1/data/sentinelagent/authz/decision` | OPA Data API decision path. |
| `OPA_TIMEOUT_SECONDS` | `2.0` | HTTP request timeout. |
| `OPA_FAIL_CLOSED` | `true` | Fail closed (`DENY`) on OPA errors. |
| `OPA_TOKEN` | *(unset)* | Optional Bearer token for OPA API. |
