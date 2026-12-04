# SentinelAgent

SentinelAgent is a distributed security monitoring, multidimensional detection, policy enforcement, and controlled recovery framework for multi-agent systems.

## Implemented Capabilities

- **LangGraph Orchestration (`src/sentinelagent/langgraph_orchestrator.py`):** `LangGraphAgentOrchestrator` executes `StateGraph` workflows with SQLite checkpoint recovery (`SqliteCheckpointSaver`), bounded retries, cancellation, and traceable orchestration events while maintaining compatibility with `LocalAgentOrchestrator`.
- **Sentinel Edge & Gateway (`src/sentinelagent/edge.py`, `interaction_gateway.py`, `interaction_store.py`):** Enforces bidirectional authorization, `LogicalEdgeContext`, explicit event lineage (`parent_event_id`, `root_event_id`), replay protection, optional HMAC sender proofs, AES-256-GCM encrypted payload storage, Ed25519 approval verification, and `AgentExecutor` gateway-bypass prevention.
- **Kafka Event Transport (`src/sentinelagent/kafka_adapter.py`):** `KafkaConfig.from_env()`, `KafkaEventPublisher` (partition-keyed by `edge_id` with retry/backoff), `KafkaEventConsumer` (durable SQLite staging before manual offset commit, broker disconnect recovery, and `seek_to_beginning` replay).
- **Distributed Workers & Micro-Batching (`src/sentinelagent/distributed_workers.py`, `micro_batch.py`):** `SharedCoordinationStore` (SQLite WAL multi-process worker registration, heartbeats, per-`edge_id` leases, crash lease reclamation, and persistent cross-batch state), `SentinelWorker`, `scripts/run_worker.py`, and `MicroBatchProcessor` (windowing, grouping, feature extraction, late/duplicate handling).
- **5-Dimensional Detection & Risk Engine (`src/sentinelagent/detection_engine.py`, `risk_engine.py`, `falkordb_graph.py`):** Behavioral, Temporal, Graph (`InteractionGraph` / `FalkorDBInteractionGraph` Cypher queries), Policy Violation, and Data Impact detectors combined by `RiskEngine` into explainable `NORMAL`, `SUSPICIOUS`, and `COLLUSIVE` classifications.
- **OPA Policy Engine (`src/sentinelagent/opa_client.py`, `policies/sentinel_policy.rego`):** Fail-closed Open Policy Agent evaluation (`MONITOR`, `MARK_SUSPICIOUS`, `QUARANTINE`, `DENY`) with strict input/output schema validation and audit logging.
- **Quarantine, Recovery & Audit (`src/sentinelagent/registry.py`, `replacement.py`, `recovery.py`, `recovery_context.py`, `persistent_audit.py`):** Persistent quarantine, atomic runtime replacement, SQLite recovery tracking, read-only verified recovery context manifests, and SHA-256 hash-chained audit logs.
- **Authenticated Dashboard/API & Benchmarking (`src/sentinelagent/dashboard.py`, `live_dashboard.py`, `runtime_server.py`, `experiments/`):** Bearer token RBAC, worker/Kafka/collusion/recovery visibility, and 6-scenario synthetic benchmarking.

## Quick Start (Windows PowerShell)

```powershell
# Install package and all extras (dev, kafka, graph)
.\.venv\Scripts\python.exe -m pip install -e ".[dev,kafka,graph]"

# Run automated tests (NO_PROXY avoids proxy interception of loopback HTTP tests)
$env:NO_PROXY = "127.0.0.1,localhost"
.\.venv\Scripts\python.exe -m pytest -v

# Run linter and dependency check
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -m pip check

# Run 6-scenario synthetic benchmark
.\.venv\Scripts\python.exe -m scripts.run_experiments --config configs\experiments\default.json --output experiment_results
```

## Documentation

- [Documentation Index](docs/README.md)
- [Implementation Status](docs/IMPLEMENTATION_STATUS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Detection Engine](docs/DETECTION_ENGINE.md)
- [Configuration](docs/CONFIGURATION.md)
- [Deployment](docs/DEPLOYMENT.md)
- [Testing](docs/TESTING.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)
