# SentinelAgent Architecture

## 1. Overview

SentinelAgent is a multi-agent security monitoring, detection, enforcement, and recovery framework. It separates fast inline request authorization at the **Sentinel Edge** from asynchronous micro-batch detection, risk classification, OPA policy evaluation, and controlled recovery.

## 2. Target & Implemented Architecture

```text
DATA SOURCES / CLIENT REQUESTS
    |
    v
KAFKA DURABLE EVENT STREAM (KafkaEventPublisher / KafkaEventConsumer)
    |  - Topic: sentinel.events, partition key: edge_id
    |  - Durable SQLite staging (PersistentEventStream) before manual offset commit
    |  - Poison/schema/receipt-conflict quarantine -> SQLite + audit + sentinel.events.dlq
    v
LANGGRAPH-BASED AGENT ORCHESTRATOR (LangGraphAgentOrchestrator)
    |  - StateGraph workflow + SqliteCheckpointSaver
    |  - Resolves non-empty edge_id on all orchestration & approval events
    |  - Preserves request_id, trace_id, workflow_id, retries, cancellation
    v
SENTINEL EDGE SECURITY LAYER (SentinelEdge + InteractionGateway + InteractionStore)
    |  - Bidirectional request & RETURN_RESPONSE checks
    |  - LogicalEdgeContext, parent_event_id/root_event_id lineage, replay guard
    |  - AgentExecutor token-enforced gateway mediation (GatewayBypassError)
    |  - AES-256-GCM encrypted InteractionStore + Ed25519 ApprovalSecurityEngine
    v
DISTRIBUTED SENTINEL WORKERS (SharedCoordinationStore + SentinelWorker)
    |  - SQLite WAL multi-process registration, heartbeats, per-edge_id leases
    |  - Crash lease reclamation, worker timing metrics, applied batch hydration
    v
MICRO-BATCH PROCESSOR (MicroBatchProcessor)
    |  - Worker-integrated feature extraction, deduplication, (edge_id, timestamp) sort
    |  - Count / max_wait_seconds triggers, late-event watermarking, incomplete flush
    v
SENTINEL COORDINATOR (AnalysisPipeline + CrossBatchAnalyzer)
    |  - Startup hydration from SharedCoordinationStore + queue reconciliation
    |
    v
MULTIDIMENSIONAL DETECTION ENGINE (MultidimensionalDetectionEngine)
    |  1. BehavioralDetector
    |  2. TemporalDetector
    |  3. GraphDetector (InteractionGraph / FalkorDBInteractionGraph)
    |  4. PolicyViolationDetector
    |  5. DataImpactDetector
    v
RISK ENGINE (RiskEngine -> NORMAL | SUSPICIOUS | COLLUSIVE)
    |
    v
OPA POLICY ENGINE (OPAPolicyEngine + policies/sentinel_policy.rego)
    |  - Fail-closed HTTP evaluation: MONITOR | MARK_SUSPICIOUS | QUARANTINE | DENY
    v
AUDIT, ALERTS AND CONTROLLED RECOVERY
    |-- PolicyEnforcer -> AgentRegistry.quarantine() -> RuntimeReplacementManager
    |-- PipelineRecoveryManager (SQLite persisted recovery state)
    |-- VerifiedRecoveryContextBuilder (read-only redacted context manifest)
    |-- PersistentAuditTrail (SHA-256 hash-chained SQLite audit log)
    +-- Dashboard / Runtime API (LiveDashboardSnapshotProvider + token/RBAC auth)
```

## 3. Infrastructure Reality vs. Optional Local Fallbacks

| Component | Production / Distributed Backend | Local / Fallback Mode |
|---|---|---|
| Event Stream | Apache Kafka (`confluent-kafka`, `KafkaEventPublisher`/`KafkaEventConsumer`) | `PersistentEventStream` (SQLite) or `EventStream` (in-memory) |
| Orchestration | `LangGraphAgentOrchestrator` (`langgraph` `StateGraph` + `SqliteCheckpointSaver`) | `LocalAgentOrchestrator` (`orchestrator_backend="local"`) |
| Worker Coordination | `SharedCoordinationStore` (SQLite WAL multi-process leases) | Single-process `AnalysisPipeline` |
| Graph Analysis | `FalkorDBInteractionGraph` (`falkordb` Cypher queries) | In-memory `InteractionGraph` |
| Policy Evaluation | `OPAPolicyEngine` (HTTP REST to OPA + Rego policies) | Local Python `PolicyEngine` |
| Storage & Audit | SQLite (`AgentRegistry`, `PersistentAuditTrail`, `InteractionStore`, `PipelineRecoveryManager`) + `ArchiveManager` (Filesystem or S3) | In-memory where `database_path=None` |
