# SentinelAgent Event Schema

This document summarizes the canonical SentinelAgent security event envelope. See [event-schema.md](event-schema.md) for the original baseline field specification and examples.

## Core Envelope Fields

- `event_id`: Unique event identifier (`request_id` for edge requests; `<request_id>:response` for reverse responses; UUID for lifecycle/orchestration/failure events).
- `event_type`: `INTER_AGENT_REQUEST`, `INTER_AGENT_RESPONSE`, `APPROVAL_VERIFICATION`, `POLICY_VIOLATION`, `OPA_POLICY_EVALUATION`, `OPA_EVALUATION_FAILED`, `ORCHESTRATION_*`, `AGENT_EXECUTION_FAILED`, `AGENT_EXECUTION_TIMEOUT`, `BATCH_SECURITY_DECISIONS`, etc.
- `schema_version`: `"1.0"`.
- `timestamp`: Timezone-aware UTC ISO-8601 timestamp.
- `edge_id`: Logical communication edge identifier (also used as Kafka partition key).
- `request_id` / `trace_id`: Request and distributed trace correlation IDs.
- `parent_event_id` / `root_event_id` / `attempt`: Explicit lineage links across request -> `RETURN_RESPONSE` -> retries -> failures.
- `source_agent` / `target_agent`: `{ "logical_id": ..., "runtime_id": ..., "status": ... }`.
- `action` / `requested_permission` / `resource_id` / `payload_hash`.
- `authorization`: `{ "requested_permission", "allowed", "policy_id", "decision_reason" }`.
- `decision` / `decision_reason`.
- `logical_edge_context`: Full serialized `LogicalEdgeContext` record (`operation`, `authorized`, `policy_decision`, `communication_outcome`, lineage, and timestamps).
