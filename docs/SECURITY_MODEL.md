# SentinelAgent Security Model

## 1. Identity & Authorization

- **Logical vs. Runtime Identity:** `AgentRegistry` (`src/sentinelagent/registry.py`) separates stable logical roles (`logical_agent_id`) from ephemeral runtime instances (`runtime_agent_id`). At most one runtime per `logical_agent_id` may be `ACTIVE`.
- **Registry Enforcement:** `SentinelEdge` checks that both source and target runtimes exist, are `ACTIVE`, that `requested_permission` is in `source.permissions`, and that `target.logical_agent_id` is in `source.allowed_targets`.
- **Spoofing & Integrity:** When `source_logical_id` / `target_logical_id` are present on `EdgeRequest`, `SentinelEdge` verifies them against the registry. Optional `sender_auth_secret` enforces constant-time HMAC-SHA256 `sender_token` verification.

## 2. Gateway Mediation & Bypass Prevention

- **Bidirectional Mediation:** `InteractionGateway.exchange()` validates `EdgeRequest`, verifies canonical SHA-256 `payload_hash`, encrypts payloads before execution, enforces `SentinelEdge` on the forward request, executes the target handler, encrypts the response, and enforces `SentinelEdge` on `RETURN_RESPONSE` before delivering any response to the caller.
- **No Unmediated Execution:** `LocalSentinelRuntime` configures `AgentExecutor(..., require_gateway_authorization=True)`. Direct calls to `executor.execute()` without a single-use token issued by `InteractionGateway` or trusted orchestrator ingress raise `GatewayBypassError`.

## 3. Replay Protection

- **Edge Replay Guard:** `SentinelEdge` tracks processed `request_id` values (in memory and optionally in SQLite `edge_seen_requests`), rejecting duplicate `request_id` submissions with `DENY` and emitting a `POLICY_VIOLATION` (`REPLAY_REJECTED`) event.
- **Cryptographic Approval Replay Guard:** `ApprovalSecurityEngine` (`src/sentinelagent/approval_security.py`) verifies Ed25519 issuer signatures, binds `request_id`, `trace_id`, `subject_runtime_id`, and `operation_hash`, enforces time validity windows, and persists consumed `approval_id` values in SQLite `consumed_approvals`.

## 4. Payload Protection & Tamper-Evident Audit

- **Encrypted Interaction Storage:** `InteractionStore` (`src/sentinelagent/interaction_store.py`) redacts sensitive keys (`password`, `secret`, `token`, `credential`, `api_key`, `private_key`, etc.) and encrypts snapshots with AES-256-GCM bound to interaction metadata and transport hashes via AAD.
- **Hash-Chained Audit Trail:** `PersistentAuditTrail` (`src/sentinelagent/persistent_audit.py`) stores metadata-only audit events in SQLite WAL with a SHA-256 hash chain (`verify_integrity()`). Note: hash chaining is tamper-evident, not immutable against privileged host filesystem access.

## 5. Fail-Closed Policy Evaluation (OPA)

- `OPAPolicyEngine` (`src/sentinelagent/opa_client.py`) strictly validates both policy inputs and OPA JSON outputs.
- When OPA is unreachable, times out, returns HTTP errors, or returns malformed/contradictory JSON, `OPAPolicyEngine` audits `OPA_EVALUATION_FAILED` and fails closed to `PolicyAction.DENY` (`allowed=False`).

## 6. Quarantine, Replacement & API Access Control

- **Quarantine:** `AgentRegistry.quarantine()` blocks new handler starts immediately (`AgentExecutionNotAllowedError`), waits for in-flight executions to finish, and keeps quarantined records preserved for forensic review.
- **Replacement & Recovery:** `RuntimeReplacementManager` provisions fresh `runtime_agent_id` and `credentials_reference`. `PipelineRecoveryManager` persists recovery states (`PENDING`, `RECOVERING`, `RECOVERED`, `FAILED`) in SQLite. `VerifiedRecoveryContextBuilder` builds read-only, audit-verified manifests without replaying untrusted operations.
- **HTTP API Auth/RBAC:** `dashboard.py` and `runtime_server.py` support Bearer token authentication (`SENTINEL_API_TOKEN`, `SENTINEL_ADMIN_TOKEN`) and fail-closed non-loopback enforcement (`SENTINEL_REQUIRE_AUTH=true` or non-loopback `--host` in `run_audited_runtime.py`). Privileged endpoints (`/api/admin/resume-recovery`, `/api/admin/run-benchmarks`) always fail closed (`403`) unless an `admin_token` is configured and presented, and `401`/`403` rejections are audited as `HTTP_REQUEST_REJECTED`.
