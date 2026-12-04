# SentinelAgent architecture implementation

Each row tracks a component in the supplied target architecture. The supported deployment topology has multiple intake workers and one aggregate coordinator per tenant. Live data producers and deployed infrastructure need validation in their actual environment.

| Architecture component | Implemented path | Remaining acceptance work |
| --- | --- | --- |
| Data sources and external events | Trusted local message files, in-process data adapter contract, authenticated Edge API, and Kafka intake | Real application connectors and an independently labeled workload |
| LangGraph orchestration | `CheckpointWorkflow` runs local ingest, operator review, and gateway validation as graph stages. Application state is encrypted in SQLite. A changed ingest runtime cannot reuse its staged output. | Additional source/model/tool adapters and failure recovery for side-effecting external stages |
| Sentinel Edge | Registry identity, state, permission and target checks, optional request authentication, exact action/resource allowlists, quotas and four decisions | Cross-node hardening of runtime identity and quotas |
| Event transport | SQLite durable intake, Kafka export cursor, raw and validated Kafka topics, stable edge keys and consumer groups | Broker-cluster failover, backlog stress and operator handling of malformed messages |
| Distributed workers | Partitioned workers validate event envelopes, forward to Kafka and commit on delivery. The coordinator deduplicates by stable receipt. | Distributed aggregate/containment state and production monitoring of rebalances and lag |
| Micro-batches | Count-or-time triggering, stable batch identities, durable replay and restart reconstruction | Event-time watermark policy and benchmarks on late/out-of-order workloads |
| Behavior and temporal evidence | Existing event rates, activity windows, counts and approval observations | Per-agent baselines, temporal calibration, and independent acceptance data |
| Graph and collusion evidence | In-process directed graph, cross-batch pair/group evidence and separate collusion classifications | External graph persistence remains optional. An operator still needs representative acceptance evidence for coordinated events. |
| Data impact | `DATA_READ` and `DATA_WRITE` evidence links completed operations to observed resource versions, previous writes, and unusual parent relationships | Connect each real data store transaction to the trusted recorder and validate downstream impact |
| Risk engine | Separate observed graph evidence and alerting based on Edge denials or repeated approval denials | Calibrated confidence, broader evidence fusion and validated data/temporal risk scoring |
| Policy and enforcement | Local monitor path plus OPA's versioned action contract. A policy decision can quarantine or mark an explicitly listed runtime with security evidence. | Approval management and policy distribution for a real deployment. Outages leave batches available for retry. |
| Replacement and credentials | New runtime identity and credential reference, central active-state and per-runtime token checks, token rotation, and cross-host revocation through quarantine | Authority failover and external secret-manager rotation |
| Recovery | Persistent lifecycle records, explicit checkpoint review, replay-safe request identity and historical evidence reconstruction | Recovery of real external side effects and an operator procedure for ambiguous writes |
| Dashboard and audit | TLS viewer/operator roles, source-bound agent tokens, durable batch policy summaries, recent provenance, audit hash chain | External audit anchoring, persistent monitoring and backup/rollback procedures |

## Checkpointed workflow

Install the optional runtime with `python -m pip install -e ".[workflow]"`. Provision separate 32-byte hexadecimal keys in `SENTINEL_INTERACTION_ENCRYPTION_KEY` and `SENTINEL_WORKFLOW_KEY`. Keep the state directory private. Run the commands against the same state directory.

```powershell
python scripts/run_audited_runtime.py --state-dir .sentinel-state --start-workflow input.txt --workflow-id review-001
python scripts/run_audited_runtime.py --state-dir .sentinel-state --resume-workflow review-001 --workflow-decision allow
```

Use `deny` to resolve a checkpoint without gateway execution. Each workflow ID is single-use. A subsequent invocation can resume an interrupted review from SQLite. After validation has started, restart never automatically replays it. Inspect the audit trail and interaction record if execution stopped after approval.

## Edge policy and runtime identity

Pass `--edge-rules rules.json` to the audited runner to configure exact resource and action allowlists per permission or a fixed per-runtime request quota. For example, use `{"allowed_actions":{"message:send":["SEND_MESSAGE"]},"max_requests":30,"window_seconds":60}`. An excluded action/resource gets `RESTRICT`. An exhausted quota gets `THROTTLE` and a later attempt can be evaluated after the window resets. Both outcomes are published without calling the target handler.

Use organization-provisioned TLS certificates and separate passwords in `SENTINEL_VIEWER_PASSWORD` and `SENTINEL_OPERATOR_PASSWORD`. Set a third independent 32-byte hex key in `SENTINEL_RUNTIME_CREDENTIAL_KEY`. Keep these values out of Git and logs. A non-loopback listener requires TLS, dashboard role authentication, and agent credential verification. Viewer credentials can read the dashboard. Edge POSTs require the operator role and a valid `X-Sentinel-Agent-Token` for the source runtime.

```powershell
python scripts/run_audited_runtime.py --state-dir .sentinel-state --issue-runtime-token runtime-A-001 --runtime-token-out agent-A.token
python scripts/run_audited_runtime.py --state-dir .sentinel-state --host 127.0.0.1 --tls-cert server.crt --tls-key server.key
```

Stop the runtime's state owner before running local credential issuance/rotation commands against its registry. Add `--rotate-runtime-token` and select a new token file to replace a runtime token. Transfer tokens through the deployment's secret channel and apply filesystem ACLs on Windows. The registry stores credential references. A quarantined runtime's token fails verification, and its replacement can receive a token for its new identity.

## OPA policy

Run OPA with `policy/sentinel.rego` on a private trusted endpoint. Configure `--opa-url` to use that origin. The runtime evaluates `data.sentinel.policy.decisions` using risk levels, scores and reason codes, and requires one action per submitted runtime plus a policy revision. The bundled rule monitors by default. Trusted policy data can supply `sentinel_operator_actions` mapping runtime IDs to approved containment actions. A runtime must also have medium or high security evidence for containment. Manage write access to the policy endpoint and policy data separately.

## Data lineage

A trusted adapter first obtains an allowed `data:read` or `data:write` Edge decision, completes the actual operation, and calls `record_data_operation` with the observed SHA-256 version. Writes may include a parent version. Use unique request IDs and opaque resource IDs. The dashboard provides recent observations, and SQLite keeps the durable evidence for reconstruction.

## Kafka export and coordination

Start `run_audited_runtime.py --state-dir .sentinel-state --kafka-export-config producer.json` as a separate process beside the audited runtime. Configure `bootstrap_servers`, `topic` and TLS `connection_options`. The exporter reads committed events from the audit database and advances its own cursor only after Kafka reports successful delivery. Back up the cursor alongside the source database. Use a separate state directory for the coordinator, with one owner of aggregate state.

See [audited runtime operations](audited-runtime-operations.md) for Kafka worker and coordinator commands. See [staging acceptance](staging-acceptance.md) for the TLS lifecycle authority, isolated SQLite recovery test, and separate labeled benchmark.
