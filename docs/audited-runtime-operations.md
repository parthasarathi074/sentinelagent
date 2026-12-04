# Audited runtime operations

Run commands below from the repository root in PowerShell in the project's Python environment.

## Signed local operations

Set `SENTINEL_INTERACTION_ENCRYPTION_KEY` through your normal secret-injection method. The runtime expects 64 hexadecimal characters representing the 32-byte interaction key. Keep the state directory writable only by the SentinelAgent operator.

Create a trust configuration with one `issuers` object. Each key inside it is an issuer runtime ID. Each issuer has `public_key_hex` containing the raw Ed25519 public key as 64 hexadecimal characters, and `scopes` mapping permitted subject runtime IDs to operation-type lists. The registered issuer needs `approval:issue` and the usual gateway permission and target. Add those permissions to your own agent configuration before first registration or provision them in your existing registry. The seeder preserves existing records.

The operation file is a JSON object with `approval`, `operation`, `request_id`, and `trace_id`. The issuer calls `create_signed_approval` in its own process and serializes the approval with `dataclasses.asdict`. The exact operation and the request and trace IDs must match the signature. The local command authorizes the interaction through `message:send` and returns a metadata-only JSON decision. Exit codes are 0 for acceptance, 1 for denial, and 2 for command or input errors. Private signing keys stay with issuers.

```powershell
python scripts/run_audited_runtime.py --state-dir .sentinel-state --config agents.json --approval-config trust.json --approved-operation operation.json
```

The command uses the same durable audit and replay databases across invocations. The HTTP runtime keeps the existing Edge endpoint and does not expose approved operations. Run one process per local state directory.

## Interrupted recovery

```powershell
python scripts/run_audited_runtime.py --state-dir .sentinel-state --resume-recovery
```

This asks the persisted recovery manager to resume records marked pending or recovering. It validates registry state, prints the outcomes, and records them in the audit trail. Historical interaction data remains review-only. The batch audit now commits the policy, enforcement and recovery summary in the same SQLite transaction as the batch acknowledgment.

## Kafka intake

```powershell
python -m pip install -r requirements-kafka.txt
python scripts/run_audited_runtime.py --state-dir .sentinel-coordinator --config agents.json --kafka-consumer-config kafka.json
```

Provide `bootstrap_servers`, `group_id` and `topic` strings in `kafka.json`. Use `connection_options` for librdkafka TLS and broker authentication settings. Keep that file outside source control when it contains credentials. Configure broker ACLs for approved telemetry producers and the coordinator consumer.

Publish version `1.0` JSON objects with nonempty `event_id`, `edge_id` and `event_type`. Use `edge_id` as the Kafka key, and keep the event and IDs stable across delivery attempts. Stage and audit the event in SQLite before committing its specific Kafka offset. A repeated event on the same topic and edge is ignored on successful staging. An ID that repeats with different content halts intake without committing that offset. If intake exits unexpectedly, restart with the same SQLite state directory and Kafka consumer group.

Use one active coordinator per tenant/topic so its cross-batch evidence and recovery state have one owner. SQLite and Kafka offsets provide durable intake and retry. Cross-batch detector aggregates are still process-local. This entry point expects events from existing producers. A distributed worker pool, automatic state reconstruction, external credential rotation, LangGraph orchestration, OPA enforcement and FalkorDB storage require additional deployment work.

## Evaluation

```powershell
python -m scripts.run_experiments --config configs/experiments/default.json --output experiment_results
```

The default configuration runs 15 seeded scenario repetitions and writes aggregate JSON and CSV. Use `--events` to change the request count per run. Rows include edge decisions that matched fixture expectations, processed event throughput, and runtime-level precision, recall, F1 and false-positive rate. If a metric has no applicable denominator, its value is empty in CSV and null in JSON. An alert means the runtime received a cumulative medium or high risk score in a batch. A positive label means the fixture marks at least one request from that runtime. Those labels describe synthetic fixtures. They do not establish cryptographic verification or real data impact.
