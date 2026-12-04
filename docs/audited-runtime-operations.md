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

### Partitioned intake workers

Use a raw topic with one partition per intended worker slot and a separate validated topic. Start workers with a shared consumer group so Kafka assigns each raw partition to one worker. Give raw producers access to publish only to the raw topic and workers access to read the raw topic and publish to the validated topic. Configure the coordinator to read the validated topic using a separate group.

```powershell
python scripts/run_audited_runtime.py --kafka-worker-config worker.json
python scripts/run_audited_runtime.py --state-dir .sentinel-coordinator --config agents.json --kafka-consumer-config coordinator.json
```

Worker configuration has the same keys as the coordinator, with an additional `output_topic` for the validated topic. Start worker processes separately. Each worker validates the event version and partition key, waits for the downstream Kafka delivery report and then commits the input offset. If the process stops after forwarding but before committing, the coordinator deduplicates the redelivery from its persisted receipts. A malformed event stops its worker with the offset uncommitted so operators can investigate the input.

Run one active coordinator per tenant/topic. SQLite is its evidence store. Starting with the same database restores cross-batch detection from acknowledged batches without running historical handlers or enforcement. Pending events still go through normal processing. Keep acknowledged rows for as long as you need their detection history. Restoration time grows with retained history. Worker intake scales by partition while aggregate detection remains in the coordinator.

### Secured-broker validation

For a disposable Kafka broker with client certificates required, use a test configuration with `bootstrap_servers` and `connection_options`. Supply `security.protocol: ssl`, `ssl.ca.location`, `ssl.certificate.location` and `ssl.key.location` inside the connection options. The test principal needs topic creation and deletion permission. The integration test creates temporary topics, confirms a client without its certificate cannot authenticate, exercises two worker partitions, and checks duplicate delivery and restart restoration.

```powershell
$env:SENTINEL_KAFKA_TEST_CONFIG = "$PWD\kafka-test.json"
python -m pytest -q tests/test_secured_kafka_integration.py
```

## Evaluation

```powershell
python -m scripts.run_experiments --config configs/experiments/default.json --output experiment_results
```

The default configuration runs 15 seeded scenario repetitions and writes aggregate JSON and CSV. Use `--events` to change the request count per run. Rows include edge decisions that matched fixture expectations, processed event throughput, and runtime-level precision, recall, F1 and false-positive rate. If a metric has no applicable denominator, its value is empty in CSV and null in JSON. An alert means the runtime received a cumulative medium or high risk score in a batch. A positive label means the fixture marks at least one request from that runtime. Those labels describe synthetic fixtures. They do not establish cryptographic verification or real data impact.

The live and evaluation pipelines place routine graph patterns in diagnostic evidence and raise alerts for Edge permission or target denials and repeated security-related approval denials. The default local policy monitors these alerts. The coordination fixture runs signed operations through the actual approval verifier with an explicitly restricted scope and queues the resulting decisions alongside Edge telemetry. Fixture labels and live independent acceptance data measure different workloads.
