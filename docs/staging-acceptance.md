# Distributed lifecycle and SQLite staging acceptance

## Lifecycle authority

```mermaid
flowchart LR
    A["Edge A"] -->|TLS admission| C["Lifecycle authority"]
    B["Edge B"] -->|TLS admission| C
    K["Validated Kafka topic"] --> C
    C --> R["Authoritative SQLite registry"]
```

The authority owns the registry used by containment and agent token checks. Each Edge calls it for fresh source and target admission. An Edge still applies its own registry, resource restrictions and request quota. Remote authorization never overrides a local denial.

1. Provision certificate trust and set `SENTINEL_LIFECYCLE_SERVICE_TOKEN` to the same protected service credential on the authority and trusted Edge hosts. Use a URL-safe random value of at least 32 characters. The authority also needs the runtime credential key, viewer and operator passwords, and its own isolated state directory. Edge hosts use their own distinct local directories and do not receive the runtime credential key.
2. Run the authority with `--serve-lifecycle-authority`, TLS certificate flags, and its agent configuration. For authoritative OPA containment from Kafka, also set `--opa-url` and `--kafka-consumer-config` on the same process. It polls Kafka and applies policy on the registry's owning thread.
3. Run each follower with `--lifecycle-url https://authority.example`, `--lifecycle-ca <CA PEM>` if a private CA is used, its own TLS configuration and local agent roster. Use the authority to issue agent tokens. The normal operator HTTP endpoint still requires the source token.
4. Rotate tokens through the authority using the existing local issuance workflow. Stop that state owner before changing the SQLite registry through the issuance CLI, then restart it. Edges fail closed during the outage and use the new credential state automatically after it returns. Containment enacted by the live coordinator is reflected on the next admission call.

Followers use the current authority decision for each admission. Already-admitted work can finish. Provision newly replaced runtime identities on the Edge hosts before they can execute new requests. This design uses a single authoritative writer. Production high availability needs a separate authority failover plan.

## Staging checks

From the repository root in the project environment:

```powershell
python -m pytest -q tests/test_sqlite_staging_acceptance.py tests/test_architecture_paths.py tests/test_labeled_benchmark.py
```

- The TLS test starts two separate HTTP Edge servers backed by different SQLite registry files. After the authority rotates a token, both reject the old token and accept the new one. Both deny a quarantined target while their local copies still show it active. When the authority goes offline, both stop admitting requests.
- The application test commits data to an isolated SQLite source database, observes its SHA-256 version, and records a real read of that version. It closes SentinelAgent with the read batch in flight, reopens the same isolated state, retries the data observation and verifies a single read linked to the original write. The audit chain verifies after recovery.
- The optional LangGraph regression resumes a persisted workflow in a new process with explicit approval. It also verifies that a completed workflow cannot resume a second time.

## Separate detection benchmark

Use the fixed staging cases under `benchmarks/staging-v1`. The existing seeded experiment runner continues to work independently.

```powershell
python -m scripts.run_labeled_benchmark --events benchmarks/staging-v1/events.jsonl --labels benchmarks/staging-v1/labels.jsonl --output staging-benchmark.json
```

The corpus contains 34 telemetry records and 20 annotated runtime cases. The annotation rubric uses intended business behavior and staging policy, independently of the detector predictions. The cases cover expected traffic, expired approvals, rollout misconfiguration, unauthorized operations and a stale version write. The benchmark uses locally authored scenarios and annotations. External review and production observations remain pending.

The scorer runs the existing detector on each isolated event case before opening the label file. The label field is `positive`. The report records input hashes, the confusion matrix, precision, recall, specificity, F1, accuracy and false-positive rate. A regression reverses every label and verifies that predictions stay identical.
