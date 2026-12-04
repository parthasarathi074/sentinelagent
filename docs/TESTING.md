# SentinelAgent Testing & Verification Guide

## 1. Test Commands (Windows PowerShell)

```powershell
# Run full automated test suite (bypass local proxy for loopback HTTP tests if needed)
$env:NO_PROXY = "127.0.0.1,localhost"
.\.venv\Scripts\python.exe -m pytest -v

# Run linter
.\.venv\Scripts\ruff.exe check .

# Verify installed dependency tree
.\.venv\Scripts\python.exe -m pip check

# Build distribution wheel
.\.venv\Scripts\python.exe -m pip wheel . --no-deps --wheel-dir "$env:TEMP\sentinelagent-wheel-check"
```

## 2. Test Categories

| Category | Test File(s) | Verification Mode |
|---|---|---|
| Core registry, runtime, store, audit, recovery | `test_registry.py`, `test_agent_runtime.py`, `test_interaction_store*.py`, `test_persistent_audit*.py`, `test_recovery*.py`, `test_replacement.py`, `test_archive.py` | Unit & SQLite integration |
| LangGraph orchestration | `test_langgraph_orchestrator.py`, `test_live_orchestrator.py`, `test_approved_operation_workflow.py` | Real `langgraph` `StateGraph` + SQLite checkpoint recovery |
| Sentinel Edge security layer | `test_edge_security_layer.py`, `test_edge.py`, `test_interaction_gateway.py`, `test_runtime_interactions.py` | Spoofing, replay, lineage, bypass prevention |
| Kafka transport | `test_kafka_adapter.py`, `test_kafka_integration.py` | Simulated unit tests + conditional live broker test (skipped when broker unavailable) |
| Distributed workers & micro-batch | `test_distributed_workers.py`, `test_micro_batch.py`, `test_batch_worker.py`, `test_cross_batch.py` | Multi-thread + real multi-process OS subprocess workers (`scripts/run_worker.py`) |
| 5D detection, Risk Engine & FalkorDB | `test_multidimensional_detection.py`, `test_analysis.py`, `test_behavioral_detection.py`, `test_interaction_graph.py`, `test_collusion.py` | Unit + simulated Cypher + conditional live FalkorDB test (skipped when server unavailable) |
| OPA policy engine | `test_opa_policy.py`, `test_policy.py`, `test_policy_enforcer.py` | Loopback HTTP OPA server + fail-closed tests + conditional live OPA test |
| End-to-end, Auth API & Benchmarking | `test_end_to_end_system.py`, `test_dashboard.py`, `test_live_dashboard.py`, `test_runtime_server.py`, `test_experiments.py` | Full integrated flow + HTTP RBAC + 6-scenario benchmark |

## 3. Synthetic Benchmark Results & Limitations

Executed via:

```powershell
.\.venv\Scripts\python.exe -m scripts.run_experiments --config configs\experiments\default.json --output "$env:TEMP\sentinelagent-bench-check" --events 20
```

Dataset & scope: 6 synthetic scenarios (`ScenarioId`), 5 agents, 5 seeded repetitions each (`seeds 42..46`, 30 total runs, 20 requests/run):

| Scenario | Runs | Avg Throughput (events/sec) | Avg Batch p50 (ms) | Recall Range (Runtime-level) | Observed Notes |
|---|---:|---:|---:|---|---|
| `normal_operation` | 5 | 2585.0 | 4.165 | N/A | FPR 0.60–1.00 (100ms synthetic traffic across 5 agents triggers repeated-edge `MEDIUM` heuristic & short-window burst detector) |
| `unauthorized_access` | 5 | 2613.2 | 4.098 | 1.00 | Edge `DENY` + `PolicyViolationDetector` detected all malicious runtimes |
| `coordinated_false_approval` | 5 | 3356.7 | 3.175 | 0.60–1.00 | Synthetic approval workload without signed `APPROVAL_VERIFICATION` events relies on interaction/temporal/graph signals |
| `data_poisoning_propagation` | 5 | 2840.7 | 3.693 | 1.00 | `DataImpactDetector` + `GraphDetector` detected all participating runtimes |
| `suspicious_communication` | 5 | 2411.5 | 4.344 | 0.60–1.00 | Triggered `BehavioralDetector` + `GraphDetector` |
| `low_intensity_coordination` | 5 | 1969.8 | 5.399 | 0.60–1.00 | 5-second synthetic interval detected on repeated edges |

The benchmarking suite (`src/sentinelagent/experiments/*`) evaluates precision, recall, F1, false-positive rate, detection latency, processing latency (`p50`/`p95`), recovery time, and worker utilization on **seeded synthetic fixtures** (`ScenarioId`). Synthetic labels measure internal consistency against controlled attack patterns and **must not** be cited as proof of real-world or production attack detection accuracy.
