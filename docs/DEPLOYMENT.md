# SentinelAgent Deployment Guide

## 1. Local Python Setup (Windows PowerShell)

```powershell
# 1. Create / activate virtual environment and install dependencies
.\.venv\Scripts\python.exe -m pip install -e ".[dev,kafka,graph]"

# 2. Copy environment template and set secrets locally (never commit .env)
Copy-Item .env.example .env
# Generate a 64-hex-char AES-256-GCM key in PowerShell:
$bytes = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes); ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
```

## 2. Docker Compose Infrastructure (Kafka, FalkorDB, OPA, Coordinator, Workers)

> **Note:** Docker / Docker Compose must be installed on the host. Neither `docker` nor `opa` was present on this development host during verification, so live container startup should be verified in a Docker-enabled environment.

```powershell
# Start Kafka, FalkorDB, OPA, Coordinator, and 2 Sentinel Workers
# Coordinator runs with SENTINEL_WORKER_DISPATCH=true, OPA_URL=http://opa:8181,
# FALKORDB_HOST=falkordb, and KAFKA_BOOTSTRAP_SERVERS=kafka:9092
# (Host clients connecting to Kafka from outside Docker use localhost:29092)
docker compose up -d --build --scale sentinel-worker=2

# Check container health
docker compose ps

# Inspect logs
docker compose logs -f sentinel-coordinator sentinel-worker

# Stop all services (keep volumes)
docker compose down

# Stop all services and remove persistent volumes
docker compose down -v
```

## 3. Running Components Locally in PowerShell

```powershell
# 1. Start the audited runtime + LangGraph orchestrator + authenticated HTTP API
$env:SENTINEL_ORCHESTRATOR_BACKEND = "langgraph"
$env:SENTINEL_API_TOKEN = "replace-with-local-reader-token"
$env:SENTINEL_ADMIN_TOKEN = "replace-with-local-admin-token"
# Validate .env / auth configuration without starting HTTP server or exposing secrets:
.\.venv\Scripts\python.exe .\scripts\run_audited_runtime.py --check-env
.\.venv\Scripts\python.exe .\scripts\run_audited_runtime.py --state-dir .sentinel-state --host 127.0.0.1 --port 8765
# (Automatically loads missing env vars from .env by default; pass --no-env-file or --env-file <path> to customize.)

# 2. Start independent worker processes (separate PowerShell terminals)
.\.venv\Scripts\python.exe .\scripts\run_worker.py --worker-id worker-1 --coordination-db .sentinel-state\coordination.sqlite3 --concurrency 2
.\.venv\Scripts\python.exe .\scripts\run_worker.py --worker-id worker-2 --coordination-db .sentinel-state\coordination.sqlite3 --concurrency 2

# 3. Optional: Run Kafka intake coordinator from environment variables
$env:KAFKA_BOOTSTRAP_SERVERS = "localhost:9092"
$env:KAFKA_TOPIC = "sentinel.events"
$env:KAFKA_CONSUMER_GROUP = "sentinelagent-coordinator"
.\.venv\Scripts\python.exe .\scripts\run_audited_runtime.py --state-dir .sentinel-coordinator --kafka-from-env

# 4. Run benchmarks across all 6 synthetic scenarios
.\.venv\Scripts\python.exe -m scripts.run_experiments --config configs\experiments\default.json --output experiment_results
```

## 4. Troubleshooting

- **Loopback HTTP tests blocked by proxy:** Set `$env:NO_PROXY = "127.0.0.1,localhost"` before running pytest or local `curl` / `Invoke-RestMethod` commands.
- **Kafka coordinator exits on missing driver:** Install optional Kafka dependency via `pip install -e ".[kafka]"` or `pip install -r requirements-kafka.txt`.
- **OPA fail-closed `DENY` responses:** Verify `OPA_URL` is reachable and `policies/sentinel_policy.rego` is mounted at `/policies`.
- **Admin endpoint returns `403 admin_operations_disabled`:** Set `SENTINEL_ADMIN_TOKEN` and pass `Authorization: Bearer <token>`.
