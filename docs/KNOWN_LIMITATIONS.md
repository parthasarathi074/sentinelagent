# SentinelAgent Known Limitations

1. **External Infrastructure Not Verified Live in Current Host Environment:**
   - `docker`, `docker-compose`, and `opa` binaries are not installed on the current development host.
   - `confluent-kafka` and `falkordb` drivers are installed and tested against simulated/mocked transport/Cypher layers, and `OPAPolicyEngine` is tested over real loopback HTTP against an OPA-compatible test server; however, live integration tests against running Kafka, FalkorDB, and OPA containers remain **skipped** until run in a Docker-enabled environment.
2. **Distributed Coordination Uses SQLite WAL:**
   - `SharedCoordinationStore` provides real multi-process coordination across workers on a shared host/volume via SQLite WAL + `BEGIN IMMEDIATE` leases. Multi-node distributed deployment across separate hosts without shared storage requires replacing or fronting `SharedCoordinationStore` with an external distributed store (e.g., PostgreSQL/Redis) or relying exclusively on Kafka consumer-group partitioning + external state store.
3. **Synthetic Benchmark Ground Truth:**
   - Benchmark precision/recall/F1/FPR metrics come from deterministic synthetic scenario fixtures (`ScenarioId`), not independent real-world multi-agent attack datasets.
4. **Local HTTP Server Single-Process Scope:**
   - `_RuntimeHTTPServer` in `runtime_server.py` runs single-threaded for SQLite safety in local development. Production deployments require TLS termination, reverse-proxy rate limiting, and horizontal API scaling.
5. **Audit Hash Chain Properties:**
   - `PersistentAuditTrail` uses a SHA-256 hash chain that is tamper-evident, not immutable against an adversary with write access to the SQLite database file.
6. **Legacy Helper Files in Root Directory:**
   - Historical incremental patch scripts (`apply_*.py`) and `.bak` files from prior development commits remain in the repository root and `src/`/`scripts/`/`tests/` to preserve repository history without unauthorized deletions.
