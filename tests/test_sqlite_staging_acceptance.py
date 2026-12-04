"""Accept lineage and recovery against real SQLite application operations."""

import hashlib
import json
import sqlite3
from contextlib import closing

from scripts.run_audited_runtime import AuditedLocalSentinelRuntime
from sentinelagent.models import AgentRecord, EdgeDecision, EdgeRequest, EdgeResult
from sentinelagent.persistent_audit import PersistentAuditTrail
from sentinelagent.registry import AgentRegistry


def test_committed_application_write_and_read_survive_restart(tmp_path):
    source_path = tmp_path / "application.sqlite3"
    registry_path = tmp_path / "registry.sqlite3"
    audit_path = tmp_path / "audit.sqlite3"

    def request(request_id, permission):
        return EdgeRequest(
            request_id, "staging-trace", "staging-edge", "writer", "store",
            permission.upper(), permission, resource_id="document-1",
        )

    def process(runtime):
        while runtime.process_pending_events() is not None:
            pass

    with (
        closing(sqlite3.connect(source_path)) as application,
        AgentRegistry(registry_path) as registry,
        PersistentAuditTrail(audit_path) as audit,
    ):
        application.execute("CREATE TABLE documents (id TEXT PRIMARY KEY, body BLOB NOT NULL)")
        application.execute("CREATE TABLE observations (request TEXT, hash TEXT)")
        for runtime_id, grants, targets in (
            ("writer", {"data:write", "data:read"}, {"store"}),
            ("store", set(), set()),
        ):
            registry.register(AgentRecord(
                runtime_id, runtime_id, "worker", "1", grants, targets
            ))
            registry.activate(runtime_id)

        runtime = AuditedLocalSentinelRuntime(registry, audit, batch_size=1)
        try:
            allowed_write = runtime.pipeline.handle_edge_request(request("write-1", "data:write"))
            assert allowed_write.decision is EdgeDecision.ALLOW
            with application:
                application.execute(
                    "INSERT INTO documents VALUES (?, ?)", ("document-1", b"committed staging data")
                )

            body = application.execute(
                "SELECT body FROM documents WHERE id = ?", ("document-1",)
            ).fetchone()[0]
            version = hashlib.sha256(body).hexdigest()
            runtime.record_data_operation(allowed_write, version_hash=version)
            process(runtime)
            assert runtime.pipeline.snapshot()["data_lineage"]["observed_heads"] == {
                "document-1": version
            }

            allowed_read = runtime.pipeline.handle_edge_request(request("read-1", "data:read"))
            assert allowed_read.decision is EdgeDecision.ALLOW
            with application:
                observed = application.execute(
                    "SELECT body FROM documents WHERE id = ?", ("document-1",)
                ).fetchone()[0]
                application.execute("INSERT INTO observations VALUES (?, ?)", (
                    json.dumps(allowed_read.event), hashlib.sha256(observed).hexdigest()
                ))
            runtime.record_data_operation(allowed_read, version_hash=version)
            in_flight = runtime.pipeline.event_stream.consume_batch(2)
            assert [event["event_id"] for event in in_flight] == ["read-1", "data:read-1"]
        finally:
            runtime.close()

    with (
        closing(sqlite3.connect(source_path)) as application,
        AgentRegistry(registry_path) as registry,
        PersistentAuditTrail(audit_path) as audit,
    ):
        runtime = AuditedLocalSentinelRuntime(registry, audit, batch_size=1)
        try:
            stored, digest = application.execute("SELECT request, hash FROM observations").fetchone()
            runtime.record_data_operation(
                EdgeResult(EdgeDecision.ALLOW, "authorized", json.loads(stored)),
                version_hash=digest,
            )
            process(runtime)
            lineage = runtime.pipeline.snapshot()["data_lineage"]
            assert [entry["event_id"] for entry in lineage["operations"]] == [
                "data:write-1", "data:read-1",
            ]
            assert lineage["operations"][1]["predecessor_event_id"] == "data:write-1"
            assert lineage["observed_heads"] == {"document-1": digest}
            records = audit.list_recent(limit=100)
            assert sum(entry["event_type"] == "DATA_READ" for entry in records) == 1
            assert audit.verify_integrity()
            assert runtime.pipeline.event_stream.size() == 0
        finally:
            runtime.close()
