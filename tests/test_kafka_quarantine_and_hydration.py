from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from run_live_runtime import seed_missing_agents  # noqa: E402
from sentinelagent.distributed_workers import SentinelWorker, SharedCoordinationStore  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.kafka_adapter import (  # noqa: E402
    KafkaEventConsumer,
    KafkaEventPublisher,
)
from sentinelagent.models import utc_now  # noqa: E402
from sentinelagent.opa_client import OPAConfig, OPAPolicyEngine  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.persistent_event_stream import PersistentEventStream  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.runtime_server import LocalSentinelRuntime  # noqa: E402


def _make_runtime(tmp_path: Path, **kwargs):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="kqh-test-key",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        **kwargs,
    )
    return runtime, registry, audit, store


def test_orchestrators_always_resolve_non_empty_edge_id(tmp_path: Path):
    emitted: list[dict] = []
    runtime, registry, audit, store = _make_runtime(
        tmp_path / "lg",
        orchestrator_backend="langgraph",
        orchestration_event_sink=emitted.append,
    )
    try:
        wf = runtime.run_message_workflow(
            "edge id resolution check",
            request_id="req-langgraph",
            trace_id="trace-langgraph",
        )
        assert wf.accepted is True
        assert emitted
        for ev in emitted:
            assert isinstance(ev.get("edge_id"), str) and ev["edge_id"].strip()
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinelagent.orchestrator import LocalAgentOrchestrator
    from sentinelagent.agent_runtime import AgentExecutor
    from sentinelagent.approval_security import (
        ApprovalSecurityEngine,
        create_signed_approval,
        operation_digest,
    )

    local_dir = tmp_path / "local"
    local_dir.mkdir(parents=True, exist_ok=True)
    reg2 = AgentRegistry(database_path=local_dir / "reg.sqlite3")
    seed_missing_agents(reg2, ROOT / "config" / "local-agents.example.json")
    executor2 = AgentExecutor(reg2, require_gateway_authorization=False)
    approval_events: list[dict] = []
    try:
        priv = Ed25519PrivateKey.generate()
        approver = ApprovalSecurityEngine(
            reg2,
            {"runtime-A-001": priv.public_key()},
            {"runtime-A-001": {"runtime-B-001": {"message:send"}}},
            local_dir / "replay.sqlite3",
        )
        submitted_edges: list[str | None] = []
        orch2 = LocalAgentOrchestrator(
            reg2,
            executor2,
            lambda *args, **kwargs: submitted_edges.append(kwargs.get("edge_id")) or {"ok": True},
            approval_security_engine=approver,
            approval_event_sink=approval_events.append,
        )
        op = {"operation_type": "message:send", "message": "ok"}
        _ = operation_digest(op)
        signed = create_signed_approval(
            priv,
            approval_id="app-1",
            issuer_runtime_id="runtime-A-001",
            subject_runtime_id="runtime-B-001",
            request_id="req-loc",
            trace_id="trace-loc",
            operation=op,
            issued_at="2026-01-01T00:00:00+00:00",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        orch2.run_approved_operation(
            signed,
            op,
            requested_permission="message:send",
            request_id="req-loc",
            trace_id="trace-loc",
        )
        assert approval_events
        assert isinstance(approval_events[0].get("edge_id"), str) and approval_events[0]["edge_id"].strip()
        approver.close()
    finally:
        reg2.close()


def test_kafka_poison_messages_quarantined_to_dlq_sqlite_and_committed(tmp_path: Path):
    db_path = tmp_path / "quarantine-stream.sqlite3"
    audit = PersistentAuditTrail(db_path)

    valid_evt = {
        "event_id": "evt-valid-1",
        "event_type": "INTER_AGENT_REQUEST",
        "schema_version": "1.0",
        "timestamp": utc_now(),
        "edge_id": "edge-A-B",
        "source_runtime_id": "runtime-A-001",
        "target_runtime_id": "runtime-B-001",
    }
    tampered_evt = {
        **valid_evt,
        "event_type": "TAMPERED_CONFLICT",
    }
    missing_edge_evt = {
        "event_id": "evt-no-edge",
        "event_type": "APPROVAL_VERIFICATION",
        "schema_version": "1.0",
        "timestamp": utc_now(),
    }

    class FakeMsg:
        def __init__(self, key: bytes | None, value: bytes | None, partition: int, offset: int):
            self._key = key
            self._value = value
            self._partition = partition
            self._offset = offset

        def error(self):
            return None

        def key(self):
            return self._key

        def value(self):
            return self._value

        def partition(self):
            return self._partition

        def offset(self):
            return self._offset

    class FakeConsumer:
        def __init__(self, msgs):
            self.msgs = msgs
            self.idx = 0
            self.committed = 0

        def subscribe(self, topics):
            self.topics = topics

        def poll(self, timeout):
            if self.idx >= len(self.msgs):
                return None
            msg = self.msgs[self.idx]
            self.idx += 1
            return msg

        def commit(self, *, message=None, asynchronous=False):
            self.committed += 1

        def close(self):
            pass

    dlq_records: list[tuple[bytes | None, bytes]] = []

    class FakeDLQProducer:
        def produce(self, topic, key, value, callback):
            dlq_records.append((key, value))
            callback(None, None)

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 0

    raw_msgs = [
        FakeMsg(b"edge-A-B", json.dumps(valid_evt).encode("utf-8"), 0, 0),
        FakeMsg(b"edge-bad-json", b"{not-json", 0, 1),
        FakeMsg(b"default-edge", json.dumps(missing_edge_evt).encode("utf-8"), 1, 0),
        FakeMsg(b"edge-A-B", json.dumps(tampered_evt).encode("utf-8"), 0, 2),
    ]
    fake_consumer = FakeConsumer(raw_msgs)
    consumer = KafkaEventConsumer("localhost:9092", "q-grp", "sentinel.events", consumer=fake_consumer)
    dlq_pub = KafkaEventPublisher("localhost:9092", "sentinel.events.dlq", producer=FakeDLQProducer())

    quarantined_events = []
    with PersistentEventStream(db_path, audit_trail=audit) as stream:
        staged = consumer.stage_batch(
            stream,
            max_events=10,
            quarantine_store=stream,
            dlq_publisher=dlq_pub,
            on_quarantine=quarantined_events.append,
        )
        assert staged == 1
        assert fake_consumer.committed == 4  # valid + 3 quarantined offsets committed!
        assert len(dlq_records) == 3
        assert len(quarantined_events) == 3

        rows = stream.list_quarantined_kafka_messages()
        assert len(rows) == 3
        categories = {r["category"] for r in rows}
        assert categories == {"MALFORMED_JSON", "MALFORMED_SCHEMA", "RECEIPT_CONFLICT"}
        # Re-evaluating the same partition/offset record is idempotent
        assert stream.has_quarantined_kafka_message("sentinel.events", 0, 1) is True
    audit.close()


def test_coordinator_restart_hydrates_state_and_reconciles_queue(tmp_path: Path):
    coord_path = tmp_path / "coord.sqlite3"
    stream_path = tmp_path / "stream.sqlite3"
    registry = AgentRegistry(database_path=tmp_path / "reg.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")

    opa_calls = {"count": 0}

    def fake_http(url, payload, timeout, headers):
        opa_calls["count"] += 1
        return {"result": {"action": "MARK_SUSPICIOUS", "allowed": True, "reasons": ["HYD_RULE"]}}

    opa_engine = OPAPolicyEngine(OPAConfig(url="http://127.0.0.1:8181"), registry=registry, http_post=fake_http)

    coord1 = SharedCoordinationStore(coord_path)
    stream1 = PersistentEventStream(stream_path)
    rt1 = LocalSentinelRuntime(
        registry,
        event_stream=stream1,
        coordination_store=coord1,
        dispatch_to_workers=True,
        policy_engine=opa_engine,
        batch_size=5,
    )
    # Stage an event and run a worker to produce a completed batch
    seq = stream1.publish(
        {
            "event_id": "hyd-ev-1",
            "event_type": "INTER_AGENT_REQUEST",
            "schema_version": "1.0",
            "timestamp": utc_now(),
            "edge_id": "edge-agent-A-agent-B",
            "source_runtime_id": "runtime-A-001",
            "target_runtime_id": "runtime-B-001",
            "action": "DELETE_RECORD",
            "requested_permission": "admin:delete",
            "decision": "DENY",
        }
    )
    assert seq >= 0
    assert coord1.queue_counts()["pending"] == 1
    assert stream1.size() == 0  # Reconciled when dispatched to worker queue!

    worker = SentinelWorker("hyd-worker-1", coord1, batch_size=5)
    worker.start()
    assert worker.run_until_idle() == 1
    worker.stop()

    res = rt1.poll_distributed_coordination()
    assert res is not None
    assert opa_calls["count"] == 2
    assert rt1.pipeline.metrics_snapshot()["processed"] == 1
    rt1.close()
    stream1.close()
    coord1.close()

    # Simulate coordinator restart against existing SQLite files
    opa_calls["count"] = 0
    coord2 = SharedCoordinationStore(coord_path)
    stream2 = PersistentEventStream(stream_path)
    opa_engine2 = OPAPolicyEngine(OPAConfig(url="http://127.0.0.1:8181"), registry=registry, http_post=fake_http)
    rt2 = LocalSentinelRuntime(
        registry,
        event_stream=stream2,
        coordination_store=coord2,
        dispatch_to_workers=True,
        policy_engine=opa_engine2,
        batch_size=5,
    )
    snap = rt2.dashboard_provider()
    # Hydration MUST restore batches, metrics, risk state, and cached OPA decisions without calling OPA!
    assert opa_calls["count"] == 0
    assert snap["batches_processed"] == 1
    assert snap["metrics"]["processed"] == 1
    assert snap["event_queue"]["pending_events"] == 0
    assert snap["coordinator_status"]["hydrated_batches"] == 1
    assert snap["policy_decisions"]["runtime-A-001"]["action"] == "MARK_SUSPICIOUS"
    assert snap["worker_health"]["recent_batches"]
    assert snap["worker_health"]["recent_batches"][0]["processing_duration_seconds"] is not None
    assert "opa_status" in snap
    assert "detection_config" in snap
    assert "alerts" in snap
    assert snap["system_health"]["encryption_enabled"] is False
    rt2.close()
    stream2.close()
    coord2.close()
    registry.close()


def test_worker_micro_batch_feature_extraction_and_dedup(tmp_path: Path):
    coord = SharedCoordinationStore(tmp_path / "feat-coord.sqlite3")
    try:
        worker = SentinelWorker("feat-worker", coord, batch_size=10)
        res = worker._analyze_batch([
            {
                "event_id": "dup-1",
                "edge_id": "edge-A-B",
                "source_runtime_id": "runtime-A-001",
                "target_runtime_id": "runtime-B-001",
                "timestamp": "2026-12-06T10:00:05+00:00",
            },
            {
                "event_id": "dup-1",
                "edge_id": "edge-A-B",
                "source_runtime_id": "runtime-A-001",
                "target_runtime_id": "runtime-B-001",
                "timestamp": "2026-12-06T10:00:05+00:00",
            },
            {
                "event_id": "uniq-2",
                "edge_id": "edge-A-B",
                "source_runtime_id": "runtime-A-001",
                "target_runtime_id": "runtime-B-001",
                "timestamp": "2026-12-06T10:00:01+00:00",
            },
        ])
        assert res["worker_id"] == "feat-worker"
        assert res["processing_duration_seconds"] >= 0.0
        assert res["event_ids"] == ["uniq-2", "dup-1"]
        assert res["batch_features"]["edge_counts"] == {"edge-A-B": 2}
    finally:
        coord.close()
