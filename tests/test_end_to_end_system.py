from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from run_live_runtime import seed_missing_agents  # noqa: E402
from sentinelagent.agent_runtime import AgentHandlerNotRegisteredError  # noqa: E402
from sentinelagent.distributed_workers import SentinelWorker, SharedCoordinationStore  # noqa: E402
from sentinelagent.experiments.config import load_experiment_config  # noqa: E402
from sentinelagent.experiments.runner import run_scenario  # noqa: E402
from sentinelagent.experiments.scenarios import ScenarioId  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.kafka_adapter import KafkaEventConsumer, KafkaEventPublisher  # noqa: E402
from sentinelagent.live_dashboard import LiveDashboardSnapshotProvider  # noqa: E402
from sentinelagent.models import AgentRecord, AgentStatus, EdgeDecision  # noqa: E402
from sentinelagent.opa_client import OPAConfig, OPAPolicyEngine  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.persistent_event_stream import PersistentEventStream  # noqa: E402
from sentinelagent.recovery import PipelineRecoveryManager, RecoveryState  # noqa: E402
from sentinelagent.registry import AgentExecutionNotAllowedError, AgentRegistry  # noqa: E402
from sentinelagent.runtime_server import create_runtime_server  # noqa: E402


def _http_json(url: str, *, method: str = "GET", payload: dict | None = None, token: str | None = None):
    headers = {}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, data=data, headers=headers, method=method)
    return urlopen(req, timeout=2)


def _start_local_opa():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            inp = body.get("input", {})
            if inp.get("risk_classification") == "COLLUSIVE" or inp.get("risk_score", 0) >= 50:
                res = {"action": "QUARANTINE", "allowed": False, "reasons": ["OPA_E2E_QUARANTINE"]}
            elif inp.get("risk_classification") == "SUSPICIOUS" or inp.get("risk_score", 0) >= 20:
                res = {"action": "MARK_SUSPICIOUS", "allowed": True, "reasons": ["OPA_E2E_SUSPICIOUS"]}
            else:
                res = {"action": "MONITOR", "allowed": True, "reasons": []}
            encoded = json.dumps({"result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def test_end_to_end_langgraph_edge_kafka_worker_5d_opa_quarantine_recovery_and_dashboard(tmp_path: Path):
    opa_server, opa_thread, opa_url = _start_local_opa()
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="e2e-key-v1",
    )
    coord_store = SharedCoordinationStore(tmp_path / "coord.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")

    # Add a 3rd peer agent so shared-target collusion + multi-agent propagation can be analyzed
    registry.register(
        AgentRecord(
            logical_agent_id="agent-C",
            runtime_agent_id="runtime-C-001",
            role="processor",
            version="1.0",
            permissions={"message:send", "data:write"},
            allowed_targets={"agent-B", "agent-A"},
            credentials_reference="cred-C-001",
        )
    )
    registry.activate("runtime-C-001")

    # In-memory simulated Kafka topic queue bridging KafkaEventPublisher -> KafkaEventConsumer
    broker_topic: list[tuple[bytes, bytes]] = []

    class InMemoryKafkaProducer:
        def produce(self, topic, key, value, callback):
            broker_topic.append((key, value))
            callback(None, None)

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 0

    class InMemoryMsg:
        def __init__(self, key, val):
            self._k, self._v = key, val

        def error(self):
            return None

        def key(self):
            return self._k

        def value(self):
            return self._v

    class InMemoryKafkaConsumer:
        def __init__(self):
            self.idx = 0

        def subscribe(self, topics):
            pass

        def poll(self, timeout):
            if self.idx >= len(broker_topic):
                return None
            k, v = broker_topic[self.idx]
            self.idx += 1
            return InMemoryMsg(k, v)

        def commit(self, **kwargs):
            return None

        def close(self):
            pass

    publisher = KafkaEventPublisher("localhost:9092", "sentinel.events", producer=InMemoryKafkaProducer())
    consumer = KafkaEventConsumer("localhost:9092", "e2e-group", "sentinel.events", consumer=InMemoryKafkaConsumer())
    opa_engine = OPAPolicyEngine(OPAConfig(url=opa_url), registry=registry, audit_sink=audit.record)

    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        batch_size=10,
        max_wait_seconds=60.0,
    )
    runtime.pipeline.policy_engine = opa_engine
    runtime.dashboard_provider = LiveDashboardSnapshotProvider(
        runtime.pipeline,
        registry,
        audit_provider=audit.list_recent,
        coordination_store=coord_store,
        kafka_status_provider=lambda: {"configured": True, "topic": "sentinel.events", "queued": len(broker_topic)},
    )

    api_server = create_runtime_server(
        runtime,
        port=0,
        api_token="reader-secret-token",
        admin_token="admin-secret-token",
    )
    api_thread = threading.Thread(target=lambda: api_server.serve_forever(poll_interval=0.01), daemon=True)
    api_thread.start()
    base_url = f"http://127.0.0.1:{api_server.server_address[1]}"

    try:
        # 1. Task -> LangGraph -> SentinelEdge + InteractionGateway
        wf = runtime.run_message_workflow(
            "  e2e   payload   check  ",
            request_id="e2e-req-001",
            trace_id="e2e-trace-001",
        )
        assert wf.accepted is True

        # 2. Forward security events to simulated Kafka -> durable staging -> worker
        base_ts = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)
        collusive_events = []
        for idx in range(6):
            for src, edge in (("runtime-A-001", "edge-agent-A-agent-B"), ("runtime-C-001", "edge-agent-C-agent-B")):
                ev = {
                    "event_id": f"e2e-col-{src}-{idx}",
                    "event_type": "INTER_AGENT_REQUEST",
                    "schema_version": "1.0",
                    "timestamp": (base_ts + timedelta(milliseconds=idx * 100)).isoformat(),
                    "edge_id": edge,
                    "request_id": f"e2e-col-{src}-{idx}",
                    "trace_id": "e2e-trace-collusion",
                    "source_runtime_id": src,
                    "target_runtime_id": "runtime-B-001",
                    "action": "propagate_poisoned_data",
                    "requested_permission": "data:write",
                    "resource_id": "shared-res-99",
                    "decision": "DENY" if idx % 2 == 0 else "ALLOW",
                    "metadata": {"poisoned_data": True},
                }
                publisher.publish_and_confirm(ev, edge_id=edge)
                collusive_events.append(ev)

        staged_stream = PersistentEventStream(tmp_path / "kafka-staged.sqlite3")
        try:
            staged_count = consumer.stage_batch(staged_stream, max_events=20)
            assert staged_count == 12
            staged_batch = staged_stream.consume_batch(12)
            for ev in staged_batch:
                coord_store.enqueue_event(ev)
            worker = SentinelWorker("e2e-worker-1", coord_store, batch_size=20)
            worker.start()
            assert worker.run_until_idle() >= 1
            worker.stop()
            staged_stream.acknowledge_batch(staged_batch)
        finally:
            staged_stream.close()

        # 3. Coordinator/Pipeline analyzes batch -> 5D -> RiskEngine (COLLUSIVE) -> OPA (QUARANTINE) -> PolicyEnforcer -> Recovery
        analysis = runtime.pipeline.process(collusive_events, batch_id="e2e-batch-1")
        assert analysis["risk_assessments"]["runtime-A-001"]["classification"] == "COLLUSIVE"
        assert analysis["policy_decisions"]["runtime-A-001"].action.value == "QUARANTINE"
        assert analysis["enforced_actions"]["runtime-A-001"] == "QUARANTINE"
        assert registry.get("runtime-A-001").status == AgentStatus.QUARANTINED

        replacement_id = analysis["replacement_runtime_ids"]["runtime-A-001"]
        replacement_rec = registry.get(replacement_id)
        assert replacement_rec.status == AgentStatus.ACTIVE
        assert replacement_rec.logical_agent_id == "agent-A"
        assert replacement_rec.replacement_for == "runtime-A-001"
        assert analysis["recovery_results"]["runtime-A-001"]["state"] == RecoveryState.RECOVERED.value

        # 4. Quarantined old runtime cannot communicate through gateway or execute directly
        with pytest.raises(ValueError, match="no trusted response permission"):
            runtime.submit_agent_interaction(
                "runtime-A-001",
                "runtime-B-001",
                {"message": "must fail"},
                requested_permission="message:send",
            )

        with pytest.raises(AgentHandlerNotRegisteredError):
            token = runtime.agent_executor.issue_execution_token("runtime-A-001", purpose="test")
            runtime.agent_executor.execute_authorized(
                "runtime-A-001", {"message": "must fail"}, execution_token=token
            )

        with pytest.raises(AgentExecutionNotAllowedError):
            registry.begin_execution("runtime-A-001")

        # Check directly via SentinelEdge that quarantined runtime-A-001 is denied
        from sentinelagent.models import EdgeRequest
        denied_old = runtime.pipeline.handle_edge_request(
            EdgeRequest(
                request_id="e2e-quarantined-attempt",
                trace_id="e2e-trace-quarantined",
                edge_id="edge-agent-A-agent-B",
                source_runtime_id="runtime-A-001",
                target_runtime_id="runtime-B-001",
                action="SEND_MESSAGE",
                requested_permission="message:send",
            )
        )
        assert denied_old.decision == EdgeDecision.DENY
        assert "QUARANTINED" in denied_old.reason

        # 5. Persisted recovery survives restart and has single active runtime per logical ID
        reopened_reg = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
        reopened_rec = PipelineRecoveryManager(reopened_reg, database_path=tmp_path / "recovery.sqlite3")
        try:
            active_for_a = reopened_reg.get_active_runtime("agent-A")
            assert active_for_a is not None
            assert active_for_a.runtime_agent_id == replacement_id
            rec_record = reopened_rec.get("runtime-A-001")
            assert rec_record is not None
            assert rec_record.state == RecoveryState.RECOVERED
        finally:
            reopened_rec.close()
            reopened_reg.close()

        # 6. Authenticated Dashboard & Admin API visibility
        with pytest.raises(HTTPError) as unauth_err:
            _http_json(base_url + "/api/snapshot")
        assert unauth_err.value.code == 401

        with pytest.raises(HTTPError) as forbid_err:
            _http_json(
                base_url + "/api/admin/resume-recovery",
                method="POST",
                payload={},
                token="reader-secret-token",
            )
        assert forbid_err.value.code == 403

        with _http_json(base_url + "/api/snapshot", token="reader-secret-token") as resp:
            snapshot = json.load(resp)
        assert "runtime-A-001" in snapshot["registered_agents"]
        assert any(q["runtime_agent_id"] == "runtime-A-001" for q in snapshot["quarantined_agents"])
        assert len(snapshot["collusion_alerts"]) >= 1
        assert snapshot["worker_health"]["configured"] is True
        assert snapshot["worker_health"]["workers"][0]["worker_id"] == "e2e-worker-1"
        assert snapshot["kafka_status"]["configured"] is True
        assert len(snapshot["recovery_history"]) >= 1

        with _http_json(
            base_url + "/api/admin/resume-recovery",
            method="POST",
            payload={},
            token="admin-secret-token",
        ) as admin_resp:
            assert admin_resp.status == 200
            assert "outcomes" in json.load(admin_resp)

        assert audit.verify_integrity()
    finally:
        api_server.shutdown()
        api_server.server_close()
        api_thread.join(timeout=2)
        opa_server.shutdown()
        opa_server.server_close()
        opa_thread.join(timeout=2)
        consumer.close()
        runtime.close()
        coord_store.close()
        store.close()
        audit.close()
        registry.close()


def test_benchmark_all_six_scenarios_and_extended_metrics():
    cfg = load_experiment_config(ROOT / "configs" / "experiments" / "default.json")
    assert len(cfg["scenarios"]) == 6
    for scenario in ScenarioId:
        res = run_scenario(
            scenario,
            agent_count=5,
            event_count=20,
            seed=42,
            batch_size=10,
        )
        assert res.processed_events == 20
        assert res.processing_latency_p50_ms is not None
        assert res.processing_latency_p95_ms is not None
        assert res.risk_classifications is not None
        assert sum(res.risk_classifications.values()) >= 1


def test_wired_runtime_automatic_kafka_multiprocess_worker_opa_recovery_and_snapshot_cache(tmp_path: Path):
    import os
    import subprocess
    import time

    opa_calls = {"count": 0}

    class CountingOPAHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            opa_calls["count"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            inp = body.get("input", {})
            if inp.get("risk_classification") == "COLLUSIVE" or inp.get("risk_score", 0) >= 50:
                res = {"action": "QUARANTINE", "allowed": False, "reasons": ["OPA_E2E_QUARANTINE"]}
            elif inp.get("risk_classification") == "SUSPICIOUS" or inp.get("risk_score", 0) >= 20:
                res = {"action": "MARK_SUSPICIOUS", "allowed": True, "reasons": ["OPA_E2E_SUSPICIOUS"]}
            else:
                res = {"action": "MONITOR", "allowed": True, "reasons": []}
            encoded = json.dumps({"result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            return

    opa_server = HTTPServer(("127.0.0.1", 0), CountingOPAHandler)
    opa_thread = threading.Thread(target=lambda: opa_server.serve_forever(poll_interval=0.01), daemon=True)
    opa_thread.start()
    opa_url = f"http://127.0.0.1:{opa_server.server_address[1]}"

    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="wired-key-v1",
    )
    coord_db_path = tmp_path / "coordination.sqlite3"
    coord_store = SharedCoordinationStore(coord_db_path)
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    registry.register(
        AgentRecord(
            logical_agent_id="agent-C",
            runtime_agent_id="runtime-C-001",
            role="processor",
            version="1.0",
            permissions={"message:send", "data:write"},
            allowed_targets={"agent-B", "agent-A"},
            credentials_reference="cred-C-001",
        )
    )
    registry.activate("runtime-C-001")

    # Simulated Kafka broker forwarding published local events back out of consumer intake
    published_msgs: list[tuple[bytes, bytes]] = []
    consumed_msgs: list[tuple[bytes, bytes]] = []

    class BidirectionalProducer:
        def produce(self, topic, key, value, callback):
            published_msgs.append((key, value))
            consumed_msgs.append((key, value))
            callback(None, None)

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 0

    class Msg:
        def __init__(self, k, v):
            self._k, self._v = k, v

        def error(self):
            return None

        def key(self):
            return self._k

        def value(self):
            return self._v

    class BidirectionalConsumer:
        def __init__(self):
            self.idx = 0

        def subscribe(self, topics):
            pass

        def poll(self, timeout):
            if self.idx >= len(consumed_msgs):
                return None
            k, v = consumed_msgs[self.idx]
            self.idx += 1
            return Msg(k, v)

        def commit(self, **kwargs):
            return None

        def close(self):
            pass

    publisher = KafkaEventPublisher("localhost:9092", "sentinel.events", producer=BidirectionalProducer())
    consumer = KafkaEventConsumer("localhost:9092", "wired-group", "sentinel.events", consumer=BidirectionalConsumer())
    opa_engine = OPAPolicyEngine(OPAConfig(url=opa_url), registry=registry, audit_sink=audit.record)

    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        policy_engine=opa_engine,
        coordination_store=coord_store,
        dispatch_to_workers=True,
        kafka_publisher=publisher,
        kafka_consumer=consumer,
        batch_size=10,
        max_wait_seconds=60.0,
    )
    api_server = create_runtime_server(
        runtime,
        port=0,
        api_token="wired-reader",
        admin_token="wired-admin",
    )
    api_thread = threading.Thread(target=lambda: api_server.serve_forever(poll_interval=0.01), daemon=True)
    api_thread.start()
    base_url = f"http://127.0.0.1:{api_server.server_address[1]}"

    try:
        # 1. Submit HTTP edge requests through live authenticated POST /api/edge-requests
        base_ts = datetime(2026, 12, 4, 18, 0, 0, tzinfo=timezone.utc)
        for idx in range(5):
            for src, logical_src, edge in (
                ("runtime-A-001", "agent-A", "edge-agent-A-agent-B"),
                ("runtime-C-001", "agent-C", "edge-agent-C-agent-B"),
            ):
                with _http_json(
                    base_url + "/api/edge-requests",
                    method="POST",
                    token="wired-reader",
                    payload={
                        "request_id": f"wired-req-{src}-{idx}",
                        "trace_id": "wired-trace-1",
                        "edge_id": edge,
                        "source_runtime_id": src,
                        "target_runtime_id": "runtime-B-001",
                        "source_logical_id": logical_src,
                        "target_logical_id": "agent-B",
                        "action": "MODIFY_DATA",
                        "requested_permission": "data:write",
                        "resource_id": "shared-res-wired",
                        "timestamp": (base_ts + timedelta(milliseconds=idx * 100)).isoformat(),
                    },
                ) as post_resp:
                    assert post_resp.status == 202

        assert len(published_msgs) == 10
        assert coord_store.queue_counts()["pending"] == 10

        # 2. Spawn a real OS subprocess worker sharing coordination.sqlite3
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "run_worker.py"),
                "--worker-id",
                "subproc-wired-worker",
                "--coordination-db",
                str(coord_db_path),
                "--batch-size",
                "10",
                "--once",
            ],
            env={**os.environ, "FALKORDB_HOST": ""},
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert coord_store.queue_counts()["completed"] == 10
        assert len(coord_store.list_pending_coordinator_results()) >= 1

        # 3. Coordinator server loop picks up worker analysis, runs OPA -> Quarantine -> Recovery
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if not coord_store.list_pending_coordinator_results():
                break
            time.sleep(0.05)

        assert coord_store.list_pending_coordinator_results() == []
        assert registry.get("runtime-A-001").status == AgentStatus.QUARANTINED
        active_a = registry.get_active_runtime("agent-A")
        assert active_a is not None
        assert active_a.replacement_for == "runtime-A-001"

        # 4. Read-only GET /api/snapshot & /api/workers reuse cached OPA decisions without extra OPA POSTs
        opa_count_before_snapshot = opa_calls["count"]
        with _http_json(base_url + "/api/snapshot", token="wired-reader") as snap_resp:
            snap = json.load(snap_resp)
        with _http_json(base_url + "/api/workers", token="wired-reader") as work_resp:
            workers_body = json.load(work_resp)
        assert opa_calls["count"] == opa_count_before_snapshot
        assert snap["kafka_status"]["published"] == 10
        assert workers_body["worker_health"]["workers"][0]["worker_id"] == "subproc-wired-worker"
        assert len(snap["recovery_history"]) >= 1
        assert audit.verify_integrity()
    finally:
        api_server.shutdown()
        api_server.server_close()
        api_thread.join(timeout=2)
        opa_server.shutdown()
        opa_server.server_close()
        opa_thread.join(timeout=2)
        consumer.close()
        runtime.close()
        coord_store.close()
        store.close()
        audit.close()
        registry.close()


def test_compose_manifest_is_valid_yaml_and_cli_runtime_boots_with_env_wiring(tmp_path: Path):
    import os
    import socket
    import subprocess
    import time
    import yaml

    compose_data = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "services" in compose_data
    assert {
        "kafka",
        "falkordb",
        "opa",
        "sentinel-coordinator",
        "sentinel-worker",
    }.issubset(set(compose_data["services"]))

    # Find a free loopback port for CLI subprocess test
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    state_dir = tmp_path / "cli-state"
    env = {
        **os.environ,
        "NO_PROXY": "127.0.0.1,localhost",
        "KAFKA_BOOTSTRAP_SERVERS": "",
        "FALKORDB_HOST": "",
        "OPA_URL": "",
        "SENTINEL_API_TOKEN": "cli-reader-tok",
        "SENTINEL_ADMIN_TOKEN": "cli-admin-tok",
        "SENTINEL_COORDINATION_DB": str(state_dir / "coordination.sqlite3"),
        "SENTINEL_WORKER_DISPATCH": "false",
    }
    proc = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "scripts" / "run_audited_runtime.py"),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--state-dir",
            str(state_dir),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        base_url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 10.0
        healthy = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                _, stderr = proc.communicate(timeout=2)
                pytest.fail(f"CLI exited unexpectedly ({proc.returncode}): {stderr}")
            try:
                with _http_json(base_url + "/health") as resp:
                    if resp.status == 200:
                        healthy = True
                        break
            except Exception:
                time.sleep(0.1)
        assert healthy, "CLI HTTP server did not become healthy"

        with pytest.raises(HTTPError) as unauth:
            _http_json(base_url + "/api/snapshot")
        assert unauth.value.code == 401

        with _http_json(base_url + "/api/workers", token="cli-reader-tok") as resp:
            workers_data = json.load(resp)
        assert workers_data["worker_health"]["configured"] is True

        with _http_json(
            base_url + "/api/edge-requests",
            method="POST",
            token="cli-reader-tok",
            payload={
                "request_id": "cli-req-1",
                "trace_id": "cli-trace-1",
                "edge_id": "edge-agent-A-agent-B",
                "source_runtime_id": "runtime-A-001",
                "target_runtime_id": "runtime-B-001",
                "action": "SEND_MESSAGE",
                "requested_permission": "message:send",
            },
        ) as resp:
            assert resp.status == 202
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_defect_regressions_opa_cache_5d_audit_lease_falkordb_and_shutdown(tmp_path: Path):
    from types import SimpleNamespace
    from sentinelagent.analysis import AnalysisEngine
    from sentinelagent.falkordb_graph import FalkorDBConfig, FalkorDBInteractionGraph
    from sentinelagent.kafka_adapter import KafkaDisconnectedError

    seen_opa_inputs: list[dict] = []

    class InspectingOPAHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            inp = body.get("input", {})
            seen_opa_inputs.append(inp)
            if inp.get("risk_classification") == "COLLUSIVE" or inp.get("risk_score", 0) >= 50:
                res = {"action": "QUARANTINE", "allowed": False, "reasons": ["OPA_Q"]}
            elif inp.get("risk_classification") == "SUSPICIOUS" or inp.get("risk_score", 0) >= 20:
                res = {"action": "MARK_SUSPICIOUS", "allowed": True, "reasons": ["OPA_S"]}
            else:
                res = {"action": "MONITOR", "allowed": True, "reasons": []}
            encoded = json.dumps({"result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            return

    opa_server = HTTPServer(("127.0.0.1", 0), InspectingOPAHandler)
    opa_thread = threading.Thread(target=lambda: opa_server.serve_forever(poll_interval=0.01), daemon=True)
    opa_thread.start()
    opa_url = f"http://127.0.0.1:{opa_server.server_address[1]}"

    class _FakeGraph:
        def __init__(self, queries: list[str]):
            self.queries = queries

        def query(self, cypher: str, params=None):
            self.queries.append(cypher)
            return SimpleNamespace(result_set=[])

    class _FakeFalkorClient:
        def __init__(self):
            self.queries: list[str] = []
            self.closed = False

        def select_graph(self, _name: str):
            return _FakeGraph(self.queries)

        def close(self):
            self.closed = True

    falkor_client = _FakeFalkorClient()
    falkor_graph = FalkorDBInteractionGraph(FalkorDBConfig(), client=falkor_client)

    registry = AgentRegistry(database_path=tmp_path / "reg.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="reg-key-1",
    )
    coord_store = SharedCoordinationStore(tmp_path / "coord.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    registry.register(
        AgentRecord(
            logical_agent_id="agent-C",
            runtime_agent_id="runtime-C-001",
            role="processor",
            version="1.0",
            permissions={"message:send", "data:write"},
            allowed_targets={"agent-B", "agent-A"},
            credentials_reference="cred-C-001",
        )
    )
    registry.activate("runtime-C-001")

    published: list[tuple[bytes, bytes]] = []
    consumed: list[tuple[bytes, bytes]] = []

    class FailOnceProducer:
        def __init__(self):
            self.fail = True

        def produce(self, topic, key, value, callback):
            if self.fail:
                self.fail = False
                raise KafkaDisconnectedError("secret-sasl-token-must-not-leak")
            published.append((key, value))
            consumed.append((key, value))
            callback(None, None)

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 0

    class Msg:
        def __init__(self, k, v):
            self._k, self._v = k, v

        def error(self):
            return None

        def key(self):
            return self._k

        def value(self):
            return self._v

    class LoopCheckConsumer:
        def __init__(self):
            self.idx = 0

        def subscribe(self, topics):
            pass

        def poll(self, timeout):
            if self.idx >= len(consumed):
                return None
            k, v = consumed[self.idx]
            self.idx += 1
            return Msg(k, v)

        def commit(self, **kwargs):
            return None

        def close(self):
            pass

    publisher = KafkaEventPublisher(
        "localhost:9092", "sentinel.events", producer=FailOnceProducer(), max_retries=0
    )
    consumer = KafkaEventConsumer("localhost:9092", "reg-group", "sentinel.events", consumer=LoopCheckConsumer())
    opa_engine = OPAPolicyEngine(OPAConfig(url=opa_url), registry=registry, audit_sink=audit.record)

    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        policy_engine=opa_engine,
        falkordb_graph=falkor_graph,
        coordination_store=coord_store,
        dispatch_to_workers=True,
        coordinator_id="coord-primary",
        kafka_publisher=publisher,
        kafka_consumer=consumer,
        batch_size=10,
        max_wait_seconds=60.0,
    )

    try:
        # 1. Zero-batch snapshot must make ZERO OPA calls and already report FalkorDB backend
        snap0 = runtime.dashboard_provider()
        assert len(seen_opa_inputs) == 0
        assert snap0["graph_backend_status"]["backend"] == "falkordb"

        # 2. Failed Kafka publish sanitizes error message (never leaks secret string)
        runtime.submit_edge_request(
            {
                "request_id": "reg-err-1",
                "trace_id": "reg-trace-0",
                "edge_id": "edge-agent-A-agent-B",
                "source_runtime_id": "runtime-A-001",
                "target_runtime_id": "runtime-B-001",
                "action": "SEND_MESSAGE",
                "requested_permission": "message:send",
            }
        )
        assert runtime.kafka_status_snapshot()["last_error"] == "KafkaDisconnectedError"

        # 3. Local event published -> Kafka -> poll_kafka_intake must NOT loop or duplicate
        runtime.submit_edge_request(
            {
                "request_id": "reg-ok-1",
                "trace_id": "reg-trace-1",
                "edge_id": "edge-agent-A-agent-B",
                "source_runtime_id": "runtime-A-001",
                "target_runtime_id": "runtime-B-001",
                "action": "MODIFY_DATA",
                "requested_permission": "data:write",
                "resource_id": "r1",
            }
        )
        raw_stream_count_before = runtime.pipeline.event_stream.size()
        runtime.poll_kafka_intake()
        assert len(published) == 1
        assert runtime.pipeline.event_stream.size() == raw_stream_count_before

        # 4. Worker + FalkorDB processes events; coordinator audits BATCH_SECURITY_DECISIONS and is idempotent
        worker = SentinelWorker(
            "reg-worker-1",
            coord_store,
            batch_size=10,
            analysis_engine=AnalysisEngine(falkordb_graph=falkor_graph),
        )
        worker.start()
        assert worker.run_until_idle() >= 1
        worker.stop()
        assert len(falkor_client.queries) > 0

        pending_before = coord_store.list_pending_coordinator_results()
        assert len(pending_before) == 1
        res = runtime.poll_distributed_coordination()
        assert res is not None
        assert coord_store.list_pending_coordinator_results() == []
        assert any(e.get("event_type") == "BATCH_SECURITY_DECISIONS" for e in audit.list_recent())

        # Re-applying the same worker batch_id does NOT double-count pipeline metrics
        processed_before = runtime.pipeline.metrics_snapshot()["processed"]
        runtime.pipeline.apply_worker_analysis_result(
            pending_before[0]["analysis_result"],
            batch_id=pending_before[0]["batch_id"],
        )
        assert runtime.pipeline.metrics_snapshot()["processed"] == processed_before

        # 5. Multi-batch accumulated 5D risk_assessments preserved across Batch 2 OPA calls
        seen_opa_inputs.clear()
        batch1_analysis = {
            "event_count": 1,
            "event_ids": ["b1-e1"],
            "events_by_source_runtime": {"runtime-A-001": 1},
            "runtime_target_interactions": {"runtime-A-001": {"runtime-B-001": 1}},
            "runtime_risk_assessments": {"runtime-A-001": {"risk_score": 0, "risk_level": "LOW", "reasons": []}},
            "risk_assessments": {
                "runtime-A-001": {
                    "classification": "SUSPICIOUS",
                    "risk_score_100": 35,
                    "evidence": {},
                    "edge_ids": ["edge-agent-A-agent-B"],
                    "dimensions_triggered": ["policy"],
                }
            },
        }
        batch2_analysis = {
            "event_count": 1,
            "event_ids": ["b2-e1"],
            "events_by_source_runtime": {"runtime-C-001": 1},
            "runtime_target_interactions": {"runtime-C-001": {"runtime-B-001": 1}},
            "runtime_risk_assessments": {"runtime-C-001": {"risk_score": 0, "risk_level": "LOW", "reasons": []}},
            "risk_assessments": {
                "runtime-C-001": {
                    "classification": "NORMAL",
                    "risk_score_100": 0,
                    "evidence": {},
                    "edge_ids": ["edge-agent-C-agent-B"],
                    "dimensions_triggered": [],
                }
            },
        }
        runtime.pipeline.apply_worker_analysis_result(batch1_analysis, batch_id="multi-b1")
        seen_opa_inputs.clear()
        runtime.pipeline.apply_worker_analysis_result(batch2_analysis, batch_id="multi-b2")
        inp_a = [i for i in seen_opa_inputs if i["agent_id"] == "runtime-A-001"]
        assert len(inp_a) == 1
        assert inp_a[0]["risk_classification"] == "SUSPICIOUS"
        assert inp_a[0]["risk_score"] == 35

        # 6. Runtime shutdown releases coordinator lease WITHOUT closing injected stores
        assert coord_store.acquire_coordinator_lease("coord-standby") is None
        runtime.close()
        assert coord_store.acquire_coordinator_lease("coord-standby") is not None
        assert falkor_client.closed is False
        assert audit.verify_integrity()
    finally:
        opa_server.shutdown()
        opa_server.server_close()
        opa_thread.join(timeout=2)
        consumer.close()
        coord_store.close()
        store.close()
        audit.close()
        registry.close()
