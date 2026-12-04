from __future__ import annotations

import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sentinelagent.analysis_pipeline import AnalysisPipeline
from sentinelagent.models import AgentRecord, AgentStatus
from sentinelagent.opa_client import (
    OPAConfig,
    OPAInputValidationError,
    OPAInvalidResponseError,
    OPAPolicyEngine,
    OPAUnavailableError,
)
from sentinelagent.persistent_audit import PersistentAuditTrail
from sentinelagent.policy import PolicyAction
from sentinelagent.policy_enforcer import PolicyEnforcer
from sentinelagent.recovery import RecoveryState
from sentinelagent.registry import AgentRegistry


def _start_opa_test_server(handler_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            status, body = handler_fn(self.path, json.loads(raw))
            payload = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def _opa_policy_evaluator(policy_state: dict):
    """Mirror policies/sentinel_policy.rego behavior for real HTTP roundtrip tests."""

    def handle(_path, body):
        if policy_state.get("corrupt_response"):
            return 200, policy_state["corrupt_response"]
        inp = body.get("input", {})
        if inp.get("agent_status") == "QUARANTINED":
            res = {"action": "DENY", "allowed": False, "reasons": ["AGENT_ALREADY_QUARANTINED"]}
        elif inp.get("risk_classification") == "COLLUSIVE" or inp.get("risk_score", 0) >= policy_state["quarantine_threshold"]:
            res = {"action": "QUARANTINE", "allowed": False, "reasons": ["OPA_QUARANTINE_RULE"]}
        elif not inp.get("authorization_result", False):
            res = {"action": "DENY", "allowed": False, "reasons": ["AUTHORIZATION_CHECK_FAILED"]}
        elif inp.get("risk_classification") == "SUSPICIOUS" or inp.get("risk_score", 0) >= 20:
            res = {"action": "MARK_SUSPICIOUS", "allowed": True, "reasons": ["OPA_SUSPICIOUS_RULE"]}
        else:
            res = {"action": "MONITOR", "allowed": True, "reasons": []}
        return 200, {"result": res}

    return handle


def _make_registry() -> AgentRegistry:
    reg = AgentRegistry()
    reg.register(
        AgentRecord(
            logical_agent_id="agent-A",
            runtime_agent_id="runtime-A-001",
            role="ingest",
            version="1.0",
            permissions={"message:send"},
            allowed_targets={"agent-B"},
            credentials_reference="cred-a-1",
        )
    )
    reg.register(
        AgentRecord(
            logical_agent_id="agent-B",
            runtime_agent_id="runtime-B-001",
            role="validator",
            version="1.0",
            permissions={"validation:execute"},
            allowed_targets={"agent-A"},
            credentials_reference="cred-b-1",
        )
    )
    reg.activate("runtime-A-001")
    reg.activate("runtime-B-001")
    return reg


def test_opa_valid_evaluation_quarantine_suspicious_deny_and_policy_change(tmp_path: Path):
    state = {"quarantine_threshold": 50}
    server, thread, url = _start_opa_test_server(_opa_policy_evaluator(state))
    registry = _make_registry()
    audit = PersistentAuditTrail(tmp_path / "opa-audit.sqlite3")
    try:
        opa_engine = OPAPolicyEngine(
            OPAConfig(url=url),
            registry=registry,
            audit_sink=audit.record,
        )
        pipeline = AnalysisPipeline(
            registry=registry,
            policy_engine=opa_engine,
            recovery_database_path=tmp_path / "recovery.sqlite3",
        )

        # 1. MONITOR
        res_normal = pipeline.process(
            [
                {
                    "event_id": "opa-e1",
                    "edge_id": "edge-A-B",
                    "source_runtime_id": "runtime-A-001",
                    "target_runtime_id": "runtime-B-001",
                    "action": "SEND_MESSAGE",
                    "decision": "ALLOW",
                }
            ],
            batch_id="opa-b1",
        )
        assert res_normal["policy_decisions"]["runtime-A-001"].action == PolicyAction.MONITOR
        assert registry.get("runtime-A-001").status == AgentStatus.ACTIVE

        # 2. MARK_SUSPICIOUS (repeated interactions -> score 20)
        res_med = pipeline.process(
            [
                {
                    "event_id": "opa-e2",
                    "edge_id": "edge-A-B",
                    "source_runtime_id": "runtime-A-001",
                    "target_runtime_id": "runtime-B-001",
                    "action": "SEND_MESSAGE",
                    "decision": "ALLOW",
                }
            ],
            batch_id="opa-b2",
        )
        assert res_med["policy_decisions"]["runtime-A-001"].action == PolicyAction.MARK_SUSPICIOUS
        assert registry.get("runtime-A-001").status == AgentStatus.SUSPICIOUS

        # 3. Policy change: lower quarantine threshold to 20 -> next evaluation quarantines + recovers!
        state["quarantine_threshold"] = 20
        res_quar = pipeline.process(
            [
                {
                    "event_id": "opa-e3",
                    "edge_id": "edge-A-B",
                    "source_runtime_id": "runtime-A-001",
                    "target_runtime_id": "runtime-B-001",
                    "action": "SEND_MESSAGE",
                    "decision": "ALLOW",
                }
            ],
            batch_id="opa-b3",
        )
        assert res_quar["policy_decisions"]["runtime-A-001"].action == PolicyAction.QUARANTINE
        assert res_quar["enforced_actions"]["runtime-A-001"] == "QUARANTINE"
        assert registry.get("runtime-A-001").status == AgentStatus.QUARANTINED
        replacement_id = res_quar["replacement_runtime_ids"]["runtime-A-001"]
        assert registry.get(replacement_id).status == AgentStatus.ACTIVE
        assert res_quar["recovery_results"]["runtime-A-001"]["state"] == RecoveryState.RECOVERED.value

        # 4. DENY decision enforcement
        action, allowed, _ = opa_engine.evaluate_input(
            {
                "agent_id": "runtime-B-001",
                "agent_role": "validator",
                "operation": "admin:delete",
                "resource": "audit",
                "authorization_result": False,
                "risk_classification": "NORMAL",
                "risk_score": 0,
            }
        )
        assert action == PolicyAction.DENY
        assert allowed is False

        enforcer = PolicyEnforcer(registry)
        applied = enforcer.enforce(
            {
                "runtime-B-001": res_normal["policy_decisions"]["runtime-A-001"].__class__(
                    runtime_agent_id="runtime-B-001",
                    risk_score=10,
                    risk_level="LOW",
                    action=PolicyAction.DENY,
                    reasons=("AUTHORIZATION_CHECK_FAILED",),
                )
            }
        )
        assert applied["runtime-B-001"] == "DENY"
        assert "runtime-B-001" in enforcer.denied_runtime_ids
        assert audit.verify_integrity()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        audit.close()
        registry.close()


def test_opa_invalid_input_rejected():
    engine = OPAPolicyEngine(OPAConfig())
    with pytest.raises(OPAInputValidationError, match="agent_id"):
        engine.evaluate_input(
            {
                "agent_id": "",
                "agent_role": "ingest",
                "operation": "send",
                "resource": "rec",
                "authorization_result": True,
                "risk_classification": "NORMAL",
                "risk_score": 0,
            }
        )
    with pytest.raises(OPAInputValidationError, match="risk_classification"):
        engine.evaluate_input(
            {
                "agent_id": "runtime-A",
                "agent_role": "ingest",
                "operation": "send",
                "resource": "rec",
                "authorization_result": True,
                "risk_classification": "BOGUS",
                "risk_score": 0,
            }
        )


def test_opa_unavailable_fails_closed_and_audits(tmp_path: Path):
    # Bind an unused ephemeral port then close it so connection is guaranteed refused
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    unused_port = sock.getsockname()[1]
    sock.close()

    audit = PersistentAuditTrail(tmp_path / "opa-down.sqlite3")
    try:
        engine = OPAPolicyEngine(
            OPAConfig(url=f"http://127.0.0.1:{unused_port}", timeout_seconds=0.5),
            audit_sink=audit.record,
        )
        action, allowed, reasons = engine.evaluate_input(
            {
                "agent_id": "runtime-A-001",
                "agent_role": "ingest",
                "operation": "admin:override",
                "resource": "pipeline",
                "authorization_result": True,
                "risk_classification": "NORMAL",
                "risk_score": 0,
            }
        )
        assert action == PolicyAction.DENY
        assert allowed is False
        assert reasons == ("OPA_UNAVAILABLE_FAIL_CLOSED",)
        records = audit.list_recent()
        assert len(records) == 1
        assert records[0]["event_type"] == "OPA_EVALUATION_FAILED"
        assert records[0]["fail_closed"] is True
        assert audit.verify_integrity()

        strict = OPAPolicyEngine(
            OPAConfig(url=f"http://127.0.0.1:{unused_port}", timeout_seconds=0.5),
            raise_on_error=True,
        )
        with pytest.raises(OPAUnavailableError):
            strict.evaluate_input(
                {
                    "agent_id": "runtime-A-001",
                    "agent_role": "ingest",
                    "operation": "admin:override",
                    "resource": "pipeline",
                    "authorization_result": True,
                    "risk_classification": "NORMAL",
                    "risk_score": 0,
                }
            )
    finally:
        audit.close()


def test_opa_invalid_response_fails_closed_and_audits(tmp_path: Path):
    state = {"quarantine_threshold": 50, "corrupt_response": b"not-json"}
    server, thread, url = _start_opa_test_server(_opa_policy_evaluator(state))
    audit = PersistentAuditTrail(tmp_path / "opa-invalid.sqlite3")
    valid_input = {
        "agent_id": "runtime-A-001",
        "agent_role": "ingest",
        "operation": "send",
        "resource": "rec",
        "authorization_result": True,
        "risk_classification": "NORMAL",
        "risk_score": 0,
    }
    try:
        engine = OPAPolicyEngine(OPAConfig(url=url), audit_sink=audit.record)
        action, allowed, reasons = engine.evaluate_input(valid_input)
        assert action == PolicyAction.DENY
        assert allowed is False
        assert reasons == ("OPA_INVALID_RESPONSE_FAIL_CLOSED",)

        state["corrupt_response"] = {"result": {"action": "ALLOW_ALL"}}
        strict = OPAPolicyEngine(OPAConfig(url=url), raise_on_error=True)
        with pytest.raises(OPAInvalidResponseError, match="unsupported action"):
            strict.evaluate_input(valid_input)

        state["corrupt_response"] = {"result": {"action": "MONITOR", "allowed": False}}
        with pytest.raises(OPAInvalidResponseError, match="contradiction"):
            strict.evaluate_input(valid_input)

        assert audit.verify_integrity()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        audit.close()


def test_real_opa_server_evaluation():
    opa_url = os.getenv("OPA_URL", "http://127.0.0.1:8181")
    from urllib.parse import urlparse

    parsed = urlparse(opa_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8181
    try:
        with socket.create_connection((host, port), timeout=1.0):
            pass
    except OSError:
        pytest.skip(f"Real OPA server not available at {opa_url}")

    engine = OPAPolicyEngine(OPAConfig(url=opa_url), raise_on_error=True)
    action, allowed, _ = engine.evaluate_input(
        {
            "agent_id": "runtime-A-001",
            "agent_role": "ingest",
            "agent_status": "ACTIVE",
            "operation": "SEND_MESSAGE",
            "resource": "rec-1",
            "authorization_result": True,
            "risk_classification": "COLLUSIVE",
            "risk_score": 85,
            "risk_level": "HIGH",
        }
    )
    assert action == PolicyAction.QUARANTINE
    assert allowed is False
