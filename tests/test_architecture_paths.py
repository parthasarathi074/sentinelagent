import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinelagent.edge_admission import EdgeAdmission
from sentinelagent.lifecycle_authority import RemoteLifecycleAuthority
from sentinelagent.models import AgentRecord, EdgeDecision, EdgeRequest
from sentinelagent.opa_policy import OPAPolicyEngine
from sentinelagent.policy import PolicyAction, PolicyDecision
from sentinelagent.registry import AgentRegistry
from sentinelagent.replacement import RuntimeReplacementManager
from sentinelagent.runtime_credentials import RuntimeCredentialAuthority
from sentinelagent.runtime_server import LocalSentinelRuntime, create_runtime_server


ROOT = Path(__file__).resolve().parents[1]


def make_runtime(registry):
    registry.register(AgentRecord("ingest", "source", "ingest", "1", {
        "message:send", "data:read", "data:write"
    }, {"validator"}))
    registry.register(AgentRecord("validator", "target", "validator", "1", {
        "validation:execute"
    }, {"ingest"}))
    registry.activate("source")
    registry.activate("target")
    return LocalSentinelRuntime(registry, batch_size=1)


def edge_request(request_id, permission="message:send", resource="resource"):
    return EdgeRequest(request_id, "trace", "edge", "source", "target", "SEND_MESSAGE",
                       permission, resource)


def test_edge_restricts_resource_and_resets_quota():
    with AgentRegistry() as registry:
        runtime = make_runtime(registry)
        try:
            now = [0.0]
            runtime.pipeline.sentinel_edge.admission_policy = EdgeAdmission(
                allowed_resources={"message:send": ["resource"]},
                max_requests=1,
                clock=lambda: now[0],
            )
            edge = runtime.pipeline.sentinel_edge
            assert edge.handle(edge_request("1", resource="other")).decision is EdgeDecision.RESTRICT
            assert edge.handle(edge_request("2")).decision is EdgeDecision.ALLOW
            assert edge.handle(edge_request("3")).decision is EdgeDecision.THROTTLE
            now[0] = 1.0
            assert edge.handle(edge_request("4")).decision is EdgeDecision.ALLOW
        finally:
            runtime.close()


def test_lineage_links_writes_to_reads_and_reports_stale_parents():
    with AgentRegistry() as registry:
        runtime = make_runtime(registry)
        try:
            edge = runtime.pipeline.sentinel_edge
            runtime.record_data_operation(edge.handle(edge_request("first", "data:write")),
                                          version_hash="a" * 64)
            runtime.record_data_operation(edge.handle(edge_request("reader", "data:read")),
                                          version_hash="a" * 64)
            runtime.record_data_operation(edge.handle(edge_request("stale", "data:write")),
                                          version_hash="b" * 64, parent_hash="c" * 64)
            while runtime.process_pending_events() is not None:
                pass
            lineage = runtime.pipeline.snapshot()["data_lineage"]
            assert lineage["observed_heads"] == {"resource": "b" * 64}
            assert lineage["operations"][1]["predecessor_event_id"] == "data:first"
            assert lineage["operations"][2]["reasons"] == ["WRITE_PARENT_DIFFERS_FROM_OBSERVED_HEAD"]
            assert len(runtime.dashboard_provider()["data_lineage"]) == 3
        finally:
            runtime.close()


def test_credentials_are_persistent_rotatable_and_invalid_after_replacement(tmp_path):
    path = tmp_path / "registry.sqlite3"
    with AgentRegistry(path) as registry:
        runtime = make_runtime(registry)
        authority = RuntimeCredentialAuthority(registry, b"a" * 32)
        original = authority.issue("source")
        rotated = authority.issue("source", rotate=True)
        assert not authority.verify("source", original)
        assert authority.verify("source", rotated)
        assert not authority.verify("target", rotated)
        runtime.close()
    with AgentRegistry(path) as registry:
        authority = RuntimeCredentialAuthority(registry, b"a" * 32)
        assert authority.verify("source", rotated)
        registry.quarantine("source")
        replacement = RuntimeReplacementManager(registry).replace("source")
        assert not authority.verify("source", rotated)
        assert authority.verify(replacement, authority.issue(replacement))


def test_runtime_refuses_insecure_network_dashboard():
    with AgentRegistry() as registry:
        runtime = make_runtime(registry)
        try:
            with pytest.raises(ValueError, match="authentication and TLS"):
                create_runtime_server(runtime, host="0.0.0.0", port=0)
        finally:
            runtime.close()


def tls_setup(tmp_path):
    key = Ed25519PrivateKey.generate()
    identity = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(identity).issuer_name(identity)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, algorithm=None)
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context, cert_path


def test_tls_roles_and_agent_authentication(tmp_path):
    context, cert_path = tls_setup(tmp_path)
    client = ssl.create_default_context(cafile=cert_path)
    passwords = {"viewer": "test-viewer-password", "operator": "test-operator-password"}

    with AgentRegistry() as registry:
        runtime = make_runtime(registry)
        authority = RuntimeCredentialAuthority(registry, b"k" * 32)
        token = authority.issue("source")
        server = create_runtime_server(
            runtime, port=0, tls_context=context, viewer_password=passwords["viewer"],
            operator_password=passwords["operator"], credential_authority=authority,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(path, role=None, agent_token=None, payload=None):
            headers = {}
            if role:
                encoded = base64.b64encode(f"{role}:{passwords[role]}".encode()).decode()
                headers["Authorization"] = f"Basic {encoded}"
            if agent_token:
                headers["X-Sentinel-Agent-Token"] = agent_token
            body = None
            if payload is not None:
                body = json.dumps(payload).encode()
                headers["Content-Type"] = "application/json"
            url = f"https://localhost:{server.server_address[1]}{path}"
            try:
                with urlopen(Request(url, body, headers), context=client, timeout=3) as response:
                    return response.status
            except HTTPError as error:
                return error.code

        try:
            payload = vars(edge_request("tls"))
            assert request("/api/snapshot") == 401
            assert request("/api/snapshot", "viewer") == 200
            assert request("/api/edge-requests", "viewer", token, payload) == 403
            assert request("/api/edge-requests", "operator", payload=payload) == 403
            assert request("/api/edge-requests", "operator", token, payload) == 202
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            runtime.close()


def test_two_tls_edges_share_rotation_and_containment_without_restart(tmp_path):
    context, cert_path = tls_setup(tmp_path)
    client = ssl.create_default_context(cafile=cert_path)
    secret = "service-token-for-staging-with-32-characters"
    operator = "test-operator-password"
    base_headers = {
        "Authorization": "Basic " + base64.b64encode(f"operator:{operator}".encode()).decode(),
        "Content-Type": "application/json",
    }

    def running(runtime, **options):
        server = create_runtime_server(
            runtime, port=0, tls_context=context, viewer_password="test-viewer-password",
            operator_password=operator, **options,
        )
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        return f"https://localhost:{server.server_address[1]}", stop

    def submit(host, agent_token, name):
        headers = {**base_headers, "X-Sentinel-Agent-Token": agent_token}
        request = Request(
            host + "/api/edge-requests", json.dumps(vars(edge_request(name))).encode(), headers
        )
        try:
            with urlopen(request, context=client, timeout=4) as response:
                return response.status, json.load(response).get("decision")
        except HTTPError as exc:
            return exc.code, None

    with ExitStack() as stack:
        registry = stack.enter_context(AgentRegistry(tmp_path / "authoritative.sqlite3"))
        central = make_runtime(registry)
        stack.callback(central.close)
        credentials = RuntimeCredentialAuthority(registry, b"a" * 32)
        old_token = credentials.issue("source")
        with ExitStack() as authority_stack:
            origin, stop = running(
                central, credential_authority=credentials, lifecycle_service_token=secret
            )
            authority_stack.callback(stop)
            followers = []
            for i in range(2):
                copy_registry = stack.enter_context(AgentRegistry(tmp_path / f"edge-{i}.sqlite3"))
                runtime = make_runtime(copy_registry)
                stack.callback(runtime.close)
                host, stop_edge = running(runtime, remote_lifecycle=RemoteLifecycleAuthority(
                    origin, secret, ca_file=str(cert_path)
                ))
                stack.callback(stop_edge)
                followers.append((host, runtime))

            for host, _ in followers:
                assert submit(host, old_token, "initial") == (202, "ALLOW")
            rotated = credentials.issue("source", rotate=True)
            for host, _ in followers:
                assert submit(host, old_token, "revoked") == (403, None)
                assert submit(host, rotated, "rotated") == (202, "ALLOW")

            applied = central.pipeline.policy_enforcer.enforce({
                "target": PolicyDecision("target", 50, "HIGH", PolicyAction.QUARANTINE, ("confirmed",))
            })
            assert applied["target"] == "QUARANTINE"
            for host, follower in followers:
                assert follower.registry.get("target").status.value == "ACTIVE"
                assert submit(host, rotated, "contained") == (403, None)
                assert follower.pipeline.handle_edge_request(edge_request("local")).decision is EdgeDecision.DENY

        for host, follower in followers:
            assert submit(host, rotated, "offline") == (503, None)
            assert follower.pipeline.handle_edge_request(edge_request("offline")).decision is EdgeDecision.DENY


def test_langgraph_waits_and_resumes_across_processes(tmp_path, monkeypatch):
    pytest.importorskip("langgraph.checkpoint.sqlite")
    monkeypatch.setenv("SENTINEL_WORKFLOW_KEY", "12" * 32)
    monkeypatch.setenv("SENTINEL_INTERACTION_ENCRYPTION_KEY", "ab" * 32)
    message = tmp_path / "message.txt"
    secret = "checkpoint message to encrypt"
    message.write_text(secret)
    cli = [sys.executable, str(ROOT / "scripts" / "run_audited_runtime.py"),
           "--state-dir", str(tmp_path / "state")]
    first = subprocess.run(
        [*cli, "--start-workflow", str(message), "--workflow-id", "review-1"],
        check=True, capture_output=True, text=True, timeout=20,
    )
    assert json.loads(first.stdout)["status"] == "WAITING_FOR_APPROVAL"
    assert secret.encode() not in (tmp_path / "state" / "workflows.sqlite3").read_bytes()
    second = subprocess.run(
        [*cli, "--resume-workflow", "review-1", "--workflow-decision", "allow"],
        check=True, capture_output=True, text=True, timeout=20,
    )
    assert json.loads(second.stdout)["status"] == "COMPLETED"
    repeated = subprocess.run(
        [*cli, "--resume-workflow", "review-1", "--workflow-decision", "allow"],
        capture_output=True, timeout=20,
    )
    assert repeated.returncode != 0


def test_real_opa_policy_evaluates_explicit_operator_actions(tmp_path):
    binary = os.getenv("SENTINEL_TEST_OPA_BINARY")
    if not binary:
        pytest.skip("Set SENTINEL_TEST_OPA_BINARY to test against OPA")
    operator_data = tmp_path / "operator.json"
    operator_data.write_text('{"sentinel_operator_actions":{"flagged":"QUARANTINE"}}')
    with socket.socket() as port_reservation:
        port_reservation.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{port_reservation.getsockname()[1]}"
    policy = OPAPolicyEngine(f"http://{address}")
    runtime_assessments = {
        "flagged": {"risk_level": "MEDIUM", "risk_score": 20},
        "other": {"risk_level": "HIGH", "risk_score": 50},
    }
    with subprocess.Popen(
        [binary, "run", "--server", "--addr", address, str(ROOT / "policy"), str(operator_data)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as server:
        try:
            deadline = time.monotonic() + 6
            while True:
                try:
                    decisions = policy.evaluate(runtime_assessments)
                    break
                except RuntimeError:
                    if server.poll() is not None or time.monotonic() > deadline:
                        raise
                    time.sleep(0.1)
            assert decisions["flagged"].action is PolicyAction.QUARANTINE
            assert decisions["other"].action is PolicyAction.MONITOR
            assert "OPA_POLICY:sentinel-containment-v1" in decisions["flagged"].reasons
        finally:
            server.terminate()
    with pytest.raises(RuntimeError, match="unavailable or invalid"):
        policy.evaluate(runtime_assessments)
