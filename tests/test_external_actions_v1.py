"""HTTP and SQLite persistence tests for SentinelAgent v1 external action authorization."""
from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from run_live_runtime import seed_missing_agents  # noqa: E402
from sentinelagent.approval_security import sign_operator_approval  # noqa: E402
from sentinelagent.external_actions import compute_caller_signature  # noqa: E402
from sentinelagent.models import utc_now  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.runtime_server import create_runtime_server  # noqa: E402


RUNTIME_SECRETS = {
    "runtime-command-centre": "cc-secret-value-0123456789abcdef",
    "runtime-computer-agent": "ca-secret-value-0123456789abcdef",
    "runtime-executor": "ex-secret-value-0123456789abcdef",
}


def _signed_request(
    base: str,
    path: str,
    payload: dict,
    *,
    api_token: str,
    caller_id: str | None = None,
    caller_secret: str | None = None,
    nonce: str = "nonce-1",
    method: str = "POST",
) -> tuple[int, dict]:
    body_bytes = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_token}",
    }
    if caller_id is not None and caller_secret is not None:
        ts = utc_now()
        sig = compute_caller_signature(
            method=method,
            path=path,
            caller_id=caller_id,
            timestamp=ts,
            nonce=nonce,
            body_bytes=body_bytes,
            secret=caller_secret.encode("utf-8"),
        )
        headers.update(
            {
                "X-Sentinel-Caller-Id": caller_id,
                "X-Sentinel-Caller-Timestamp": ts,
                "X-Sentinel-Caller-Nonce": nonce,
                "X-Sentinel-Caller-Signature": sig,
            }
        )
    req = Request(base + path, data=body_bytes, headers=headers, method=method)
    try:
        with urlopen(req, timeout=3) as resp:
            return resp.status, json.load(resp)
    except HTTPError as exc:
        body = json.load(exc)
        exc.close()
        return exc.code, body


def _start_audited_server(tmp_path: Path, *, ttl: float = 30.0, operator_keys: dict | None = None):
    registry = AgentRegistry(database_path=tmp_path / "agent-registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit-trail.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "personal-ai-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        batch_size=1,
        max_wait_seconds=0.5,
        external_runtime_secrets=RUNTIME_SECRETS,
        external_operator_public_keys=operator_keys,
        external_grant_ttl_seconds=ttl,
    )
    server = create_runtime_server(
        runtime,
        port=0,
        api_token="shared-reader-token-xyz",
        admin_token="operator-admin-token-xyz",
        require_auth=True,
    )
    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.02),
        daemon=True,
    )
    thread.start()
    return registry, audit, runtime, server, thread


def _stop_server(registry, audit, runtime, server, thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)
    runtime.close()
    audit.close()
    registry.close()


def _make_operator_keys(key_id: str = "op-key-1"):
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    return priv, {key_id: pub_b64}


def _sign_intent_approval(
    priv: Ed25519PrivateKey,
    *,
    key_id: str = "op-key-1",
    approval_id: str,
    task_id: str,
    step_id: str = "step-1",
    trace_id: str,
    runtime_id: str = "runtime-computer-agent",
    executor_id: str = "runtime-executor",
    tool_id: str = "create_directory",
    operation: str = "mkdir",
    argument_digest: str,
    workspace: str = "",
    destination: str = "",
    approved_by: str = "operator",
    issued_at: str | None = None,
    expires_at: str | None = None,
) -> dict:
    now = datetime.now(timezone.utc)
    iss = issued_at or now.isoformat()
    exp = expires_at or (now + timedelta(minutes=15)).isoformat()
    return sign_operator_approval(
        priv,
        key_id=key_id,
        approval_id=approval_id,
        task_id=task_id,
        step_id=step_id,
        trace_id=trace_id,
        runtime_id=runtime_id,
        executor_id=executor_id,
        tool_id=tool_id,
        operation=operation,
        argument_digest=argument_digest,
        workspace=workspace,
        destination=destination,
        approved_by=approved_by,
        issued_at=iss,
        expires_at=exp,
    ).to_dict()


def test_caller_auth_binding_concurrent_redemption_restart_and_audit(tmp_path: Path) -> None:
    priv, op_keys = _make_operator_keys()
    registry, audit, runtime, server, thread = _start_audited_server(tmp_path, operator_keys=op_keys)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    reader = "shared-reader-token-xyz"
    admin = "operator-admin-token-xyz"
    trace_id = "trace-live-demo-001"
    workspace = str(tmp_path / "workspaces")
    destination = str(tmp_path / "workspaces" / "LiveGrantDemo")
    arg_digest = "a" * 64

    try:
        # 1. Capabilities advertised with auth
        req = Request(base + "/api/v1/security/capabilities", headers={"Authorization": f"Bearer {reader}"})
        with urlopen(req, timeout=2) as resp:
            caps = json.load(resp)
            assert caps["service_id"] == "sentinelagent"
            assert caps["supports_v1_actions"] is True
            assert caps["supports_signed_operator_approvals"] is True

        proof1 = _sign_intent_approval(
            priv,
            approval_id="apr-1",
            task_id="task-1",
            trace_id=trace_id,
            argument_digest=arg_digest,
            workspace=workspace,
            destination=destination,
        )
        intent_payload = {
            "contract_version": "1.0",
            "intent_id": "intent-1",
            "task_id": "task-1",
            "trace_id": trace_id,
            "runtime_id": "runtime-computer-agent",
            "executor_id": "runtime-executor",
            "tool_id": "create_directory",
            "operation": "mkdir",
            "workspace": workspace,
            "destination": destination,
            "resource": destination,
            "argument_digest": arg_digest,
            "nonce": "req-n-1",
            "approval_reference": "apr-1",
            "approval_digest": arg_digest,
            "approval_proof": proof1,
        }

        # 2. Shared reader token ONLY without caller proof -> 401
        code, body = _signed_request(
            base, "/api/v1/security/authorize", intent_payload, api_token=reader
        )
        assert code == 401
        assert body["error"] == "caller_authentication_required"

        # 3. Caller impersonation (using command-centre secret as computer-agent) -> 403
        code, body = _signed_request(
            base,
            "/api/v1/security/authorize",
            intent_payload,
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-command-centre"],
            nonce="bad-1",
        )
        assert code == 403
        assert body["error"] == "invalid_caller_signature"

        # 4. Missing approval -> APPROVAL_REQUIRED
        no_apr = dict(
            intent_payload,
            intent_id="intent-no-apr",
            approval_reference=None,
            approval_digest=None,
            approval_proof=None,
        )
        code, body = _signed_request(
            base,
            "/api/v1/security/authorize",
            no_apr,
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="n-auth-1",
        )
        assert code == 200
        assert body["decision"] == "APPROVAL_REQUIRED"

        # 5. Valid runtime-computer-agent proof + operator approval -> issues grant
        code, body = _signed_request(
            base,
            "/api/v1/security/authorize",
            intent_payload,
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="n-auth-2",
        )
        assert code == 200
        assert body["decision"] == "ALLOW"
        grant = body["grant"]
        assert grant["trace_id"] == trace_id
        assert grant["workspace"] == workspace
        assert grant["destination"] == destination

        # 6. Agent trying to redeem its own grant as executor -> 403
        redeem_payload = {
            "grant_id": grant["grant_id"],
            "executor_id": "runtime-executor",
            "runtime_id": "runtime-computer-agent",
            "tool_id": "create_directory",
            "operation": "mkdir",
            "workspace": workspace,
            "destination": destination,
            "trace_id": trace_id,
            "actual_argument_digest": arg_digest,
        }
        code, body = _signed_request(
            base,
            "/api/v1/security/grants/redeem",
            redeem_payload,
            api_token=reader,
            caller_id="runtime-executor",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="imp-exec",
        )
        assert code == 403

        # 7. Changed destination fails redemption without consuming grant
        tampered = dict(redeem_payload, destination=str(tmp_path / "workspaces" / "EvilDir"))
        code, body = _signed_request(
            base,
            "/api/v1/security/grants/redeem",
            tampered,
            api_token=reader,
            caller_id="runtime-executor",
            caller_secret=RUNTIME_SECRETS["runtime-executor"],
            nonce="tamper-dest",
        )
        assert code == 200
        assert body["redeemed"] is False
        assert body["reason"] == "destination_binding_mismatch"

        # 8. Concurrent redemption race: only ONE succeeds
        def race(idx: int):
            return _signed_request(
                base,
                "/api/v1/security/grants/redeem",
                redeem_payload,
                api_token=reader,
                caller_id="runtime-executor",
                caller_secret=RUNTIME_SECRETS["runtime-executor"],
                nonce=f"race-{idx}",
            )

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(race, range(5)))
        winners = [b for c, b in results if c == 200 and b.get("redeemed") is True]
        assert len(winners) == 1

        # 9. Record outcome with matching trace_id
        code, body = _signed_request(
            base,
            "/api/v1/security/outcomes",
            {
                "event_id": "out-1",
                "task_id": "task-1",
                "trace_id": trace_id,
                "runtime_id": "runtime-computer-agent",
                "tool_id": "create_directory",
                "decision_or_grant_id": grant["grant_id"],
                "outcome": "succeeded",
                "duration_ms": 12,
            },
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="out-n-1",
        )
        assert code == 200 and body["recorded"] is True

        # Check durable audit trail entries matching trace_id and zero secrets
        trace_records = [r for r in audit.list_recent(limit=50) if r.get("trace_id") == trace_id]
        event_types = {r["event_type"] for r in trace_records}
        assert {"EXTERNAL_ACTION_AUTHORIZATION", "EXTERNAL_GRANT_REDEMPTION", "EXTERNAL_ACTION_OUTCOME"} <= event_types
        dumped = json.dumps(trace_records)
        for sec_val in (*RUNTIME_SECRETS.values(), reader, admin):
            assert sec_val not in dumped

        # Stop server, restart on SAME SQLite state dir, verify consumed grant CANNOT be reused
    finally:
        _stop_server(registry, audit, runtime, server, thread)

    registry2, audit2, runtime2, server2, thread2 = _start_audited_server(tmp_path, operator_keys=op_keys)
    base2 = f"http://127.0.0.1:{server2.server_address[1]}"
    try:
        code, body = _signed_request(
            base2,
            "/api/v1/security/grants/redeem",
            redeem_payload,
            api_token=reader,
            caller_id="runtime-executor",
            caller_secret=RUNTIME_SECRETS["runtime-executor"],
            nonce="post-restart-reuse",
        )
        assert code == 200
        assert body["redeemed"] is False
        assert body["reason"] == "grant_already_redeemed"

        # 10. Revoked grant & replayed approval & quarantined runtime checks
        # Reusing apr-1 across restart must fail as operator_approval_replayed
        replay_intent = dict(intent_payload, intent_id="intent-replay-apr", nonce="req-n-rep")
        code, body = _signed_request(
            base2,
            "/api/v1/security/authorize",
            replay_intent,
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="n-auth-replay-apr",
        )
        assert code == 200 and body["decision"] == "DENY"
        assert body["reason"] == "operator_approval_replayed"

        proof2 = _sign_intent_approval(
            priv,
            approval_id="apr-2",
            task_id="task-1",
            trace_id=trace_id,
            argument_digest=arg_digest,
            workspace=workspace,
            destination=destination,
        )
        intent2 = dict(
            intent_payload,
            intent_id="intent-2",
            nonce="req-n-2",
            approval_reference="apr-2",
            approval_proof=proof2,
        )
        code, body = _signed_request(
            base2,
            "/api/v1/security/authorize",
            intent2,
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="n-auth-3",
        )
        grant2 = body["grant"]
        # Admin revokes grant2
        revoke_req = Request(
            base2 + "/api/admin/revoke-grant",
            data=json.dumps({"grant_id": grant2["grant_id"], "reason": "test_revoke"}).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {admin}"},
            method="POST",
        )
        with urlopen(revoke_req, timeout=2) as rresp:
            assert json.load(rresp)["revoked"] is True

        code, body = _signed_request(
            base2,
            "/api/v1/security/grants/redeem",
            dict(redeem_payload, grant_id=grant2["grant_id"]),
            api_token=reader,
            caller_id="runtime-executor",
            caller_secret=RUNTIME_SECRETS["runtime-executor"],
            nonce="redeem-revoked",
        )
        assert body["redeemed"] is False
        assert body["reason"] == "grant_revoked"

        # Quarantine runtime -> denied on authorize
        registry2.quarantine("runtime-computer-agent")
        code, body = _signed_request(
            base2,
            "/api/v1/security/authorize",
            dict(intent_payload, intent_id="intent-q", nonce="req-n-q"),
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="n-auth-q",
        )
        assert code == 200
        assert body["decision"] == "DENY"
    finally:
        _stop_server(registry2, audit2, runtime2, server2, thread2)


def test_expired_grant_denied(tmp_path: Path) -> None:
    priv, op_keys = _make_operator_keys()
    registry, audit, runtime, server, thread = _start_audited_server(tmp_path, ttl=30.0, operator_keys=op_keys)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    reader = "shared-reader-token-xyz"
    try:
        ws_exp = str(tmp_path / "ws")
        dst_exp = str(tmp_path / "ws" / "Dir")
        proof_exp = _sign_intent_approval(
            priv,
            approval_id="apr-exp",
            task_id="task-exp",
            trace_id="trace-exp",
            argument_digest="b" * 64,
            workspace=ws_exp,
            destination=dst_exp,
        )
        payload = {
            "contract_version": "1.0",
            "intent_id": "intent-exp",
            "task_id": "task-exp",
            "trace_id": "trace-exp",
            "runtime_id": "runtime-computer-agent",
            "executor_id": "runtime-executor",
            "tool_id": "create_directory",
            "operation": "mkdir",
            "workspace": ws_exp,
            "destination": dst_exp,
            "argument_digest": "b" * 64,
            "nonce": "n-exp-1",
            "approval_reference": "apr-exp",
            "approval_digest": "b" * 64,
            "approval_proof": proof_exp,
        }
        _, auth_body = _signed_request(
            base,
            "/api/v1/security/authorize",
            payload,
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce="n-exp-a",
        )
        grant = auth_body["grant"]
        # Force grant expires_at in SQLite into the past
        past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        with runtime.external_action_service._lock:
            runtime.external_action_service._conn.execute(
                "UPDATE external_grants SET expires_at = ? WHERE grant_id = ?",
                (past, grant["grant_id"]),
            )
        _, red_body = _signed_request(
            base,
            "/api/v1/security/grants/redeem",
            {
                "grant_id": grant["grant_id"],
                "executor_id": "runtime-executor",
                "runtime_id": "runtime-computer-agent",
                "tool_id": "create_directory",
                "operation": "mkdir",
                "actual_argument_digest": "b" * 64,
            },
            api_token=reader,
            caller_id="runtime-executor",
            caller_secret=RUNTIME_SECRETS["runtime-executor"],
            nonce="n-exp-r",
        )
        assert red_body["redeemed"] is False
        assert red_body["reason"] == "grant_expired"
    finally:
        _stop_server(registry, audit, runtime, server, thread)


def test_ed25519_operator_approval_rejection_matrix(tmp_path: Path) -> None:
    priv, op_keys = _make_operator_keys()
    wrong_priv = Ed25519PrivateKey.generate()
    registry, audit, runtime, server, thread = _start_audited_server(tmp_path, operator_keys=op_keys)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    reader = "shared-reader-token-xyz"
    ws = str(tmp_path / "ws")
    dst = str(tmp_path / "ws" / "Target")
    dig = "c" * 64
    nonce_counter = 0

    def send_auth(intent_mod: dict) -> dict:
        nonlocal nonce_counter
        nonce_counter += 1
        code, body = _signed_request(
            base,
            "/api/v1/security/authorize",
            intent_mod,
            api_token=reader,
            caller_id="runtime-computer-agent",
            caller_secret=RUNTIME_SECRETS["runtime-computer-agent"],
            nonce=f"matrix-{nonce_counter}",
        )
        assert code == 200
        return body

    try:
        valid_proof = _sign_intent_approval(
            priv,
            approval_id="apr-valid-1",
            task_id="task-m",
            step_id="step-m",
            trace_id="trace-m",
            argument_digest=dig,
            workspace=ws,
            destination=dst,
        )
        base_intent = {
            "contract_version": "1.0",
            "intent_id": "int-base",
            "task_id": "task-m",
            "trace_id": "trace-m",
            "runtime_id": "runtime-computer-agent",
            "executor_id": "runtime-executor",
            "tool_id": "create_directory",
            "operation": "mkdir",
            "workspace": ws,
            "destination": dst,
            "argument_digest": dig,
            "nonce": "m-nonce-0",
            "approval_reference": "apr-valid-1",
            "approval_digest": dig,
            "approval_proof": valid_proof,
        }

        # 1. Arbitrary string without signature -> DENY
        no_sig = dict(base_intent, intent_id="int-nosig", approval_proof=None)
        res = send_auth(no_sig)
        assert res["decision"] == "DENY"
        assert res["reason"] == "operator_approval_missing_signature"

        # 2. Invalid/corrupted signature -> DENY
        bad_sig = dict(valid_proof, signature=base64.b64encode(b"0" * 64).decode("ascii"))
        res = send_auth(dict(base_intent, intent_id="int-badsig", approval_proof=bad_sig))
        assert res["decision"] == "DENY"
        assert res["reason"] == "operator_approval_invalid_signature"

        # 3. Signed by untrusted wrong operator private key -> DENY
        wrong_sig_proof = _sign_intent_approval(
            wrong_priv,
            approval_id="apr-wrong-key",
            task_id="task-m",
            step_id="step-m",
            trace_id="trace-m",
            argument_digest=dig,
            workspace=ws,
            destination=dst,
        )
        res = send_auth(dict(base_intent, intent_id="int-wkey", approval_reference="apr-wrong-key", approval_proof=wrong_sig_proof))
        assert res["decision"] == "DENY"
        assert res["reason"] == "operator_approval_invalid_signature"

        # 4. Unknown key_id -> DENY
        unk_key_proof = _sign_intent_approval(
            priv,
            key_id="unknown-key-99",
            approval_id="apr-unk-key",
            task_id="task-m",
            step_id="step-m",
            trace_id="trace-m",
            argument_digest=dig,
            workspace=ws,
            destination=dst,
        )
        res = send_auth(dict(base_intent, intent_id="int-ukey", approval_reference="apr-unk-key", approval_proof=unk_key_proof))
        assert res["decision"] == "DENY"
        assert res["reason"] == "operator_approval_untrusted_key"

        # 5. Expired approval -> DENY
        now = datetime.now(timezone.utc)
        exp_proof = _sign_intent_approval(
            priv,
            approval_id="apr-expired",
            task_id="task-m",
            step_id="step-m",
            trace_id="trace-m",
            argument_digest=dig,
            workspace=ws,
            destination=dst,
            issued_at=(now - timedelta(minutes=20)).isoformat(),
            expires_at=(now - timedelta(minutes=5)).isoformat(),
        )
        res = send_auth(dict(base_intent, intent_id="int-exp", approval_reference="apr-expired", approval_proof=exp_proof))
        assert res["decision"] == "DENY"
        assert res["reason"] == "operator_approval_expired"

        # 6. Payload binding mismatches (task, destination, digest, executor, runtime, agent self-approval)
        res = send_auth(dict(base_intent, intent_id="int-task", task_id="task-other"))
        assert res["decision"] == "DENY" and res["reason"] == "operator_approval_task_mismatch"

        res = send_auth(dict(base_intent, intent_id="int-dst", destination=str(tmp_path / "ws" / "Evil")))
        assert res["decision"] == "DENY" and res["reason"] == "operator_approval_destination_mismatch"

        bad_dig = "d" * 64
        res = send_auth(dict(base_intent, intent_id="int-dig", argument_digest=bad_dig, approval_digest=bad_dig))
        assert res["decision"] == "DENY" and res["reason"] == "operator_approval_argument_digest_mismatch"

        self_proof = _sign_intent_approval(
            priv,
            approval_id="apr-self",
            task_id="task-m",
            step_id="step-m",
            trace_id="trace-m",
            argument_digest=dig,
            workspace=ws,
            destination=dst,
            approved_by="computer-agent",
        )
        res = send_auth(dict(base_intent, intent_id="int-self", approval_reference="apr-self", approval_proof=self_proof))
        assert res["decision"] == "DENY" and res["reason"] == "operator_approval_self_approval_not_allowed"

        # 7. After rejections, genuine valid proof still succeeds ONCE and then replays are rejected!
        ok_res = send_auth(base_intent)
        assert ok_res["decision"] == "ALLOW" and ok_res["grant"] is not None
        rep_res = send_auth(dict(base_intent, intent_id="int-replay"))
        assert rep_res["decision"] == "DENY" and rep_res["reason"] == "operator_approval_replayed"
    finally:
        _stop_server(registry, audit, runtime, server, thread)


def test_call_and_answer_call_require_signed_operator_approval(tmp_path: Path) -> None:
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    rt_secrets = {
        **RUNTIME_SECRETS,
        "runtime-voice-agent": "vc-secret-value-0123456789abcdef",
    }
    registry = AgentRegistry(database_path=tmp_path / "agent-registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit-trail.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "personal-ai-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        batch_size=1,
        max_wait_seconds=0.5,
        external_runtime_secrets=rt_secrets,
        external_operator_public_keys={"operator-key-1": pub_b64},
        external_grant_ttl_seconds=30.0,
    )
    server = create_runtime_server(
        runtime,
        port=0,
        api_token="shared-reader-token-xyz",
        admin_token="operator-admin-token-xyz",
        require_auth=True,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        dig = "e" * 64
        unapproved = {
            "contract_version": "1.0",
            "intent_id": "int-call-noapr",
            "task_id": "task-call-1",
            "trace_id": "trace-call-1",
            "runtime_id": "runtime-voice-agent",
            "executor_id": "runtime-executor",
            "tool_id": "voice_make_call",
            "operation": "call",
            "resource": "+15550100",
            "destination": "+15550100",
            "argument_digest": dig,
            "nonce": "c-nonce-1",
        }
        sc, body = _signed_request(
            base,
            "/api/v1/security/authorize",
            unapproved,
            api_token="shared-reader-token-xyz",
            caller_id="runtime-voice-agent",
            caller_secret=rt_secrets["runtime-voice-agent"],
            nonce="c-nonce-1",
        )
        assert sc == 200
        assert body["decision"] == "APPROVAL_REQUIRED"

        now = datetime.now(timezone.utc)
        proof = sign_operator_approval(
            priv,
            key_id="operator-key-1",
            approval_id="apr-call-1",
            task_id="task-call-1",
            step_id="step-call-1",
            trace_id="trace-call-1",
            runtime_id="runtime-voice-agent",
            executor_id="runtime-executor",
            tool_id="voice_answer_call",
            operation="answer_call",
            argument_digest=dig,
            workspace="",
            destination="+15550100",
            approved_by="operator:telegram:111",
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=2)).isoformat(),
        ).to_dict()
        signed_intent = {
            **unapproved,
            "intent_id": "int-answer-ok",
            "tool_id": "voice_answer_call",
            "operation": "answer_call",
            "nonce": "c-nonce-2",
            "approval_reference": "apr-call-1",
            "approval_digest": dig,
            "approval_proof": proof,
        }
        sc2, body2 = _signed_request(
            base,
            "/api/v1/security/authorize",
            signed_intent,
            api_token="shared-reader-token-xyz",
            caller_id="runtime-voice-agent",
            caller_secret=rt_secrets["runtime-voice-agent"],
            nonce="c-nonce-2",
        )
        assert sc2 == 200
        assert body2["decision"] == "ALLOW"
        assert body2["grant"] is not None
    finally:
        _stop_server(registry, audit, runtime, server, thread)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_cli_loads_dotenv_and_authenticates_capabilities_end_to_end(tmp_path: Path) -> None:
    """Prove run_audited_runtime.py loads .env automatically so bearer tokens do not return 401."""
    env_file = tmp_path / ".env"
    state_dir = tmp_path / "state"
    env_file.write_text(
        "\n".join(
            [
                'SENTINEL_API_TOKEN="dotenv-reader-token-012345"',
                "SENTINEL_ADMIN_TOKEN=dotenv-admin-token-012345",
                "SENTINEL_REQUIRE_AUTH=true",
                f"SENTINEL_RUNTIME_SECRETS_JSON={json.dumps(RUNTIME_SECRETS)}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    port = _free_port()
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("SENTINEL_")
    }
    clean_env["NO_PROXY"] = "127.0.0.1,localhost"

    # 1. Fail fast if SENTINEL_REQUIRE_AUTH=true with missing tokens
    bad_env_file = tmp_path / ".bad.env"
    bad_env_file.write_text("SENTINEL_REQUIRE_AUTH=true\n", encoding="utf-8")
    bad_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "run_audited_runtime.py"),
            "--env-file",
            str(bad_env_file),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--state-dir",
            str(state_dir),
            "--no-coordination-db",
        ],
        cwd=str(ROOT),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert bad_proc.returncode != 0
    assert "SENTINEL_API_TOKEN" in bad_proc.stderr

    # 2. Live CLI process loading tokens strictly from --env-file returns 200 on capabilities
    proc = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "scripts" / "run_audited_runtime.py"),
            "--env-file",
            str(env_file),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--state-dir",
            str(state_dir),
            "--config",
            str(ROOT / "config" / "personal-ai-agents.example.json"),
            "--no-coordination-db",
            "--batch-size",
            "1",
        ],
        cwd=str(ROOT),
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"CLI exited early ({proc.returncode}): {out}")
            try:
                with urlopen(base + "/health", timeout=1.0) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.15)

        req_ok = Request(
            base + "/api/v1/security/capabilities",
            headers={"Authorization": "Bearer dotenv-reader-token-012345"},
        )
        with urlopen(req_ok, timeout=2.0) as resp:
            assert resp.status == 200
            caps = json.load(resp)
        assert caps["supports_v1_actions"] is True
        assert caps["enforcement_ready"] is True

        # Missing or wrong token returns HTTP 401
        for bad_hdr in ({}, {"Authorization": "Bearer wrong-token"}):
            try:
                urlopen(Request(base + "/api/v1/security/capabilities", headers=bad_hdr), timeout=2.0)
                raise AssertionError("Expected HTTP 401")
            except HTTPError as exc:
                assert exc.code == 401
                exc.close()
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
