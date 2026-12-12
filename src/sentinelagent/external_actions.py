"""Authenticated external action authorization, atomic one-time grants, and audit bridge."""
from __future__ import annotations

import hashlib
import hmac
import sqlite3
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from typing import Any
from uuid import uuid4

from .approval_security import OperatorApprovalVerifier
from .edge import SentinelEdge
from .models import AgentStatus, EdgeDecision, EdgeRequest, utc_now
from .registry import AgentRegistry


class CallerAuthenticationError(PermissionError):
    """Raised when caller HTTP proof headers are missing, replayed, or invalid."""

    def __init__(self, error_code: str, message: str, *, status_code: int = 403) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.status_code = status_code


def compute_caller_signature(
    *,
    method: str,
    path: str,
    caller_id: str,
    timestamp: str,
    nonce: str,
    body_bytes: bytes,
    secret: bytes,
) -> str:
    """Compute canonical HMAC-SHA256 request proof for caller runtime/executor identity."""
    if len(secret) < 16:
        raise ValueError("Runtime caller secret must be at least 16 bytes")
    payload_sha256 = hashlib.sha256(body_bytes).hexdigest()
    canonical = (
        f"{method.upper()}\n{path}\n{caller_id}\n{timestamp}\n{nonce}\n{payload_sha256}"
    ).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _parse_utc(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be an ISO-8601 string")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{field} must include timezone")
    return dt.astimezone(timezone.utc)


def _safe_str(value: Any, max_len: int = 512) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped[:max_len] if stripped else None


class ExternalActionService:
    """Authorizes external agent actions, binds one-time SQLite grants, and records audit events."""

    def __init__(
        self,
        *,
        registry: AgentRegistry,
        runtime_secrets: Mapping[str, str | bytes] | None = None,
        trusted_operator_keys: Mapping[str, Any] | None = None,
        require_signed_operator_approvals: bool = True,
        approval_max_validity_seconds: int = 3600,
        database_path: str | Path | None = None,
        audit_trail: Any | None = None,
        pipeline: Any | None = None,
        service_id: str = "sentinelagent",
        grant_ttl_seconds: float = 30.0,
        max_clock_skew_seconds: float = 300.0,
    ) -> None:
        self.registry = registry
        self.audit_trail = audit_trail
        self.pipeline = pipeline
        self.service_id = service_id
        self.grant_ttl_seconds = float(grant_ttl_seconds)
        self.max_clock_skew_seconds = float(max_clock_skew_seconds)
        self.require_signed_operator_approvals = bool(require_signed_operator_approvals)
        self._lock = RLock()

        self._runtime_secrets: dict[str, bytes] = {}
        if runtime_secrets:
            for runtime_id, raw_secret in runtime_secrets.items():
                if not isinstance(runtime_id, str) or not runtime_id.strip():
                    raise ValueError("runtime_id in runtime_secrets must be a non-empty string")
                sec_bytes = (
                    bytes(raw_secret)
                    if isinstance(raw_secret, (bytes, bytearray))
                    else str(raw_secret).encode("utf-8")
                )
                if len(sec_bytes) < 16:
                    raise ValueError(
                        f"Runtime secret for '{runtime_id}' must be at least 16 bytes"
                    )
                self._runtime_secrets[runtime_id.strip()] = sec_bytes

        db_str = str(database_path) if database_path is not None else ":memory:"
        if db_str != ":memory:":
            Path(db_str).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            db_str,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if db_str != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS external_grants (
                    grant_id TEXT PRIMARY KEY,
                    intent_id TEXT NOT NULL UNIQUE,
                    task_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    runtime_id TEXT NOT NULL,
                    executor_id TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    argument_digest TEXT NOT NULL,
                    approval_reference TEXT NOT NULL,
                    approval_digest TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    redeemed_at TEXT,
                    outcome_recorded INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS external_nonces (
                    caller_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    seen_at TEXT NOT NULL,
                    PRIMARY KEY (caller_id, nonce)
                )
                """
            )

        self.approval_required_operations = {
            "mkdir",
            "create_directory",
            "delete_file",
            "move_path",
            "write_outside_workspace",
            "launch_app",
            "run_shell",
            "send",
            "send_email",
            "reply_email",
            "forward",
            "send_message",
            "schedule_message",
            "delete_task",
            "delete_document",
            "call",
            "make_call",
            "answer_call",
            "voice_make_call",
            "voice_answer_call",
        }
        self._edge = SentinelEdge(registry=self.registry, enable_replay_protection=True)
        self._operator_verifier: OperatorApprovalVerifier | None = None
        if trusted_operator_keys:
            self._operator_verifier = OperatorApprovalVerifier(
                registry=self.registry,
                trusted_operator_keys=trusted_operator_keys,
                connection=self._conn,
                max_validity_seconds=approval_max_validity_seconds,
                max_clock_skew_seconds=self.max_clock_skew_seconds,
            )

    @property
    def configured(self) -> bool:
        return bool(self._runtime_secrets)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _audit(self, event: dict[str, Any]) -> str | None:
        if self.audit_trail is None:
            return None
        recorded = self.audit_trail.record(event)
        audit_id = recorded.get("audit_id") if isinstance(recorded, dict) else None
        return f"audit-{audit_id}" if audit_id is not None else None

    def capabilities(self) -> dict[str, Any]:
        return {
            "service_id": self.service_id,
            "contract_version": "1.0",
            "supported_contract_versions": ["1.0"],
            "enabled_operations": (
                [
                    "check_edge",
                    "deliver_message",
                    "authorize_action",
                    "redeem_grant",
                    "record_outcome",
                ]
                if self.configured
                else ["check_edge"]
            ),
            "enforcement_ready": self.configured,
            "policy_revision": "sentinelagent-v1",
            "supports_v1_actions": self.configured,
            "supports_signed_operator_approvals": self._operator_verifier is not None,
        }

    def verify_caller_proof(
        self,
        *,
        method: str,
        path: str,
        body_bytes: bytes,
        headers: Mapping[str, str],
        expected_caller_id: str,
    ) -> str:
        """Authenticate calling runtime or executor and consume its request nonce."""
        if not self.configured:
            raise CallerAuthenticationError(
                "external_auth_not_configured",
                "External runtime secrets are not configured on SentinelAgent",
                status_code=503,
            )

        norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}
        caller_id = norm_headers.get("x-sentinel-caller-id", "").strip()
        timestamp = norm_headers.get("x-sentinel-caller-timestamp", "").strip()
        nonce = norm_headers.get("x-sentinel-caller-nonce", "").strip()
        signature = norm_headers.get("x-sentinel-caller-signature", "").strip()

        if not (caller_id and timestamp and nonce and signature):
            raise CallerAuthenticationError(
                "caller_authentication_required",
                "Caller authentication headers are required",
                status_code=401,
            )

        if caller_id != expected_caller_id:
            raise CallerAuthenticationError(
                "caller_identity_mismatch",
                "Authenticated caller_id does not match payload identity",
                status_code=403,
            )

        secret = self._runtime_secrets.get(caller_id)
        if secret is None:
            raise CallerAuthenticationError(
                "unknown_caller_identity",
                "Caller runtime has no registered secret",
                status_code=403,
            )

        try:
            ts = _parse_utc(timestamp, "X-Sentinel-Caller-Timestamp")
        except ValueError as exc:
            raise CallerAuthenticationError(
                "invalid_caller_timestamp", str(exc), status_code=401
            ) from exc

        skew = abs((datetime.now(timezone.utc) - ts).total_seconds())
        if skew > self.max_clock_skew_seconds:
            raise CallerAuthenticationError(
                "caller_timestamp_expired",
                "Caller proof timestamp outside allowed skew window",
                status_code=403,
            )

        expected_sig = compute_caller_signature(
            method=method,
            path=path,
            caller_id=caller_id,
            timestamp=timestamp,
            nonce=nonce,
            body_bytes=body_bytes,
            secret=secret,
        )
        if not hmac.compare_digest(signature.lower(), expected_sig.lower()):
            raise CallerAuthenticationError(
                "invalid_caller_signature",
                "Caller signature verification failed",
                status_code=403,
            )

        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO external_nonces (caller_id, nonce, seen_at) VALUES (?, ?, ?)",
                    (caller_id, nonce, utc_now()),
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._conn.execute("ROLLBACK")
                raise CallerAuthenticationError(
                    "caller_replay_detected",
                    "Caller proof nonce has already been used",
                    status_code=403,
                ) from exc
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return caller_id

    def _runtime_policy_blocked_reason(self, runtime_id: str) -> str | None:
        if self.pipeline is None:
            return None
        decisions = getattr(self.pipeline, "_latest_policy_decisions", {})
        if isinstance(decisions, Mapping):
            dec = decisions.get(runtime_id)
            if dec is not None:
                action = getattr(getattr(dec, "action", None), "value", None) or (
                    dec.get("action") if isinstance(dec, dict) else None
                )
                if action in {"DENY", "QUARANTINE"}:
                    return f"policy_blocked:{action}"
        return None

    def deliver_message(
        self,
        payload: dict[str, Any],
        *,
        headers: Mapping[str, str],
        body_bytes: bytes,
        method: str = "POST",
        path: str = "/api/v1/security/deliver",
    ) -> dict[str, Any]:
        contract_version = str(payload.get("contract_version", ""))
        if not contract_version.startswith("1."):
            raise ValueError(f"Unsupported contract_version '{contract_version}'")
        source_runtime_id = _safe_str(payload.get("source_runtime_id")) or ""
        target_runtime_id = _safe_str(payload.get("target_runtime_id")) or ""
        message_id = _safe_str(payload.get("message_id")) or ""
        trace_id = _safe_str(payload.get("trace_id")) or ""
        message_type = _safe_str(payload.get("message_type")) or "MESSAGE"
        requested_perm = _safe_str(payload.get("requested_permission")) or ""
        payload_digest = _safe_str(payload.get("payload_digest"))

        if not (source_runtime_id and target_runtime_id and message_id and trace_id and requested_perm):
            raise ValueError("Missing required DeliverMessage fields")

        self.verify_caller_proof(
            method=method,
            path=path,
            body_bytes=body_bytes,
            headers=headers,
            expected_caller_id=source_runtime_id,
        )

        edge_req = EdgeRequest(
            request_id=f"msg-{message_id}",
            trace_id=trace_id,
            edge_id=f"{source_runtime_id}->{target_runtime_id}",
            source_runtime_id=source_runtime_id,
            target_runtime_id=target_runtime_id,
            action=message_type,
            requested_permission=requested_perm,
            payload_hash=payload_digest,
            parent_event_id=_safe_str(payload.get("parent_event_id")),
        )
        edge_res = self._edge.handle(edge_req)
        if edge_res.decision != EdgeDecision.ALLOW and self.pipeline is not None:
            # Forward security denials into SentinelAgent's live detection pipeline.
            self.pipeline.event_stream.publish(edge_res.event)
        audit_id = self._audit(
            {
                "event_type": "EXTERNAL_MESSAGE_DELIVERY",
                "captured_at": utc_now(),
                "trace_id": trace_id,
                "task_id": _safe_str(payload.get("task_id")),
                "message_id": message_id,
                "source_runtime_id": source_runtime_id,
                "target_runtime_id": target_runtime_id,
                "decision": edge_res.decision.value,
                "reason": edge_res.reason,
            }
        )
        return {
            "delivered": edge_res.decision == EdgeDecision.ALLOW,
            "decision": edge_res.decision.value,
            "reason": edge_res.reason,
            "message_id": message_id,
            "audit_event_id": audit_id,
        }

    def authorize_action(
        self,
        payload: dict[str, Any],
        *,
        headers: Mapping[str, str],
        body_bytes: bytes,
        method: str = "POST",
        path: str = "/api/v1/security/authorize",
    ) -> dict[str, Any]:
        contract_version = str(payload.get("contract_version", ""))
        if not contract_version.startswith("1."):
            raise ValueError(f"Unsupported contract_version '{contract_version}'")

        intent_id = _safe_str(payload.get("intent_id")) or ""
        task_id = _safe_str(payload.get("task_id")) or ""
        trace_id = _safe_str(payload.get("trace_id")) or ""
        runtime_id = _safe_str(payload.get("runtime_id")) or ""
        executor_id = _safe_str(payload.get("executor_id")) or ""
        tool_id = _safe_str(payload.get("tool_id")) or ""
        operation = _safe_str(payload.get("operation")) or ""
        workspace = _safe_str(payload.get("workspace"), max_len=1024) or ""
        destination = (
            _safe_str(payload.get("destination"), max_len=1024)
            or _safe_str(payload.get("resource"), max_len=1024)
            or ""
        )
        argument_digest = _safe_str(payload.get("argument_digest")) or ""
        nonce = _safe_str(payload.get("nonce")) or ""
        approval_reference = _safe_str(payload.get("approval_reference")) or ""
        approval_digest = _safe_str(payload.get("approval_digest")) or ""

        if not (
            intent_id and task_id and trace_id and runtime_id and executor_id and tool_id and operation and argument_digest and nonce
        ):
            raise ValueError("Missing required AuthorizeAction fields")

        # Require cryptographic proof from calling runtime (cannot spoof runtime_id with shared token)
        self.verify_caller_proof(
            method=method,
            path=path,
            body_bytes=body_bytes,
            headers=headers,
            expected_caller_id=runtime_id,
        )

        def deny(reason: str, decision: str = "DENY") -> dict[str, Any]:
            evt_id = self._audit(
                {
                    "event_type": "EXTERNAL_ACTION_AUTHORIZATION",
                    "captured_at": utc_now(),
                    "intent_id": intent_id,
                    "task_id": task_id,
                    "trace_id": trace_id,
                    "runtime_id": runtime_id,
                    "executor_id": executor_id,
                    "tool_id": tool_id,
                    "operation": operation,
                    "workspace": workspace or None,
                    "destination": destination or None,
                    "decision": decision,
                    "reason": reason,
                }
            )
            return {"decision": decision, "reason": reason, "grant": None, "audit_event_id": evt_id}

        # Verify both runtime and executor exist and are ACTIVE in authoritative AgentRegistry
        try:
            runtime_rec = self.registry.get(runtime_id)
        except KeyError:
            return deny("unknown_runtime_id")
        if runtime_rec.status != AgentStatus.ACTIVE:
            return deny(f"runtime_{runtime_rec.status.value.lower()}")

        try:
            executor_rec = self.registry.get(executor_id)
        except KeyError:
            return deny("unknown_executor_id")
        if executor_rec.status != AgentStatus.ACTIVE:
            return deny(f"executor_{executor_rec.status.value.lower()}")
        if "executor:redeem" not in executor_rec.permissions and "executor.redeem" not in executor_rec.permissions:
            return deny("executor_missing_redeem_permission")

        blocked_reason = self._runtime_policy_blocked_reason(runtime_id)
        if blocked_reason:
            return deny(blocked_reason)

        role_perm = f"{runtime_rec.role}.{operation}"
        compat_perm = f"computer.{operation}"
        colon_perm = f"{runtime_rec.role}:{operation}"
        if not (
            role_perm in runtime_rec.permissions
            or compat_perm in runtime_rec.permissions
            or colon_perm in runtime_rec.permissions
            or tool_id in runtime_rec.permissions
            or operation in runtime_rec.permissions
            or "*" in runtime_rec.permissions
        ):
            return deny(f"missing_permission:{role_perm}")

        if tool_id == "create_directory" and (not workspace or not destination):
            return deny("missing_workspace_or_destination_binding")

        approval_proof = payload.get("approval_proof")
        needs_approval = (
            operation in self.approval_required_operations
            or tool_id in self.approval_required_operations
        )
        if needs_approval or approval_reference or approval_proof is not None:
            if not approval_reference and approval_proof is None:
                return deny("operator_approval_required", decision="APPROVAL_REQUIRED")
            if not approval_reference or not approval_digest:
                return deny("operator_approval_reference_required")
            if not hmac.compare_digest(approval_digest, argument_digest):
                return deny("approval_digest_mismatch")
            if self.require_signed_operator_approvals:
                if self._operator_verifier is None:
                    return deny("operator_approval_keys_not_configured")
                op_dec = self._operator_verifier.verify_and_consume(
                    approval_proof if isinstance(approval_proof, Mapping) else None,
                    approval_reference=approval_reference,
                    task_id=task_id,
                    trace_id=trace_id,
                    runtime_id=runtime_id,
                    executor_id=executor_id,
                    tool_id=tool_id,
                    operation=operation,
                    argument_digest=argument_digest,
                    workspace=workspace,
                    destination=destination,
                )
                if not op_dec.allowed:
                    return deny(f"operator_approval_{op_dec.reason.lower()}")

        now_dt = datetime.now(timezone.utc)
        expires_dt = now_dt + timedelta(seconds=self.grant_ttl_seconds)
        grant = {
            "grant_id": f"grant-{uuid4().hex[:16]}",
            "intent_id": intent_id,
            "task_id": task_id,
            "trace_id": trace_id,
            "runtime_id": runtime_id,
            "executor_id": executor_id,
            "tool_id": tool_id,
            "operation": operation,
            "workspace": workspace,
            "destination": destination,
            "argument_digest": argument_digest,
            "issued_at": now_dt.isoformat(),
            "expires_at": expires_dt.isoformat(),
            "one_time": True,
            "approval_reference": approval_reference,
        }

        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    """
                    INSERT INTO external_grants (
                        grant_id, intent_id, task_id, trace_id, runtime_id, executor_id,
                        tool_id, operation, workspace, destination, argument_digest,
                        approval_reference, approval_digest, issued_at, expires_at, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE')
                    """,
                    (
                        grant["grant_id"],
                        intent_id,
                        task_id,
                        trace_id,
                        runtime_id,
                        executor_id,
                        tool_id,
                        operation,
                        workspace,
                        destination,
                        argument_digest,
                        approval_reference,
                        approval_digest,
                        grant["issued_at"],
                        grant["expires_at"],
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError:
                self._conn.execute("ROLLBACK")
                return deny("duplicate_intent_id")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        audit_id = self._audit(
            {
                "event_type": "EXTERNAL_ACTION_AUTHORIZATION",
                "captured_at": utc_now(),
                "intent_id": intent_id,
                "grant_id": grant["grant_id"],
                "task_id": task_id,
                "trace_id": trace_id,
                "runtime_id": runtime_id,
                "executor_id": executor_id,
                "tool_id": tool_id,
                "operation": operation,
                "workspace": workspace,
                "destination": destination,
                "approval_reference": approval_reference,
                "decision": "ALLOW",
                "reason": "authorized",
            }
        )
        return {
            "decision": "ALLOW",
            "reason": "authorized",
            "grant": grant,
            "audit_event_id": audit_id,
        }

    def redeem_grant(
        self,
        payload: dict[str, Any],
        *,
        headers: Mapping[str, str],
        body_bytes: bytes,
        method: str = "POST",
        path: str = "/api/v1/security/grants/redeem",
    ) -> dict[str, Any]:
        grant_id = _safe_str(payload.get("grant_id")) or ""
        executor_id = _safe_str(payload.get("executor_id")) or ""
        runtime_id = _safe_str(payload.get("runtime_id")) or ""
        tool_id = _safe_str(payload.get("tool_id")) or ""
        operation = _safe_str(payload.get("operation")) or ""
        actual_digest = _safe_str(payload.get("actual_argument_digest")) or ""
        workspace = _safe_str(payload.get("workspace"), max_len=1024)
        destination = _safe_str(payload.get("destination"), max_len=1024)
        trace_id = _safe_str(payload.get("trace_id"))

        if not (grant_id and executor_id and runtime_id and tool_id and operation and actual_digest):
            raise ValueError("Missing required GrantRedeemRequest fields")

        # Executor MUST authenticate using its own distinct runtime secret
        self.verify_caller_proof(
            method=method,
            path=path,
            body_bytes=body_bytes,
            headers=headers,
            expected_caller_id=executor_id,
        )

        def reject(reason: str, row_trace_id: str | None = None) -> dict[str, Any]:
            self._audit(
                {
                    "event_type": "EXTERNAL_GRANT_REDEMPTION",
                    "captured_at": utc_now(),
                    "grant_id": grant_id,
                    "trace_id": row_trace_id or trace_id,
                    "runtime_id": runtime_id,
                    "executor_id": executor_id,
                    "tool_id": tool_id,
                    "operation": operation,
                    "decision": "DENY",
                    "reason": reason,
                }
            )
            return {"redeemed": False, "reason": reason, "grant_id": grant_id}

        # Verify both runtime & executor remain ACTIVE
        try:
            rt = self.registry.get(runtime_id)
            ex = self.registry.get(executor_id)
        except KeyError:
            return reject("unknown_runtime_or_executor")
        if rt.status != AgentStatus.ACTIVE or ex.status != AgentStatus.ACTIVE:
            return reject("runtime_not_active")
        blocked = self._runtime_policy_blocked_reason(runtime_id)
        if blocked:
            return reject(blocked)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM external_grants WHERE grant_id = ?", (grant_id,)
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return reject("unknown_grant")

                row_trace_id = str(row["trace_id"])
                status = str(row["status"])
                if status == "REVOKED":
                    self._conn.execute("ROLLBACK")
                    return reject("grant_revoked", row_trace_id)
                if status != "ACTIVE":
                    self._conn.execute("ROLLBACK")
                    return reject("grant_already_redeemed", row_trace_id)

                if (
                    row["executor_id"] != executor_id
                    or row["runtime_id"] != runtime_id
                    or row["tool_id"] != tool_id
                    or row["operation"] != operation
                ):
                    self._conn.execute("ROLLBACK")
                    return reject("grant_binding_mismatch", row_trace_id)

                if trace_id and row["trace_id"] != trace_id:
                    self._conn.execute("ROLLBACK")
                    return reject("trace_id_mismatch", row_trace_id)
                if workspace is not None and row["workspace"] and row["workspace"] != workspace:
                    self._conn.execute("ROLLBACK")
                    return reject("workspace_binding_mismatch", row_trace_id)
                if destination is not None and row["destination"] and row["destination"] != destination:
                    self._conn.execute("ROLLBACK")
                    return reject("destination_binding_mismatch", row_trace_id)

                if not hmac.compare_digest(str(row["argument_digest"]), actual_digest):
                    self._conn.execute("ROLLBACK")
                    return reject("argument_digest_mismatch", row_trace_id)

                expires_at = _parse_utc(row["expires_at"], "expires_at")
                if datetime.now(timezone.utc) > expires_at:
                    self._conn.execute("ROLLBACK")
                    return reject("grant_expired", row_trace_id)

                cur = self._conn.execute(
                    """
                    UPDATE external_grants
                    SET status = 'REDEEMED', redeemed_at = ?
                    WHERE grant_id = ? AND status = 'ACTIVE'
                    """,
                    (utc_now(), grant_id),
                )
                if cur.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return reject("grant_already_redeemed", row_trace_id)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        self._audit(
            {
                "event_type": "EXTERNAL_GRANT_REDEMPTION",
                "captured_at": utc_now(),
                "grant_id": grant_id,
                "task_id": str(row["task_id"]),
                "trace_id": str(row["trace_id"]),
                "runtime_id": runtime_id,
                "executor_id": executor_id,
                "tool_id": tool_id,
                "operation": operation,
                "workspace": str(row["workspace"]),
                "destination": str(row["destination"]),
                "decision": "ALLOW",
                "reason": "redeemed",
            }
        )
        return {"redeemed": True, "reason": "redeemed", "grant_id": grant_id}

    def revoke_grant(self, grant_id: str, *, reason: str = "operator_revoked") -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT trace_id, runtime_id, tool_id, status FROM external_grants WHERE grant_id = ?",
                    (grant_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return False
                cur = self._conn.execute(
                    "UPDATE external_grants SET status = 'REVOKED' WHERE grant_id = ? AND status = 'ACTIVE'",
                    (grant_id,),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        revoked = cur.rowcount == 1
        if revoked:
            self._audit(
                {
                    "event_type": "EXTERNAL_GRANT_REVOKED",
                    "captured_at": utc_now(),
                    "grant_id": grant_id,
                    "trace_id": str(row["trace_id"]),
                    "runtime_id": str(row["runtime_id"]),
                    "tool_id": str(row["tool_id"]),
                    "decision": "REVOKED",
                    "reason": _safe_str(reason) or "operator_revoked",
                }
            )
        return revoked

    def record_outcome(
        self,
        payload: dict[str, Any],
        *,
        headers: Mapping[str, str],
        body_bytes: bytes,
        method: str = "POST",
        path: str = "/api/v1/security/outcomes",
    ) -> dict[str, Any]:
        event_id = _safe_str(payload.get("event_id")) or ""
        task_id = _safe_str(payload.get("task_id")) or ""
        trace_id = _safe_str(payload.get("trace_id")) or ""
        runtime_id = _safe_str(payload.get("runtime_id")) or ""
        tool_id = _safe_str(payload.get("tool_id")) or ""
        outcome = _safe_str(payload.get("outcome")) or ""
        grant_id = _safe_str(payload.get("decision_or_grant_id"))
        error_class = _safe_str(payload.get("error_class"), max_len=128)
        receipt_digest = _safe_str(payload.get("provider_receipt_digest"), max_len=128)
        duration_ms = payload.get("duration_ms", 0)

        if not (event_id and task_id and trace_id and runtime_id and tool_id and outcome):
            raise ValueError("Missing required RecordOutcome fields")
        if outcome not in {"succeeded", "failed", "cancelled", "outcome_unknown"}:
            raise ValueError("Invalid outcome value")
        if not isinstance(duration_ms, int) or isinstance(duration_ms, bool) or duration_ms < 0:
            duration_ms = 0

        self.verify_caller_proof(
            method=method,
            path=path,
            body_bytes=body_bytes,
            headers=headers,
            expected_caller_id=runtime_id,
        )

        if grant_id:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "UPDATE external_grants SET outcome_recorded = 1 WHERE grant_id = ?",
                        (grant_id,),
                    )
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise

        audit_id = self._audit(
            {
                "event_type": "EXTERNAL_ACTION_OUTCOME",
                "captured_at": utc_now(),
                "event_id": event_id,
                "task_id": task_id,
                "trace_id": trace_id,
                "runtime_id": runtime_id,
                "tool_id": tool_id,
                "grant_id": grant_id,
                "outcome": outcome,
                "decision": outcome.upper(),
                "duration_ms": duration_ms,
                "error_class": error_class,
                "provider_receipt_digest": receipt_digest,
            }
        )
        return {"recorded": True, "audit_event_id": audit_id}
