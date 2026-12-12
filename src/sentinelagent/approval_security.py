"""Cryptographic approval verification and persistent replay protection.

Approvals are signed by an issuer-held Ed25519 private key. SentinelAgent keeps
only trusted issuer public keys and checks issuer authority against the active
registry plus an explicit issuer/subject/operation scope.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .models import AgentStatus
from .registry import AgentRegistry


_REQUIRED_ISSUER_PERMISSION = "approval:issue"


def _validate_json_value(value: Any, path: str = "operation") -> None:
    """Reject values that cannot be represented canonically and unambiguously."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path} object keys must be strings")
            _validate_json_value(item, f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]")
        return
    if value is None or isinstance(value, (str, bool, int, float)):
        return
    raise TypeError(f"Unsupported {path} value type: {type(value).__name__}")


def _normalize_json_value(value: Any) -> Any:
    """Convert supported Mapping/tuple values into plain JSON containers."""
    if isinstance(value, Mapping):
        return {key: _normalize_json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_json_value(item) for item in value]
    return value


def _canonical_bytes(value: Mapping[str, Any]) -> bytes:
    _validate_json_value(value)
    return json.dumps(
        _normalize_json_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def operation_digest(operation: Mapping[str, Any]) -> str:
    """Hash an exact operation description using canonical JSON."""
    if not isinstance(operation, Mapping):
        raise TypeError("operation must be a mapping")
    operation_type = operation.get("operation_type")
    if not isinstance(operation_type, str) or not operation_type.strip():
        raise ValueError("operation must contain a non-empty operation_type")
    return hashlib.sha256(_canonical_bytes(operation)).hexdigest()


def _required_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _parse_timestamp(value: str, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class Approval:
    """A signed approval bound to one subject, request, trace, and operation."""

    approval_id: str
    issuer_runtime_id: str
    subject_runtime_id: str
    request_id: str
    trace_id: str
    operation_hash: str
    issued_at: str
    expires_at: str
    signature: str


@dataclass(frozen=True)
class ApprovalDecision:
    """Result of an approval verification and one-time consumption attempt."""

    allowed: bool
    reason: str
    approval_id: str | None = None
    operation_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "approval_id": self.approval_id,
            "operation_hash": self.operation_hash,
        }


def _approval_message(approval: Approval) -> bytes:
    """Return the canonical bytes covered by the Ed25519 signature."""
    body = {
        "schema_version": "1.0",
        "approval_id": approval.approval_id,
        "issuer_runtime_id": approval.issuer_runtime_id,
        "subject_runtime_id": approval.subject_runtime_id,
        "request_id": approval.request_id,
        "trace_id": approval.trace_id,
        "operation_hash": approval.operation_hash,
        "issued_at": approval.issued_at,
        "expires_at": approval.expires_at,
    }
    return _canonical_bytes(body)


def create_signed_approval(
    private_key: Ed25519PrivateKey,
    *,
    approval_id: str,
    issuer_runtime_id: str,
    subject_runtime_id: str,
    request_id: str,
    trace_id: str,
    operation: Mapping[str, Any],
    issued_at: str,
    expires_at: str,
) -> Approval:
    """Create an approval signature using the issuer's private key.

    This helper does not establish issuer authority. The verifier independently
    checks the issuer's registry permissions and configured operation scope.
    Keep private keys with the issuing agent; never store them in this module.
    """
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")

    issued = _parse_timestamp(issued_at, "issued_at")
    expires = _parse_timestamp(expires_at, "expires_at")
    if expires <= issued:
        raise ValueError("expires_at must be later than issued_at")

    approval = Approval(
        approval_id=_required_text(approval_id, "approval_id"),
        issuer_runtime_id=_required_text(issuer_runtime_id, "issuer_runtime_id"),
        subject_runtime_id=_required_text(subject_runtime_id, "subject_runtime_id"),
        request_id=_required_text(request_id, "request_id"),
        trace_id=_required_text(trace_id, "trace_id"),
        operation_hash=operation_digest(operation),
        issued_at=issued_at,
        expires_at=expires_at,
        signature="",
    )
    signature = base64.b64encode(private_key.sign(_approval_message(approval))).decode("ascii")
    return Approval(**{**approval.__dict__, "signature": signature})


class ApprovalSecurityEngine:
    """Verify signed approvals, enforce authority, and prevent replay.

    ``issuer_operation_scopes`` is keyed by issuer runtime ID, then subject
    runtime ID, then the operation types that issuer may approve for that
    subject. Each issuer must also be ACTIVE in the registry and have the
    ``approval:issue`` permission.

    Consumed approval IDs are stored in SQLite so replay protection survives
    process restarts. A rejected approval is not consumed.
    """

    def __init__(
        self,
        registry: AgentRegistry,
        trusted_issuer_keys: Mapping[str, Ed25519PublicKey | bytes],
        issuer_operation_scopes: Mapping[str, Mapping[str, Collection[str]]],
        replay_database_path: str | Path,
        *,
        max_validity_seconds: int = 300,
        clock: Callable[[], datetime] | None = None,
        allow_self_approval: bool = False,
    ) -> None:
        if not isinstance(registry, AgentRegistry):
            raise TypeError("registry must be an AgentRegistry")
        if not isinstance(trusted_issuer_keys, Mapping) or not trusted_issuer_keys:
            raise ValueError("trusted_issuer_keys must be a non-empty mapping")
        if not isinstance(issuer_operation_scopes, Mapping):
            raise TypeError("issuer_operation_scopes must be a mapping")
        if isinstance(max_validity_seconds, bool) or not isinstance(max_validity_seconds, int) or max_validity_seconds <= 0:
            raise ValueError("max_validity_seconds must be a positive integer")
        if not isinstance(allow_self_approval, bool):
            raise TypeError("allow_self_approval must be a boolean")

        keys: dict[str, Ed25519PublicKey] = {}
        for issuer_id, key in trusted_issuer_keys.items():
            _required_text(issuer_id, "trusted issuer runtime ID")
            if isinstance(key, bytes):
                if len(key) != 32:
                    raise ValueError("raw Ed25519 public keys must contain 32 bytes")
                key = Ed25519PublicKey.from_public_bytes(key)
            if not isinstance(key, Ed25519PublicKey):
                raise TypeError("trusted issuer keys must be Ed25519 public keys or 32-byte values")
            keys[issuer_id] = key

        scopes: dict[str, dict[str, frozenset[str]]] = {}
        for issuer_id, subject_scopes in issuer_operation_scopes.items():
            _required_text(issuer_id, "scope issuer runtime ID")
            if not isinstance(subject_scopes, Mapping) or not subject_scopes:
                raise ValueError("each issuer must have a non-empty subject scope mapping")
            scopes[issuer_id] = {}
            for subject_id, operation_types in subject_scopes.items():
                _required_text(subject_id, "scope subject runtime ID")
                if isinstance(operation_types, (str, bytes)) or not isinstance(operation_types, Collection):
                    raise TypeError("operation scopes must be collections of operation type strings")
                normalized = frozenset(
                    _required_text(item, "operation type") for item in operation_types
                )
                if not normalized:
                    raise ValueError("operation scopes must not be empty")
                scopes[issuer_id][subject_id] = normalized

        if set(scopes) - set(keys):
            raise ValueError("every scoped issuer must have a trusted public key")

        self.registry = registry
        self._trusted_issuer_keys = keys
        self._issuer_operation_scopes = scopes
        self._max_validity_seconds = max_validity_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._allow_self_approval = allow_self_approval
        self._lock = RLock()

        database_path = str(replay_database_path)
        if database_path != ":memory:":
            Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(
            database_path,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS consumed_approvals (
                approval_id TEXT PRIMARY KEY,
                issuer_runtime_id TEXT NOT NULL,
                subject_runtime_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            )
            """
        )
        self._closed = False

    def verify_and_consume(
        self,
        approval: Approval,
        *,
        expected_operation: Mapping[str, Any],
        request_id: str,
        trace_id: str,
        subject_runtime_id: str,
    ) -> ApprovalDecision:
        """Verify all approval claims, then atomically consume its unique ID."""
        if not isinstance(approval, Approval):
            return ApprovalDecision(False, "INVALID_APPROVAL")
        for field_name in (
            "approval_id",
            "issuer_runtime_id",
            "subject_runtime_id",
            "request_id",
            "trace_id",
            "operation_hash",
            "issued_at",
            "expires_at",
            "signature",
        ):
            field_value = getattr(approval, field_name, None)
            if not isinstance(field_value, str) or not field_value.strip():
                return ApprovalDecision(False, "INVALID_APPROVAL")
        if len(approval.operation_hash) != 64:
            return ApprovalDecision(False, "INVALID_APPROVAL")

        request_id = _required_text(request_id, "request_id")
        trace_id = _required_text(trace_id, "trace_id")
        subject_runtime_id = _required_text(subject_runtime_id, "subject_runtime_id")
        expected_hash = operation_digest(expected_operation)
        operation_type = expected_operation["operation_type"]

        # Bind the approval to this exact workflow context before signature use.
        if approval.request_id != request_id:
            return ApprovalDecision(False, "REQUEST_MISMATCH", approval.approval_id, expected_hash)
        if approval.trace_id != trace_id:
            return ApprovalDecision(False, "TRACE_MISMATCH", approval.approval_id, expected_hash)
        if approval.subject_runtime_id != subject_runtime_id:
            return ApprovalDecision(False, "SUBJECT_MISMATCH", approval.approval_id, expected_hash)
        if not hmac.compare_digest(approval.operation_hash, expected_hash):
            return ApprovalDecision(False, "OPERATION_MISMATCH", approval.approval_id, expected_hash)

        public_key = self._trusted_issuer_keys.get(approval.issuer_runtime_id)
        if public_key is None:
            return ApprovalDecision(False, "UNTRUSTED_ISSUER", approval.approval_id, expected_hash)

        try:
            issuer = self.registry.get(approval.issuer_runtime_id)
        except KeyError:
            return ApprovalDecision(False, "UNKNOWN_ISSUER", approval.approval_id, expected_hash)
        if issuer.status != AgentStatus.ACTIVE:
            return ApprovalDecision(False, "ISSUER_NOT_ACTIVE", approval.approval_id, expected_hash)
        if _REQUIRED_ISSUER_PERMISSION not in issuer.permissions:
            return ApprovalDecision(False, "ISSUER_NOT_AUTHORIZED", approval.approval_id, expected_hash)

        try:
            subject = self.registry.get(subject_runtime_id)
        except KeyError:
            return ApprovalDecision(False, "UNKNOWN_SUBJECT", approval.approval_id, expected_hash)
        if subject.status != AgentStatus.ACTIVE:
            return ApprovalDecision(False, "SUBJECT_NOT_ACTIVE", approval.approval_id, expected_hash)
        if not self._allow_self_approval and approval.issuer_runtime_id == subject_runtime_id:
            return ApprovalDecision(False, "SELF_APPROVAL_NOT_ALLOWED", approval.approval_id, expected_hash)

        permitted_types = self._issuer_operation_scopes.get(approval.issuer_runtime_id, {}).get(subject_runtime_id, frozenset())
        if operation_type not in permitted_types:
            return ApprovalDecision(False, "OPERATION_NOT_AUTHORIZED", approval.approval_id, expected_hash)

        try:
            issued = _parse_timestamp(approval.issued_at, "issued_at")
            expires = _parse_timestamp(approval.expires_at, "expires_at")
            now = self._clock()
            if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now = now.astimezone(timezone.utc)
        except (TypeError, ValueError):
            return ApprovalDecision(False, "INVALID_TIMESTAMP", approval.approval_id, expected_hash)

        if expires <= issued or (expires - issued).total_seconds() > self._max_validity_seconds:
            return ApprovalDecision(False, "INVALID_VALIDITY_WINDOW", approval.approval_id, expected_hash)
        if issued > now:
            return ApprovalDecision(False, "NOT_YET_VALID", approval.approval_id, expected_hash)
        if expires <= now:
            return ApprovalDecision(False, "EXPIRED", approval.approval_id, expected_hash)

        try:
            signature = base64.b64decode(approval.signature, validate=True)
            public_key.verify(signature, _approval_message(approval))
        except (ValueError, TypeError, InvalidSignature):
            return ApprovalDecision(False, "INVALID_SIGNATURE", approval.approval_id, expected_hash)

        # Unique primary key makes simultaneous/restarted replay attempts fail closed.
        with self._lock:
            if self._closed:
                raise RuntimeError("ApprovalSecurityEngine is closed")
            try:
                self._connection.execute(
                    """
                    INSERT INTO consumed_approvals
                        (approval_id, issuer_runtime_id, subject_runtime_id, request_id, consumed_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        approval.approval_id,
                        approval.issuer_runtime_id,
                        approval.subject_runtime_id,
                        approval.request_id,
                        now.isoformat(),
                    ),
                )
            except sqlite3.IntegrityError:
                return ApprovalDecision(False, "REPLAYED", approval.approval_id, expected_hash)

        return ApprovalDecision(True, "APPROVED", approval.approval_id, expected_hash)

    def close(self) -> None:
        """Close the replay-protection database connection."""
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def __enter__(self) -> "ApprovalSecurityEngine":
        if self._closed:
            raise RuntimeError("ApprovalSecurityEngine is closed")
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


def load_ed25519_public_key(raw: Ed25519PublicKey | bytes | str) -> Ed25519PublicKey:
    """Parse an Ed25519 public key from key object, 32 raw bytes, base64, hex, or PEM."""
    if isinstance(raw, Ed25519PublicKey):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) == 32:
            return Ed25519PublicKey.from_public_bytes(bytes(raw))
        decoded = bytes(raw).decode("utf-8")
        return load_ed25519_public_key(decoded)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Operator public key must be non-empty")
    text = raw.strip()
    if text.startswith("-----BEGIN PUBLIC KEY-----"):
        loaded = load_pem_public_key(text.encode("utf-8"))
        if not isinstance(loaded, Ed25519PublicKey):
            raise TypeError("PEM key must be an Ed25519 public key")
        return loaded
    if len(text) == 64:
        try:
            raw_hex = bytes.fromhex(text)
            if len(raw_hex) == 32:
                return Ed25519PublicKey.from_public_bytes(raw_hex)
        except ValueError:
            pass
    raw_b64 = base64.b64decode(text, validate=True)
    if len(raw_b64) != 32:
        raise ValueError("Ed25519 base64 public key must decode to 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw_b64)


@dataclass(frozen=True)
class OperatorApprovalProof:
    """Ed25519-signed operator approval bound to task, step, runtime, executor, tool, and digest."""

    schema_version: str
    key_id: str
    approval_id: str
    task_id: str
    step_id: str
    trace_id: str
    runtime_id: str
    executor_id: str
    tool_id: str
    operation: str
    argument_digest: str
    workspace: str
    destination: str
    approved_by: str
    issued_at: str
    expires_at: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "key_id": self.key_id,
            "approval_id": self.approval_id,
            "task_id": self.task_id,
            "step_id": self.step_id,
            "trace_id": self.trace_id,
            "runtime_id": self.runtime_id,
            "executor_id": self.executor_id,
            "tool_id": self.tool_id,
            "operation": self.operation,
            "argument_digest": self.argument_digest,
            "workspace": self.workspace,
            "destination": self.destination,
            "approved_by": self.approved_by,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature": self.signature,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "OperatorApprovalProof":
        required = (
            "schema_version",
            "key_id",
            "approval_id",
            "task_id",
            "step_id",
            "trace_id",
            "runtime_id",
            "executor_id",
            "tool_id",
            "operation",
            "argument_digest",
            "approved_by",
            "issued_at",
            "expires_at",
            "signature",
        )
        for field_name in required:
            _required_text(data.get(field_name), field_name)
        workspace_raw = data.get("workspace")
        destination_raw = data.get("destination")
        return cls(
            schema_version=str(data["schema_version"]),
            key_id=str(data["key_id"]),
            approval_id=str(data["approval_id"]),
            task_id=str(data["task_id"]),
            step_id=str(data["step_id"]),
            trace_id=str(data["trace_id"]),
            runtime_id=str(data["runtime_id"]),
            executor_id=str(data["executor_id"]),
            tool_id=str(data["tool_id"]),
            operation=str(data["operation"]),
            argument_digest=str(data["argument_digest"]),
            workspace=str(workspace_raw) if workspace_raw is not None else "",
            destination=str(destination_raw) if destination_raw is not None else "",
            approved_by=str(data["approved_by"]),
            issued_at=str(data["issued_at"]),
            expires_at=str(data["expires_at"]),
            signature=str(data["signature"]),
        )


def _operator_approval_message(proof: OperatorApprovalProof) -> bytes:
    body = {
        "schema_version": proof.schema_version,
        "key_id": proof.key_id,
        "approval_id": proof.approval_id,
        "task_id": proof.task_id,
        "step_id": proof.step_id,
        "trace_id": proof.trace_id,
        "runtime_id": proof.runtime_id,
        "executor_id": proof.executor_id,
        "tool_id": proof.tool_id,
        "operation": proof.operation,
        "argument_digest": proof.argument_digest,
        "workspace": proof.workspace,
        "destination": proof.destination,
        "approved_by": proof.approved_by,
        "issued_at": proof.issued_at,
        "expires_at": proof.expires_at,
    }
    return _canonical_bytes(body)


def sign_operator_approval(
    private_key: Ed25519PrivateKey,
    *,
    key_id: str,
    approval_id: str,
    task_id: str,
    step_id: str,
    trace_id: str,
    runtime_id: str,
    executor_id: str,
    tool_id: str,
    operation: str,
    argument_digest: str,
    workspace: str | None = None,
    destination: str | None = None,
    approved_by: str = "operator",
    issued_at: str,
    expires_at: str,
) -> OperatorApprovalProof:
    """Create a canonical Ed25519-signed OperatorApprovalProof."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    issued = _parse_timestamp(issued_at, "issued_at")
    expires = _parse_timestamp(expires_at, "expires_at")
    if expires <= issued:
        raise ValueError("expires_at must be later than issued_at")

    proof = OperatorApprovalProof(
        schema_version="1.0",
        key_id=_required_text(key_id, "key_id"),
        approval_id=_required_text(approval_id, "approval_id"),
        task_id=_required_text(task_id, "task_id"),
        step_id=_required_text(step_id, "step_id"),
        trace_id=_required_text(trace_id, "trace_id"),
        runtime_id=_required_text(runtime_id, "runtime_id"),
        executor_id=_required_text(executor_id, "executor_id"),
        tool_id=_required_text(tool_id, "tool_id"),
        operation=_required_text(operation, "operation"),
        argument_digest=_required_text(argument_digest, "argument_digest"),
        workspace=workspace or "",
        destination=destination or "",
        approved_by=_required_text(approved_by, "approved_by"),
        issued_at=issued_at,
        expires_at=expires_at,
        signature="",
    )
    sig = base64.b64encode(private_key.sign(_operator_approval_message(proof))).decode("ascii")
    return OperatorApprovalProof(**{**proof.__dict__, "signature": sig})


class OperatorApprovalVerifier:
    """Independently verifies Ed25519 operator approval proofs and prevents replay in SQLite."""

    def __init__(
        self,
        *,
        registry: AgentRegistry,
        trusted_operator_keys: Mapping[str, Ed25519PublicKey | bytes | str],
        connection: sqlite3.Connection | None = None,
        replay_database_path: str | Path | None = None,
        max_validity_seconds: int = 3600,
        max_clock_skew_seconds: float = 300.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(trusted_operator_keys, Mapping) or not trusted_operator_keys:
            raise ValueError("trusted_operator_keys must be a non-empty mapping")
        self.registry = registry
        self._keys: dict[str, Ed25519PublicKey] = {
            _required_text(kid, "key_id"): load_ed25519_public_key(kval)
            for kid, kval in trusted_operator_keys.items()
        }
        self._max_validity_seconds = int(max_validity_seconds)
        self._max_clock_skew_seconds = float(max_clock_skew_seconds)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = RLock()
        self._owns_conn = connection is None
        if connection is not None:
            self._conn = connection
        else:
            db_str = str(replay_database_path) if replay_database_path is not None else ":memory:"
            if db_str != ":memory:":
                Path(db_str).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                db_str,
                timeout=5.0,
                isolation_level=None,
                check_same_thread=False,
            )
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if db_str != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS consumed_operator_approvals (
                approval_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                step_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            )
            """
        )

    def verify_and_consume(
        self,
        proof_input: OperatorApprovalProof | Mapping[str, Any] | None,
        *,
        approval_reference: str | None,
        task_id: str,
        trace_id: str,
        runtime_id: str,
        executor_id: str,
        tool_id: str,
        operation: str,
        argument_digest: str,
        workspace: str = "",
        destination: str = "",
    ) -> ApprovalDecision:
        """Verify Ed25519 operator signature, bindings, expiry, non-agent actor, and consume once."""
        if proof_input is None:
            return ApprovalDecision(False, "MISSING_SIGNATURE", approval_reference, argument_digest)
        try:
            proof = (
                proof_input
                if isinstance(proof_input, OperatorApprovalProof)
                else OperatorApprovalProof.from_mapping(proof_input)
            )
        except (TypeError, ValueError):
            return ApprovalDecision(False, "MALFORMED_PROOF", approval_reference, argument_digest)

        if proof.schema_version != "1.0":
            return ApprovalDecision(False, "UNSUPPORTED_SCHEMA", proof.approval_id, argument_digest)
        if not approval_reference or proof.approval_id != approval_reference:
            return ApprovalDecision(False, "APPROVAL_REFERENCE_MISMATCH", proof.approval_id, argument_digest)
        if proof.task_id != task_id:
            return ApprovalDecision(False, "TASK_MISMATCH", proof.approval_id, argument_digest)
        if proof.trace_id != trace_id:
            return ApprovalDecision(False, "TRACE_MISMATCH", proof.approval_id, argument_digest)
        if proof.runtime_id != runtime_id:
            return ApprovalDecision(False, "RUNTIME_MISMATCH", proof.approval_id, argument_digest)
        if proof.executor_id != executor_id:
            return ApprovalDecision(False, "EXECUTOR_MISMATCH", proof.approval_id, argument_digest)
        if proof.tool_id != tool_id:
            return ApprovalDecision(False, "TOOL_MISMATCH", proof.approval_id, argument_digest)
        if proof.operation != operation:
            return ApprovalDecision(False, "OPERATION_MISMATCH", proof.approval_id, argument_digest)
        if len(proof.argument_digest) != 64 or not hmac.compare_digest(
            proof.argument_digest, argument_digest
        ):
            return ApprovalDecision(False, "ARGUMENT_DIGEST_MISMATCH", proof.approval_id, argument_digest)
        if proof.workspace != (workspace or ""):
            return ApprovalDecision(False, "WORKSPACE_MISMATCH", proof.approval_id, argument_digest)
        if proof.destination != (destination or ""):
            return ApprovalDecision(False, "DESTINATION_MISMATCH", proof.approval_id, argument_digest)

        # Prevent agents from signing off as the human operator
        known_ids = {
            a.runtime_agent_id for a in self.registry.all_agents()
        } | {a.logical_agent_id for a in self.registry.all_agents()}
        if (
            proof.approved_by in known_ids
            or proof.approved_by.startswith("runtime-")
            or proof.approved_by.endswith("-agent")
        ):
            return ApprovalDecision(False, "SELF_APPROVAL_NOT_ALLOWED", proof.approval_id, argument_digest)

        pub = self._keys.get(proof.key_id)
        if pub is None:
            return ApprovalDecision(False, "UNTRUSTED_KEY", proof.approval_id, argument_digest)

        try:
            issued = _parse_timestamp(proof.issued_at, "issued_at")
            expires = _parse_timestamp(proof.expires_at, "expires_at")
            now = self._clock().astimezone(timezone.utc)
        except (TypeError, ValueError):
            return ApprovalDecision(False, "INVALID_TIMESTAMP", proof.approval_id, argument_digest)

        if expires <= issued or (expires - issued).total_seconds() > self._max_validity_seconds:
            return ApprovalDecision(False, "INVALID_VALIDITY_WINDOW", proof.approval_id, argument_digest)
        if issued > now + timedelta(seconds=self._max_clock_skew_seconds):
            return ApprovalDecision(False, "NOT_YET_VALID", proof.approval_id, argument_digest)
        if expires <= now:
            return ApprovalDecision(False, "EXPIRED", proof.approval_id, argument_digest)

        try:
            sig_bytes = base64.b64decode(proof.signature, validate=True)
            pub.verify(sig_bytes, _operator_approval_message(proof))
        except (ValueError, TypeError, InvalidSignature):
            return ApprovalDecision(False, "INVALID_SIGNATURE", proof.approval_id, argument_digest)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO consumed_operator_approvals
                        (approval_id, task_id, step_id, key_id, consumed_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (proof.approval_id, proof.task_id, proof.step_id, proof.key_id, now.isoformat()),
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError:
                self._conn.execute("ROLLBACK")
                return ApprovalDecision(False, "REPLAYED", proof.approval_id, argument_digest)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return ApprovalDecision(True, "APPROVED", proof.approval_id, argument_digest)

    def close(self) -> None:
        if self._owns_conn:
            with self._lock:
                self._conn.close()
