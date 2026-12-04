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
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .models import AgentStatus, utc_now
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
