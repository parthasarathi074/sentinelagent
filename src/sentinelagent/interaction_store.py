"""Encrypted persistence for agent interaction request and response payloads."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from threading import RLock
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .models import utc_now


_REDACTED = "[REDACTED]"
_SCHEMA_VERSION = "1.0"
_NONCE_BYTES = 12
_MAX_PAYLOAD_BYTES = 10 * 1024 * 1024

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "authorization",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
)


class InteractionIntegrityError(RuntimeError):
    """Raised when stored interaction data fails integrity verification."""


class InteractionStore:
    """Store protected interaction payloads using AES-256-GCM.

    Encryption keys are supplied by the caller and are never written to
    the database. Request and response payloads are encrypted separately.
    """

    def __init__(
        self,
        database_path: str | Path,
        encryption_key: bytes,
        key_id: str,
        max_payload_bytes: int = _MAX_PAYLOAD_BYTES,
    ) -> None:
        if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
            raise ValueError("encryption_key must contain exactly 32 bytes")

        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id must be a non-empty string")

        if not isinstance(max_payload_bytes, int) or max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be a positive integer")

        self.database_path = str(database_path)
        self.key_id = key_id
        self._cipher = AESGCM(encryption_key)
        self._max_payload_bytes = max_payload_bytes
        self._lock = RLock()
        self._closed = False

        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(
                parents=True,
                exist_ok=True,
            )

        self._connection = sqlite3.connect(
            self.database_path,
            timeout=5.0,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 5000")
        if self.database_path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute("PRAGMA synchronous = FULL")
        self._connection.execute("PRAGMA foreign_keys = ON")

        try:
            self._create_tables()
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("InteractionStore is closed")

    @staticmethod
    def _redact(value: Any) -> Any:
        """Create a JSON-compatible snapshot while redacting secret fields."""
        if isinstance(value, Mapping):
            result = {}

            for key, item in value.items():
                if not isinstance(key, str):
                    raise TypeError("Payload object keys must be strings")

                normalized_key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).casefold().replace("-", "_")

                if any(part in normalized_key for part in _SENSITIVE_KEY_PARTS):
                    result[key] = _REDACTED
                else:
                    result[key] = InteractionStore._redact(item)

            return result

        if isinstance(value, (list, tuple)):
            return [
                InteractionStore._redact(item)
                for item in value
            ]

        if value is None or isinstance(value, (str, bool, int, float)):
            return value

        raise TypeError(
            f"Unsupported payload value type: {type(value).__name__}"
        )

    def _serialize_payload(
        self,
        payload: Mapping[str, Any],
    ) -> tuple[bytes, str]:
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")

        safe_payload = self._redact(payload)

        encoded = json.dumps(
            safe_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

        if len(encoded) > self._max_payload_bytes:
            raise ValueError("Payload exceeds the configured storage size limit")

        return encoded, hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _validate_metadata(**metadata: str) -> None:
        for name, value in metadata.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

    @staticmethod
    def _validate_transport_hash(value: str | None) -> None:
        if value is not None and (
            not isinstance(value, str)
            or re.fullmatch(r"[0-9a-f]{64}", value) is None
        ):
            raise ValueError("transport_hash must be a 64-character lowercase SHA-256 hex digest")

    def _associated_data(
        self,
        metadata: Mapping[str, str],
        payload_kind: str,
        transport_hash: str | None = None,
    ) -> bytes:
        associated = {
            "schema_version": _SCHEMA_VERSION,
            "interaction_id": metadata["interaction_id"],
            "request_id": metadata["request_id"],
            "trace_id": metadata["trace_id"],
            "edge_id": metadata["edge_id"],
            "source_runtime_id": metadata["source_runtime_id"],
            "target_runtime_id": metadata["target_runtime_id"],
            "key_id": self.key_id,
            "payload_kind": payload_kind,
        }
        # Omitting None preserves the exact AAD used by legacy rows.
        if transport_hash is not None:
            associated["transport_hash"] = transport_hash

        return json.dumps(
            associated,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def _encrypt(
        self,
        plaintext: bytes,
        metadata: Mapping[str, str],
        payload_kind: str,
        transport_hash: str | None = None,
    ) -> tuple[bytes, bytes]:
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._cipher.encrypt(
            nonce,
            plaintext,
            self._associated_data(metadata, payload_kind, transport_hash),
        )
        return nonce, ciphertext

    def _decrypt(
        self,
        nonce: bytes,
        ciphertext: bytes,
        metadata: Mapping[str, str],
        payload_kind: str,
        expected_hash: str,
        transport_hash: str | None = None,
    ) -> dict[str, Any]:
        try:
            plaintext = self._cipher.decrypt(
                nonce,
                ciphertext,
                self._associated_data(metadata, payload_kind, transport_hash),
            )
        except InvalidTag as exc:
            raise InteractionIntegrityError(
                f"{payload_kind} authentication failed"
            ) from exc

        actual_hash = hashlib.sha256(plaintext).hexdigest()

        if actual_hash != expected_hash:
            raise InteractionIntegrityError(
                f"{payload_kind} payload hash verification failed"
            )

        try:
            decoded = json.loads(plaintext)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InteractionIntegrityError(
                f"{payload_kind} payload is not valid JSON"
            ) from exc

        if not isinstance(decoded, dict):
            raise InteractionIntegrityError(
                f"{payload_kind} payload must be a JSON object"
            )

        return decoded

    def _create_tables(self) -> None:
        with self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS interaction_payloads (
                    interaction_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL UNIQUE,
                    trace_id TEXT NOT NULL,
                    edge_id TEXT NOT NULL,
                    source_runtime_id TEXT NOT NULL,
                    target_runtime_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    request_nonce BLOB NOT NULL,
                    request_ciphertext BLOB NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_nonce BLOB,
                    response_ciphertext BLOB,
                    response_hash TEXT
                )
                """
            )

            columns = {
                row[1]
                for row in self._connection.execute("PRAGMA table_info(interaction_payloads)")
            }
            if "request_transport_hash" not in columns:
                self._connection.execute(
                    "ALTER TABLE interaction_payloads ADD COLUMN request_transport_hash TEXT"
                )
            if "response_transport_hash" not in columns:
                self._connection.execute(
                    "ALTER TABLE interaction_payloads ADD COLUMN response_transport_hash TEXT"
                )

            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_interaction_trace
                ON interaction_payloads(trace_id, created_at)
                """
            )

            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_interaction_edge
                ON interaction_payloads(edge_id, created_at)
                """
            )

            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_interaction_source_target
                ON interaction_payloads(
                    source_runtime_id,
                    target_runtime_id,
                    created_at
                )
                """
            )

    def store_request(
        self,
        *,
        request_id: str,
        trace_id: str,
        edge_id: str,
        source_runtime_id: str,
        target_runtime_id: str,
        request_payload: Mapping[str, Any],
        transport_hash: str | None = None,
    ) -> str:
        """Encrypt and persist a request before target-agent execution."""
        self._validate_metadata(
            request_id=request_id,
            trace_id=trace_id,
            edge_id=edge_id,
            source_runtime_id=source_runtime_id,
            target_runtime_id=target_runtime_id,
        )
        self._validate_transport_hash(transport_hash)

        plaintext, payload_hash = self._serialize_payload(request_payload)

        metadata = {
            "interaction_id": str(uuid4()),
            "request_id": request_id,
            "trace_id": trace_id,
            "edge_id": edge_id,
            "source_runtime_id": source_runtime_id,
            "target_runtime_id": target_runtime_id,
        }

        nonce, ciphertext = self._encrypt(
            plaintext,
            metadata,
            "request",
            transport_hash,
        )

        created_at = utc_now()

        with self._lock:
            self._ensure_open()

            with self._connection:
                self._connection.execute(
                    """
                    INSERT INTO interaction_payloads (
                        interaction_id,
                        request_id,
                        trace_id,
                        edge_id,
                        source_runtime_id,
                        target_runtime_id,
                        key_id,
                        schema_version,
                        created_at,
                        request_nonce,
                        request_ciphertext,
                        request_hash,
                        request_transport_hash
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        metadata["interaction_id"],
                        request_id,
                        trace_id,
                        edge_id,
                        source_runtime_id,
                        target_runtime_id,
                        self.key_id,
                        _SCHEMA_VERSION,
                        created_at,
                        nonce,
                        ciphertext,
                        payload_hash,
                        transport_hash,
                    ),
                )

        return payload_hash

    def store_response(
        self,
        request_id: str,
        response_payload: Mapping[str, Any],
        transport_hash: str | None = None,
    ) -> str:
        """Encrypt and attach an agent response to an existing request."""
        self._validate_metadata(request_id=request_id)
        self._validate_transport_hash(transport_hash)

        plaintext, payload_hash = self._serialize_payload(response_payload)

        with self._lock:
            self._ensure_open()

            row = self._connection.execute(
                """
                SELECT interaction_id, request_id, trace_id, edge_id,
                       source_runtime_id, target_runtime_id, key_id,
                       response_ciphertext
                FROM interaction_payloads
                WHERE request_id = ?
                """,
                (request_id,),
            ).fetchone()

            if row is None:
                raise KeyError(f"Unknown interaction request: {request_id}")

            if row["response_ciphertext"] is not None:
                raise ValueError(
                    f"A response is already stored for request {request_id}"
                )

            if row["key_id"] != self.key_id:
                raise ValueError(
                    "The configured encryption key does not match this interaction"
                )

            metadata = {
                name: row[name]
                for name in (
                    "interaction_id",
                    "request_id",
                    "trace_id",
                    "edge_id",
                    "source_runtime_id",
                    "target_runtime_id",
                )
            }

            nonce, ciphertext = self._encrypt(
                plaintext,
                metadata,
                "response",
                transport_hash,
            )

            with self._connection:
                cursor = self._connection.execute(
                    """
                    UPDATE interaction_payloads
                    SET response_nonce = ?,
                        response_ciphertext = ?,
                        response_hash = ?,
                        response_transport_hash = ?
                    WHERE request_id = ?
                      AND response_ciphertext IS NULL
                    """,
                    (nonce, ciphertext, payload_hash, transport_hash, request_id),
                )

                if cursor.rowcount != 1:
                    raise RuntimeError(
                        "Response could not be attached to the interaction"
                    )

        return payload_hash

    def get_interaction(self, request_id: str) -> dict[str, Any]:
        """Retrieve and authenticate a stored request and optional response."""
        self._validate_metadata(request_id=request_id)

        with self._lock:
            self._ensure_open()

            row = self._connection.execute(
                """
                SELECT *
                FROM interaction_payloads
                WHERE request_id = ?
                """,
                (request_id,),
            ).fetchone()

            if row is None:
                raise KeyError(f"Unknown interaction request: {request_id}")

            if row["key_id"] != self.key_id:
                raise ValueError(
                    "The configured encryption key does not match this interaction"
                )

            metadata = {
                name: row[name]
                for name in (
                    "interaction_id",
                    "request_id",
                    "trace_id",
                    "edge_id",
                    "source_runtime_id",
                    "target_runtime_id",
                )
            }

            request_payload = self._decrypt(
                row["request_nonce"],
                row["request_ciphertext"],
                metadata,
                "request",
                row["request_hash"],
                row["request_transport_hash"],
            )

            response_payload = None

            if row["response_ciphertext"] is not None:
                response_payload = self._decrypt(
                    row["response_nonce"],
                    row["response_ciphertext"],
                    metadata,
                    "response",
                    row["response_hash"],
                    row["response_transport_hash"],
                )

            return {
                **metadata,
                "key_id": row["key_id"],
                "schema_version": row["schema_version"],
                "created_at": row["created_at"],
                "request_hash": row["request_hash"],
                "response_hash": row["response_hash"],
                "request_transport_hash": row["request_transport_hash"],
                "response_transport_hash": row["response_transport_hash"],
                "request_payload": request_payload,
                "response_payload": response_payload,
            }

    def list_interactions(
        self,
        *,
        trace_id: str | None = None,
        edge_id: str | None = None,
        source_runtime_id: str | None = None,
        target_runtime_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List interaction metadata without decrypting payload contents."""
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")

        filters = {
            "trace_id": trace_id,
            "edge_id": edge_id,
            "source_runtime_id": source_runtime_id,
            "target_runtime_id": target_runtime_id,
        }

        clauses = []
        values = []

        for field, value in filters.items():
            if value is not None:
                self._validate_metadata(**{field: value})
                clauses.append(f"{field} = ?")
                values.append(value)

        where_clause = (
            "WHERE " + " AND ".join(clauses)
            if clauses
            else ""
        )

        with self._lock:
            self._ensure_open()

            rows = self._connection.execute(
                f"""
                SELECT interaction_id, request_id, trace_id, edge_id,
                       source_runtime_id, target_runtime_id, key_id,
                       schema_version, created_at, request_hash, response_hash,
                       request_transport_hash, response_transport_hash
                FROM interaction_payloads
                {where_clause}
                ORDER BY created_at DESC, interaction_id DESC
                LIMIT ?
                """,
                (*values, limit),
            ).fetchall()

            return [dict(row) for row in rows]

    def close(self) -> None:
        """Close the interaction database connection."""
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def __enter__(self) -> InteractionStore:
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
