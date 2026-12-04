from __future__ import annotations

import hashlib
import json
import sqlite3

import pytest

from sentinelagent.interaction_store import InteractionIntegrityError, InteractionStore


KEY = bytes(range(32))
KEY_ID = "test-key-v1"


def _transport_hash(payload):
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def test_transport_hashes_are_persisted_and_authenticated(tmp_path):
    path = tmp_path / "transport-hashes.sqlite3"
    store = InteractionStore(path, encryption_key=KEY, key_id=KEY_ID)
    request = {"message": "request"}
    response = {"status": "accepted"}
    request_hash = _transport_hash(request)
    response_hash = _transport_hash(response)
    try:
        store.store_request(
            request_id="transport-001", trace_id="trace-001", edge_id="edge-001",
            source_runtime_id="runtime-A", target_runtime_id="runtime-B",
            request_payload=request, transport_hash=request_hash,
        )
        store.store_response("transport-001", response, transport_hash=response_hash)
        record = store.get_interaction("transport-001")
        assert record["request_transport_hash"] == request_hash
        assert record["response_transport_hash"] == response_hash

        with store._lock, store._connection:
            store._connection.execute(
                "UPDATE interaction_payloads SET request_transport_hash = ? WHERE request_id = ?",
                ("0" * 64, "transport-001"),
            )
        with pytest.raises(InteractionIntegrityError):
            store.get_interaction("transport-001")
    finally:
        store.close()


def test_legacy_rows_without_transport_hash_keep_their_original_aad(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    store = InteractionStore(path, encryption_key=KEY, key_id=KEY_ID)
    try:
        store.store_request(
            request_id="legacy-001", trace_id="trace-legacy", edge_id="edge-legacy",
            source_runtime_id="runtime-A", target_runtime_id="runtime-B",
            request_payload={"message": "legacy"},
        )
        store.store_response("legacy-001", {"status": "stored"})
        record = store.get_interaction("legacy-001")
        assert record["request_transport_hash"] is None
        assert record["response_transport_hash"] is None
        assert record["request_payload"] == {"message": "legacy"}
    finally:
        store.close()
