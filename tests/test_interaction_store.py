from __future__ import annotations

import sqlite3

import pytest

from sentinelagent.interaction_store import (
    InteractionIntegrityError,
    InteractionStore,
)


KEY = bytes(range(32))
KEY_ID = "test-key-v1"


@pytest.fixture
def store(tmp_path):
    instance = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=KEY,
        key_id=KEY_ID,
    )
    yield instance
    instance.close()


def save_request(store, request_id="request-001", payload=None):
    return store.store_request(
        request_id=request_id,
        trace_id="trace-001",
        edge_id="edge-A-B",
        source_runtime_id="runtime-A-001",
        target_runtime_id="runtime-B-001",
        request_payload=payload or {"message": "Validate this request"},
    )


def test_request_and_response_round_trip(store):
    request_hash = save_request(store)

    response_hash = store.store_response(
        "request-001",
        {"status": "VALID", "result": "Accepted"},
    )

    record = store.get_interaction("request-001")

    assert record["request_hash"] == request_hash
    assert record["response_hash"] == response_hash
    assert record["request_payload"] == {
        "message": "Validate this request"
    }
    assert record["response_payload"] == {
        "status": "VALID",
        "result": "Accepted",
    }


def test_sensitive_fields_are_redacted_recursively(store):
    save_request(
        store,
        payload={
            "message": "Process this",
            "password": "PASSWORD_MARKER",
            "apiKey": "API_KEY_MARKER",
            "nested": {
                "privateKey": "PRIVATE_KEY_MARKER",
                "accessKey": "ACCESS_KEY_MARKER",
                "clientSecret": "CLIENT_SECRET_MARKER",
            },
        },
    )

    payload = store.get_interaction("request-001")["request_payload"]

    assert payload["message"] == "Process this"
    assert payload["password"] == "[REDACTED]"
    assert payload["apiKey"] == "[REDACTED]"
    assert payload["nested"]["privateKey"] == "[REDACTED]"
    assert payload["nested"]["accessKey"] == "[REDACTED]"
    assert payload["nested"]["clientSecret"] == "[REDACTED]"


def test_database_does_not_contain_plaintext_payloads(store):
    marker = "UNIQUE_INTERACTION_PLAINTEXT_MARKER_92831"

    save_request(store, payload={"message": marker})
    store.store_response(
        "request-001",
        {"result": marker},
    )

    database_path = store.database_path
    database_bytes = open(database_path, "rb").read()

    assert marker.encode("utf-8") not in database_bytes


def test_ciphertext_tampering_is_detected(store):
    save_request(store)

    with sqlite3.connect(store.database_path) as connection:
        row = connection.execute(
            "SELECT request_ciphertext FROM interaction_payloads "
            "WHERE request_id = ?",
            ("request-001",),
        ).fetchone()

        corrupted = bytearray(row[0])
        corrupted[0] ^= 1

        connection.execute(
            "UPDATE interaction_payloads SET request_ciphertext = ? "
            "WHERE request_id = ?",
            (bytes(corrupted), "request-001"),
        )

    with pytest.raises(InteractionIntegrityError):
        store.get_interaction("request-001")


def test_metadata_tampering_is_detected(store):
    save_request(store)

    with sqlite3.connect(store.database_path) as connection:
        connection.execute(
            "UPDATE interaction_payloads SET trace_id = ? "
            "WHERE request_id = ?",
            ("modified-trace", "request-001"),
        )

    with pytest.raises(InteractionIntegrityError):
        store.get_interaction("request-001")


def test_wrong_encryption_key_cannot_decrypt_payload(store, tmp_path):
    save_request(store)

    wrong_store = InteractionStore(
        store.database_path,
        encryption_key=b"\xff" * 32,
        key_id=KEY_ID,
    )

    try:
        with pytest.raises(InteractionIntegrityError):
            wrong_store.get_interaction("request-001")
    finally:
        wrong_store.close()


def test_response_cannot_be_stored_twice(store):
    save_request(store)
    store.store_response("request-001", {"status": "VALID"})

    with pytest.raises(ValueError, match="already stored"):
        store.store_response("request-001", {"status": "INVALID"})


def test_duplicate_request_id_is_rejected(store):
    save_request(store)

    with pytest.raises(sqlite3.IntegrityError):
        save_request(store)


def test_unknown_request_is_rejected(store):
    with pytest.raises(KeyError, match="Unknown interaction"):
        store.get_interaction("unknown-request")


def test_interaction_metadata_can_be_filtered(store):
    save_request(store)

    records = store.list_interactions(
        trace_id="trace-001",
        edge_id="edge-A-B",
    )

    assert len(records) == 1
    assert records[0]["request_id"] == "request-001"
    assert "request_payload" not in records[0]


def test_payload_size_limit_is_enforced(tmp_path):
    small_store = InteractionStore(
        tmp_path / "small.sqlite3",
        encryption_key=KEY,
        key_id=KEY_ID,
        max_payload_bytes=10,
    )

    try:
        with pytest.raises(ValueError, match="size limit"):
            save_request(
                small_store,
                payload={"message": "This message is too large"},
            )
    finally:
        small_store.close()


def test_invalid_key_and_key_id_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="32 bytes"):
        InteractionStore(
            tmp_path / "invalid.sqlite3",
            encryption_key=b"short",
            key_id=KEY_ID,
        )

    with pytest.raises(ValueError, match="key_id"):
        InteractionStore(
            tmp_path / "invalid.sqlite3",
            encryption_key=KEY,
            key_id=" ",
        )
