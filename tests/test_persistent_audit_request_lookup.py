from __future__ import annotations

import pytest

from sentinelagent.persistent_audit import PersistentAuditTrail


def test_list_for_request_ids_verifies_full_chain_and_returns_matching_events(tmp_path):
    trail = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    try:
        first = trail.record({"event_type": "EDGE_AUTHORIZATION", "request_id": "r-1", "decision": "ALLOW"})
        trail.record({"event_type": "UNRELATED", "request_id": "other"})
        third = trail.record({"event_type": "APPROVAL_VERIFICATION", "request_id": "r-1", "decision": "ALLOW"})
        results = trail.list_for_request_ids(["r-1"])
        assert [item["audit_id"] for item in results] == [first["audit_id"], third["audit_id"]]
        assert trail.verify_integrity()
    finally:
        trail.close()


def test_list_for_request_ids_fails_closed_on_chain_tampering(tmp_path):
    trail = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    try:
        trail.record({"event_type": "EDGE_AUTHORIZATION", "request_id": "r-1", "decision": "ALLOW"})
        with trail._lock:
            trail._connection.execute(
                "UPDATE audit_entries SET event_json = ? WHERE audit_id = 1",
                ('{"captured_at":"altered","event_type":"EDGE_AUTHORIZATION","request_id":"r-1"}',),
            )
        with pytest.raises(ValueError, match="integrity"):
            trail.list_for_request_ids(["r-1"])
    finally:
        trail.close()
