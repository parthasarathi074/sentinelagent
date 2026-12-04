"""Track observed resource versions and provenance from completed data operations."""

import re
from typing import Any

_HASH = re.compile(r"[0-9a-f]{64}")


def data_operation_evidence(event: dict[str, Any]) -> dict[str, Any]:
    """Normalize metadata supplied by a trusted producer after an operation."""
    kind = event.get("event_type")
    if kind not in ("DATA_READ", "DATA_WRITE"):
        raise ValueError("Unknown data operation")
    fields = ("event_id", "request_id", "trace_id", "source_runtime_id", "resource_id")
    if any(
        not isinstance(event.get(field), str) or not event[field].strip()
        or len(event[field]) > 256
        for field in fields
    ):
        raise ValueError("Data operation identifiers must be non-empty bounded strings")
    for field in ("version_hash", "parent_hash"):
        digest = event.get(field)
        if field == "parent_hash" and digest is None:
            continue
        if not isinstance(digest, str) or _HASH.fullmatch(digest) is None:
            raise ValueError("Data operation digests must be lowercase SHA-256 values")
    if kind == "DATA_READ" and event.get("parent_hash") is not None:
        raise ValueError("Read observations do not carry a parent")
    return {
        **{field: event[field] for field in fields},
        "event_type": kind,
        "version_hash": event["version_hash"],
        "parent_hash": event.get("parent_hash"),
    }


class DataLineage:
    """Record observed writes and connect reads to the available write evidence."""

    def __init__(self) -> None:
        self._heads: dict[str, str] = {}
        self._writes: dict[tuple[str, str], str] = {}
        self._operations: dict[str, dict[str, Any]] = {}

    def record(self, entry: dict[str, Any]) -> None:
        event_id = entry["event_id"]
        if event_id in self._operations:
            return
        resource = entry["resource_id"]
        version = entry["version_hash"]
        parent = entry["parent_hash"]
        reasons = []
        prior = self._writes.get((resource, parent))
        if entry["event_type"] == "DATA_WRITE":
            if resource in self._heads and parent != self._heads[resource]:
                reasons.append("WRITE_PARENT_DIFFERS_FROM_OBSERVED_HEAD")
            elif parent is not None and prior is None:
                reasons.append("WRITE_PARENT_UNOBSERVED")
            self._heads[resource] = version
            self._writes[(resource, version)] = event_id
        else:
            prior = self._writes.get((resource, version))
            if prior is None:
                reasons.append("READ_VERSION_UNOBSERVED")
        self._operations[event_id] = {
            **entry, "predecessor_event_id": prior, "reasons": reasons
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "observed_heads": dict(self._heads),
            "operations": [
                {**entry, "reasons": list(entry["reasons"])}
                for entry in self._operations.values()
            ],
        }
