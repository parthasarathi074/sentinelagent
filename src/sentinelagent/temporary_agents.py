"""Deterministic local handlers used by SentinelAgent demonstrations."""
from __future__ import annotations

from typing import Any


def ingest_agent_handler(request: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize an incoming message."""
    message = request.get("message")

    if not isinstance(message, str) or not message.strip():
        return {
            "status": "REJECTED",
            "reason": "message must be a non-empty string",
        }

    normalized_message = " ".join(message.split())

    return {
        "status": "INGESTED",
        "message": normalized_message,
    }


def validator_agent_handler(request: dict[str, Any]) -> dict[str, Any]:
    """Perform deterministic structural validation of an incoming message."""
    message = request.get("message")

    if not isinstance(message, str) or not message.strip():
        return {
            "validation_status": "INVALID",
            "issues": ["message must be a non-empty string"],
            "message": "",
        }

    normalized_message = " ".join(message.split())

    return {
        "validation_status": "VALID",
        "issues": [],
        "message": normalized_message,
        "checks": ["message_present", "message_non_empty"],
    }

# Supported deterministic roles for the local runtime demonstration.
TEMPORARY_AGENT_HANDLERS = {
    "ingest": ingest_agent_handler,
    "validator": validator_agent_handler,
}

# The permission used when each role sends its response back to the caller.
TEMPORARY_AGENT_RESPONSE_PERMISSIONS = {
    "ingest": "message:send",
    "validator": "validation:execute",
}
