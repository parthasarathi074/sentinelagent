"""Issue per-runtime credentials tied to durable registry lifecycle state."""

import hmac
import json

from sentinelagent.models import AgentRecord, AgentStatus
from sentinelagent.registry import AgentRegistry


class RuntimeCredentialAuthority:
    def __init__(self, registry: AgentRegistry, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("Runtime credential key must contain 32 bytes")
        self._registry = registry
        self._key = key

    def _token(self, record: AgentRecord) -> str:
        binding = json.dumps(
            ["sentinel-runtime-v1", record.runtime_agent_id, record.credentials_reference],
            separators=(",", ":"),
        ).encode()
        return hmac.digest(self._key, binding, "sha256").hex()

    def issue(self, runtime_id: str, *, rotate: bool = False) -> str:
        return self._token(self._registry.credential_runtime(runtime_id, rotate=rotate))

    def verify(self, runtime_id: str, token: str) -> bool:
        if (
            not isinstance(runtime_id, str)
            or not isinstance(token, str)
            or not token.isascii()
            or len(token) != 64
        ):
            return False
        try:
            record = self._registry.get(runtime_id)
        except KeyError:
            return False
        return bool(
            record.status is AgentStatus.ACTIVE
            and record.credentials_reference
            and hmac.compare_digest(self._token(record), token)
        )
