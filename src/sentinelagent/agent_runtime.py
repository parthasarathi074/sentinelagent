"""Execution layer for deterministic local SentinelAgent handlers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from threading import RLock
from typing import Any

from .registry import AgentExecutionNotAllowedError, AgentRegistry


AgentHandler = Callable[[dict[str, Any]], Mapping[str, Any]]


class AgentNotActiveError(RuntimeError):
    """Raised when an agent runtime is not active."""


class AgentHandlerNotRegisteredError(RuntimeError):
    """Raised when no handler is registered for an agent runtime."""


class AgentExecutor:
    """Execute registered Python handlers using Sentinel registry identities.

    This component does not authorize agent-to-agent communication.
    Requests must be authorized by the Sentinel communication gateway
    before the gateway invokes this executor.
    """

    def __init__(self, registry: AgentRegistry) -> None:
        self._registry = registry
        self._handlers: dict[str, AgentHandler] = {}
        self._lock = RLock()

    def register_handler(
        self,
        runtime_agent_id: str,
        handler: AgentHandler,
    ) -> None:
        """Register one handler for an existing runtime identity."""
        if not isinstance(runtime_agent_id, str) or not runtime_agent_id.strip():
            raise ValueError("runtime_agent_id must be a non-empty string")

        if not callable(handler):
            raise TypeError("handler must be callable")

        # Ensure that the runtime identity already exists in Sentinel.
        self._registry.get(runtime_agent_id)

        with self._lock:
            if runtime_agent_id in self._handlers:
                raise ValueError(
                    f"A handler is already registered for {runtime_agent_id}"
                )
            self._handlers[runtime_agent_id] = handler

    def unregister_handler(self, runtime_agent_id: str) -> bool:
        """Remove a registered handler. Return whether one existed."""
        with self._lock:
            return self._handlers.pop(runtime_agent_id, None) is not None

    def execute(
        self,
        runtime_agent_id: str,
        request_payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Execute an active agent handler and return its response.

        Handler exceptions are deliberately propagated so the interaction
        gateway can record failures without mistaking them for responses.
        """
        if not isinstance(runtime_agent_id, str) or not runtime_agent_id.strip():
            raise ValueError("runtime_agent_id must be a non-empty string")

        if not isinstance(request_payload, Mapping):
            raise TypeError("request_payload must be a mapping")

        # The handler cannot mutate the caller's original request.
        safe_request = deepcopy(dict(request_payload))

        with self._lock:
            handler = self._handlers.get(runtime_agent_id)

            if handler is None:
                raise AgentHandlerNotRegisteredError(
                    f"No handler registered for {runtime_agent_id}"
                )

            try:
                self._registry.begin_execution(runtime_agent_id)
            except AgentExecutionNotAllowedError as exc:
                raise AgentNotActiveError(
                    f"Agent runtime is not active: {runtime_agent_id}"
                ) from exc

        try:
            response = handler(safe_request)

            if not isinstance(response, Mapping):
                raise TypeError("Agent handler must return a mapping")

            # The caller cannot mutate the handler's original response.
            return deepcopy(dict(response))
        finally:
            self._registry.end_execution(runtime_agent_id)

    @property
    def registered_runtime_ids(self) -> frozenset[str]:
        """Return the runtime IDs with registered handlers."""
        with self._lock:
            return frozenset(self._handlers)
