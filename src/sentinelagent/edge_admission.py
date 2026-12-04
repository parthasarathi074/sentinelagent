"""Configured action/resource restrictions and fixed-window Edge quotas."""

from collections.abc import Callable
from math import isfinite
from time import monotonic

from sentinelagent.models import EdgeDecision, EdgeRequest


class EdgeAdmission:
    def __init__(
        self,
        *,
        allowed_actions: dict[str, list[str]] | None = None,
        allowed_resources: dict[str, list[str]] | None = None,
        max_requests: int | None = None,
        window_seconds: float = 1,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        self._actions = self._rules(allowed_actions)
        self._resources = self._rules(allowed_resources)
        if max_requests is not None and (type(max_requests) is not int or max_requests < 1):
            raise ValueError("max_requests must be a positive integer")
        if (
            type(window_seconds) not in (float, int)
            or not isfinite(window_seconds)
            or window_seconds <= 0
        ):
            raise ValueError("window_seconds must be finite and positive")
        self._maximum = max_requests
        self._window_seconds = window_seconds
        self._clock = clock
        self._started = clock()
        self._counts: dict[str, int] = {}

    @staticmethod
    def _rules(rules: dict | None) -> dict[str, frozenset[str]]:
        if rules is None:
            return {}
        if not isinstance(rules, dict):
            raise ValueError("Edge rules must map permissions to lists of strings")
        result = {}
        for permission, values in rules.items():
            if (
                not isinstance(permission, str) or not permission.strip()
                or not isinstance(values, list)
                or any(not isinstance(value, str) or not value.strip() for value in values)
            ):
                raise ValueError("Edge rules must map permissions to lists of strings")
            result[permission] = frozenset(values)
        return result

    def __call__(self, request: EdgeRequest) -> tuple[EdgeDecision, str]:
        permission = request.requested_permission
        actions = self._actions.get(permission)
        resources = self._resources.get(permission)
        if actions is not None and request.action not in actions:
            return EdgeDecision.RESTRICT, "Action outside configured permit list"
        if resources is not None and request.resource_id not in resources:
            return EdgeDecision.RESTRICT, "Resource outside configured permit list"
        if self._maximum is not None:
            now = self._clock()
            if now - self._started >= self._window_seconds:
                self._started = now
                self._counts.clear()
            count = self._counts.get(request.source_runtime_id, 0)
            if count >= self._maximum:
                return EdgeDecision.THROTTLE, "Runtime Edge request quota exhausted"
            self._counts[request.source_runtime_id] = count + 1
        return EdgeDecision.ALLOW, "authorized"
