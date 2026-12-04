"""Open Policy Agent (OPA) policy evaluation adapter with fail-closed validation."""
from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from sentinelagent.models import utc_now
from sentinelagent.policy import PolicyAction, PolicyDecision
from sentinelagent.registry import AgentRegistry


class OPAEvaluationError(RuntimeError):
    """Base error for OPA policy evaluation failures."""


class OPAUnavailableError(OPAEvaluationError):
    """Raised when the OPA endpoint cannot be reached or times out."""


class OPAInvalidResponseError(OPAEvaluationError):
    """Raised when OPA returns a malformed or unvalidated response."""


class OPAInputValidationError(ValueError):
    """Raised when policy evaluation input fails schema validation."""


@dataclass(frozen=True)
class OPAConfig:
    """Environment-driven OPA endpoint and fail-closed settings."""

    url: str = "http://127.0.0.1:8181"
    policy_path: str = "v1/data/sentinelagent/authz/decision"
    timeout_seconds: float = 2.0
    fail_closed: bool = True
    bearer_token: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.url, str) or not self.url.strip():
            raise ValueError("OPA_URL must be a non-empty URL")
        if not isinstance(self.policy_path, str) or not self.policy_path.strip():
            raise ValueError("OPA_POLICY_PATH must be a non-empty path")
        if self.timeout_seconds <= 0:
            raise ValueError("OPA_TIMEOUT_SECONDS must be positive")

    @property
    def endpoint(self) -> str:
        return f"{self.url.rstrip('/')}/{self.policy_path.lstrip('/')}"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> OPAConfig:
        env = os.environ if environ is None else environ
        return cls(
            url=env.get("OPA_URL", "http://127.0.0.1:8181"),
            policy_path=env.get(
                "OPA_POLICY_PATH", "v1/data/sentinelagent/authz/decision"
            ),
            timeout_seconds=float(env.get("OPA_TIMEOUT_SECONDS", "2.0")),
            fail_closed=env.get("OPA_FAIL_CLOSED", "true").strip().lower()
            not in {"0", "false", "no"},
            bearer_token=env.get("OPA_TOKEN") or None,
        )


def _validate_policy_input(policy_input: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize OPA policy input payload."""
    if not isinstance(policy_input, Mapping):
        raise OPAInputValidationError("policy_input must be a mapping")
    required_strings = ("agent_id", "agent_role", "operation", "resource")
    for field_name in required_strings:
        value = policy_input.get(field_name)
        if not isinstance(value, str) or not value.strip():
            raise OPAInputValidationError(
                f"OPA policy input requires non-empty string '{field_name}'"
            )

    auth_res = policy_input.get("authorization_result")
    if not isinstance(auth_res, bool):
        raise OPAInputValidationError(
            "OPA policy input requires boolean 'authorization_result'"
        )

    classification = policy_input.get("risk_classification")
    if classification not in {"NORMAL", "SUSPICIOUS", "COLLUSIVE"}:
        raise OPAInputValidationError(
            "OPA policy input 'risk_classification' must be NORMAL, SUSPICIOUS, or COLLUSIVE"
        )

    risk_score = policy_input.get("risk_score")
    if isinstance(risk_score, bool) or not isinstance(risk_score, (int, float)) or risk_score < 0:
        raise OPAInputValidationError(
            "OPA policy input 'risk_score' must be a non-negative number"
        )

    evidence = policy_input.get("detection_evidence", {})
    if not isinstance(evidence, Mapping):
        raise OPAInputValidationError("detection_evidence must be a mapping")

    approval_info = policy_input.get("approval_info")
    if approval_info is not None and not isinstance(approval_info, Mapping):
        raise OPAInputValidationError("approval_info must be a mapping or None")

    context = policy_input.get("context", {})
    if not isinstance(context, Mapping):
        raise OPAInputValidationError("context must be a mapping")

    return {
        "agent_id": policy_input["agent_id"],
        "agent_role": policy_input["agent_role"],
        "agent_status": str(policy_input.get("agent_status", "ACTIVE")),
        "operation": policy_input["operation"],
        "resource": policy_input["resource"],
        "authorization_result": auth_res,
        "risk_classification": classification,
        "risk_score": risk_score,
        "risk_level": str(policy_input.get("risk_level", "LOW")),
        "reasons": list(policy_input.get("reasons", [])),
        "detection_evidence": dict(evidence),
        "approval_info": dict(approval_info) if approval_info is not None else None,
        "context": dict(context),
    }


def _validate_opa_response(raw_body: Any) -> tuple[PolicyAction, bool, tuple[str, ...]]:
    """Strictly validate OPA response JSON and reject malformed/ambiguous outputs."""
    if not isinstance(raw_body, dict):
        raise OPAInvalidResponseError("OPA response must be a JSON object")
    result = raw_body.get("result")
    if not isinstance(result, dict):
        raise OPAInvalidResponseError("OPA response missing 'result' object")

    action_raw = result.get("action")
    if not isinstance(action_raw, str):
        raise OPAInvalidResponseError("OPA result missing string 'action'")
    try:
        action = PolicyAction(action_raw)
    except ValueError as exc:
        raise OPAInvalidResponseError(
            f"OPA returned unsupported action '{action_raw}'"
        ) from exc

    allowed = result.get("allowed", action in {PolicyAction.MONITOR, PolicyAction.MARK_SUSPICIOUS})
    if not isinstance(allowed, bool):
        raise OPAInvalidResponseError("OPA result 'allowed' must be a boolean")
    if not allowed and action == PolicyAction.MONITOR:
        raise OPAInvalidResponseError(
            "OPA response contradiction: action=MONITOR with allowed=false"
        )

    reasons_raw = result.get("reasons", [])
    if not isinstance(reasons_raw, list) or any(
        not isinstance(item, str) for item in reasons_raw
    ):
        raise OPAInvalidResponseError("OPA result 'reasons' must be a list of strings")

    return action, allowed, tuple(item for item in reasons_raw if item.strip())


class OPAPolicyEngine:
    """Evaluate SentinelAgent security policy through Open Policy Agent (fail-closed)."""

    def __init__(
        self,
        config: OPAConfig | None = None,
        *,
        registry: AgentRegistry | None = None,
        audit_sink: Callable[[dict[str, Any]], None] | None = None,
        http_post: Callable[[str, dict[str, Any], float, dict[str, str]], dict[str, Any]]
        | None = None,
        raise_on_error: bool = False,
    ) -> None:
        self.config = config or OPAConfig()
        self.registry = registry
        self.audit_sink = audit_sink
        self._http_post = http_post or self._default_http_post
        self.raise_on_error = raise_on_error

    @staticmethod
    def _default_http_post(
        url: str,
        payload: dict[str, Any],
        timeout: float,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        req = Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        try:
            with urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    raise OPAUnavailableError(f"OPA HTTP status {resp.status}")
                raw = resp.read().decode("utf-8")
        except HTTPError as exc:
            raise OPAUnavailableError(f"OPA HTTP error {exc.code}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise OPAUnavailableError(f"OPA unreachable: {type(exc).__name__}") from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise OPAInvalidResponseError("OPA returned invalid JSON") from exc
        return parsed

    def _audit(self, event: dict[str, Any]) -> None:
        if self.audit_sink is not None:
            self.audit_sink(event)

    def evaluate_input(
        self,
        policy_input: Mapping[str, Any],
    ) -> tuple[PolicyAction, bool, tuple[str, ...]]:
        """Validate policy input, query OPA, validate response, and fail closed on errors."""
        validated = _validate_policy_input(policy_input)
        headers: dict[str, str] = {}
        if self.config.bearer_token:
            headers["Authorization"] = f"Bearer {self.config.bearer_token}"

        try:
            raw_response = self._http_post(
                self.config.endpoint,
                {"input": validated},
                self.config.timeout_seconds,
                headers,
            )
            action, allowed, reasons = _validate_opa_response(raw_response)
            self._audit(
                {
                    "event_type": "OPA_POLICY_EVALUATION",
                    "captured_at": utc_now(),
                    "agent_id": validated["agent_id"],
                    "operation": validated["operation"],
                    "resource": validated["resource"],
                    "action": action.value,
                    "allowed": allowed,
                    "reasons": list(reasons),
                }
            )
            return action, allowed, reasons
        except OPAEvaluationError as exc:
            fail_reason = (
                "OPA_INVALID_RESPONSE_FAIL_CLOSED"
                if isinstance(exc, OPAInvalidResponseError)
                else "OPA_UNAVAILABLE_FAIL_CLOSED"
            )
            self._audit(
                {
                    "event_type": "OPA_EVALUATION_FAILED",
                    "captured_at": utc_now(),
                    "agent_id": validated["agent_id"],
                    "operation": validated["operation"],
                    "resource": validated["resource"],
                    "error_type": type(exc).__name__,
                    "fail_closed": True,
                    "action": PolicyAction.DENY.value,
                    "reason": fail_reason,
                }
            )
            if self.raise_on_error:
                raise
            return PolicyAction.DENY, False, (fail_reason,)

    def evaluate(
        self,
        runtime_risk_assessments: dict[str, Any],
        *,
        risk_assessments_5d: dict[str, Any] | None = None,
        approval_behavior: dict[str, Any] | None = None,
    ) -> dict[str, PolicyDecision]:
        """Evaluate runtime risk assessments through OPA."""
        if not isinstance(runtime_risk_assessments, dict):
            raise ValueError("runtime_risk_assessments must be a dictionary")

        decisions: dict[str, PolicyDecision] = {}
        rich_map = risk_assessments_5d or {}

        for runtime_id in sorted(set(runtime_risk_assessments) | set(rich_map)):
            assessment = runtime_risk_assessments.get(runtime_id)
            if assessment is None:
                assessment = {"risk_score": 0, "risk_level": "LOW", "reasons": []}
            if not isinstance(runtime_id, str) or not runtime_id.strip():
                continue
            if not isinstance(assessment, dict):
                continue

            risk_score = int(assessment.get("risk_score", 0))
            risk_level = str(assessment.get("risk_level", "LOW"))
            reasons = list(assessment.get("reasons", []))
            rich = rich_map.get(runtime_id, {})
            classification = str(rich.get("classification", "NORMAL"))
            if classification == "NORMAL":
                if risk_level == "HIGH":
                    classification = "COLLUSIVE"
                elif risk_level == "MEDIUM":
                    classification = "SUSPICIOUS"

            role = "unknown"
            status = "ACTIVE"
            if self.registry is not None:
                try:
                    rec = self.registry.get(runtime_id)
                    role = rec.role
                    status = rec.status.value
                except KeyError:
                    status = "UNKNOWN"

            policy_input = {
                "agent_id": runtime_id,
                "agent_role": role,
                "agent_status": status,
                "operation": "pipeline:evaluate",
                "resource": "agent_runtime",
                "authorization_result": status == "ACTIVE",
                "risk_classification": classification,
                "risk_score": max(risk_score, int(rich.get("risk_score_100", 0))),
                "risk_level": risk_level,
                "reasons": reasons,
                "detection_evidence": rich.get("evidence", {}),
                "approval_info": approval_behavior,
                "context": {
                    "edge_ids": rich.get("edge_ids", []),
                    "dimensions_triggered": rich.get("dimensions_triggered", []),
                },
            }
            action, _allowed, opa_reasons = self.evaluate_input(policy_input)
            merged_reasons = tuple(dict.fromkeys([*reasons, *opa_reasons]))
            decisions[runtime_id] = PolicyDecision(
                runtime_agent_id=runtime_id,
                risk_score=risk_score,
                risk_level=risk_level,
                action=action,
                reasons=merged_reasons,
            )
        return decisions

    def evaluate_analysis(
        self,
        analysis_result: dict[str, Any],
    ) -> dict[str, PolicyDecision]:
        """Evaluate an AnalysisPipeline analysis result dictionary via OPA."""
        if not isinstance(analysis_result, dict):
            raise ValueError("analysis_result must be a dictionary")
        return self.evaluate(
            analysis_result.get("runtime_risk_assessments", {}),
            risk_assessments_5d=analysis_result.get("risk_assessments", {}),
            approval_behavior=analysis_result.get("approval_behavior"),
        )
