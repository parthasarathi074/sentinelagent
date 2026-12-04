"""Evaluate the Sentinel policy contract against Open Policy Agent."""

import json
from dataclasses import replace
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from sentinelagent.policy import PolicyAction, PolicyDecision, PolicyEngine


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class OPAPolicyEngine(PolicyEngine):
    """Use OPA for policy actions and keep the local risk evidence intact."""

    def __init__(self, base_url: str) -> None:
        super().__init__(observe_only=True)
        url = urlsplit(base_url)
        loopback = url.hostname in {"127.0.0.1", "::1", "localhost"}
        if (
            not url.hostname
            or url.username is not None
            or url.password is not None
            or url.path not in {"", "/"}
            or url.query
            or url.fragment
            or not (url.scheme == "https" or (url.scheme == "http" and loopback))
        ):
            raise ValueError("OPA requires an HTTPS origin or a local HTTP origin")
        self._endpoint = base_url.rstrip("/") + "/v1/data/sentinel/policy/decisions"
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())

    def evaluate(self, runtime_risk_assessments: dict) -> dict[str, PolicyDecision]:
        decisions = super().evaluate(runtime_risk_assessments)
        if not decisions:
            return decisions
        payload = {"input": {"assessments": {
            runtime_id: {
                "risk_level": decision.risk_level,
                "risk_score": decision.risk_score,
                "reasons": list(decision.reasons),
            }
            for runtime_id, decision in decisions.items()
        }}}
        request = Request(
            self._endpoint,
            json.dumps(payload).encode(),
            {"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=3) as response:
                raw = response.read(1048577)
            if len(raw) > 1048576:
                raise ValueError("OPA policy response exceeds limit")
            result = json.loads(raw)["result"]
            revision = result["revision"]
            actions = result["actions"]
            if not isinstance(revision, str) or not revision or len(revision) > 100:
                raise ValueError("OPA policy revision is invalid")
            if not isinstance(actions, dict) or actions.keys() != decisions.keys():
                raise ValueError("OPA must return exactly one action per runtime")
            return {
                runtime_id: replace(
                    decision,
                    action=PolicyAction(actions[runtime_id]),
                    reasons=(*decision.reasons, f"OPA_POLICY:{revision}"),
                )
                for runtime_id, decision in decisions.items()
            }
        except (URLError, TimeoutError, KeyError, TypeError, ValueError) as exc:
            raise RuntimeError("OPA policy decision unavailable or invalid") from exc
