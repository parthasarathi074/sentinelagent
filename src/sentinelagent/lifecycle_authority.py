"""Admission checks against the authoritative runtime state over TLS."""

import json
import ssl
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from sentinelagent.models import EdgeDecision, EdgeRequest


class LifecycleUnavailable(RuntimeError):
    """The Edge cannot obtain a current decision from the lifecycle authority."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def validate_service_token(token: str) -> str:
    if not isinstance(token, str) or len(token) < 32 or any(
        not character.isascii() or not character.isalnum() and character not in "-_"
        for character in token
    ):
        raise ValueError("Lifecycle service token must be at least 32 URL-safe characters")
    return token


class RemoteLifecycleAuthority:
    """Query fresh admission decisions; never use a cached allow on outage."""

    def __init__(self, origin: str, token: str, *, ca_file: str | None = None) -> None:
        url = urlsplit(origin)
        if (
            url.scheme != "https" or not url.hostname or url.path not in {"", "/"}
            or url.query or url.fragment or url.username is not None or url.password is not None
        ):
            raise ValueError("Lifecycle authority requires a trusted HTTPS origin")
        self._url = origin.rstrip("/") + "/api/lifecycle/admit"
        self._token = validate_service_token(token)
        tls = ssl.create_default_context(cafile=ca_file)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self._opener = build_opener(ProxyHandler({}), _NoRedirect(), HTTPSHandler(context=tls))

    def allows(self, fields: dict, *, credential: str | None = None) -> bool:
        names = ("source_runtime_id", "target_runtime_id", "requested_permission")
        payload = {name: fields.get(name) for name in names}
        if any(not isinstance(value, str) or not 1 <= len(value) <= 256
               for value in payload.values()):
            return False
        if credential is not None:
            if not isinstance(credential, str) or len(credential) != 64 or not credential.isascii():
                return False
            payload["credential"] = credential
        request = Request(
            self._url,
            json.dumps(payload).encode(),
            {"Authorization": "Bearer " + self._token, "Content-Type": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=2) as response:
                output = json.loads(response.read(4097))
            if not isinstance(output, dict) or type(output.get("allowed")) is not bool:
                raise ValueError("Invalid admission response")
            return output["allowed"]
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            raise LifecycleUnavailable("Current lifecycle state is unavailable") from exc

    def admit_edge(self, request: EdgeRequest) -> tuple[EdgeDecision, str]:
        try:
            if self.allows(vars(request)):
                return EdgeDecision.ALLOW, "Lifecycle authority authorized"
        except LifecycleUnavailable:
            return EdgeDecision.DENY, "Lifecycle authority unavailable"
        return EdgeDecision.DENY, "Lifecycle authority denied"
