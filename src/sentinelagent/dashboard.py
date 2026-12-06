"""HTTP dashboard/API for SentinelAgent operational visibility with optional token auth."""
from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

SnapshotProvider = Callable[[], dict[str, Any]]
BenchmarkProvider = Callable[[], dict[str, Any]]

_DASHBOARD_ASSET_PATH = Path(__file__).with_name("static") / "dashboard.html"


def _load_dashboard_html() -> str:
    if _DASHBOARD_ASSET_PATH.is_file():
        return _DASHBOARD_ASSET_PATH.read_text(encoding="utf-8")
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>SentinelAgent</title></head><body>"
        "<h1>SentinelAgent Security Dashboard</h1>"
        "<p>Dashboard static bundle unavailable; query <code>/api/snapshot</code> directly.</p>"
        "</body></html>"
    )


def make_handler(
    snapshot_provider: SnapshotProvider,
    *,
    api_token: str | None = None,
    admin_token: str | None = None,
    require_auth: bool = False,
    on_auth_failure: Callable[[int, str], None] | None = None,
    benchmark_provider: BenchmarkProvider | None = None,
):
    auth_enabled = bool(require_auth or api_token or admin_token)

    class DashboardHandler(BaseHTTPRequestHandler):
        server_version = "SentinelAgentDashboard/0.2"

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, default=str, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _extract_bearer(self) -> str | None:
            header = self.headers.get("Authorization", "")
            if not isinstance(header, str):
                return None
            parts = header.split(None, 1)
            if len(parts) != 2 or parts[0].lower() != "bearer":
                return None
            return parts[1].strip() or None

        def _auth_reject(self, status: int, error_code: str) -> None:
            if on_auth_failure is not None:
                try:
                    on_auth_failure(status, error_code)
                except Exception:
                    pass
            self._send(status, {"error": error_code})

        def _authenticate(self, *, required_role: str = "reader") -> bool:
            if required_role == "admin":
                if not admin_token:
                    self._auth_reject(403, "admin_operations_disabled")
                    return False
                token = self._extract_bearer()
                if token is None:
                    self._auth_reject(401, "unauthorized")
                    return False
                if not hmac.compare_digest(token, admin_token):
                    if api_token and hmac.compare_digest(token, api_token):
                        self._auth_reject(403, "forbidden")
                    else:
                        self._auth_reject(401, "unauthorized")
                    return False
                return True

            if not auth_enabled:
                return True

            token = self._extract_bearer()
            if token is None:
                self._auth_reject(401, "unauthorized")
                return False

            valid_reader = bool(api_token and hmac.compare_digest(token, api_token))
            valid_admin = bool(admin_token and hmac.compare_digest(token, admin_token))
            if not (valid_reader or valid_admin):
                self._auth_reject(401, "unauthorized")
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802 - stdlib handler contract
            path = urlparse(self.path).path
            if path == "/health":
                self._send(200, {"status": "ok", "service": "sentinelagent-dashboard"})
                return
            if path == "/":
                page = _load_dashboard_html()
                encoded_page = page.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded_page)))
                self.send_header("Cache-Control", "no-store")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:",
                )
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(encoded_page)
                return
            if path not in {
                "/api/snapshot",
                "/api/metrics",
                "/api/security",
                "/api/workers",
                "/api/recovery",
                "/api/alerts",
                "/api/kafka",
                "/api/audit",
                "/api/benchmarks",
            }:
                self._send(404, {"error": "not_found"})
                return
            if not self._authenticate(required_role="reader"):
                return
            try:
                if path == "/api/benchmarks":
                    if benchmark_provider is not None:
                        result = benchmark_provider()
                    else:
                        result = {"configured": False, "runs": [], "summary": []}
                    self._send(200, result)
                    return
                snapshot = snapshot_provider()
                if not isinstance(snapshot, dict):
                    raise TypeError("snapshot provider must return a dictionary")
                if path == "/api/metrics":
                    result = {"metrics": snapshot.get("metrics", {})}
                elif path == "/api/security":
                    result = {
                        key: snapshot.get(key)
                        for key in (
                            "agent_status",
                            "suspicious_activity",
                            "collusion_alerts",
                            "security_events",
                            "interaction_relationships",
                            "risk_state",
                            "policy_decisions",
                            "quarantine_events",
                            "replacement_events",
                            "recovery_state",
                            "audit_trail",
                        )
                        if key in snapshot
                    }
                elif path == "/api/workers":
                    result = {
                        "worker_health": snapshot.get("worker_health", {}),
                        "coordinator_status": snapshot.get("coordinator_status", {}),
                    }
                elif path == "/api/recovery":
                    result = {
                        "recovery_state": snapshot.get("recovery_state", {}),
                        "recovery_history": snapshot.get("recovery_history", []),
                    }
                elif path == "/api/alerts":
                    result = {
                        "alerts": snapshot.get("alerts", []),
                        "collusion_alerts": snapshot.get("collusion_alerts", []),
                        "suspicious_activity": snapshot.get("suspicious_activity", []),
                    }
                elif path == "/api/kafka":
                    result = {
                        "kafka_status": snapshot.get("kafka_status", {}),
                        "event_queue": snapshot.get("event_queue", {}),
                    }
                elif path == "/api/audit":
                    result = {
                        "audit_trail": snapshot.get("audit_trail", []),
                        "audit_trail_configured": snapshot.get("audit_trail_configured", False),
                    }
                else:
                    result = snapshot
                self._send(200, result)
            except Exception:
                self._send(500, {"error": "snapshot_unavailable"})

        def log_message(self, fmt: str, *args) -> None:
            # Avoid writing request contents or sensitive payloads to stdout.
            return

    return DashboardHandler


def create_server(
    snapshot_provider: SnapshotProvider,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    api_token: str | None = None,
    admin_token: str | None = None,
    require_auth: bool = False,
    on_auth_failure: Callable[[int, str], None] | None = None,
    benchmark_provider: BenchmarkProvider | None = None,
) -> ThreadingHTTPServer:
    if not (0 <= port <= 65535):
        raise ValueError("port must be between 0 and 65535")
    return ThreadingHTTPServer(
        (host, port),
        make_handler(
            snapshot_provider,
            api_token=api_token,
            admin_token=admin_token,
            require_auth=require_auth,
            on_auth_failure=on_auth_failure,
            benchmark_provider=benchmark_provider,
        ),
    )
