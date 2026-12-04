"""HTTP dashboard/API for SentinelAgent operational visibility with optional token auth."""
from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import urlparse

SnapshotProvider = Callable[[], dict[str, Any]]


def make_handler(
    snapshot_provider: SnapshotProvider,
    *,
    api_token: str | None = None,
    admin_token: str | None = None,
    require_auth: bool = False,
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

        def _authenticate(self, *, required_role: str = "reader") -> bool:
            if required_role == "admin":
                if not admin_token:
                    self._send(403, {"error": "admin_operations_disabled"})
                    return False
                token = self._extract_bearer()
                if token is None:
                    self._send(401, {"error": "unauthorized"})
                    return False
                if not hmac.compare_digest(token, admin_token):
                    if api_token and hmac.compare_digest(token, api_token):
                        self._send(403, {"error": "forbidden"})
                    else:
                        self._send(401, {"error": "unauthorized"})
                    return False
                return True

            if not auth_enabled:
                return True

            token = self._extract_bearer()
            if token is None:
                self._send(401, {"error": "unauthorized"})
                return False

            valid_reader = bool(api_token and hmac.compare_digest(token, api_token))
            valid_admin = bool(admin_token and hmac.compare_digest(token, admin_token))
            if not (valid_reader or valid_admin):
                self._send(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802 - stdlib handler contract
            path = urlparse(self.path).path
            if path == "/health":
                self._send(200, {"status": "ok", "service": "sentinelagent-dashboard"})
                return
            if path == "/":
                page = """<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>SentinelAgent</title><style>body{font:16px system-ui;margin:0;background:#0b1220;color:#e5e7eb}header{padding:24px 5vw;background:#111c30;border-bottom:1px solid #27364f;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px}main{padding:24px 5vw}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}.card{background:#111c30;border:1px solid #27364f;border-radius:12px;padding:18px;min-height:90px}h1{margin:0}h2{font-size:16px;color:#9fb3cc;margin-top:0}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#cbd5e1}.muted{color:#9fb3cc}input,button{font:14px system-ui;padding:6px 10px;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#e5e7eb}button{cursor:pointer;background:#1e3a5f}</style></head><body><header><div><h1>SentinelAgent</h1><p class='muted'>Runtime security overview · read-only</p></div><div><input id='token' type='password' placeholder='Optional Bearer token' aria-label='Bearer token'><button type='button' onclick='saveToken()'>Apply Token</button></div></header><main><div class='grid'><section class='card'><h2>Pipeline metrics</h2><pre id='metrics'>Loading…</pre></section><section class='card'><h2>Agent status</h2><pre id='agents'>Loading…</pre></section><section class='card'><h2>Risk & enforcement</h2><pre id='security'>Loading…</pre></section><section class='card'><h2>Workers, Graph & Kafka</h2><pre id='infra'>Loading…</pre></section><section class='card'><h2>Audit trail</h2><pre id='audit'>Loading…</pre></section></div><p class='muted' id='status'>Connecting to local snapshot provider…</p></main><script>const KEY='sentinelagent_bearer_token';document.getElementById('token').value=sessionStorage.getItem(KEY)||'';function saveToken(){const v=document.getElementById('token').value.trim();if(v)sessionStorage.setItem(KEY,v);else sessionStorage.removeItem(KEY);load();}async function load(){try{const tok=sessionStorage.getItem(KEY);const h=tok?{'Authorization':'Bearer '+tok}:{};const r=await fetch('/api/snapshot',{cache:'no-store',headers:h});if(!r.ok)throw Error('HTTP '+r.status);const d=await r.json();const put=(id,v)=>document.getElementById(id).textContent=JSON.stringify(v??[],null,2);put('metrics',d.metrics);put('agents',d.agent_status);put('security',{risk_state:d.risk_state,collusion_alerts:d.collusion_alerts,suspicious_activity:d.suspicious_activity,policy_decisions:d.policy_decisions,quarantine_events:d.quarantine_events,replacement_events:d.replacement_events,recovery_state:d.recovery_state});put('infra',{worker_health:d.worker_health,kafka_status:d.kafka_status,graph_backend_status:d.graph_backend_status});put('audit',d.audit_trail);document.getElementById('status').textContent='Snapshot refreshed '+new Date().toLocaleTimeString()}catch(e){document.getElementById('status').textContent='Snapshot unavailable: '+e.message}}load();setInterval(load,5000)</script></body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page.encode("utf-8"))))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(page.encode("utf-8"))
                return
            if path not in {
                "/api/snapshot",
                "/api/metrics",
                "/api/security",
                "/api/workers",
                "/api/recovery",
            }:
                self._send(404, {"error": "not_found"})
                return
            if not self._authenticate(required_role="reader"):
                return
            try:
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
                    result = {"worker_health": snapshot.get("worker_health", {})}
                elif path == "/api/recovery":
                    result = {
                        "recovery_state": snapshot.get("recovery_state", {}),
                        "recovery_history": snapshot.get("recovery_history", []),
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
        ),
    )
