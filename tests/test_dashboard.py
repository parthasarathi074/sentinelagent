import json
import sys
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from sentinelagent.dashboard import create_server
from sentinelagent.interaction_store import InteractionStore
from sentinelagent.persistent_audit import PersistentAuditTrail
from sentinelagent.registry import AgentRegistry
from sentinelagent.runtime_server import LocalSentinelRuntime, create_runtime_server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_runtime import seed_missing_agents  # noqa: E402


def test_dashboard_health_and_snapshot_endpoints():
    server = create_server(
        lambda: {
            "metrics": {
                "processed": 4,
                "failed": 0,
                "retried": 0,
                "quarantined": 0,
                "last_batch_duration_seconds": 0.125,
            },
            "risk_state": "NORMAL",
        },
        port=0,
    )
    try:
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        with urlopen(base + "/health") as response:
            assert json.load(response)["status"] == "ok"
        with urlopen(base + "/") as response:
            html = response.read().decode("utf-8")
            assert "SentinelAgent" in html
            for sec_id in (
                "sec-overview",
                "sec-agents",
                "sec-risk-5d",
                "sec-graph",
                "sec-edge",
                "sec-orchestration",
                "sec-kafka",
                "sec-workers",
                "sec-opa",
                "sec-recovery",
                "sec-alerts",
                "sec-audit",
                "sec-benchmarks",
                "sec-system",
            ):
                assert f'id="{sec_id}"' in html
        with urlopen(base + "/api/metrics") as response:
            metrics = json.load(response)["metrics"]
            assert metrics["processed"] == 4
            assert metrics["last_batch_duration_seconds"] == 0.125
        with urlopen(base + "/api/security") as response:
            assert json.load(response)["risk_state"] == "NORMAL"
        with urlopen(base + "/api/alerts") as response:
            assert "alerts" in json.load(response)
        with urlopen(base + "/api/kafka") as response:
            assert "kafka_status" in json.load(response)
        with urlopen(base + "/api/audit") as response:
            assert "audit_trail" in json.load(response)
        with urlopen(base + "/api/benchmarks") as response:
            assert json.load(response)["runs"] == []
        try:
            urlopen(base + "/missing")
        except HTTPError as exc:
            assert exc.code == 404
        else:
            raise AssertionError("unknown path should return 404")
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_rbac_benchmarks_and_secret_redaction(tmp_path: Path):
    registry = AgentRegistry(database_path=tmp_path / "reg.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    secret_key = bytes(range(32))
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=secret_key,
        key_id="dash-test-key",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")

    rejections: list[tuple[int, str]] = []
    runtime = LocalSentinelRuntime(
        registry,
        interaction_store=store,
        audit_provider=audit.list_recent,
        benchmark_state_path=tmp_path / "benchmarks.json",
    )
    reader_tok = "reader-tok-999"
    admin_tok = "admin-tok-888"
    server = create_runtime_server(
        runtime,
        port=0,
        api_token=reader_tok,
        admin_token=admin_tok,
        require_auth=True,
        rejection_callback=lambda st, err: rejections.append((st, err)),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        # 1. HTML dashboard is public & leaks no tokens/keys
        with urlopen(base + "/") as resp:
            html = resp.read().decode("utf-8")
            assert reader_tok not in html
            assert admin_tok not in html
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert "default-src 'self'" in (resp.headers.get("Content-Security-Policy") or "")

        # 2. Unauthenticated API call returns 401 and logs rejection callback
        with pytest.raises(HTTPError) as unauth:
            urlopen(base + "/api/snapshot")
        assert unauth.value.code == 401
        assert (401, "unauthorized") in rejections

        # 3. Reader token can read snapshot/alerts/kafka/audit/benchmarks but NOT run admin endpoints
        req_snap = Request(base + "/api/snapshot", headers={"Authorization": f"Bearer {reader_tok}"})
        with urlopen(req_snap) as resp:
            snap = json.load(resp)
            raw_snap = json.dumps(snap)
            assert reader_tok not in raw_snap
            assert admin_tok not in raw_snap
            assert secret_key.hex() not in raw_snap
            assert "credentials_reference" not in raw_snap
            assert snap["system_health"]["encryption_enabled"] is True
            assert snap["system_health"]["encryption_key_id"] == "dash-test-key"
            assert snap["system_health"]["auth_enabled"] is True

        req_forbidden = Request(
            base + "/api/admin/run-benchmarks",
            method="POST",
            headers={"Authorization": f"Bearer {reader_tok}"},
        )
        with pytest.raises(HTTPError) as forb:
            urlopen(req_forbidden)
        assert forb.value.code == 403
        assert (403, "forbidden") in rejections

        # 4. Admin token runs benchmark suite and /api/benchmarks serves persisted results
        req_bench = Request(
            base + "/api/admin/run-benchmarks",
            method="POST",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        with urlopen(req_bench) as resp:
            bench_res = json.load(resp)
            assert len(bench_res["runs"]) == 6

        req_get_bench = Request(base + "/api/benchmarks", headers={"Authorization": f"Bearer {reader_tok}"})
        with urlopen(req_get_bench) as resp:
            loaded = json.load(resp)
            assert loaded["configured"] is True
            assert len(loaded["runs"]) == 6
    finally:
        server.shutdown()
        server.server_close()
        runtime.close()
        store.close()
        audit.close()
        registry.close()
