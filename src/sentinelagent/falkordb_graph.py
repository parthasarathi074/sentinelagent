"""FalkorDB-backed agent interaction graph storage and Cypher anomaly queries."""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


class FalkorDBUnavailableError(RuntimeError):
    """Raised when the falkordb driver is missing or the database is unreachable."""


class FalkorDBQueryError(RuntimeError):
    """Raised when a FalkorDB Cypher query fails."""


@dataclass(frozen=True)
class FalkorDBConfig:
    """Environment-driven FalkorDB connection settings (no hardcoded secrets)."""

    host: str = "localhost"
    port: int = 6379
    graph_name: str = "sentinelagent"
    password: str | None = None
    ssl: bool = False
    socket_timeout: float = 5.0

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> FalkorDBConfig:
        env = os.environ if environ is None else environ
        return cls(
            host=env.get("FALKORDB_HOST", "localhost"),
            port=int(env.get("FALKORDB_PORT", "6379")),
            graph_name=env.get("FALKORDB_GRAPH", "sentinelagent"),
            password=env.get("FALKORDB_PASSWORD") or None,
            ssl=env.get("FALKORDB_SSL", "false").strip().lower() in {"1", "true", "yes"},
            socket_timeout=float(env.get("FALKORDB_TIMEOUT_SECONDS", "5.0")),
        )


def _load_falkordb_class():
    try:
        from falkordb import FalkorDB  # type: ignore[import-not-found]
    except ImportError as exc:
        raise FalkorDBUnavailableError(
            "FalkorDB support requires: pip install 'sentinelagent[graph]'"
        ) from exc
    return FalkorDB


class FalkorDBInteractionGraph:
    """Persist agent nodes, communication edges, and event lineage in FalkorDB."""

    def __init__(
        self,
        config: FalkorDBConfig | None = None,
        *,
        client: Any = None,
    ) -> None:
        self.config = config or FalkorDBConfig()
        if client is None:
            FalkorDB = _load_falkordb_class()
            try:
                client = FalkorDB(
                    host=self.config.host,
                    port=self.config.port,
                    password=self.config.password,
                    ssl=self.config.ssl,
                    socket_timeout=self.config.socket_timeout,
                    socket_connect_timeout=self.config.socket_timeout,
                )
            except Exception as exc:
                raise FalkorDBUnavailableError(
                    f"Unable to initialize FalkorDB client: {type(exc).__name__}"
                ) from exc
        self._client = client
        self._graph = self._client.select_graph(self.config.graph_name)

    def _run_query(self, cypher: str, params: dict[str, Any] | None = None) -> list[list[Any]]:
        try:
            response = self._graph.query(cypher, params or {})
            return list(getattr(response, "result_set", []) or [])
        except Exception as exc:
            raise FalkorDBQueryError(
                f"FalkorDB query failed: {type(exc).__name__}: {exc}"
            ) from exc

    def health_check(self) -> bool:
        """Verify live FalkorDB connectivity with a lightweight Cypher ping."""
        try:
            self._run_query("RETURN 1 AS ok")
            return True
        except FalkorDBQueryError:
            return False

    def record_event(self, event: Mapping[str, Any]) -> None:
        """Upsert source/target agents, edge counters, and traceable event reference."""
        source_runtime_id = event.get("source_runtime_id")
        if not source_runtime_id and isinstance(event.get("source_agent"), Mapping):
            source_runtime_id = event["source_agent"].get("runtime_id")
        target_runtime_id = event.get("target_runtime_id")
        if not target_runtime_id and isinstance(event.get("target_agent"), Mapping):
            target_runtime_id = event["target_agent"].get("runtime_id")

        if not isinstance(source_runtime_id, str) or not source_runtime_id.strip():
            return
        if not isinstance(target_runtime_id, str) or not target_runtime_id.strip():
            return
        if event.get("action") == "RETURN_RESPONSE":
            return

        source_logical = (
            event["source_agent"].get("logical_id")
            if isinstance(event.get("source_agent"), Mapping)
            else None
        )
        target_logical = (
            event["target_agent"].get("logical_id")
            if isinstance(event.get("target_agent"), Mapping)
            else None
        )
        event_id = str(event.get("event_id") or "")
        edge_id = str(event.get("edge_id") or f"edge-{source_runtime_id}-{target_runtime_id}")
        trace_id = str(event.get("trace_id") or "")
        action = str(event.get("action") or "INTERACTION")
        decision = str(event.get("decision") or "UNKNOWN")
        timestamp = str(event.get("timestamp") or "")

        self._run_query(
            """
            MERGE (s:Agent {runtime_id: $src_id})
            ON CREATE SET s.logical_id = $src_logical
            MERGE (t:Agent {runtime_id: $dst_id})
            ON CREATE SET t.logical_id = $dst_logical
            MERGE (s)-[r:INTERACTS_WITH {edge_id: $edge_id}]->(t)
            ON CREATE SET r.count = 1, r.last_timestamp = $ts
            ON MATCH SET r.count = r.count + 1, r.last_timestamp = $ts
            MERGE (e:SecurityEvent {event_id: $event_id})
            SET e.trace_id = $trace_id,
                e.edge_id = $edge_id,
                e.action = $action,
                e.decision = $decision,
                e.timestamp = $ts
            MERGE (s)-[:EMITTED]->(e)
            MERGE (e)-[:TARGETED]->(t)
            """,
            {
                "src_id": source_runtime_id,
                "src_logical": source_logical or source_runtime_id,
                "dst_id": target_runtime_id,
                "dst_logical": target_logical or target_runtime_id,
                "edge_id": edge_id,
                "event_id": event_id,
                "trace_id": trace_id,
                "action": action,
                "decision": decision,
                "ts": timestamp,
            },
        )

    def record_batch(self, events: list[Mapping[str, Any]]) -> None:
        for event in events:
            if isinstance(event, Mapping):
                self.record_event(event)

    def query_shared_targets(self, min_count: int = 2) -> list[dict[str, Any]]:
        """Query targets contacted repeatedly by at least two distinct source agents."""
        rows = self._run_query(
            """
            MATCH (s:Agent)-[r:INTERACTS_WITH]->(t:Agent)
            WHERE r.count >= $min_count
            WITH t, collect(s.runtime_id) AS sources, sum(r.count) AS total_count
            WHERE size(sources) >= 2
            RETURN t.runtime_id, sources, total_count
            """,
            {"min_count": min_count},
        )
        return [
            {
                "shared_target_runtime_id": row[0],
                "member_runtime_ids": sorted(str(s) for s in row[1]),
                "total_interactions": int(row[2]),
            }
            for row in rows
        ]

    def query_reciprocal_pairs(self, min_count: int = 2) -> list[dict[str, Any]]:
        """Query pairs with repeated bidirectional interactions."""
        rows = self._run_query(
            """
            MATCH (a:Agent)-[r1:INTERACTS_WITH]->(b:Agent)-[r2:INTERACTS_WITH]->(a)
            WHERE a.runtime_id < b.runtime_id
              AND r1.count >= $min_count AND r2.count >= $min_count
            RETURN a.runtime_id, b.runtime_id, r1.count, r2.count
            """,
            {"min_count": min_count},
        )
        return [
            {
                "runtime_ids": [str(row[0]), str(row[1])],
                "forward_count": int(row[2]),
                "reverse_count": int(row[3]),
            }
            for row in rows
        ]

    def query_communication_clusters(self) -> list[dict[str, Any]]:
        """Query 3-agent triangular communication clusters (A->B, B->C, A->C)."""
        rows = self._run_query(
            """
            MATCH (a:Agent)-[:INTERACTS_WITH]->(b:Agent)-[:INTERACTS_WITH]->(c:Agent),
                  (a)-[:INTERACTS_WITH]->(c)
            WHERE a.runtime_id < b.runtime_id AND b.runtime_id < c.runtime_id
            RETURN a.runtime_id, b.runtime_id, c.runtime_id
            """
        )
        return [
            {"cluster_runtime_ids": [str(row[0]), str(row[1]), str(row[2])]}
            for row in rows
        ]

    def close(self) -> None:
        close_fn = getattr(self._client, "close", None)
        if callable(close_fn):
            close_fn()
