"""Optional Kafka transport adapters for structured security events.

Install with ``pip install -r requirements-kafka.txt``. Events are JSON-serialized,
keyed by edge_id for partition affinity, and include delivery callbacks. This
module does not silently replace the current in-process event stream: wire it in
through an explicit deployment adapter/configuration.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Callable

from sentinelagent.persistent_event_stream import PersistentEventStream


class KafkaUnavailable(RuntimeError):
    pass


def _load_kafka():
    try:
        from confluent_kafka import Consumer, Producer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise KafkaUnavailable("Kafka transport requires: pip install -r requirements-kafka.txt") from exc
    return Producer, Consumer


class KafkaEventPublisher:
    """Publish structured events to Kafka, partition-keyed by ``edge_id``."""

    def __init__(self, bootstrap_servers: str, topic: str = "sentinelagent-events", *, producer=None,
                 client_id: str = "sentinelagent",
                 connection_options: dict[str, Any] | None = None) -> None:
        if not bootstrap_servers.strip() or not topic.strip():
            raise ValueError("bootstrap_servers and topic are required")
        if producer is None:
            Producer, _ = _load_kafka()
            producer = Producer({
                **(connection_options or {}),
                "bootstrap.servers": bootstrap_servers,
                "client.id": client_id,
                "enable.idempotence": True,
                "acks": "all",
            })
        self.producer, self.topic = producer, topic

    def publish(self, event: dict[str, Any], *, edge_id: str, callback: Callable[[Exception | None], None] | None = None) -> None:
        if not edge_id:
            raise ValueError("edge_id is required to preserve partition affinity")
        payload = json.dumps(
            event, sort_keys=True, separators=(",", ":"), default=str, allow_nan=False
        ).encode("utf-8")
        def delivered(error, _message):
            if callback:
                callback(error)
        self.producer.produce(self.topic, key=edge_id.encode("utf-8"), value=payload, callback=delivered)
        self.producer.poll(0)

    def flush(self, timeout: float = 10.0) -> int:
        remaining = self.producer.flush(timeout)
        if remaining:
            raise TimeoutError(f"{remaining} Kafka message(s) were not delivered before timeout")
        return remaining

    def publish_confirmed(self, event: dict[str, Any], *, edge_id: str) -> None:
        reports = []
        self.publish(event, edge_id=edge_id, callback=reports.append)
        self.flush()
        if reports != [None]:
            raise RuntimeError("Kafka did not return a successful delivery report")


class KafkaEventExporter:
    """Export the committed local event log with a durable Kafka delivery cursor."""

    def __init__(self, source: Path, cursor: Path, publisher: KafkaEventPublisher) -> None:
        if source.resolve() == cursor.resolve():
            raise ValueError("The exporter cursor requires a separate database")
        self._source = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
        self._cursor = sqlite3.connect(cursor)
        self._publisher = publisher
        with self._cursor:
            self._cursor.execute(
                "CREATE TABLE IF NOT EXISTS kafka_cursor (topic TEXT PRIMARY KEY, position INTEGER)"
            )

    def publish_next(self) -> bool:
        topic = self._publisher.topic
        with self._cursor:
            self._cursor.execute("BEGIN IMMEDIATE")
            saved = self._cursor.execute(
                "SELECT position FROM kafka_cursor WHERE topic = ?", (topic,)
            ).fetchone()
            pending = self._source.execute(
                "SELECT sequence_number, event_json FROM events "
                "WHERE sequence_number > ? ORDER BY sequence_number LIMIT 1",
                (saved[0] if saved else 0,),
            ).fetchone()
            if pending is None:
                return False
            position, raw_event = pending
            event = json.loads(raw_event)
            if (
                not isinstance(event, dict)
                or event.get("schema_version") != "1.0"
                or any(not isinstance(event.get(field), str) or not event[field].strip()
                       for field in ("event_id", "event_type"))
            ):
                raise ValueError(f"Event at position {position} has an incompatible envelope")
            edge_id = event.get("edge_id")
            if not isinstance(edge_id, str) or not edge_id.strip():
                # Non-edge telemetry uses a separate stable key namespace.
                edge_id = f'telemetry:{event["event_id"]}'
                event["edge_id"] = edge_id
            self._publisher.publish_confirmed(event, edge_id=edge_id)
            self._cursor.execute(
                "INSERT INTO kafka_cursor VALUES (?, ?) ON CONFLICT(topic) "
                "DO UPDATE SET position=excluded.position", (topic, position)
            )
            return True

    def close(self) -> None:
        self._source.close()
        self._cursor.close()


class KafkaEventConsumer:
    """Small poll-based consumer returning decoded event dictionaries."""

    def __init__(self, bootstrap_servers: str, group_id: str, topic: str, *, consumer=None,
                 auto_offset_reset: str = "earliest",
                 connection_options: dict[str, Any] | None = None) -> None:
        if not group_id.strip() or not topic.strip() or not bootstrap_servers.strip():
            raise ValueError("bootstrap_servers, group_id, and topic are required")
        if consumer is None:
            _, Consumer = _load_kafka()
            consumer = Consumer({
                **(connection_options or {}),
                "bootstrap.servers": bootstrap_servers,
                "group.id": group_id,
                "auto.offset.reset": auto_offset_reset,
                "enable.auto.commit": False,
            })
        self.consumer, self.topic = consumer, topic
        self.consumer.subscribe([topic])

    def _poll(self, timeout: float) -> tuple[dict[str, Any], Any] | None:
        message = self.consumer.poll(timeout)
        if message is None:
            return None
        if message.error():
            raise RuntimeError(f"Kafka consumer error: {message.error()}")
        value = json.loads(message.value().decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Kafka event payload must decode to a JSON object")
        return value, message

    def poll(self, timeout: float = 1.0) -> dict[str, Any] | None:
        delivery = self._poll(timeout)
        return delivery[0] if delivery is not None else None

    def _poll_validated(self, timeout: float) -> tuple[dict[str, Any], Any] | None:
        delivery = self._poll(timeout)
        if delivery is None:
            return None
        event, message = delivery
        if event.get("schema_version") != "1.0":
            raise ValueError("Unsupported Kafka event schema version")
        for field in ("event_id", "edge_id", "event_type"):
            if not isinstance(event.get(field), str) or not event[field].strip():
                raise ValueError(f"Kafka event requires a non-empty {field}")
        if message.key() != event["edge_id"].encode("utf-8"):
            raise ValueError("Kafka message key must match the event edge ID")
        return event, message

    def stage_next(self, stream: PersistentEventStream, timeout: float = 1.0) -> bool:
        """Stage one versioned event durably before acknowledging its Kafka offset."""
        delivery = self._poll_validated(timeout)
        if delivery is None:
            return False
        event, message = delivery
        receipt_id = json.dumps([event["edge_id"], event["event_id"]], separators=(",", ":"))
        stream.publish(event, receipt=(f"kafka:{self.topic}", receipt_id))
        self._commit_message(message)
        return True

    def forward_next(
        self, publisher: KafkaEventPublisher, timeout: float = 1.0
    ) -> bool:
        """Validate and forward one delivery before committing its input offset."""
        if publisher.topic == self.topic:
            raise ValueError("Worker input and output topics must differ")
        delivery = self._poll_validated(timeout)
        if delivery is None:
            return False

        event, message = delivery
        publisher.publish_confirmed(event, edge_id=event["edge_id"])
        self._commit_message(message)
        return True

    def _commit_message(self, message: Any) -> None:
        offsets = self.consumer.commit(message=message, asynchronous=False)
        if offsets and any(offset.error is not None for offset in offsets):
            raise RuntimeError("Kafka offset commit failed")

    def commit(self) -> None:
        self.consumer.commit(asynchronous=False)

    def close(self) -> None:
        self.consumer.close()
