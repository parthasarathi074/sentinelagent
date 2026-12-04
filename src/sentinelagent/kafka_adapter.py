"""Optional Kafka transport adapters for structured security events.

Install with ``pip install -r requirements-kafka.txt``. Events are JSON-serialized,
keyed by edge_id for partition affinity, and include delivery callbacks. This
module does not silently replace the current in-process event stream: wire it in
through an explicit deployment adapter/configuration.
"""
from __future__ import annotations

import json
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
        reports = []
        publisher.publish(event, edge_id=event["edge_id"], callback=reports.append)
        publisher.flush()
        if reports != [None]:
            raise RuntimeError("Kafka worker did not receive a successful delivery report")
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
