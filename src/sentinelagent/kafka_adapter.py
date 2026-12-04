"""Kafka transport adapters, configuration, retry/backoff, and replay support.

Events are JSON-serialized, keyed by ``edge_id`` for partition affinity, and
staged durably in SQLite (``PersistentEventStream``) before Kafka consumer
offsets are committed.
"""
from __future__ import annotations

import json
import logging
import os
import time
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from sentinelagent.persistent_event_stream import PersistentEventStream


logger = logging.getLogger(__name__)

_DEFAULT_TOPIC = "sentinel.events"
_SUPPORTED_SECURITY_PROTOCOLS = frozenset({"PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"})


class KafkaUnavailable(RuntimeError):
    """Raised when confluent-kafka is not installed."""


class KafkaDeliveryError(RuntimeError):
    """Raised when Kafka fails to acknowledge message delivery."""


class KafkaDisconnectedError(RuntimeError):
    """Raised when Kafka broker connectivity is lost or unavailable."""


def _load_kafka():
    try:
        from confluent_kafka import Consumer, KafkaException, Producer, TopicPartition  # type: ignore[import-not-found]
        from confluent_kafka.admin import AdminClient, NewTopic  # type: ignore[import-not-found]
    except ImportError as exc:
        raise KafkaUnavailable(
            "Kafka transport requires: pip install 'sentinelagent[kafka]'"
        ) from exc
    return Producer, Consumer, AdminClient, NewTopic, TopicPartition, KafkaException


def partition_for_edge(edge_id: str, num_partitions: int) -> int:
    """Deterministic partition index for ``edge_id`` preserving partition affinity."""
    if not isinstance(edge_id, str) or not edge_id.strip():
        raise ValueError("edge_id must be a non-empty string")
    if isinstance(num_partitions, bool) or not isinstance(num_partitions, int) or num_partitions < 1:
        raise ValueError("num_partitions must be a positive integer")
    return zlib.crc32(edge_id.encode("utf-8")) % num_partitions


@dataclass(frozen=True)
class KafkaConfig:
    """Environment-driven Kafka broker, topic, partition, and security settings."""

    bootstrap_servers: str = "localhost:9092"
    topic: str = _DEFAULT_TOPIC
    consumer_group: str = "sentinelagent-coordinator"
    security_protocol: str = "PLAINTEXT"
    num_partitions: int = 3
    replication_factor: int = 1
    auto_offset_reset: str = "earliest"
    client_id: str = "sentinelagent"
    sasl_mechanism: str | None = None
    sasl_username: str | None = None
    sasl_password: str | None = None
    ssl_ca_location: str | None = None
    extra_options: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.bootstrap_servers, str) or not self.bootstrap_servers.strip():
            raise ValueError("KAFKA_BOOTSTRAP_SERVERS must be a non-empty string")
        if not isinstance(self.topic, str) or not self.topic.strip():
            raise ValueError("KAFKA_TOPIC must be a non-empty string")
        if not isinstance(self.consumer_group, str) or not self.consumer_group.strip():
            raise ValueError("KAFKA_CONSUMER_GROUP must be a non-empty string")
        protocol = self.security_protocol.strip().upper()
        if protocol not in _SUPPORTED_SECURITY_PROTOCOLS:
            raise ValueError(
                f"Unsupported KAFKA_SECURITY_PROTOCOL '{self.security_protocol}'. "
                f"Expected one of {sorted(_SUPPORTED_SECURITY_PROTOCOLS)}"
            )
        object.__setattr__(self, "security_protocol", protocol)
        if self.num_partitions < 1:
            raise ValueError("KAFKA_PARTITIONS must be >= 1")
        if self.replication_factor < 1:
            raise ValueError("KAFKA_REPLICATION_FACTOR must be >= 1")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> KafkaConfig:
        """Build KafkaConfig from standard environment variables (no hardcoded secrets)."""
        env = os.environ if environ is None else environ
        bootstrap = env.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
        topic = env.get("KAFKA_TOPIC", _DEFAULT_TOPIC)
        group = env.get("KAFKA_CONSUMER_GROUP", "sentinelagent-coordinator")
        protocol = env.get("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT")
        partitions = int(env.get("KAFKA_PARTITIONS", "3"))
        replication = int(env.get("KAFKA_REPLICATION_FACTOR", "1"))
        auto_offset_reset = env.get("KAFKA_AUTO_OFFSET_RESET", "earliest")
        client_id = env.get("KAFKA_CLIENT_ID", "sentinelagent")
        return cls(
            bootstrap_servers=bootstrap,
            topic=topic,
            consumer_group=group,
            security_protocol=protocol,
            num_partitions=partitions,
            replication_factor=replication,
            auto_offset_reset=auto_offset_reset,
            client_id=client_id,
            sasl_mechanism=env.get("KAFKA_SASL_MECHANISM") or None,
            sasl_username=env.get("KAFKA_SASL_USERNAME") or None,
            sasl_password=env.get("KAFKA_SASL_PASSWORD") or None,
            ssl_ca_location=env.get("KAFKA_SSL_CA_LOCATION") or None,
        )

    def _security_options(self) -> dict[str, Any]:
        opts: dict[str, Any] = {
            "security.protocol": self.security_protocol,
            **self.extra_options,
        }
        if self.sasl_mechanism:
            opts["sasl.mechanism"] = self.sasl_mechanism
        if self.sasl_username:
            opts["sasl.username"] = self.sasl_username
        if self.sasl_password:
            opts["sasl.password"] = self.sasl_password
        if self.ssl_ca_location:
            opts["ssl.ca.location"] = self.ssl_ca_location
        return opts

    def to_producer_config(self) -> dict[str, Any]:
        return {
            **self._security_options(),
            "bootstrap.servers": self.bootstrap_servers,
            "client.id": self.client_id,
            "enable.idempotence": True,
            "acks": "all",
        }

    def to_consumer_config(self) -> dict[str, Any]:
        return {
            **self._security_options(),
            "bootstrap.servers": self.bootstrap_servers,
            "group.id": self.consumer_group,
            "auto.offset.reset": self.auto_offset_reset,
            "enable.auto.commit": False,
        }


def ensure_kafka_topic(
    config: KafkaConfig,
    *,
    admin_client: Any = None,
    timeout: float = 10.0,
) -> bool:
    """Create the configured Kafka topic if missing. Return True if created, False if existing."""
    if admin_client is None:
        _, _, AdminClient, NewTopic, _, _ = _load_kafka()
        admin_client = AdminClient(
            {
                "bootstrap.servers": config.bootstrap_servers,
                "security.protocol": config.security_protocol,
            }
        )
    else:
        NewTopic = None

    metadata = admin_client.list_topics(topic=config.topic, timeout=timeout)
    existing_topic = metadata.topics.get(config.topic)
    if existing_topic is not None and getattr(existing_topic, "error", None) is None:
        return False

    if NewTopic is None:
        _, _, _, NewTopic, _, _ = _load_kafka()
    futures = admin_client.create_topics(
        [
            NewTopic(
                config.topic,
                num_partitions=config.num_partitions,
                replication_factor=config.replication_factor,
            )
        ],
        operation_timeout=timeout,
    )
    future = futures.get(config.topic)
    if future is not None:
        future.result(timeout=timeout)
    return True


class KafkaEventPublisher:
    """Publish structured events to Kafka, partition-keyed by ``edge_id``."""

    def __init__(
        self,
        bootstrap_servers: str,
        topic: str = "sentinelagent-events",
        *,
        producer=None,
        client_id: str = "sentinelagent",
        connection_options: dict[str, Any] | None = None,
        max_retries: int = 3,
        retry_backoff_seconds: float = 0.2,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if not bootstrap_servers.strip() or not topic.strip():
            raise ValueError("bootstrap_servers and topic are required")
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")
        if retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds must be non-negative")
        if producer is None:
            Producer, _, _, _, _, _ = _load_kafka()
            producer = Producer(
                {
                    **(connection_options or {}),
                    "bootstrap.servers": bootstrap_servers,
                    "client.id": client_id,
                    "enable.idempotence": True,
                    "acks": "all",
                }
            )
        self.producer = producer
        self.topic = topic
        self.max_retries = max_retries
        self.retry_backoff_seconds = retry_backoff_seconds
        self._sleep = sleep_fn

    @classmethod
    def from_config(cls, config: KafkaConfig, *, producer=None) -> KafkaEventPublisher:
        """Create a publisher from a ``KafkaConfig``."""
        return cls(
            bootstrap_servers=config.bootstrap_servers,
            topic=config.topic,
            producer=producer,
            client_id=config.client_id,
            connection_options=config._security_options(),
        )

    def publish(
        self,
        event: dict[str, Any],
        *,
        edge_id: str,
        callback: Callable[[Exception | None], None] | None = None,
    ) -> None:
        if not edge_id:
            raise ValueError("edge_id is required to preserve partition affinity")
        payload = json.dumps(
            event, sort_keys=True, separators=(",", ":"), default=str
        ).encode("utf-8")

        def delivered(error, _message):
            if callback:
                callback(error)

        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                self.producer.produce(
                    self.topic,
                    key=edge_id.encode("utf-8"),
                    value=payload,
                    callback=delivered,
                )
                self.producer.poll(0)
                return
            except BufferError as exc:
                last_error = exc
                self.producer.poll(0.1)
                if attempt < self.max_retries and self.retry_backoff_seconds > 0:
                    self._sleep(self.retry_backoff_seconds * (2**attempt))
            except Exception as exc:
                last_error = exc
                if attempt < self.max_retries and self.retry_backoff_seconds > 0:
                    self._sleep(self.retry_backoff_seconds * (2**attempt))
                else:
                    raise KafkaDisconnectedError(
                        f"Kafka publish failed for topic '{self.topic}': {type(exc).__name__}"
                    ) from exc

        raise KafkaDisconnectedError(
            f"Kafka producer buffer full after retries: {type(last_error).__name__}"
        ) from last_error

    def publish_and_confirm(
        self,
        event: dict[str, Any],
        *,
        edge_id: str,
        timeout: float = 10.0,
    ) -> None:
        """Publish an event, flush synchronously, and raise on delivery failure."""
        delivery_errors: list[Any] = []

        def on_delivery(error: Any) -> None:
            if error is not None:
                delivery_errors.append(error)

        self.publish(event, edge_id=edge_id, callback=on_delivery)
        self.flush(timeout=timeout)
        if delivery_errors:
            raise KafkaDeliveryError(
                f"Kafka delivery failed for edge_id={edge_id!r}: {delivery_errors[0]}"
            )

    def flush(self, timeout: float = 10.0) -> int:
        remaining = self.producer.flush(timeout)
        if remaining:
            raise TimeoutError(
                f"{remaining} Kafka message(s) were not delivered before timeout"
            )
        return remaining


class KafkaEventConsumer:
    """Poll-based consumer supporting durable SQLite staging, retry/backoff, and replay."""

    def __init__(
        self,
        bootstrap_servers: str,
        group_id: str,
        topic: str,
        *,
        consumer=None,
        auto_offset_reset: str = "earliest",
        connection_options: dict[str, Any] | None = None,
        max_poll_retries: int = 2,
        retry_backoff_seconds: float = 0.2,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if not group_id.strip() or not topic.strip() or not bootstrap_servers.strip():
            raise ValueError("bootstrap_servers, group_id, and topic are required")
        if max_poll_retries < 0:
            raise ValueError("max_poll_retries must be non-negative")
        if consumer is None:
            _, Consumer, _, _, _, _ = _load_kafka()
            consumer = Consumer(
                {
                    **(connection_options or {}),
                    "bootstrap.servers": bootstrap_servers,
                    "group.id": group_id,
                    "auto.offset.reset": auto_offset_reset,
                    "enable.auto.commit": False,
                }
            )
        self.consumer = consumer
        self.topic = topic
        self.group_id = group_id
        self.max_poll_retries = max_poll_retries
        self.retry_backoff_seconds = retry_backoff_seconds
        self._sleep = sleep_fn
        self.consumer.subscribe([topic])

    @classmethod
    def from_config(cls, config: KafkaConfig, *, consumer=None) -> KafkaEventConsumer:
        """Create a consumer from a ``KafkaConfig``."""
        return cls(
            bootstrap_servers=config.bootstrap_servers,
            group_id=config.consumer_group,
            topic=config.topic,
            consumer=consumer,
            auto_offset_reset=config.auto_offset_reset,
            connection_options=config._security_options(),
        )

    def _poll(self, timeout: float) -> tuple[dict[str, Any], Any] | None:
        last_error: Exception | None = None
        for attempt in range(self.max_poll_retries + 1):
            try:
                message = self.consumer.poll(timeout)
            except Exception as exc:
                last_error = exc
                if attempt < self.max_poll_retries:
                    if self.retry_backoff_seconds > 0:
                        self._sleep(self.retry_backoff_seconds * (2**attempt))
                    continue
                raise KafkaDisconnectedError(
                    f"Kafka consumer poll failed: {type(exc).__name__}"
                ) from exc

            if message is None:
                return None

            err = message.error()
            if err:
                err_text = str(err)
                is_transient = any(
                    marker in err_text.upper()
                    for marker in ("TRANSPORT", "BROKER", "TIMED_OUT", "DISCONNECT")
                )
                if is_transient and attempt < self.max_poll_retries:
                    if self.retry_backoff_seconds > 0:
                        self._sleep(self.retry_backoff_seconds * (2**attempt))
                    continue
                if is_transient:
                    raise KafkaDisconnectedError(f"Kafka broker error: {err_text}")
                raise RuntimeError(f"Kafka consumer error: {err_text}")

            value = json.loads(message.value().decode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("Kafka event payload must decode to a JSON object")
            return value, message

        raise KafkaDisconnectedError(
            f"Kafka consumer poll exhausted retries: {type(last_error).__name__}"
        ) from last_error

    def poll(self, timeout: float = 1.0) -> dict[str, Any] | None:
        delivery = self._poll(timeout)
        return delivery[0] if delivery is not None else None

    def stage_next(self, stream: PersistentEventStream, timeout: float = 1.0) -> bool:
        """Stage one versioned event durably before acknowledging its Kafka offset."""
        delivery = self._poll(timeout)
        if delivery is None:
            return False
        event, message = delivery
        if event.get("schema_version") != "1.0":
            raise ValueError("Unsupported Kafka event schema version")
        for field_name in ("event_id", "edge_id", "event_type"):
            if (
                not isinstance(event.get(field_name), str)
                or not event[field_name].strip()
            ):
                raise ValueError(f"Kafka event requires a non-empty {field_name}")
        if message.key() != event["edge_id"].encode("utf-8"):
            raise ValueError("Kafka message key must match the event edge ID")

        receipt_id = json.dumps(
            [event["edge_id"], event["event_id"]], separators=(",", ":")
        )
        stream.publish(event, receipt=(f"kafka:{self.topic}", receipt_id))
        offsets = self.consumer.commit(message=message, asynchronous=False)
        if offsets and any(offset.error is not None for offset in offsets):
            raise RuntimeError("Kafka offset commit failed")
        return True

    def stage_batch(
        self,
        stream: PersistentEventStream,
        *,
        max_events: int = 100,
        timeout: float = 0.5,
    ) -> int:
        """Drain and durably stage up to ``max_events`` available messages."""
        if max_events < 1:
            raise ValueError("max_events must be a positive integer")
        staged = 0
        for _ in range(max_events):
            if not self.stage_next(stream, timeout=timeout):
                break
            staged += 1
        return staged

    def seek_to_beginning(self, partitions: list[int] | None = None) -> None:
        """Reset assigned partitions (or explicit partition IDs) to earliest offset for replay."""
        _, _, _, _, TopicPartition, _ = _load_kafka()
        OFFSET_BEGINNING = -2
        if partitions is not None:
            targets = [
                TopicPartition(self.topic, p, OFFSET_BEGINNING) for p in partitions
            ]
        else:
            assignment = self.consumer.assignment()
            if not assignment:
                metadata = self.consumer.list_topics(topic=self.topic, timeout=5.0)
                topic_meta = metadata.topics.get(self.topic)
                part_ids = sorted(topic_meta.partitions.keys()) if topic_meta else [0]
                targets = [
                    TopicPartition(self.topic, p, OFFSET_BEGINNING) for p in part_ids
                ]
            else:
                targets = [
                    TopicPartition(tp.topic, tp.partition, OFFSET_BEGINNING)
                    for tp in assignment
                ]
        self.consumer.assign(targets)
        for tp in targets:
            self.consumer.seek(tp)

    def commit(self) -> None:
        self.consumer.commit(asynchronous=False)

    def close(self) -> None:
        self.consumer.close()
