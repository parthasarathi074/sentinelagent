from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from sentinelagent.kafka_adapter import (
    KafkaConfig,
    KafkaDeliveryError,
    KafkaDisconnectedError,
    KafkaEventConsumer,
    KafkaEventPublisher,
    ensure_kafka_topic,
    partition_for_edge,
)
from sentinelagent.persistent_audit import PersistentAuditTrail
from sentinelagent.persistent_event_stream import PersistentEventStream


def _valid_event(event_id: str = "evt-001", edge_id: str = "edge-A-B", event_type: str = "INTER_AGENT_REQUEST") -> dict:
    return {
        "event_id": event_id,
        "schema_version": "1.0",
        "edge_id": edge_id,
        "event_type": event_type,
        "request_id": event_id,
        "trace_id": f"trace-{event_id}",
    }


def _broker_reachable(bootstrap_servers: str) -> bool:
    first = bootstrap_servers.split(",")[0].strip()
    host, _, port_str = first.partition(":")
    port = int(port_str or "9092")
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Simulated / unit tests (explicitly marked as simulated producer/consumer)
# ---------------------------------------------------------------------------


def test_kafka_config_from_env_and_validation():
    cfg = KafkaConfig.from_env(
        {
            "KAFKA_BOOTSTRAP_SERVERS": "broker1:9092,broker2:9092",
            "KAFKA_TOPIC": "sentinel.test",
            "KAFKA_CONSUMER_GROUP": "group-1",
            "KAFKA_SECURITY_PROTOCOL": "SASL_SSL",
            "KAFKA_PARTITIONS": "6",
            "KAFKA_SASL_MECHANISM": "PLAIN",
        }
    )
    assert cfg.bootstrap_servers == "broker1:9092,broker2:9092"
    assert cfg.topic == "sentinel.test"
    assert cfg.consumer_group == "group-1"
    assert cfg.security_protocol == "SASL_SSL"
    assert cfg.num_partitions == 6
    assert cfg.to_producer_config()["enable.idempotence"] is True
    assert cfg.to_consumer_config()["enable.auto.commit"] is False

    with pytest.raises(ValueError, match="KAFKA_SECURITY_PROTOCOL"):
        KafkaConfig(security_protocol="INVALID_PROTO")


def test_simulated_producer_success_and_partition_affinity():
    class SimProducer:
        def __init__(self):
            self.records = []

        def produce(self, topic, key, value, callback):
            self.records.append((topic, key, value))
            callback(None, None)

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 0

    sim = SimProducer()
    pub = KafkaEventPublisher("localhost:9092", "sentinel.events", producer=sim)
    pub.publish_and_confirm(_valid_event("evt-1", "edge-A-B"), edge_id="edge-A-B")
    pub.publish_and_confirm(_valid_event("evt-2", "edge-A-B"), edge_id="edge-A-B")

    assert len(sim.records) == 2
    assert sim.records[0][1] == b"edge-A-B"
    assert sim.records[1][1] == b"edge-A-B"
    p1 = partition_for_edge("edge-A-B", 6)
    p2 = partition_for_edge("edge-A-B", 6)
    assert p1 == p2
    assert 0 <= p1 < 6


def test_simulated_producer_failure_and_buffer_retry():
    class DeliveryErrorProducer:
        def produce(self, topic, key, value, callback):
            callback("BROKER_NOT_AVAILABLE", None)

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 0

    pub = KafkaEventPublisher("localhost:9092", producer=DeliveryErrorProducer())
    with pytest.raises(KafkaDeliveryError, match="BROKER_NOT_AVAILABLE"):
        pub.publish_and_confirm(_valid_event(), edge_id="edge-A-B")

    class AlwaysFullProducer:
        def produce(self, topic, key, value, callback):
            raise BufferError("local queue full")

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 1

    full_pub = KafkaEventPublisher(
        "localhost:9092",
        producer=AlwaysFullProducer(),
        max_retries=1,
        retry_backoff_seconds=0.0,
    )
    with pytest.raises(KafkaDisconnectedError, match="buffer full"):
        full_pub.publish(_valid_event(), edge_id="edge-A-B")

    class TimeoutFlushProducer:
        def produce(self, topic, key, value, callback):
            pass

        def poll(self, timeout):
            return 0

        def flush(self, timeout):
            return 1

    timeout_pub = KafkaEventPublisher("localhost:9092", producer=TimeoutFlushProducer())
    with pytest.raises(TimeoutError, match="not delivered before timeout"):
        timeout_pub.flush(timeout=0.01)


def test_simulated_consumer_broker_disconnect_recovery_and_failure():
    class SimMsg:
        def __init__(self, event, err=None):
            self._event = event
            self._err = err

        def error(self):
            return self._err

        def key(self):
            return self._event["edge_id"].encode("utf-8")

        def value(self):
            return json.dumps(self._event).encode("utf-8")

    class TransientConsumer:
        def __init__(self):
            self.calls = 0

        def subscribe(self, topics):
            self.topics = topics

        def poll(self, timeout):
            self.calls += 1
            if self.calls == 1:
                return SimMsg({}, err="KafkaError{code=_TRANSPORT,val=-195}")
            return SimMsg(_valid_event("evt-recovered"))

        def commit(self, **kwargs):
            return None

        def close(self):
            pass

    consumer = KafkaEventConsumer(
        "localhost:9092",
        "grp",
        "sentinel.events",
        consumer=TransientConsumer(),
        max_poll_retries=2,
        retry_backoff_seconds=0.0,
    )
    polled = consumer.poll(0.1)
    assert polled is not None and polled["event_id"] == "evt-recovered"

    class DeadConsumer:
        def subscribe(self, topics):
            pass

        def poll(self, timeout):
            raise RuntimeError("broker socket closed")

        def close(self):
            pass

    dead = KafkaEventConsumer(
        "localhost:9092",
        "grp",
        "sentinel.events",
        consumer=DeadConsumer(),
        max_poll_retries=1,
        retry_backoff_seconds=0.0,
    )
    with pytest.raises(KafkaDisconnectedError, match="poll failed"):
        dead.poll(0.1)


def test_simulated_consumer_duplicate_conflict_commit_failure_and_restart_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    def topic_partition(topic, partition, offset):
        return SimpleNamespace(topic=topic, partition=partition, offset=offset)

    monkeypatch.setattr(
        "sentinelagent.kafka_adapter._load_kafka",
        lambda: (None, None, None, None, topic_partition, None),
    )

    evt1 = _valid_event("evt-dup-1", "edge-A-B")
    evt1_conflict = _valid_event("evt-dup-1", "edge-A-B", event_type="TAMPERED_TYPE")

    class Msg:
        def __init__(self, event):
            self.event = event

        def error(self):
            return None

        def key(self):
            return self.event["edge_id"].encode("utf-8")

        def value(self):
            return json.dumps(self.event).encode("utf-8")

    class ReplayableConsumer:
        def __init__(self, messages):
            self.messages = list(messages)
            self.idx = 0
            self.fail_first_commit = True
            self.commits = 0
            self.assigned = []
            self.seeked = []

        def subscribe(self, topics):
            self.topics = topics

        def poll(self, timeout):
            if self.idx >= len(self.messages):
                return None
            msg = self.messages[self.idx]
            self.idx += 1
            return msg

        def commit(self, *, message=None, asynchronous=False):
            if self.fail_first_commit:
                self.fail_first_commit = False
                raise OSError("offset commit failed")
            self.commits += 1
            return None

        def assignment(self):
            return []

        def list_topics(self, topic=None, timeout=5.0):
            class TopicMeta:
                partitions = {0: None, 1: None}

            class Meta:
                topics = {topic: TopicMeta()}

            return Meta()

        def assign(self, targets):
            self.assigned = targets
            self.idx = 0

        def seek(self, tp):
            self.seeked.append(tp)

        def close(self):
            pass

    sim = ReplayableConsumer([Msg(evt1), Msg(evt1), Msg(evt1_conflict)])
    adapter = KafkaEventConsumer("localhost:9092", "grp", "sentinel.events", consumer=sim)
    db_path = tmp_path / "durable-stream.sqlite3"
    audit = PersistentAuditTrail(db_path)

    with PersistentEventStream(
        db_path,
        audit_trail=audit,
        audit_event_factory=lambda ev: {"event_type": ev["event_type"], "event_id": ev["event_id"]},
    ) as stream:
        # 1. Offset commit failure after durable SQLite staging
        with pytest.raises(OSError, match="offset commit failed"):
            adapter.stage_next(stream)
        assert stream.size() == 1
        assert len(audit.list_recent()) == 1

    # 2. Reopen after simulated restart: duplicate delivery commits offset idempotently
    with PersistentEventStream(db_path) as reopened:
        assert adapter.stage_next(reopened) is True
        assert reopened.size() == 1  # No duplicate event stored
        assert sim.commits == 1

        # 3. Conflicting event ID halts without committing offset
        with pytest.raises(ValueError, match="receipt conflicts"):
            adapter.stage_next(reopened)
        assert sim.commits == 1

        # 4. Replay from beginning deduplicates safely
        adapter.seek_to_beginning()
        assert [tp.partition for tp in sim.assigned] == [0, 1]
        assert all(tp.offset == -2 for tp in sim.assigned)
        assert sim.seeked == []
        assert adapter.stage_next(reopened) is True
        assert reopened.size() == 1

    assert audit.verify_integrity()
    audit.close()


# ---------------------------------------------------------------------------
# Real Kafka broker integration test (skipped honestly if no broker runs)
# ---------------------------------------------------------------------------


def test_real_kafka_broker_roundtrip_staging_and_replay(tmp_path: Path):
    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "127.0.0.1:9092")
    if not _broker_reachable(bootstrap):
        pytest.skip(f"Real Kafka broker not available at {bootstrap}")

    topic = f"sentinel.integration.{uuid4().hex[:8]}"
    cfg = KafkaConfig(
        bootstrap_servers=bootstrap,
        topic=topic,
        consumer_group=f"sentinel-test-{uuid4().hex[:8]}",
        num_partitions=3,
        replication_factor=1,
    )
    ensure_kafka_topic(cfg)

    publisher = KafkaEventPublisher.from_config(cfg)
    ev1 = _valid_event(f"real-1-{uuid4().hex[:6]}", "edge-A-B")
    ev2 = _valid_event(f"real-2-{uuid4().hex[:6]}", "edge-A-B")
    publisher.publish_and_confirm(ev1, edge_id=ev1["edge_id"])
    publisher.publish_and_confirm(ev2, edge_id=ev2["edge_id"])

    consumer = KafkaEventConsumer.from_config(cfg)
    try:
        with PersistentEventStream(tmp_path / "real-kafka.sqlite3") as stream:
            staged = 0
            for _ in range(20):
                if consumer.stage_next(stream, timeout=0.5):
                    staged += 1
                    if staged == 2:
                        break
            assert staged == 2
            assert stream.size() == 2

            consumer.seek_to_beginning([0, 1, 2])
            replayed = consumer.stage_batch(stream, max_events=10, timeout=0.5)
            assert replayed >= 2
            assert stream.size() == 2  # Deduplicated by event_receipts
    finally:
        consumer.close()
