
import json
from unittest.mock import Mock

import pytest

from sentinelagent.kafka_adapter import KafkaEventConsumer, KafkaEventExporter, KafkaEventPublisher
from sentinelagent.persistent_event_stream import PersistentEventStream


class FakeProducer:
    def __init__(self):
        self.messages = []
        self.flush_called = False

    def produce(self, topic, key, value, callback):
        self.messages.append((topic, key, value, callback))

    def poll(self, timeout):
        pass

    def flush(self, timeout):
        self.flush_called = True
        return 0


class FakeMessage:
    def error(self):
        return None

    def value(self):
        return b'{"event_id":"e-1"}'


class FakeConsumer:
    def subscribe(self, topics):
        self.topics = topics

    def poll(self, timeout):
        return FakeMessage()

    def commit(self, asynchronous=False):
        self.committed = not asynchronous

    def close(self):
        self.closed = True


def test_publisher_keys_by_edge_and_serializes_json():
    producer = FakeProducer()
    publisher = KafkaEventPublisher("localhost:9092", producer=producer)
    publisher.publish({"event_id": "e-1"}, edge_id="edge-A")
    topic, key, value, _ = producer.messages[0]
    assert topic == "sentinelagent-events"
    assert key == b"edge-A"
    assert json.loads(value) == {"event_id": "e-1"}
    assert publisher.flush() == 0


def test_publisher_requires_edge_id():
    publisher = KafkaEventPublisher("localhost:9092", producer=FakeProducer())
    with pytest.raises(ValueError):
        publisher.publish({}, edge_id="")


def test_consumer_decodes_and_commits_explicitly():
    consumer = FakeConsumer()
    adapter = KafkaEventConsumer(
        "localhost:9092",
        "test-group",
        "events",
        consumer=consumer,
    )
    assert adapter.poll() == {"event_id": "e-1"}
    adapter.commit()
    adapter.close()
    assert consumer.committed and consumer.closed


def test_stage_survives_commit_failure_and_rejects_conflicting_redelivery(tmp_path):
    event = {
        "event_id": "e-1",
        "schema_version": "1.0",
        "edge_id": "edge-A",
        "event_type": "INTER_AGENT_REQUEST",
    }

    class Message(FakeMessage):
        def key(self):
            return b"edge-A"

        def value(self):
            return json.dumps(event).encode()

    class Consumer(FakeConsumer):
        commit_attempts = 0

        def poll(self, timeout):
            return Message()

        def commit(self, *, message, asynchronous):
            assert isinstance(message, Message)
            assert not asynchronous
            self.commit_attempts += 1
            if self.commit_attempts == 1:
                raise OSError("commit unavailable")

    consumer = Consumer()
    adapter = KafkaEventConsumer("localhost:9092", "test-group", "events", consumer=consumer)
    path = tmp_path / "events.sqlite3"
    with PersistentEventStream(path) as stream:
        with pytest.raises(OSError, match="commit unavailable"):
            adapter.stage_next(stream)
        assert stream.size() == 1

    with PersistentEventStream(path) as reopened:
        assert adapter.stage_next(reopened)
        assert reopened.size() == 1
        event["event_type"] = "DIFFERENT_EVENT"
        with pytest.raises(ValueError, match="receipt conflicts"):
            adapter.stage_next(reopened)
        assert reopened.size() == 1
        assert consumer.commit_attempts == 2


def test_worker_commits_only_after_successful_output_delivery():
    event = {
        "event_id": "worker-1", "edge_id": "edge-A",
        "event_type": "INTER_AGENT_REQUEST", "schema_version": "1.0",
    }
    upstream = Mock()
    message = upstream.poll.return_value
    message.error.return_value = None
    message.key.return_value = b"edge-A"
    message.value.return_value = json.dumps(event).encode()
    upstream.commit.return_value = []
    worker = KafkaEventConsumer("localhost:9092", "workers", "raw", consumer=upstream)

    downstream = Mock()
    publisher = KafkaEventPublisher("localhost:9092", "validated", producer=downstream)
    downstream.flush.return_value = 0
    with pytest.raises(RuntimeError, match="successful delivery report"):
        worker.forward_next(publisher)
    upstream.commit.assert_not_called()

    def flush(timeout):
        assert upstream.commit.call_count == 0
        delivery = downstream.produce.call_args
        assert delivery.kwargs["key"] == b"edge-A"
        assert json.loads(delivery.kwargs["value"]) == event
        delivery.kwargs["callback"](None, None)
        return 0

    downstream.flush.side_effect = flush
    assert worker.forward_next(publisher)
    upstream.commit.assert_called_once_with(message=message, asynchronous=False)


def test_export_cursor_advances_after_publish_and_resumes_on_restart(tmp_path):
    source = tmp_path / "events.sqlite3"
    cursor = tmp_path / "export.sqlite3"
    with PersistentEventStream(source) as stream:
        for identifier in ("first", "second"):
            stream.publish({
                "event_id": identifier,
                "event_type": "INTER_AGENT_REQUEST",
                "schema_version": "1.0",
                "edge_id": "edge",
            })
    publisher = Mock(topic="raw")
    publisher.publish_confirmed.side_effect = OSError("Kafka unavailable")
    exporter = KafkaEventExporter(source, cursor, publisher)
    try:
        with pytest.raises(OSError, match="Kafka unavailable"):
            exporter.publish_next()
        publisher.publish_confirmed.side_effect = None
        assert exporter.publish_next()
        assert publisher.publish_confirmed.call_args.args[0]["event_id"] == "first"
    finally:
        exporter.close()
    reopened = KafkaEventExporter(source, cursor, publisher)
    try:
        assert reopened.publish_next()
        assert publisher.publish_confirmed.call_args.args[0]["event_id"] == "second"
        assert not reopened.publish_next()
    finally:
        reopened.close()
