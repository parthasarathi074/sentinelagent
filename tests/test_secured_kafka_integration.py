"""Opt-in integration check against a disposable Kafka broker with mTLS."""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest

from sentinelagent.analysis_pipeline import AnalysisPipeline
from sentinelagent.kafka_adapter import KafkaEventConsumer, KafkaEventPublisher
from sentinelagent.persistent_event_stream import PersistentEventStream


def test_two_workers_and_durable_coordinator_over_mtls(tmp_path):
    config_path = os.getenv("SENTINEL_KAFKA_TEST_CONFIG")
    if not config_path:
        pytest.skip("Set SENTINEL_KAFKA_TEST_CONFIG to a disposable broker configuration")

    from confluent_kafka import KafkaException, Producer
    from confluent_kafka.admin import AdminClient, NewTopic

    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    bootstrap = config["bootstrap_servers"]
    options = config["connection_options"]
    assert options["security.protocol"].lower() == "ssl"
    assert options.get("enable.ssl.certificate.verification", True) is True
    assert options.get("ssl.endpoint.identification.algorithm", "https") == "https"
    assert options.get("ssl.certificate.location") and options.get("ssl.key.location")

    suffix = uuid4().hex
    raw_topic = f"sentinel-raw-{suffix}"
    validated_topic = f"sentinel-validated-{suffix}"
    admin = AdminClient({**options, "bootstrap.servers": bootstrap})
    topics = admin.create_topics([
        NewTopic(raw_topic, 2, 1), NewTopic(validated_topic, 2, 1)
    ], request_timeout=8)
    created = []

    try:
        for topic, future in topics.items():
            future.result(timeout=10)
            created.append(topic)

        unauthenticated = AdminClient({
            "bootstrap.servers": bootstrap,
            "security.protocol": "ssl",
            "ssl.ca.location": options["ssl.ca.location"],
        })
        with pytest.raises(KafkaException):
            unauthenticated.list_topics(timeout=3)

        events = [
            {
                "event_id": f"event-{index}",
                "event_type": "INTER_AGENT_REQUEST",
                "edge_id": f"edge-{index}",
                "schema_version": "1.0",
                "source_agent": {"runtime_id": "agent-a"},
                "target_agent": {"runtime_id": "agent-b"},
                "decision": "ALLOW",
            }
            for index in range(2)
        ]
        producer = Producer({**options, "bootstrap.servers": bootstrap, "acks": "all"})
        reports = []
        group = f"sentinel-workers-{suffix}"
        ready = Barrier(3, timeout=25)
        forwarded = Barrier(2, timeout=25)

        def worker():
            consumer = KafkaEventConsumer(
                bootstrap, group, raw_topic, connection_options=options
            )
            publisher = KafkaEventPublisher(
                bootstrap, validated_topic, connection_options=options
            )
            count = 0
            try:
                deadline = time.monotonic() + 20
                while len(consumer.consumer.assignment()) != 1 and time.monotonic() < deadline:
                    assert consumer.poll(timeout=0.1) is None
                assignment = consumer.consumer.assignment()
                assert len(assignment) == 1
                partition = assignment[0].partition
                ready.wait()
                deadline = time.monotonic() + 20
                expected = 2 if partition == 0 else 1
                while count < expected and time.monotonic() < deadline:
                    if consumer.forward_next(publisher, timeout=0.2):
                        count += 1
                forwarded.wait()
                return partition, count
            finally:
                consumer.close()

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = [workers.submit(worker) for _ in range(2)]
            ready.wait()
            for partition in (0, 0, 1):
                event = events[partition]
                producer.produce(
                    raw_topic,
                    key=event["edge_id"].encode(),
                    value=json.dumps(event).encode(),
                    partition=partition,
                    callback=lambda error, message: reports.append(error),
                )
            assert producer.flush(10) == 0
            assert reports == [None, None, None]
            assert sorted(future.result(timeout=30) for future in results) == [(0, 2), (1, 1)]

        coordinator = KafkaEventConsumer(
            bootstrap,
            f"sentinel-coordinator-{suffix}",
            validated_topic,
            connection_options=options,
        )
        database = tmp_path / "kafka.sqlite3"
        try:
            with PersistentEventStream(database) as stream:
                received = 0
                deadline = time.monotonic() + 15
                while received < 3 and time.monotonic() < deadline:
                    received += coordinator.stage_next(stream, timeout=0.2)
                assert received == 3
                assert stream.size() == 2
                pipeline = AnalysisPipeline(
                    event_stream=stream, batch_size=2, require_security_evidence=True
                )
                result = pipeline.process_pending_events()
                assert set(result["event_ids"]) == {"event-0", "event-1"}
                assert stream.size() == 0
                snapshot = pipeline.snapshot()

            with PersistentEventStream(database) as stream:
                restored = AnalysisPipeline(event_stream=stream, require_security_evidence=True)
                assert restored.snapshot() == snapshot
                assert stream.size() == 0
        finally:
            coordinator.close()
    finally:
        if created:
            for future in admin.delete_topics(created, request_timeout=8).values():
                future.result(timeout=10)
