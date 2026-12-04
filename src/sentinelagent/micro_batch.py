from __future__ import annotations

import math
import time
import uuid
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any


def _parse_event_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class MicroBatchProcessor:
    """
    Collect events from an EventStream and send them to a batch handler.

    A batch is processed when either:
    - the configured batch size is reached, or
    - the oldest waiting event has waited for max_wait_seconds, or
    - ``flush_incomplete()`` is explicitly requested.

    Supports optional edge grouping, temporal aggregation / feature
    extraction, event-ID deduplication, late-event flagging, and batch
    validation metrics while preserving existing handler contracts.
    """

    def __init__(
        self,
        event_stream: Any,
        batch_size: int,
        batch_handler: Callable[[list[Any]], None],
        max_wait_seconds: float = 1.0,
        clock: Callable[[], float] | None = None,
        on_retry: Callable[[int], None] | None = None,
        batch_handler_with_id: Callable[[list[Any], str], Any] | None = None,
        *,
        group_by_edge: bool = False,
        allowed_lateness_seconds: float | None = None,
        deduplicate_events: bool = False,
    ) -> None:
        if (
            isinstance(batch_size, bool)
            or not isinstance(batch_size, int)
            or batch_size <= 0
        ):
            raise ValueError("batch_size must be a positive integer")

        if (
            isinstance(max_wait_seconds, bool)
            or not isinstance(max_wait_seconds, (int, float))
            or not math.isfinite(max_wait_seconds)
            or max_wait_seconds <= 0
        ):
            raise ValueError(
                "max_wait_seconds must be a finite number greater than zero"
            )

        if allowed_lateness_seconds is not None and (
            isinstance(allowed_lateness_seconds, bool)
            or not isinstance(allowed_lateness_seconds, (int, float))
            or not math.isfinite(allowed_lateness_seconds)
            or allowed_lateness_seconds < 0
        ):
            raise ValueError(
                "allowed_lateness_seconds must be a finite number >= 0 or None"
            )

        self.event_stream = event_stream
        self.batch_size = batch_size
        self.batch_handler = batch_handler
        self.max_wait_seconds = max_wait_seconds
        self.clock = clock if clock is not None else time.monotonic
        self.on_retry = on_retry
        self.batch_handler_with_id = batch_handler_with_id
        self.group_by_edge = bool(group_by_edge)
        self.allowed_lateness_seconds = (
            float(allowed_lateness_seconds)
            if allowed_lateness_seconds is not None
            else None
        )
        self.deduplicate_events = bool(deduplicate_events)

        self._retry_events_pending = 0
        self._retry_batch_id: str | None = None
        self._seen_event_ids: set[str] = set()
        self._watermark: datetime | None = None
        self._batches_completed = 0
        self._incomplete_batches_flushed = 0
        self._duplicates_filtered = 0
        self._late_events_flagged = 0
        self._invalid_events_seen = 0
        self._last_features: dict[str, Any] | None = None

        set_stream_clock = getattr(event_stream, "set_clock", None)
        if callable(set_stream_clock):
            set_stream_clock(self.clock)

        self._batch_started_at: float | None = None

    def extract_features(self, batch: list[Any]) -> dict[str, Any]:
        """Validate, group, and extract temporal/edge features for a batch."""
        edge_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        source_counts: dict[str, int] = defaultdict(int)
        target_counts: dict[str, int] = defaultdict(int)
        denied_count = 0
        invalid_count = 0
        duplicate_ids: list[str] = []
        late_ids: list[str] = []
        timestamps: list[datetime] = []
        batch_seen: set[str] = set()

        for item in batch:
            if not isinstance(item, dict):
                invalid_count += 1
                continue

            event_id = item.get("event_id")
            if isinstance(event_id, str) and event_id.strip():
                if self.deduplicate_events and (
                    event_id in batch_seen or event_id in self._seen_event_ids
                ):
                    duplicate_ids.append(event_id)
                batch_seen.add(event_id)

            edge_id = item.get("edge_id") or "unassigned"
            if isinstance(edge_id, str):
                edge_groups[edge_id].append(item)

            src = item.get("source_runtime_id")
            if not src and isinstance(item.get("source_agent"), dict):
                src = item["source_agent"].get("runtime_id")
            if isinstance(src, str) and src.strip():
                source_counts[src] += 1

            dst = item.get("target_runtime_id")
            if not dst and isinstance(item.get("target_agent"), dict):
                dst = item["target_agent"].get("runtime_id")
            if isinstance(dst, str) and dst.strip():
                target_counts[dst] += 1

            if item.get("decision") == "DENY":
                denied_count += 1

            parsed_ts = _parse_event_timestamp(item.get("timestamp"))
            if parsed_ts is not None:
                timestamps.append(parsed_ts)
                if (
                    self.allowed_lateness_seconds is not None
                    and self._watermark is not None
                    and (self._watermark - parsed_ts).total_seconds()
                    > self.allowed_lateness_seconds
                ):
                    late_ids.append(str(event_id or "unknown"))
                if self._watermark is None or parsed_ts > self._watermark:
                    self._watermark = parsed_ts

        window_start = min(timestamps).isoformat() if timestamps else None
        window_end = max(timestamps).isoformat() if timestamps else None
        window_duration = (
            (max(timestamps) - min(timestamps)).total_seconds()
            if len(timestamps) >= 2
            else 0.0
        )

        self._invalid_events_seen += invalid_count
        self._duplicates_filtered += len(duplicate_ids)
        self._late_events_flagged += len(late_ids)

        return {
            "event_count": len(batch),
            "valid_event_count": len(batch) - invalid_count,
            "invalid_event_count": invalid_count,
            "edge_counts": {k: len(v) for k, v in sorted(edge_groups.items())},
            "source_counts": dict(sorted(source_counts.items())),
            "target_counts": dict(sorted(target_counts.items())),
            "denied_count": denied_count,
            "duplicate_event_ids": duplicate_ids,
            "late_event_ids": late_ids,
            "window_start": window_start,
            "window_end": window_end,
            "window_duration_seconds": window_duration,
        }

    def _prepare_delivery_batch(self, raw_batch: list[Any]) -> tuple[list[Any], set[str]]:
        """Apply optional deduplication and edge-grouped ordering."""
        if not self.deduplicate_events and not self.group_by_edge:
            return raw_batch, set()

        filtered: list[Any] = []
        newly_seen: set[str] = set()
        for item in raw_batch:
            if self.deduplicate_events and isinstance(item, dict):
                event_id = item.get("event_id")
                if isinstance(event_id, str) and event_id.strip():
                    if event_id in self._seen_event_ids or event_id in newly_seen:
                        continue
                    newly_seen.add(event_id)
            filtered.append(item)

        if self.group_by_edge:
            filtered.sort(
                key=lambda ev: (
                    str(ev.get("edge_id", "")) if isinstance(ev, dict) else ""
                )
            )
        return filtered, newly_seen

    def metrics_snapshot(self) -> dict[str, Any]:
        """Return micro-batch processing metrics and latest extracted features."""
        return {
            "batches_completed": self._batches_completed,
            "incomplete_batches_flushed": self._incomplete_batches_flushed,
            "duplicates_filtered": self._duplicates_filtered,
            "late_events_flagged": self._late_events_flagged,
            "invalid_events_seen": self._invalid_events_seen,
            "watermark": self._watermark.isoformat() if self._watermark else None,
            "last_features": self._last_features,
        }

    def flush_incomplete(self) -> list[Any]:
        """Force-process any waiting partial batch immediately (e.g., on shutdown)."""
        if self.event_stream.size() == 0:
            return []
        return self._consume_and_process(is_incomplete_flush=True)

    def process_once(self) -> list[Any]:
        """Process one batch when either batching condition is satisfied."""
        current_size = self.event_stream.size()

        if current_size == 0:
            self._batch_started_at = None
            return []

        now = self.clock()
        oldest_event_time = getattr(
            self.event_stream, "oldest_event_time", None
        )

        batch_started_at = (
            oldest_event_time() if callable(oldest_event_time) else None
        )

        if batch_started_at is None:
            if self._batch_started_at is None:
                self._batch_started_at = now
            batch_started_at = self._batch_started_at

        batch_size_reached = current_size >= self.batch_size
        max_wait_reached = (
            now - batch_started_at
        ) >= self.max_wait_seconds

        if not batch_size_reached and not max_wait_reached:
            return []

        return self._consume_and_process(is_incomplete_flush=not batch_size_reached)

    def _consume_and_process(self, *, is_incomplete_flush: bool) -> list[Any]:
        batch = self.event_stream.consume_batch(self.batch_size)

        if batch:
            self._last_features = self.extract_features(batch)
            delivery_batch, newly_seen = self._prepare_delivery_batch(batch)
            retry_event_count = min(
                len(batch), self._retry_events_pending
            )
            self._retry_events_pending -= retry_event_count

            try:
                result = None
                if retry_event_count and self.on_retry is not None:
                    self.on_retry(retry_event_count)
                if not delivery_batch:
                    # All events in this batch were filtered as duplicates; acknowledge safely.
                    result = None
                elif self.batch_handler_with_id is None:
                    self.batch_handler(delivery_batch)
                else:
                    batch_id_for = getattr(
                        self.event_stream,
                        "batch_id_for",
                        None,
                    )
                    batch_id = (
                        batch_id_for(batch)
                        if callable(batch_id_for)
                        else None
                    )
                    if batch_id is None:
                        batch_id = (
                            self._retry_batch_id
                            if self._retry_batch_id is not None
                            else str(uuid.uuid4())
                        )
                    if (
                        not isinstance(batch_id, str)
                        or not batch_id.strip()
                    ):
                        raise ValueError(
                            "batch_id_for must return a non-empty string"
                        )

                    self._retry_batch_id = batch_id
                    result = self.batch_handler_with_id(delivery_batch, batch_id)
                self._retry_batch_id = None
                if newly_seen:
                    self._seen_event_ids.update(newly_seen)
            except Exception as exc:
                restore_batch = self.event_stream.restore_batch

                if getattr(self.event_stream, "_audit_trail", None) is not None:
                    restore_batch(
                        batch,
                        error_type=type(exc).__name__,
                    )
                else:
                    restore_batch(batch)

                self._retry_events_pending += len(batch)
                self._batch_started_at = None
                raise

            self._batches_completed += 1
            if is_incomplete_flush:
                self._incomplete_batches_flushed += 1

            acknowledge_analysis = getattr(self.event_stream, "acknowledge_analysis", None)
            acknowledge_batch = getattr(self.event_stream, "acknowledge_batch", None)
            if result is not None and callable(acknowledge_analysis):
                acknowledge_analysis(batch, result)
            elif callable(acknowledge_batch):
                acknowledge_batch(batch)

        if self.event_stream.size() == 0:
            self._batch_started_at = None
        else:
            self._batch_started_at = self.clock()

        return batch
