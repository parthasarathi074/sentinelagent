"""Run an independent SentinelAgent distributed worker process."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelagent.distributed_workers import SentinelWorker, SharedCoordinationStore  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker-id", default=os.getenv("SENTINEL_WORKER_ID", f"worker-{os.getpid()}"))
    parser.add_argument(
        "--coordination-db",
        type=Path,
        default=Path(os.getenv("SENTINEL_COORDINATION_DB", ".sentinel-state/coordination.sqlite3")),
    )
    parser.add_argument("--batch-size", type=int, default=10)
    parser.add_argument("--lease-seconds", type=float, default=30.0)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--poll-interval", type=float, default=0.2)
    parser.add_argument("--once", action="store_true", help="Drain available batches then exit")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    store = SharedCoordinationStore(args.coordination_db)
    worker = SentinelWorker(
        args.worker_id,
        store,
        batch_size=args.batch_size,
        lease_seconds=args.lease_seconds,
        concurrency=args.concurrency,
    )
    worker.start()
    try:
        if args.once:
            batches = worker.run_until_idle()
            print(json.dumps({"worker_id": args.worker_id, "batches_processed": batches}))
            return 0
        while True:
            batches = worker.run_until_idle()
            if batches == 0:
                worker.heartbeat()
                time.sleep(args.poll_interval)
    except KeyboardInterrupt:
        logging.info("Worker shutdown requested")
    finally:
        worker.stop()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
