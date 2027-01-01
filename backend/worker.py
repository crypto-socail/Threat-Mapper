import argparse
import asyncio
import os
import signal
import sys

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import auth
import jobs
import models
from database import engine


async def run_once() -> None:
    """Validates config, ensures schema, and runs one full watchlist + retention cycle."""
    auth.validate_security_config()
    models.Base.metadata.create_all(bind=engine)
    await jobs.scan_watchlist()
    jobs.run_retention_cleanup()


async def run_daemon() -> None:
    """Starts APScheduler in a dedicated worker process and shuts down cleanly on signal."""
    auth.validate_security_config()
    models.Base.metadata.create_all(bind=engine)
    jobs.start_scheduler()
    print("[WORKER] Standalone ThreatMapper worker started.", flush=True)

    stop_event = asyncio.Event()

    def _handle_stop(*_args):
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_stop)
        except (ValueError, OSError):
            pass

    try:
        await stop_event.wait()
    finally:
        jobs.stop_scheduler()
        print("[WORKER] Standalone worker stopped cleanly.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="ThreatMapper v2 standalone background worker")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one watchlist scan and retention cleanup cycle, then exit.",
    )
    args = parser.parse_args()
    if args.once:
        asyncio.run(run_once())
    else:
        asyncio.run(run_daemon())


if __name__ == "__main__":
    main()
