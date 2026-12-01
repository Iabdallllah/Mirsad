"""Worker entrypoint: Postgres SKIP LOCKED queue consumer (plan.md §4.3, §11.2)."""

from __future__ import annotations

import asyncio
import logging
import signal
import sys

import asyncpg

from mirsad_worker.config import WorkerSettings
from mirsad_worker.consumer import WorkerConsumer, default_llm_router_factory
from mirsad_worker.logging import configure_worker_logging
from mirsad_worker.queue import ScanQueueStore

logger = logging.getLogger("mirsad.worker")


async def run(settings: WorkerSettings | None = None) -> int:
    resolved_settings = settings or WorkerSettings()
    configure_worker_logging()

    if resolved_settings.app_env.strip().lower() == "production":
        try:
            default_llm_router_factory(resolved_settings)
        except ValueError as exc:
            logger.error("Production LLM startup check failed: %s", exc)
            raise

    if not resolved_settings.database_url:
        logger.error("DATABASE_URL is required for worker queue consumption.")
        return 1

    pool = await asyncpg.create_pool(
        resolved_settings.database_url,
        min_size=1,
        max_size=max(2, resolved_settings.effective_concurrency + 2),
        timeout=5.0,
    )
    consumer = WorkerConsumer(ScanQueueStore(pool), resolved_settings)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, consumer.request_shutdown)

    try:
        await consumer.run_forever()
    finally:
        await pool.close()
    return 0


def main() -> None:
    exit_code = asyncio.run(run())
    if exit_code != 0:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
