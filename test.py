import asyncio
import logging as log

log.basicConfig(
    level = log.INFO,
    format = '%(asctime)s   %(levelname)s %(name)s: %(message)s',
)

logger = log.getLogger(__name__)

class Stats:
    def __init__(self):
        self.good_count = 0
        self._lock = asyncio.Lock()

    async def increment_good(self):
        logger.info("waiting for lock")
        async with self._lock:
            logger.info("lock получен, good_count=%s", self.good_count)
            current = self.good_count
            await asyncio.sleep(10)
            self.good_count = current + 1
            logger.info("good_count updated to %s", self.good_count)


async def worker(stats: Stats, num: int):
    for _ in range(num):
        await stats.increment_good()

async def main():
    stats = Stats()

    await asyncio.gather(
        worker(stats, 3),
        worker(stats, 3),
        worker(stats, 3),
    )
    print(stats.good_count)
asyncio.run(main())
