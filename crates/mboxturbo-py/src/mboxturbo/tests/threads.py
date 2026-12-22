"""Threads for tests: a counter that shows a call let go, and a shared iterator."""

import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from itertools import chain
from typing import Self

LONG_INTERVAL = 30.0


def drain_in_threads[T](iterator: Iterator[T], workers: int) -> list[T]:
    """Exhaust one iterator from several threads and return every claimed item."""

    def drain() -> list[T]:
        return list(iterator)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        drained = [pool.submit(drain) for _ in range(workers)]
    return list(chain.from_iterable(future.result() for future in drained))


class Ticker:
    """Counts on another thread, so a count that grows shows that thread got to run.

    The switch interval is long for the time of the ``with`` block and the counting thread
    yields on every count, so it runs only while the measured call has let go of the
    interpreter.
    """

    def __init__(self) -> None:
        self.ticks = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.count)
        self.interval = sys.getswitchinterval()

    def count(self) -> None:
        while not self.stop.is_set():
            self.ticks += 1
            time.sleep(0)

    def __enter__(self) -> Self:
        self.interval = sys.getswitchinterval()
        sys.setswitchinterval(LONG_INTERVAL)
        self.thread.start()
        while self.ticks == 0:
            time.sleep(0)
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop.set()
        self.thread.join()
        sys.setswitchinterval(self.interval)
