"""A counter on another thread, to show that a call gave the interpreter up."""

import sys
import threading
import time
from typing import Self

LONG_INTERVAL = 30.0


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
