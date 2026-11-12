"""The kiosk screen's log: lines go to the station service, which keeps them in
shell.log (readable from the panel: "logs"). Sent from a background thread so
logging never blocks the screen; if the service is down, lines are dropped.
"""
from __future__ import annotations

import logging
import queue
import threading

log = logging.getLogger("kiosk.shell")


class PipeLogHandler(logging.Handler):
    def __init__(self, make_client):
        super().__init__(logging.INFO)
        self.q: queue.Queue = queue.Queue(maxsize=500)
        self.make_client = make_client
        self.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
        threading.Thread(target=self._run, daemon=True).start()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.q.put_nowait(self.format(record))
        except Exception:
            pass  # full: drop rather than block the screen

    def _run(self) -> None:
        client = None
        while True:
            text = self.q.get()
            try:
                if client is None:
                    client = self.make_client()
                client.call("log", text=text)
            except Exception:
                client = None  # the service is down or restarting: try again with the next line


def setup(make_client) -> None:
    log.setLevel(logging.INFO)
    if not any(isinstance(h, PipeLogHandler) for h in log.handlers):
        log.addHandler(PipeLogHandler(make_client))
