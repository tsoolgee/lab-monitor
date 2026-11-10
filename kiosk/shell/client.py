"""Client for the service's named pipe (\\\\.\\pipe\\KioskService).

One JSON object per line, request -> response in order. The Shell never
decides anything itself: it asks the SYSTEM service, which asks the server.
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any, Callable, IO

PIPE_PATH = r"\\.\pipe\KioskService"


class ServiceError(Exception):
    """A stable error code from the service ("bad_credentials", "offline", ...)."""

    def __init__(self, code: str, detail: dict | None = None):
        super().__init__(code)
        self.code = code
        self.detail = detail or {}


def _open_pipe() -> IO[bytes]:
    return open(PIPE_PATH, "r+b", buffering=0)


class PipeClient:
    def __init__(self, opener: Callable[[], IO[bytes]] = _open_pipe):
        self._opener = opener
        self._f: IO[bytes] | None = None
        self._buf = b""
        self._lock = threading.Lock()
        self._next = 0

    def _conn(self) -> IO[bytes]:
        if self._f is None:
            self._f = self._opener()
            self._buf = b""
        return self._f

    def close(self) -> None:
        if self._f is not None:
            try:
                self._f.close()
            except OSError:
                pass
            self._f = None

    def _readline(self, f: IO[bytes]) -> bytes:
        while b"\n" not in self._buf:
            chunk = f.read(65536)
            if not chunk:
                raise OSError("pipe closed")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return line

    def call(self, method: str, **params: Any) -> Any:
        """Send one request and return its result; raises ServiceError on an error code
        and ServiceError("service_unavailable") when the service can't be reached."""
        with self._lock:
            self._next += 1
            req = {"id": self._next, "method": method}
            if params:
                req["params"] = params
            data = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
            for attempt in (1, 2):  # one silent reconnect (service restarted)
                try:
                    f = self._conn()
                    f.write(data)
                    resp = json.loads(self._readline(f))
                    break
                except (OSError, ValueError):
                    self.close()
                    if attempt == 2:
                        raise ServiceError("service_unavailable")
                    time.sleep(0.2)
        if resp.get("error"):
            raise ServiceError(resp["error"], resp.get("detail"))
        return resp.get("result")


class Watcher(threading.Thread):
    """Keeps a second connection blocked in "watch" and calls on_change(state)
    whenever the service state changes (or every ~25 s)."""

    def __init__(self, client: PipeClient, on_change: Callable[[dict | None], None]):
        super().__init__(daemon=True)
        self.client = client
        self.on_change = on_change
        self.version = -1
        self.stopped = threading.Event()

    def run(self) -> None:
        while not self.stopped.is_set():
            try:
                r = self.client.call("watch", version=self.version)
                self.version = r.get("version", self.version)
                self.on_change(r.get("state"))
            except ServiceError:
                self.on_change(None)  # service down: the Shell shows "unavailable"
                self.stopped.wait(2)
