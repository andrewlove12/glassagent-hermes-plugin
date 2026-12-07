"""Fire-and-forget delivery: one daemon worker, bounded queue (drop oldest), one jittered retry.

``submit()`` never blocks and never raises into the caller's turn.
"""

from __future__ import annotations

import json
import logging
import random
import threading
import urllib.error
import urllib.request
from collections import deque
from typing import Optional, Tuple


USER_AGENT = "GlassAgent-Push/1.0 (+https://lovea.io/glassagent/)"
logger = logging.getLogger("glassagent_push")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: the bearer token must not travel to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class PushSender:
    def __init__(self, max_queue: int = 8, timeout: float = 3.0,
                 retry_delay: Tuple[float, float] = (0.5, 1.5)) -> None:
        self.timeout = timeout
        self.retry_delay = retry_delay
        self.dropped = 0
        self._queue: "deque[tuple]" = deque(maxlen=max_queue)
        self._cond = threading.Condition()
        self._pending = 0
        self._thread: Optional[threading.Thread] = None

    def submit(self, url: str, auth: str, body: dict) -> None:
        try:
            data = json.dumps(body).encode("utf-8")
            with self._cond:
                if len(self._queue) >= self._queue.maxlen:
                    self._queue.popleft()  # drop the oldest pending push
                    self._pending -= 1
                    self.dropped += 1
                self._queue.append((url, auth, data))
                self._pending += 1
                if self._thread is None:
                    self._thread = threading.Thread(target=self._run, name="glassagent-push",
                                                    daemon=True)
                    self._thread.start()
                self._cond.notify()
        except Exception:
            logger.debug("glassagent-push submit failed")

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until every queued push has finished (tests and shutdown paths)."""
        with self._cond:
            return self._cond.wait_for(lambda: self._pending == 0, timeout)

    def _run(self) -> None:
        while True:
            with self._cond:
                if not self._queue:
                    self._thread = None
                    self._cond.notify_all()
                    return
                job = self._queue.popleft()
            try:
                self._deliver(*job)
            except Exception:
                logger.debug("glassagent-push delivery failed")
            finally:
                with self._cond:
                    self._pending -= 1
                    self._cond.notify_all()

    def _deliver(self, url: str, auth: str, data: bytes) -> None:
        for attempt in (0, 1):
            try:
                self._post(url, auth, data)
                return
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 504) and attempt == 0:
                    self._backoff()
                    continue
                logger.info("glassagent-push relay answered HTTP %s", exc.code)
                return
            except (urllib.error.URLError, OSError):
                if attempt == 0:
                    self._backoff()
                    continue
                logger.info("glassagent-push relay unreachable")
                return

    def _backoff(self) -> None:
        threading.Event().wait(random.uniform(*self.retry_delay))

    def _post(self, url: str, auth: str, data: bytes) -> None:
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + auth,
                     # Cloudflare in front of the relay rejects the default "Python-urllib/x.y" agent with 403.
                     "User-Agent": USER_AGENT},
        )
        with _OPENER.open(req, timeout=self.timeout) as resp:
            resp.read(256)
            if not 200 <= resp.status < 300:
                raise urllib.error.HTTPError(url, resp.status, "unexpected status", None, None)
