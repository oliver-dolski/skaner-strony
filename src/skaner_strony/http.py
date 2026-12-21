"""Klient HTTP: tylko HEAD i GET, bez śledzenia przekierowań, z limitem tempa."""

import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from . import __version__

USER_AGENT = f"skaner-strony/{__version__} (passive security check)"
MAX_BODY = 512 * 1024


@dataclass
class Response:
    url: str
    status: int
    headers: dict
    body: str = ""

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Fetcher:
    def __init__(self, rate: float = 1.0, timeout: float = 10.0):
        self.min_interval = 1.0 / rate if rate > 0 else 0.0
        self.timeout = timeout
        self._last = float("-inf")
        self._opener = urllib.request.build_opener(_NoRedirect)
        self.count = 0

    def _wait(self):
        delay = self._last + self.min_interval - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        self._last = time.monotonic()

    def request(self, url: str, method: str = "GET"):
        """Zwraca Response albo None przy błędzie sieci. Statusy 3xx/4xx/5xx to też Response."""
        if method not in ("GET", "HEAD"):
            raise ValueError("Skaner wysyła wyłącznie GET i HEAD")
        self._wait()
        self.count += 1
        req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
        try:
            resp = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, OSError, ValueError):
            return None
        with resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(MAX_BODY) if method == "GET" else b""
        return Response(url, resp.status if hasattr(resp, "status") else resp.code,
                        headers, raw.decode("utf-8", errors="replace"))

    def get(self, url):
        return self.request(url, "GET")

    def head(self, url):
        return self.request(url, "HEAD")
