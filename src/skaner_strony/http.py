"""Klient HTTP: tylko HEAD i GET, bez śledzenia przekierowań, z limitem tempa."""

import http.client
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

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


def redirects_away(r) -> bool:
    """Przekierowanie na inny host albo z HTTPS na HTTP: treść pod sprawdzanym adresem jest nieznana."""
    if r is None or r.status not in (301, 302, 303, 307, 308):
        return False
    try:
        src, dst = urlsplit(r.url), urlsplit(urljoin(r.url, r.header("location")))
        return dst.hostname != src.hostname or (src.scheme == "https" and dst.scheme != "https")
    except ValueError:
        return True


def inconclusive(r) -> bool:
    """Brak wiedzy, a nie brak pliku: awaria sieci, blokada, błąd serwera albo odesłanie gdzie indziej."""
    return r is None or r.status in (401, 403, 406, 429) or r.status >= 500 or redirects_away(r)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Fetcher:
    def __init__(self, rate: float = 1.0, timeout: float = 10.0, max_time: float = 30.0):
        self.min_interval = 1.0 / rate if rate > 0 else 0.0
        self.timeout = timeout
        self.max_time = max_time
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
        box = []
        worker = threading.Thread(target=lambda: box.append(self._send(url, method)), daemon=True)
        worker.start()
        worker.join(self.max_time)
        return box[0] if box else None

    def _send(self, url, method):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
        try:
            try:
                resp = self._opener.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as e:
                resp = e
            with resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read(MAX_BODY) if method == "GET" else b""
        except (http.client.HTTPException, OSError, ValueError):
            return None
        return Response(url, resp.status if hasattr(resp, "status") else resp.code,
                        headers, raw.decode("utf-8", errors="replace"))

    def get(self, url):
        return self.request(url, "GET")

    def head(self, url):
        return self.request(url, "HEAD")
