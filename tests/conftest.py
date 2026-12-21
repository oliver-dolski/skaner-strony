import datetime as dt

import pytest

from skaner_strony.http import Response

NOW = dt.datetime(2026, 12, 21, 12, 0, tzinfo=dt.timezone.utc)
HOST = "firma.example"
BASE = f"https://{HOST}"

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
    "server": "nginx",
}


class FakeFetcher:
    """Atrapa: zwraca odpowiedzi z mapy URL -> Response, resztę jako 404. Zapisuje wywołania."""

    def __init__(self, pages=None, fallback=None):
        self.pages = pages or {}
        self.fallback = fallback
        self.calls = []

    @property
    def count(self):
        return len(self.calls)

    def request(self, url, method):
        assert method in ("GET", "HEAD")
        self.calls.append((method, url))
        if url in self.pages:
            r = self.pages[url]
            return None if r is None else Response(url, r.status, r.headers, "" if method == "HEAD" else r.body)
        if self.fallback:
            return Response(url, self.fallback.status, self.fallback.headers, self.fallback.body)
        return Response(url, 404, {"content-type": "text/html"}, "<html>404</html>")

    def get(self, url):
        return self.request(url, "GET")

    def head(self, url):
        return self.request(url, "HEAD")


def resp(status=200, headers=None, body=""):
    return Response("", status, headers or {}, body)


def tls_ok(host):
    return {"version": "TLSv1.3", "not_after": NOW + dt.timedelta(days=80)}


def dns_good(name):
    return {
        HOST: ["v=spf1 include:_spf.example -all"],
        f"_dmarc.{HOST}": ["v=DMARC1; p=reject; rua=mailto:d@firma.example"],
        f"default._domainkey.{HOST}": ["v=DKIM1; k=rsa; p=MIGf"],
    }.get(name, [])


def dns_empty(name):
    return []


@pytest.fixture
def good_site():
    return FakeFetcher({
        f"{BASE}/": resp(200, GOOD_HEADERS, "<html><body>Firma</body></html>"),
        f"http://{HOST}/": resp(301, {"location": f"{BASE}/"}),
        f"{BASE}/.well-known/security.txt": resp(200, {}, "Contact: mailto:sec@firma.example\n"),
        f"{BASE}/robots.txt": resp(200, {}, "User-agent: *\nDisallow:\n"),
    })
