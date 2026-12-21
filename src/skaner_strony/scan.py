"""Przebieg skanu: kolejność sprawdzeń i wstrzykiwane zależności sieciowe."""

import datetime as dt
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .checks import exposure, fingerprint, headers, mail, transport, wellknown
from .http import Fetcher
from .model import SEVERITY_ORDER
from .scoring import score


@dataclass
class ScanResult:
    host: str
    started: dt.datetime
    findings: list = field(default_factory=list)
    requests: int = 0

    @property
    def score(self):
        return score(self.findings)

    def sorted(self):
        return sorted(self.findings, key=lambda f: SEVERITY_ORDER[f.severity])


def normalize_host(target: str) -> str:
    if "://" not in target:
        target = "https://" + target
    host = urlsplit(target).hostname
    if not host:
        raise ValueError(f"Nieprawidłowy adres: {target}")
    return host.lower()


def mail_domain(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def run(target, fetcher=None, dns_txt=mail.resolve_txt, tls_probe=transport.probe_tls, now=None):
    host = normalize_host(target)
    fetcher = fetcher or Fetcher()
    base = f"https://{host}"
    result = ScanResult(host, now or dt.datetime.now(dt.timezone.utc))
    home = fetcher.get(base + "/")
    f = result.findings
    f += transport.check(host, fetcher, tls_probe, now=result.started)
    f += headers.check(home)
    f += mail.check(mail_domain(host), dns_txt)
    f += exposure.check(base, fetcher)
    f += fingerprint.check(home)
    f += wellknown.check(base, fetcher)
    result.requests = getattr(fetcher, "count", 0)
    return result
