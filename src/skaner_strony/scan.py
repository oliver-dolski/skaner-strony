"""Przebieg skanu: kolejność sprawdzeń i wstrzykiwane zależności sieciowe."""

import datetime as dt
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .checks import exposure, fingerprint, headers, mail, transport, wellknown
from .http import Fetcher, inconclusive, redirects_away
from .model import INFO, SEVERITY_ORDER, finding
from .scoring import score


@dataclass
class ScanResult:
    host: str
    started: dt.datetime
    findings: list = field(default_factory=list)
    requests: int = 0
    home_checked: bool = True

    @property
    def score(self):
        """Punkty i litera albo (None, None), gdy strony głównej nie dało się sprawdzić."""
        return score(self.findings) if self.home_checked else (None, None)

    @property
    def incomplete(self):
        return any(f.severity == INFO and (f.check.endswith(".unchecked") or f.check in ("mail.dns", "tls.cert"))
                   for f in self.findings)

    def sorted(self):
        return sorted(self.findings, key=lambda f: SEVERITY_ORDER[f.severity])


def normalize_host(target: str) -> str:
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    host = parts.hostname
    if not host:
        raise ValueError(f"Nieprawidłowy adres: {target}")
    if parts.port not in (None, 80, 443):
        raise ValueError(f"Skaner sprawdza tylko porty 80 i 443: {target}")
    if re.search("[ßẞς\u200c\u200d]", host):
        raise ValueError(f"Podaj tę domenę w zapisie punycode (xn--...): {target}")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError(f"Nieprawidłowy adres: {target}") from None
    if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*\.?", host):
        raise ValueError(f"Nieprawidłowy adres: {target}")
    return host.rstrip(".")


def _home_note(home):
    if redirects_away(home):
        return finding("home.unchecked", INFO,
            "Strona główna przekierowuje na inny adres, więc nie została oceniona",
            "The home page redirects to another address, so it was not assessed",
            "Przeskanuj adres docelowy, jeśli też należy do Ciebie",
            "Scan the target address if it is yours too", home.header("location"))
    if inconclusive(home):
        return finding("home.unchecked", INFO,
            "Nie udało się pobrać strony głównej po HTTPS, więc nie została oceniona",
            "Could not fetch the home page over HTTPS, so it was not assessed",
            "Sprawdź adres, certyfikat i blokady, potem powtórz skan",
            "Check the address, certificate and blocking rules, then scan again",
            f"HTTP {home.status}" if home else "")
    if 300 <= home.status < 400:
        return finding("home.redirect", INFO,
            "Strona główna przekierowuje w obrębie domeny; nagłówki oceniono z odpowiedzi przekierowującej",
            "The home page redirects within the domain; headers were assessed on the redirect response",
            "Sprawdź nagłówki także na stronie docelowej", "Check the headers on the target page as well",
            home.header("location"))
    return None


def mail_domain(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def run(target, fetcher=None, dns_txt=mail.resolve_txt, tls_probe=transport.probe_tls, now=None):
    host = normalize_host(target)
    fetcher = fetcher or Fetcher()
    base = f"https://{host}"
    result = ScanResult(host, now or dt.datetime.now(dt.timezone.utc))
    home = fetcher.get(base + "/")
    f = result.findings
    note = _home_note(home)
    if note:
        f.append(note)
    if inconclusive(home):
        result.home_checked = False
        home = None
    f += transport.check(host, fetcher, tls_probe, now=result.started)
    f += headers.check(home)
    f += mail.check(mail_domain(host), dns_txt)
    f += exposure.check(base, fetcher)
    f += fingerprint.check(home)
    f += wellknown.check(base, fetcher)
    result.requests = getattr(fetcher, "count", 0)
    return result
