"""Wystawione panele logowania i wycieki plików. Tylko HEAD/GET pod stałe ścieżki."""

import re
import secrets

from ..model import HIGH, LOW, MEDIUM, OK, finding

PANELS = ("/wp-admin/", "/wp-login.php", "/administrator/", "/admin/", "/phpmyadmin/", "/pma/")
BACKUPS = ("/backup.zip", "/site.zip", "/www.zip", "/backup.tar.gz", "/backup.sql", "/db.sql",
           "/dump.sql", "/database.sql")
LOGIN_HINT = re.compile(r"type=[\"']?password|phpmyadmin|wp-login|log ?in|zaloguj", re.I)
ENV_LINE = re.compile(r"^[A-Z][A-Z0-9_]*=", re.M)


def _baseline(fetcher, base):
    """Odpowiedź na losową, nieistniejącą ścieżkę: wykrywa strony zwracające 200 na wszystko."""
    return fetcher.get(f"{base}/{secrets.token_hex(8)}-nie-istnieje")


def _looks_like(r, baseline):
    return baseline is not None and baseline.status == 200 and r.body[:2000] == baseline.body[:2000]


def check(base, fetcher):
    out = []
    baseline = _baseline(fetcher, base)

    panels = []
    for path in PANELS:
        r = fetcher.get(base + path)
        if r and r.status == 200 and not _looks_like(r, baseline) and LOGIN_HINT.search(r.body):
            panels.append(path)
    if any(p in panels for p in ("/phpmyadmin/", "/pma/")):
        out.append(finding("exposure.panel", HIGH,
            "Publicznie dostępny phpMyAdmin", "phpMyAdmin is publicly reachable",
            "Ogranicz dostęp do phpMyAdmin do IP biura/VPN albo wyłącz go",
            "Restrict phpMyAdmin to office IP/VPN or disable it", ", ".join(panels)))
    elif panels:
        out.append(finding("exposure.panel", LOW,
            "Panel logowania widoczny z internetu", "Login panel reachable from the internet",
            "Włącz 2FA i limit prób logowania; rozważ ograniczenie po IP",
            "Enable 2FA and login rate limiting; consider IP restriction", ", ".join(panels)))
    else:
        out.append(finding("exposure.panel", OK, "Nie znaleziono typowych paneli logowania",
                           "No common login panels found"))

    leaks = []
    r = fetcher.get(base + "/.env")
    if r and r.status == 200 and "<html" not in r.body[:500].lower() and ENV_LINE.search(r.body):
        leaks.append("/.env")
    r = fetcher.get(base + "/.git/HEAD")
    if r and r.status == 200 and r.body.startswith("ref:"):
        leaks.append("/.git/HEAD")
    for path in BACKUPS:
        r = fetcher.head(base + path)
        ctype = r.header("content-type").lower() if r else ""
        if r and r.status == 200 and "text/html" not in ctype and r.header("content-length") != "0":
            leaks.append(path)
    if leaks:
        out.append(finding("exposure.files", HIGH,
            "Publicznie dostępne pliki wrażliwe", "Sensitive files publicly accessible",
            "Usuń pliki z katalogu publicznego i zmień hasła/klucze, które mogły w nich być",
            "Remove the files from the web root and rotate any passwords/keys they contained",
            ", ".join(leaks)))
    else:
        out.append(finding("exposure.files", OK, "Nie znaleziono wycieków typowych plików",
                           "No common sensitive files exposed"))
    return out
