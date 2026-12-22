"""Wystawione panele logowania i wycieki plików. Tylko HEAD/GET pod stałe ścieżki."""

import re
import secrets
from urllib.parse import urlsplit

from ..http import inconclusive
from ..model import HIGH, INFO, LOW, OK, finding

PANELS = ("/wp-admin/", "/wp-login.php", "/administrator/", "/admin/", "/phpmyadmin/", "/pma/")
BACKUPS = ("/backup.zip", "/site.zip", "/www.zip", "/backup.tar.gz", "/backup.sql", "/db.sql",
           "/dump.sql", "/database.sql")
PASSWORD_FIELD = re.compile(r"type=[\"']?password", re.I)
LOGIN_HINT = re.compile(r"type=[\"']?password|phpmyadmin|wp-login|log ?in|zaloguj", re.I)
PMA_HINT = re.compile(r"phpMyAdmin|pma_username")
ENV_LINE = re.compile(r"^[A-Z][A-Z0-9_]*=", re.M)


def _baseline(fetcher, base):
    """Odpowiedź na losową, nieistniejącą ścieżkę: wykrywa strony zwracające 200 na wszystko."""
    return fetcher.get(f"{base}/{secrets.token_hex(8)}-nie-istnieje")


def _without_path(r):
    """Treść bez żądanego adresu: strony błędów często go cytują."""
    return r.body.replace(urlsplit(r.url).path.strip("/") or "/", "")


def _looks_like(r, baseline):
    return (baseline is not None and baseline.status == 200
            and (r.body[:2000] == baseline.body[:2000]
                 or _without_path(r)[:2000] == _without_path(baseline)[:2000]))


def _is_panel(path, r, baseline):
    if not r or r.status != 200 or _looks_like(r, baseline):
        return False
    # przy 200 na wszystko link "Zaloguj" ani pole hasła w szablonie nie dowodzą phpMyAdmina
    catch_all = baseline is not None and baseline.status == 200
    body = _without_path(r)
    if path in ("/phpmyadmin/", "/pma/"):
        return bool(PMA_HINT.search(r.body) or not catch_all and PASSWORD_FIELD.search(body))
    return bool(PASSWORD_FIELD.search(body) or not catch_all and LOGIN_HINT.search(body))


def _unknown(r, baseline):
    """Odmowa na jednej ścieżce to ochrona pliku; taka sama na losowej to blokada całego skanu."""
    if r is not None and r.status in (401, 403, 406) and baseline is not None and baseline.status != r.status:
        return False
    return inconclusive(r)


def _unchecked(check, paths):
    return finding(check, INFO, "Części ścieżek nie udało się sprawdzić (brak odpowiedzi, blokada albo przekierowanie)",
                   "Some paths could not be checked (no answer, blocked or redirected)",
                   "Powtórz skan z innej sieci albo pod adresem docelowym",
                   "Repeat the scan from another network or against the target address", ", ".join(paths))


def check(base, fetcher):
    out = []
    baseline = _baseline(fetcher, base)

    panels, unknown = [], []
    for path in PANELS:
        r = fetcher.get(base + path)
        if _unknown(r, baseline):
            unknown.append(path)
        if _is_panel(path, r, baseline):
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
    elif not unknown:
        out.append(finding("exposure.panel", OK, "Nie znaleziono typowych paneli logowania",
                           "No common login panels found"))

    if unknown:
        out.append(_unchecked("exposure.panel.unchecked", unknown))

    leaks, unknown = [], []
    r = fetcher.get(base + "/.env")
    if _unknown(r, baseline):
        unknown.append("/.env")
    if r and r.status == 200 and "<html" not in r.body[:500].lower() and ENV_LINE.search(r.body):
        leaks.append("/.env")
    r = fetcher.get(base + "/.git/HEAD")
    if _unknown(r, baseline):
        unknown.append("/.git/HEAD")
    if r and r.status == 200 and r.body.startswith("ref:"):
        leaks.append("/.git/HEAD")
    for path in BACKUPS:
        r = fetcher.head(base + path)
        ctype = r.header("content-type").lower() if r else ""
        file_like = r and r.status == 200 and "text/html" not in ctype and r.header("content-length") != "0"
        # przy 200 na wszystko ten sam typ co losowa ścieżka nie rozstrzyga, czy to plik
        ambiguous = file_like and baseline and baseline.status == 200 \
            and ctype == baseline.header("content-type").lower()
        if _unknown(r, baseline) or ambiguous:
            unknown.append(path)
        elif file_like:
            leaks.append(path)
    if leaks:
        out.append(finding("exposure.files", HIGH,
            "Publicznie dostępne pliki wrażliwe", "Sensitive files publicly accessible",
            "Usuń pliki z katalogu publicznego i zmień hasła/klucze, które mogły w nich być",
            "Remove the files from the web root and rotate any passwords/keys they contained",
            ", ".join(leaks)))
    elif not unknown:
        out.append(finding("exposure.files", OK, "Nie znaleziono wycieków typowych plików",
                           "No common sensitive files exposed"))
    if unknown:
        out.append(_unchecked("exposure.files.unchecked", unknown))
    return out
