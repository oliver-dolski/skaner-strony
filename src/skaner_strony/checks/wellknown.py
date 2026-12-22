"""security.txt i robots.txt."""

import re

from ..http import inconclusive
from ..model import INFO, LOW, OK, finding

SENSITIVE_ROBOTS = re.compile(r"^disallow:\s*(\S*(admin|backup|private|secret|config|db|sql|old|test)\S*)",
                              re.I | re.M)


def check(base, fetcher):
    out = []
    r = fetcher.get(base + "/.well-known/security.txt")
    if r and r.status == 200 and re.search(r"^contact:", r.body, re.I | re.M):
        out.append(finding("wellknown.securitytxt", OK, "security.txt opublikowany",
                           "security.txt published"))
    elif inconclusive(r):
        out.append(finding("wellknown.securitytxt.unchecked", INFO, "Nie udało się sprawdzić security.txt",
                           "Could not check security.txt"))
    else:
        out.append(finding("wellknown.securitytxt", LOW,
            "Brak security.txt", "No security.txt",
            "Opublikuj /.well-known/security.txt z Contact i Expires (RFC 9116)",
            "Publish /.well-known/security.txt with Contact and Expires (RFC 9116)"))

    r = fetcher.get(base + "/robots.txt")
    if inconclusive(r):
        out.append(finding("wellknown.robots.unchecked", INFO, "Nie udało się sprawdzić robots.txt",
                           "Could not check robots.txt"))
        return out
    if not (r and r.status == 200 and "<html" not in r.body[:500].lower()):
        out.append(finding("wellknown.robots", INFO, "Brak robots.txt", "No robots.txt",
            "Opcjonalnie dodaj robots.txt ze wskazaniem mapy strony", "Optionally add robots.txt with a sitemap"))
        return out
    hits = sorted({m.group(1) for m in SENSITIVE_ROBOTS.finditer(r.body)})
    if hits:
        out.append(finding("wellknown.robots", INFO,
            "robots.txt wskazuje potencjalnie wrażliwe ścieżki",
            "robots.txt points at potentially sensitive paths",
            "robots.txt nie chroni; zabezpiecz te ścieżki hasłem lub usuń wpisy",
            "robots.txt is not protection; secure those paths or remove the entries",
            ", ".join(hits[:10])))
    else:
        out.append(finding("wellknown.robots", OK, "robots.txt bez wrażliwych wskazówek",
                           "robots.txt reveals nothing sensitive"))
    return out
