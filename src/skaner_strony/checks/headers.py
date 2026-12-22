"""Nagłówki bezpieczeństwa odpowiedzi strony głównej po HTTPS."""

import re

from ..model import HIGH, LOW, MEDIUM, OK, finding

MIN_HSTS = 15552000  # 180 dni


def _inline_scripts_allowed(csp):
    directives = {}
    for part in csp.lower().split(";"):
        name, *sources = part.split() or [""]
        directives.setdefault(name, sources)
    scripts = directives.get("script-src", directives.get("default-src", []))
    # nonce, hash i strict-dynamic wyłączają 'unsafe-inline' w przeglądarkach
    strict = ("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'")
    return any("'unsafe-inline'" in sources and not any(s.startswith(strict) for s in sources)
               for sources in (directives.get("script-src-elem", scripts), directives.get("script-src-attr", scripts)))


def check(home):
    out = []
    if home is None:
        return out
    h = home.header

    hsts = h("strict-transport-security")
    if not hsts:
        out.append(finding("headers.hsts", MEDIUM,
            "Brak nagłówka HSTS", "Missing HSTS header",
            "Dodaj Strict-Transport-Security: max-age=31536000; includeSubDomains",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"))
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if not m or int(m.group(1)) < MIN_HSTS:
            out.append(finding("headers.hsts", LOW,
                "HSTS z krótkim max-age", "HSTS max-age too short",
                "Ustaw max-age co najmniej 31536000 (rok)", "Set max-age to at least 31536000 (one year)",
                hsts))
        else:
            out.append(finding("headers.hsts", OK, "HSTS ustawiony", "HSTS present", evidence=hsts))

    csp = h("content-security-policy")
    if not csp:
        out.append(finding("headers.csp", MEDIUM,
            "Brak Content-Security-Policy", "Missing Content-Security-Policy",
            "Wprowadź CSP, zacznij od Content-Security-Policy-Report-Only i zawężaj źródła",
            "Introduce a CSP, start with Content-Security-Policy-Report-Only and narrow sources"))
    elif _inline_scripts_allowed(csp):
        out.append(finding("headers.csp", LOW,
            "CSP dopuszcza 'unsafe-inline' dla skryptów", "CSP allows 'unsafe-inline' scripts",
            "Zastąp 'unsafe-inline' nonce lub hashami", "Replace 'unsafe-inline' with nonces or hashes",
            csp[:200]))
    else:
        out.append(finding("headers.csp", OK, "CSP ustawiona", "CSP present", evidence=csp[:200]))

    xfo = h("x-frame-options")
    if not xfo and "frame-ancestors" not in csp:
        out.append(finding("headers.xfo", LOW,
            "Brak ochrony przed osadzaniem w ramce (clickjacking)", "No clickjacking protection",
            "Dodaj X-Frame-Options: SAMEORIGIN lub frame-ancestors 'self' w CSP",
            "Add X-Frame-Options: SAMEORIGIN or frame-ancestors 'self' in CSP"))
    else:
        out.append(finding("headers.xfo", OK, "Ochrona przed clickjackingiem", "Clickjacking protection",
                           evidence=xfo or "CSP frame-ancestors"))

    for name, key, pl, en, val in (
        ("referrer-policy", "headers.referrer", "Referrer-Policy", "Referrer-Policy",
         "Referrer-Policy: strict-origin-when-cross-origin"),
        ("permissions-policy", "headers.permissions", "Permissions-Policy", "Permissions-Policy",
         "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
    ):
        if h(name):
            out.append(finding(key, OK, f"{pl} ustawiony", f"{en} present", evidence=h(name)))
        else:
            out.append(finding(key, LOW, f"Brak nagłówka {pl}", f"Missing {en} header",
                               f"Dodaj {val}", f"Add {val}"))
    return out
