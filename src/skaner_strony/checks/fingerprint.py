"""Wersje CMS, wtyczek i serwera widoczne w odpowiedzi strony głównej."""

import re

from ..model import INFO, LOW, OK, finding

GENERATOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)
WP_PLUGIN = re.compile(r"/wp-content/plugins/([a-z0-9_-]+)/[^\"'?]*\?ver=([0-9][0-9.]*)", re.I)
VERSIONED = re.compile(r"\d+\.\d+")


def check(home):
    out = []
    if home is None:
        return out
    leaked = []
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        val = home.header(name)
        if val and VERSIONED.search(val):
            leaked.append(f"{name}: {val}")
    m = GENERATOR.search(home.body)
    if m and VERSIONED.search(m.group(1)):
        leaked.append(f"generator: {m.group(1)}")
    if leaked:
        out.append(finding("fingerprint.versions", LOW,
            "Strona ujawnia wersje oprogramowania", "Site discloses software versions",
            "Ukryj wersje (ServerTokens Prod, usuń meta generator) i aktualizuj oprogramowanie",
            "Hide versions (ServerTokens Prod, remove meta generator) and keep software updated",
            "; ".join(leaked)))
    else:
        out.append(finding("fingerprint.versions", OK, "Wersje oprogramowania nie są ujawniane",
                           "Software versions are not disclosed"))

    plugins = sorted({f"{n} {v}" for n, v in WP_PLUGIN.findall(home.body)})
    if plugins:
        out.append(finding("fingerprint.plugins", INFO,
            "Widoczne wtyczki WordPress z wersjami (sprawdź aktualizacje)",
            "Visible WordPress plugins with versions (check for updates)",
            "Porównaj wersje z najnowszymi i z bazą podatności (np. WPScan)",
            "Compare versions with latest releases and a vulnerability database (e.g. WPScan)",
            ", ".join(plugins[:20])))
    return out
