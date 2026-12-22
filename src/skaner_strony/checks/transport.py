"""TLS, certyfikat i przekierowanie HTTP na HTTPS."""

import datetime as dt
import socket
import ssl

from ..http import inconclusive, redirects_away
from ..model import HIGH, INFO, LOW, MEDIUM, OK, finding


def probe_tls(host, port=443, timeout=10.0):
    """Jedno połączenie TLS z weryfikacją. Zwraca dict: version i not_after albo error, outdated, unreachable."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                not_after = dt.datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
                return {"version": tls.version(), "not_after": not_after}
    except ssl.SSLCertVerificationError as e:
        return {"error": f"cert: {e.verify_message or e}"}
    except ssl.SSLError as e:
        if e.reason in ("TLSV1_ALERT_PROTOCOL_VERSION", "UNSUPPORTED_PROTOCOL"):
            return {"outdated": str(e)}
        return {"error": str(e)}
    except OSError as e:
        return {"unreachable": str(e)}


def check(host, fetcher, tls_probe=probe_tls, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    info = tls_probe(host)
    if "unreachable" in info:
        out.append(finding("tls.cert", INFO, "Nie udało się połączyć na porcie 443, by sprawdzić certyfikat",
            "Could not connect to port 443 to check the certificate",
            "Powtórz skan z innej sieci", "Repeat the scan from another network", info["unreachable"]))
    elif "outdated" in info:
        out.append(finding("tls.version", HIGH,
            "Serwer obsługuje tylko TLS starszy niż 1.2", "Server only supports TLS older than 1.2",
            "Włącz TLS 1.2 i 1.3, wyłącz starsze", "Enable TLS 1.2 and 1.3, disable older", info["outdated"]))
    elif "error" in info:
        out.append(finding("tls.cert", HIGH,
            "Połączenie HTTPS nie działa albo certyfikat jest nieważny",
            "HTTPS fails or the certificate is invalid",
            "Zainstaluj ważny certyfikat (np. Let's Encrypt z panelu hostingu)",
            "Install a valid certificate (e.g. Let's Encrypt via hosting panel)",
            info["error"]))
    else:
        days = (info["not_after"] - now).days
        if days < 14:
            out.append(finding("tls.cert", MEDIUM if days >= 0 else HIGH,
                f"Certyfikat wygasa za {days} dni", f"Certificate expires in {days} days",
                "Sprawdź automatyczne odnawianie certyfikatu", "Check automatic certificate renewal",
                info["not_after"].date().isoformat()))
        else:
            out.append(finding("tls.cert", OK, f"Certyfikat ważny jeszcze {days} dni",
                               f"Certificate valid for {days} more days",
                               evidence=info["not_after"].date().isoformat()))
        out.append(finding("tls.version", OK, f"Protokół {info['version']}",
                           f"Protocol {info['version']}"))

    r = fetcher.head(f"http://{host}/")
    if r is None:
        out.append(finding("tls.redirect", INFO,
            "Port 80 nie odpowiedział: HTTP jest wyłączone albo sieć blokuje połączenie",
            "Port 80 did not answer: plain HTTP is off or the network blocks it"))
    elif r.status in (301, 302, 307, 308) and r.header("location").lower().startswith("https://"):
        sev, pl, en = (OK, "Przekierowanie HTTP na HTTPS", "HTTP redirects to HTTPS") \
            if r.status in (301, 308) else (LOW, "Przekierowanie na HTTPS jest tymczasowe",
                                            "HTTPS redirect is temporary")
        out.append(finding("tls.redirect", sev, pl, en,
                           "Użyj przekierowania 301", "Use a 301 redirect" , f"{r.status} -> {r.header('location')}"))
    elif inconclusive(r) and r.status != 401 and not redirects_away(r):
        out.append(finding("tls.redirect.unchecked", INFO,
            "Nie udało się sprawdzić przekierowania HTTP na HTTPS", "Could not check the HTTP to HTTPS redirect",
            "Powtórz skan z innej sieci", "Repeat the scan from another network", f"HTTP {r.status}"))
    else:
        out.append(finding("tls.redirect", MEDIUM,
            "Strona działa po HTTP bez przekierowania na HTTPS",
            "Site serves plain HTTP without redirecting to HTTPS",
            "Ustaw przekierowanie 301 z http:// na https://", "Set a 301 redirect from http:// to https://",
            f"HTTP {r.status}"))
    return out
