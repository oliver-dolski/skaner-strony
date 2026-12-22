"""SPF, DKIM (typowe selektory) i DMARC z rekordów TXT."""

from ..model import HIGH, INFO, LOW, MEDIUM, OK, finding

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2",
                  "smtp", "mx", "zoho", "protonmail", "x")


class DnsUnavailable(Exception):
    """DNS nie odpowiedział: brak wiedzy, a nie brak rekordu."""


def resolve_txt(name):
    import dns.exception
    import dns.resolver
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError) as e:
        raise DnsUnavailable(str(e) or type(e).__name__) from e
    return ["".join(p.decode("utf-8", "replace") for p in rr.strings) for rr in answers]


def check(domain, dns_txt=resolve_txt):
    out, failed, error = [], [], ""
    for name, part in (("SPF", _spf), ("DMARC", _dmarc), ("DKIM", _dkim)):
        if name == "DKIM" and len(failed) == 2:
            failed.append(name)  # DNS nie działa: kolejne 14 zapytań tylko przedłużyłoby skan
            continue
        try:
            out += part(domain, dns_txt)
        except DnsUnavailable as e:
            failed.append(name)
            error = str(e)
    if failed:
        names = ", ".join(failed)
        out.append(finding("mail.dns", INFO, f"Nie udało się sprawdzić w DNS: {names}",
                           f"Could not check in DNS: {names}",
                           "Powtórz skan z innej sieci", "Repeat the scan from another network", error))
    return out


def _tags(record):
    pairs = (part.split("=", 1) for part in record.lower().split(";") if "=" in part)
    return {k.strip(): v.strip() for k, v in pairs}


def _spf(domain, dns_txt):
    out = []
    spf = [t for t in dns_txt(domain) if t.lower().startswith("v=spf1")]
    if not spf:
        out.append(finding("mail.spf", HIGH, "Brak rekordu SPF", "No SPF record",
            "Dodaj TXT v=spf1 z serwerami, które wysyłają pocztę domeny, zakończony -all",
            "Add a TXT v=spf1 record listing your mail senders, ending with -all"))
    elif len(spf) > 1:
        out.append(finding("mail.spf", MEDIUM, "Kilka rekordów SPF (nieważne)", "Multiple SPF records (invalid)",
            "Połącz w jeden rekord", "Merge into a single record", " | ".join(spf)))
    elif {"all", "+all", "?all"} & set(spf[0].lower().split()):
        out.append(finding("mail.spf", HIGH, "SPF przepuszcza każdego nadawcę", "SPF allows any sender",
            "Zakończ rekord -all albo ~all", "End the record with -all or ~all", spf[0]))
    else:
        out.append(finding("mail.spf", OK, "SPF ustawiony", "SPF present", evidence=spf[0]))
    return out


def _dmarc(domain, dns_txt):
    out = []
    labels = domain.split(".")
    for i in range(max(1, len(labels) - 1)):  # od podanej domeny w górę, bez samej końcówki typu .pl
        dmarc = [t for t in dns_txt("_dmarc." + ".".join(labels[i:])) if t.lower().startswith("v=dmarc1")]
        if dmarc:
            break
    inherited = i > 0
    if not dmarc:
        out.append(finding("mail.dmarc", HIGH, "Brak rekordu DMARC", "No DMARC record",
            "Dodaj TXT _dmarc: v=DMARC1; p=none; rua=mailto:..., potem zaostrz do quarantine/reject",
            "Add TXT _dmarc: v=DMARC1; p=none; rua=mailto:..., then tighten to quarantine/reject"))
    else:
        tags = _tags(dmarc[0])
        policy = tags.get("sp", tags.get("p")) if inherited else tags.get("p")
        if policy not in ("none", "quarantine", "reject"):
            out.append(finding("mail.dmarc", MEDIUM, "DMARC bez poprawnej polityki p=",
                "DMARC without a valid p= policy",
                "Dodaj do rekordu p=none, p=quarantine albo p=reject",
                "Add p=none, p=quarantine or p=reject to the record", dmarc[0]))
        elif policy == "none":
            out.append(finding("mail.dmarc", LOW, "DMARC tylko monitoruje (p=none)",
                "DMARC is monitor-only (p=none)",
                "Po przeglądzie raportów zmień na p=quarantine lub p=reject",
                "After reviewing reports switch to p=quarantine or p=reject", dmarc[0]))
        elif not inherited and tags.get("sp") == "none":
            out.append(finding("mail.dmarc", LOW, "DMARC nie chroni subdomen (sp=none)",
                "DMARC does not protect subdomains (sp=none)",
                "Usuń sp=none albo ustaw sp=quarantine lub sp=reject",
                "Remove sp=none or set sp=quarantine or sp=reject", dmarc[0]))
        else:
            out.append(finding("mail.dmarc", OK, "DMARC egzekwowany", "DMARC enforced", evidence=dmarc[0]))
    return out


def _dkim(domain, dns_txt):
    out, found, error = [], [], None
    for s in DKIM_SELECTORS:
        try:
            if any("p=" in t for t in dns_txt(f"{s}._domainkey.{domain}")):
                found.append(s)
        except DnsUnavailable as e:
            if error:
                break
            error = e
    if error and not found:
        raise error
    if found:
        out.append(finding("mail.dkim", OK, "Znaleziono klucz DKIM", "DKIM key found",
                           evidence=", ".join(found)))
    else:
        out.append(finding("mail.dkim", INFO,
            "Nie znaleziono DKIM pod typowymi selektorami (może być pod innym)",
            "No DKIM under common selectors (may use another one)",
            "Sprawdź w panelu poczty, czy DKIM jest włączony", "Check in your mail panel that DKIM is enabled"))
    return out
