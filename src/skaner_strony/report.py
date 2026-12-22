"""Raport Markdown i HTML w języku PL albo EN."""

import html

from .model import OK

TEXT = {
    "pl": {"title": "Raport bezpieczeństwa strony", "date": "Data skanu", "score": "Ocena",
           "summary": "Podsumowanie", "priorities": "Priorytety poprawek", "passed": "Co jest w porządku",
           "info": "Do wiadomości", "fix": "Jak naprawić", "evidence": "Dowód", "none": "Brak problemów do poprawy.",
           "requests": "Liczba zapytań HTTP", "nograde": "brak oceny, strony głównej nie dało się sprawdzić",
           "incomplete": "skan niepełny, części sprawdzeń nie udało się wykonać",
           "problems": "problemów: {h} wysokich, {m} średnich, {l} niskich",
           "disclaimer": "Skan pasywny: tylko publiczne zapytania HEAD/GET i DNS, bez prób logowania i eksploatacji. "
                         "Wynik nie zastępuje testu penetracyjnego.",
           "high": "WYSOKI", "medium": "ŚREDNI", "low": "NISKI", "info_s": "INFO"},
    "en": {"title": "Website security report", "date": "Scan date", "score": "Score",
           "summary": "Summary", "priorities": "Fix priorities", "passed": "What is fine",
           "info": "For your information", "fix": "How to fix", "evidence": "Evidence", "none": "Nothing to fix.",
           "requests": "HTTP requests made", "nograde": "no grade, the home page could not be checked",
           "incomplete": "incomplete scan, some checks could not be completed",
           "problems": "problems: {h} high, {m} medium, {l} low",
           "disclaimer": "Passive scan: public HEAD/GET and DNS queries only, no login attempts or exploitation. "
                         "This is not a substitute for a penetration test.",
           "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info_s": "INFO"},
}


def _label(t, sev):
    return t["info_s"] if sev == "info" else t[sev]


def _clean(evidence):
    """Dowód pochodzi od skanowanej strony: jedna linia, bez backticków, żeby nie dopisał nic do raportu."""
    text = "".join(c if c.isprintable() else " " for c in evidence).replace("`", "'")
    text = " ".join(text.split())
    return text if len(text) <= 300 else text[:300] + "..."


def _parts(result):
    items = result.sorted()
    problems = [f for f in items if f.is_problem]
    infos = [f for f in items if f.severity == "info"]
    passed = [f for f in items if f.severity == OK]
    counts = {s: sum(1 for f in problems if f.severity == s) for s in ("high", "medium", "low")}
    return problems, infos, passed, counts


def markdown(result, lang):
    t = TEXT[lang]
    points, grade = result.score
    problems, infos, passed, c = _parts(result)
    lines = [f"# {t['title']}: {result.host}", "",
             f"- {t['date']}: {result.started:%Y-%m-%d %H:%M} UTC",
             f"- {t['score']}: " + (f"**{grade}** ({points}/100)" if grade else t["nograde"])
             + (f" ({t['incomplete']})" if grade and result.incomplete else ""),
             f"- {t['requests']}: {result.requests}", "",
             f"## {t['summary']}", "",
             t["problems"].format(h=c["high"], m=c["medium"], l=c["low"]), "",
             f"## {t['priorities']}", ""]
    if not problems:
        lines += [t["none"], ""]
    for i, f in enumerate(problems, 1):
        lines.append(f"{i}. **[{_label(t, f.severity)}] {f.title[lang]}**")
        if f.fix[lang]:
            lines.append(f"   - {t['fix']}: {f.fix[lang]}")
        if f.evidence:
            lines.append(f"   - {t['evidence']}: `{_clean(f.evidence)}`")
    lines.append("")
    if infos:
        lines += [f"## {t['info']}", ""]
        for f in infos:
            ev = f" (`{_clean(f.evidence)}`)" if f.evidence else ""
            lines.append(f"- {f.title[lang]}{ev}. {f.fix[lang]}".rstrip())
        lines.append("")
    lines += [f"## {t['passed']}", ""] + [f"- {f.title[lang]}" for f in passed]
    lines += ["", "---", "", f"_{t['disclaimer']}_", ""]
    return "\n".join(lines)


CSS = """body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1d2330;line-height:1.5}
.grade{display:inline-block;font-size:2.4rem;font-weight:700;padding:.2rem 1rem;border-radius:8px;color:#fff}
.A,.B{background:#2f7d4f}.C{background:#b7791f}.D,.F{background:#b83232}
li{margin:.5rem 0}.sev{font-weight:700;font-size:.8rem;padding:.1rem .4rem;border-radius:4px;color:#fff}
.high{background:#b83232}.medium{background:#c26a1a}.low{background:#6b7280}.info{background:#3b6ea8}
code{background:#f1f3f6;padding:.1rem .3rem;border-radius:3px;word-break:break-all}.foot{color:#6b7280;font-size:.85rem}"""


def html_report(result, lang):
    t = TEXT[lang]
    e = html.escape
    points, grade = result.score
    problems, infos, passed, c = _parts(result)

    def item(f):
        s = f"<li><span class='sev {f.severity}'>{_label(t, f.severity)}</span> <strong>{e(f.title[lang])}</strong>"
        if f.fix[lang]:
            s += f"<br>{t['fix']}: {e(f.fix[lang])}"
        if f.evidence:
            s += f"<br>{t['evidence']}: <code>{e(_clean(f.evidence))}</code>"
        return s + "</li>"

    body = [f"<h1>{t['title']}: {e(result.host)}</h1>",
            (f"<p><span class='grade {grade}'>{grade}</span> {points}/100"
             + (f" ({t['incomplete']})" if result.incomplete else "") + "</p>") if grade
            else f"<p><strong>{t['score']}: {t['nograde']}</strong></p>",
            f"<p>{t['date']}: {result.started:%Y-%m-%d %H:%M} UTC. {t['requests']}: {result.requests}.</p>",
            f"<h2>{t['summary']}</h2><p>{t['problems'].format(h=c['high'], m=c['medium'], l=c['low'])}</p>",
            f"<h2>{t['priorities']}</h2>",
            "<ol>" + "".join(item(f) for f in problems) + "</ol>" if problems else f"<p>{t['none']}</p>"]
    if infos:
        body.append(f"<h2>{t['info']}</h2><ul>" + "".join(item(f) for f in infos) + "</ul>")
    body.append(f"<h2>{t['passed']}</h2><ul>" + "".join(f"<li>{e(f.title[lang])}</li>" for f in passed) + "</ul>")
    body.append(f"<p class='foot'>{t['disclaimer']}</p>")
    return (f"<!DOCTYPE html><html lang='{lang}'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{t['title']}: {e(result.host)}</title><style>{CSS}</style></head>"
            f"<body>{''.join(body)}</body></html>\n")
