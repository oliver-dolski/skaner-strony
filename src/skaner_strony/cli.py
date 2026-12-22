"""Wiersz poleceń: skaner-strony ADRES [--out KATALOG] [--rate N]."""

import argparse
import sys
from pathlib import Path

from . import __version__, report, scan
from .http import Fetcher

WARNING = ("Skanuj wyłącznie własne strony albo te, na które masz pisemną zgodę właściciela.\n"
           "Scan only your own sites or sites you have written permission to test.")


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # konsola Windows w cp1250/cp1252 nie wywali się na ę
    p = argparse.ArgumentParser(prog="skaner-strony", description="Pasywny skaner bezpieczeństwa strony / "
                                "passive website security scanner")
    p.add_argument("target", help="adres strony, np. example.com / site address")
    p.add_argument("--out", default="raporty", help="katalog na raporty / output directory (default: raporty)")
    p.add_argument("--rate", type=float, default=1.0, help="max zapytań na sekundę / max requests per second (default 1, max 5)")
    p.add_argument("--lang", choices=("pl", "en", "both"), default="both")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    if not 0 < args.rate <= 5:
        p.error("--rate musi być w zakresie (0, 5]")
    try:
        host = scan.normalize_host(args.target)
    except ValueError as e:
        p.error(str(e))

    print(WARNING, file=sys.stderr)
    print(f"Skanuję / scanning {host} ...", file=sys.stderr)
    result = scan.run(host, fetcher=Fetcher(rate=args.rate))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{host}-{result.started:%Y%m%d-%H%M}"
    langs = ("pl", "en") if args.lang == "both" else (args.lang,)
    for lang in langs:
        (out / f"{stem}.{lang}.md").write_text(report.markdown(result, lang), encoding="utf-8")
        (out / f"{stem}.{lang}.html").write_text(report.html_report(result, lang), encoding="utf-8")
    points, grade = result.score
    if grade is None:
        print(f"Brak oceny: strony głównej nie dało się sprawdzić / no grade: home page not checked -> {out / stem}.*",
              file=sys.stderr)
        return 1
    print(f"{grade} ({points}/100) -> {out / stem}.*", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
