# skaner-strony

[Polski](#polski) | [English](#english)

## Polski

Narzędzie wiersza poleceń, które sprawdza stronę małej firmy z zewnątrz i tworzy raport po polsku
i angielsku (Markdown i HTML) z oceną A-F i listą poprawek od najważniejszej.

> **Uwaga prawna.** Skanuj wyłącznie własne strony albo strony, na które masz pisemną zgodę
> właściciela. Nawet nieinwazyjne zapytania o cudzy serwer bez zgody mogą naruszać prawo
> (w Polsce m.in. art. 267 i 269b Kodeksu karnego) i regulamin hostingu.

### Co sprawdza

- Nagłówki: HSTS, Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy
- Certyfikat TLS (ważność, wersja protokołu) i przekierowanie HTTP na HTTPS
- Poczta: SPF, DKIM (typowe selektory), DMARC
- Wystawione panele logowania: wp-admin, wp-login.php, /admin, /administrator, phpMyAdmin
- Wycieki plików: .env, .git, kopie zapasowe .zip/.sql
- Wersje serwera, CMS i wtyczek WordPress widoczne w odpowiedzi
- security.txt i robots.txt

### Czego nie robi

Bez logowania, bez wysyłania formularzy, bez zgadywania haseł, bez fuzzingu i bez podążania za
przekierowaniami. To nie jest test penetracyjny. Jeden skan wysyła wyłącznie:

- 21 zapytań HTTP GET lub HEAD: stałe ścieżki i jedna losowa, nieistniejąca, która pozwala rozpoznać
  strony odpowiadające 200 na wszystko; domyślnie 1 na sekundę, maksymalnie 5,
- jedno połączenie TLS na port 443, żeby odczytać certyfikat,
- do 16 zapytań DNS o rekordy TXT; dla subdomeny bez własnego DMARC dochodzi jedno na każdą domenę
  nadrzędną.

Kopie zapasowe są sprawdzane tylko przez HEAD, bez pobierania. Odpowiedzi GET, także `/.env`, są
czytane do 512 KB i tylko w pamięci. Ze znalezionych plików wrażliwych do raportu trafia sama
ścieżka. Raport cytuje za to nagłówki, wersje CMS i wtyczek, rekordy DNS i ścieżki z robots.txt.
User-Agent: `skaner-strony/<wersja> (passive security check)`.

### Instalacja

Wymaga Pythona 3.10 lub nowszego.

macOS / Linux:

```sh
git clone https://github.com/oliver-dolski/skaner-strony.git
cd skaner-strony
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Windows (PowerShell):

```powershell
git clone https://github.com/oliver-dolski/skaner-strony.git
cd skaner-strony
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

Jeśli PowerShell blokuje skrypt aktywacji: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

### Użycie

```sh
skaner-strony twojafirma.pl
skaner-strony https://www.twojafirma.pl --out raporty --lang pl --rate 0.5
```

Raporty trafiają do katalogu `raporty/` jako `<host>-<data>.pl.md`, `.pl.html`, `.en.md`, `.en.html`.

Czego nie dało się sprawdzić (brak odpowiedzi, blokada, przekierowanie na inny adres), raport nazywa
niesprawdzonym. Bez dostępu do strony głównej nie ma oceny, a program kończy się kodem 1. Jeśli
`twojafirma.pl` przekierowuje na `www.twojafirma.pl`, skanuj adres z `www`.

### Testy

```sh
pytest
```

Testy używają atrap sieci, DNS i TLS i nie łączą się z żadnym hostem. GitHub Actions uruchamia je na Windows, macOS i Linux.

### Licencja

MIT, zobacz [LICENSE](LICENSE).

## English

A command-line tool that checks a small business website from the outside and produces a report
in Polish and English (Markdown and HTML) with an A-F grade and a prioritised list of fixes.

> **Legal notice.** Scan only websites you own or have written permission from the owner to test.
> Even non-intrusive requests against someone else's server without consent may be illegal in your
> jurisdiction and may breach the hosting provider's terms.

### What it checks

- Headers: HSTS, Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy
- TLS certificate (validity, protocol version) and HTTP to HTTPS redirect
- Email: SPF, DKIM (common selectors), DMARC
- Exposed login panels: wp-admin, wp-login.php, /admin, /administrator, phpMyAdmin
- Leaked files: .env, .git, .zip/.sql backups
- Server, CMS and WordPress plugin versions visible in responses
- security.txt and robots.txt

### What it does not do

No logins, no form submissions, no password guessing, no fuzzing, no following of redirects.
This is not a penetration test. A single scan sends only:

- 21 HTTP GET or HEAD requests: fixed paths plus one random, non-existent path used to recognise
  sites that answer 200 to everything; 1 per second by default, 5 at most,
- one TLS connection to port 443 to read the certificate,
- up to 16 DNS queries for TXT records, plus one per parent domain for a subdomain without its own DMARC.

Backups are checked with HEAD only and never downloaded. GET responses, including `/.env`, are read
up to 512 KB and kept in memory only. For sensitive files the report contains just the path. It does
quote headers, CMS and plugin versions, DNS records and paths listed in robots.txt.
User-Agent: `skaner-strony/<version> (passive security check)`.

### Install

Requires Python 3.10 or newer.

macOS / Linux:

```sh
git clone https://github.com/oliver-dolski/skaner-strony.git
cd skaner-strony
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Windows (PowerShell):

```powershell
git clone https://github.com/oliver-dolski/skaner-strony.git
cd skaner-strony
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

If PowerShell blocks the activation script: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

### Usage

```sh
skaner-strony yourcompany.com
skaner-strony https://www.yourcompany.com --out reports --lang en --rate 0.5
```

Reports are written to `raporty/` as `<host>-<date>.pl.md`, `.pl.html`, `.en.md`, `.en.html`.

Anything that could not be checked (no answer, blocked, redirected elsewhere) is reported as unchecked.
Without access to the home page there is no grade and the program exits with code 1. If
`yourcompany.com` redirects to `www.yourcompany.com`, scan the `www` address.

### Tests

```sh
pytest
```

Tests use fakes for network, DNS and TLS and never connect to any host. GitHub Actions runs them on Windows, macOS and Linux.

### License

MIT, see [LICENSE](LICENSE).
