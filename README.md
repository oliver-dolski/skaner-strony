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

Tylko zapytania GET i HEAD pod stałe ścieżki oraz zapytania DNS. Bez logowania, bez wysyłania
formularzy, bez zgadywania haseł, bez fuzzingu i bez pobierania znalezionych plików w całości.
Domyślnie 1 zapytanie na sekundę (maksymalnie 5), około 20 zapytań na skan. User-Agent:
`skaner-strony/<wersja> (passive security check)`. To nie jest test penetracyjny.

### Instalacja

Wymaga Pythona 3.10 lub nowszego.

macOS / Linux:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Windows (PowerShell):

```powershell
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

### Testy

```sh
pytest
```

Testy używają atrap sieci, DNS i TLS i nie łączą się z żadnym hostem. Działają tak samo na macOS i Windows.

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

Only GET and HEAD requests to fixed paths plus DNS queries. No logins, no form submissions,
no password guessing, no fuzzing, no full download of discovered files. Default rate is 1 request
per second (max 5), about 20 requests per scan. User-Agent:
`skaner-strony/<version> (passive security check)`. This is not a penetration test.

### Install

Requires Python 3.10 or newer.

macOS / Linux:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Windows (PowerShell):

```powershell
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

### Tests

```sh
pytest
```

Tests use fakes for network, DNS and TLS and never connect to any host. They run the same on macOS and Windows.

### License

MIT, see [LICENSE](LICENSE).
