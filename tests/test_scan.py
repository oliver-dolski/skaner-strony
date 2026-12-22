import contextlib
import datetime as dt
import ssl

import pytest

from conftest import BASE, HOST, NOW, FakeFetcher, dns_empty, dns_good, resp, tls_ok
from skaner_strony import report, scan
from skaner_strony.checks import exposure, fingerprint, headers, mail, transport, wellknown
from skaner_strony.model import HIGH, INFO, LOW, MEDIUM, OK


def by_check(findings):
    return {f.check: f for f in findings}


def test_good_site_scores_a_and_only_passive_methods(good_site):
    r = scan.run(HOST, fetcher=good_site, dns_txt=dns_good, tls_probe=tls_ok, now=NOW)
    points, grade = r.score
    assert grade == "A", [f for f in r.findings if f.is_problem]
    assert {m for m, _ in good_site.calls} <= {"GET", "HEAD"}
    assert all(u.startswith((BASE, f"http://{HOST}")) for _, u in good_site.calls)


def test_missing_headers_reported():
    f = by_check(headers.check(resp(200, {}, "")))
    assert f["headers.hsts"].severity == MEDIUM
    assert f["headers.csp"].severity == MEDIUM
    assert f["headers.xfo"].severity == LOW
    assert f["headers.referrer"].severity == LOW
    assert f["headers.permissions"].severity == LOW


def test_short_hsts_and_unsafe_inline_csp():
    f = by_check(headers.check(resp(200, {"strict-transport-security": "max-age=300",
                                          "content-security-policy": "script-src 'self' 'unsafe-inline'"})))
    assert f["headers.hsts"].severity == LOW
    assert f["headers.csp"].severity == LOW


def test_tls_error_and_no_redirect():
    fetch = FakeFetcher({f"http://{HOST}/": resp(200, {}, "<html>")})
    f = by_check(transport.check(HOST, fetch, lambda h: {"error": "cert expired"}, now=NOW))
    assert f["tls.cert"].severity == HIGH
    assert f["tls.redirect"].severity == MEDIUM


def test_cert_expiring_soon_and_temporary_redirect():
    probe = lambda h: {"version": "TLSv1.2", "not_after": NOW + dt.timedelta(days=5)}
    fetch = FakeFetcher({f"http://{HOST}/": resp(302, {"location": f"{BASE}/"})})
    f = by_check(transport.check(HOST, fetch, probe, now=NOW))
    assert f["tls.cert"].severity == MEDIUM
    assert f["tls.version"].severity == OK
    assert f["tls.redirect"].severity == LOW


def test_mail_missing_everything():
    f = by_check(mail.check(HOST, dns_empty))
    assert f["mail.spf"].severity == HIGH
    assert f["mail.dmarc"].severity == HIGH
    assert f["mail.dkim"].severity == INFO


def test_mail_weak_policies():
    dns = lambda n: {HOST: ["v=spf1 +all"], f"_dmarc.{HOST}": ["v=DMARC1; p=none"]}.get(n, [])
    f = by_check(mail.check(HOST, dns))
    assert f["mail.spf"].severity == HIGH
    assert f["mail.dmarc"].severity == LOW


def test_leaked_files_detected():
    fetch = FakeFetcher({
        f"{BASE}/.env": resp(200, {"content-type": "text/plain"}, "DB_PASSWORD=x\nAPP_KEY=y\n"),
        f"{BASE}/.git/HEAD": resp(200, {}, "ref: refs/heads/main\n"),
        f"{BASE}/backup.sql": resp(200, {"content-type": "application/sql", "content-length": "900"}),
    })
    f = by_check(exposure.check(BASE, fetch))
    assert f["exposure.files"].severity == HIGH
    for p in ("/.env", "/.git/HEAD", "/backup.sql"):
        assert p in f["exposure.files"].evidence


def test_soft_404_does_not_cause_false_positives():
    catch_all = resp(200, {"content-type": "text/html"}, "<html>Strona główna, zaloguj się</html>")
    f = by_check(exposure.check(BASE, FakeFetcher(fallback=catch_all)))
    assert f["exposure.files"].severity == OK
    assert f["exposure.panel"].severity == OK


def test_phpmyadmin_is_high_wp_login_is_low():
    login = resp(200, {}, "<form><input type='password'></form>")
    f = by_check(exposure.check(BASE, FakeFetcher({f"{BASE}/phpmyadmin/": login})))
    assert f["exposure.panel"].severity == HIGH
    f = by_check(exposure.check(BASE, FakeFetcher({f"{BASE}/wp-login.php": login})))
    assert f["exposure.panel"].severity == LOW


def test_fingerprint_versions_and_plugins():
    body = ('<meta name="generator" content="WordPress 6.4.2">'
            '<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8"></script>')
    f = by_check(fingerprint.check(resp(200, {"server": "Apache/2.4.41", "x-powered-by": "PHP/7.4.3"}, body)))
    assert f["fingerprint.versions"].severity == LOW
    assert "PHP/7.4.3" in f["fingerprint.versions"].evidence
    assert "contact-form-7 5.8" in f["fingerprint.plugins"].evidence


def test_wellknown_missing_and_sensitive_robots():
    fetch = FakeFetcher({f"{BASE}/robots.txt": resp(200, {}, "Disallow: /old-backup/\nDisallow: /blog\n")})
    f = by_check(wellknown.check(BASE, fetch))
    assert f["wellknown.securitytxt"].severity == LOW
    assert f["wellknown.robots"].severity == INFO
    assert "/old-backup/" in f["wellknown.robots"].evidence


@pytest.mark.parametrize("target", ["firma.example", "https://firma.example/kontakt", "HTTP://Firma.Example"])
def test_normalize_host(target):
    assert scan.normalize_host(target) == HOST


def test_mail_domain_strips_www():
    assert scan.mail_domain("www.firma.example") == HOST


def test_reports_both_languages_escape_html():
    fetch = FakeFetcher({f"{BASE}/": resp(200, {"server": "Apache/2.4 <script>"}, "")})
    r = scan.run(HOST, fetcher=fetch, dns_txt=dns_empty, tls_probe=tls_ok, now=NOW)
    pl, en = report.markdown(r, "pl"), report.markdown(r, "en")
    assert "Priorytety poprawek" in pl and "Brak rekordu SPF" in pl
    assert "Fix priorities" in en and "No SPF record" in en
    h = report.html_report(r, "en")
    assert "<script>" not in h and "&lt;script&gt;" in h
    assert "\u2014" not in pl + en + h and "\u2013" not in pl + en + h


def test_dns_outage_is_not_reported_as_missing_records():
    def down(name):
        raise mail.DnsUnavailable("timeout")
    f = mail.check(HOST, down)
    assert [x.severity for x in f] == [INFO]


def test_unreachable_443_is_not_a_bad_certificate():
    fetch = FakeFetcher({f"http://{HOST}/": resp(301, {"location": f"{BASE}/"})})
    f = by_check(transport.check(HOST, fetch, lambda h: {"unreachable": "timed out"}, now=NOW))
    assert f["tls.cert"].severity == INFO
    assert "tls.version" not in f


class EchoFetcher(FakeFetcher):
    """Serwer z kodem 200 na wszystko, który wypisuje żądany adres i zmienną treść."""

    def request(self, url, method):
        self.calls.append((method, url))
        path = url[len(BASE):]
        return resp_at(url, f"<html>{len(self.calls)} Nie ma strony {path}. <a href='/konto'>Zaloguj</a></html>")


def resp_at(url, body):
    r = resp(200, {"content-type": "text/html"}, body)
    r.url = url
    return r


def test_error_page_echoing_path_is_not_a_panel():
    f = by_check(exposure.check(BASE, EchoFetcher()))
    assert f["exposure.panel"].severity == OK


def test_real_phpmyadmin_without_password_field_is_high():
    page = resp(200, {}, "<title>phpMyAdmin</title><form><input name='pma_username'></form>")
    f = by_check(exposure.check(BASE, FakeFetcher({f"{BASE}/pma/": page})))
    assert f["exposure.panel"].severity == HIGH


@pytest.mark.parametrize("record, severity, title", [
    ("v=DMARC1; p=reject; sp=none", LOW, "subdomen"),
    ("v=DMARC1; p=reject; sp=reject", OK, "egzekwowany"),
    ("v=DMARC1; P = Quarantine", OK, "egzekwowany"),
    ("v=DMARC1; p=none; sp=reject", LOW, "monitoruje"),
    ("v=DMARC1; rua=mailto:d@firma.example", MEDIUM, "bez poprawnej polityki"),
    ("v=DMARC1; p=odrzuc", MEDIUM, "bez poprawnej polityki"),
])
def test_dmarc_policy_tags(record, severity, title):
    f = by_check(mail.check(HOST, lambda n: [record] if n == f"_dmarc.{HOST}" else []))["mail.dmarc"]
    assert f.severity == severity and title in f.title["pl"]


@pytest.mark.parametrize("record, severity", [
    ("v=spf1 all", HIGH), ("v=spf1 +ALL", HIGH), ("v=spf1 mx ?all", HIGH), ("v=spf1 +all mx", HIGH),
    ("v=spf1 mx -all", OK), ("v=spf1 mx ~all", OK), ("v=spf1 include:small -all", OK),
])
def test_spf_all_qualifier(record, severity):
    assert by_check(mail.check(HOST, lambda n: [record] if n == HOST else []))["mail.spf"].severity == severity


@pytest.mark.parametrize("csp, severity", [
    ("script-src 'self'; style-src 'unsafe-inline'", OK),
    ("default-src * 'unsafe-inline'", LOW),
    ("default-src 'unsafe-inline'; script-src 'self'", OK),
    ("SCRIPT-SRC 'self' 'UNSAFE-INLINE'", LOW),
    ("script-src 'nonce-abc' 'unsafe-inline'", OK),
    ("script-src 'sha256-abc=' 'unsafe-inline'", OK),
    ("script-src 'strict-dynamic' 'nonce-abc' 'unsafe-inline'", OK),
])
def test_csp_unsafe_inline_only_counts_for_scripts(csp, severity):
    f = by_check(headers.check(resp(200, {"content-security-policy": csp})))
    assert f["headers.csp"].severity == severity


@pytest.mark.parametrize("record, severity", [
    ("v=DMARC1; p=reject", OK), ("v=DMARC1; p=reject; sp=none", LOW), ("v=DMARC1; p=none; sp=reject", OK),
])
def test_subdomain_inherits_parent_dmarc(record, severity):
    dns = lambda n: [record] if n == f"_dmarc.{HOST}" else []
    assert by_check(mail.check(f"sklep.{HOST}", dns))["mail.dmarc"].severity == severity


def test_own_dmarc_wins_and_tld_is_not_asked():
    asked = []

    def dns(name):
        asked.append(name)
        return ["v=DMARC1; p=none"] if name == f"_dmarc.a.{HOST}" else []
    assert by_check(mail.check(f"a.{HOST}", dns))["mail.dmarc"].severity == LOW
    assert f"_dmarc.{HOST}" not in asked
    assert by_check(mail.check(f"b.{HOST}", dns))["mail.dmarc"].severity == HIGH
    assert "_dmarc.example" not in asked


@pytest.mark.parametrize("reason", ["TLSV1_ALERT_PROTOCOL_VERSION", "UNSUPPORTED_PROTOCOL"])
def test_old_tls_only_server_is_outdated_protocol_not_bad_cert(monkeypatch, reason):
    class Context:
        def wrap_socket(self, *args, **kwargs):
            e = ssl.SSLError(1, reason)
            e.reason = reason
            raise e
    monkeypatch.setattr(transport.ssl, "create_default_context", Context)
    monkeypatch.setattr(transport.socket, "create_connection", lambda *a, **k: contextlib.nullcontext())
    fetch = FakeFetcher({f"http://{HOST}/": resp(301, {"location": f"{BASE}/"})})
    f = by_check(transport.check(HOST, fetch, now=NOW))
    assert f["tls.version"].severity == HIGH
    assert "tls.cert" not in f


@pytest.mark.parametrize("template", ["<div class='shopmanager'>", "<a href='/wp-admin/x'>"])
def test_static_catch_all_with_login_form_is_not_a_panel(template):
    page = resp(200, {"content-type": "text/html"}, f"<html>{template}<input type='password'></html>")

    class CatchAll(FakeFetcher):
        def request(self, url, method):
            return resp_at(url, page.body)
    assert by_check(exposure.check(BASE, CatchAll()))["exposure.panel"].severity == OK


@pytest.mark.parametrize("pma, expected", [("", False), ("<title>phpMyAdmin</title>", True)])
def test_dynamic_catch_all_needs_phpmyadmin_marker(pma, expected):
    class Dynamic(FakeFetcher):
        def request(self, url, method):
            self.calls.append((method, url))
            extra = pma if url.endswith("/pma/") else ""
            return resp_at(url, f"<html>{extra}<input name='csrf' value='{len(self.calls)}'>"
                                "<input type='password'></html>")
    f = by_check(exposure.check(BASE, Dynamic()))
    assert (f["exposure.panel"].severity == HIGH) is expected


@pytest.mark.parametrize("csp, severity", [
    ("script-src 'self'; script-src-elem 'unsafe-inline'", LOW),
    ("script-src 'self'; script-src-attr 'unsafe-inline'", LOW),
    ("script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'", OK),
])
def test_csp_specific_script_directives(csp, severity):
    f = by_check(headers.check(resp(200, {"content-security-policy": csp})))
    assert f["headers.csp"].severity == severity
