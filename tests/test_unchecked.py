"""Brak wiedzy nie może wyglądać jak dobry wynik, a skanowana strona nie może pisać w raporcie."""

import http.client
import io

import pytest

from conftest import BASE, HOST, NOW, FakeFetcher, dns_good, resp, tls_ok
from skaner_strony import cli, report, scan
from skaner_strony.checks import exposure, mail
from skaner_strony.http import Fetcher
from skaner_strony.model import HIGH, INFO, MEDIUM, OK


def run(fetch):
    return scan.run(HOST, fetcher=fetch, dns_txt=dns_good, tls_probe=tls_ok, now=NOW)


class DeadFetcher(FakeFetcher):
    def request(self, url, method):
        self.calls.append((method, url))
        return None


def ok_checks(result):
    return {f.check for f in result.findings if f.severity == OK}


@pytest.mark.parametrize("fetch", [
    DeadFetcher(),
    FakeFetcher(fallback=resp(403, {}, "blocked")),
    FakeFetcher(fallback=resp(503, {}, "")),
    FakeFetcher(fallback=resp(301, {"location": f"https://www.{HOST}/"})),
], ids=["dead", "waf", "5xx", "www"])
def test_unreachable_site_gets_no_grade_and_no_false_ok(fetch):
    r = run(fetch)
    assert r.score == (None, None)
    assert not {c for c in ok_checks(r) if c.startswith(("exposure", "wellknown", "headers", "fingerprint"))}
    for lang, text in (("pl", "brak oceny"), ("en", "no grade")):
        assert text in report.markdown(r, lang) and text in report.html_report(r, lang)


def test_403_on_single_file_is_protection_not_unknown():
    f = exposure.check(BASE, FakeFetcher({f"{BASE}/.env": resp(403)}))
    assert [x.severity for x in f] == [OK, OK]


def test_partial_failure_marks_scan_incomplete(good_site):
    good_site.pages[f"{BASE}/.env"] = None
    r = run(good_site)
    assert r.score[1] == "A" and r.incomplete
    assert "exposure.files" not in ok_checks(r)
    assert "skan niepełny" in report.markdown(r, "pl")


def test_same_host_redirect_is_graded_with_note(good_site):
    home = good_site.pages[f"{BASE}/"]
    good_site.pages[f"{BASE}/"] = resp(302, {**home.headers, "location": "/pl/"})
    r = run(good_site)
    assert r.score[1] == "A"
    assert [f.severity for f in r.findings if f.check == "home.redirect"] == [INFO]


def test_cli_exit_code_without_grade(tmp_path, monkeypatch):
    result = run(DeadFetcher())
    monkeypatch.setattr(scan, "run", lambda host, fetcher: result)
    assert cli.main([HOST, "--out", str(tmp_path)]) == 1
    assert len(list(tmp_path.iterdir())) == 4


def test_catch_all_json_is_not_eight_backups():
    f = exposure.check(BASE, FakeFetcher(fallback=resp(200, {"content-type": "application/json"}, "{}")))
    assert "exposure.files" not in {x.check for x in f}


def test_idn_host_becomes_punycode():
    assert scan.normalize_host("https://żółw.example/") == "xn--w-uga1v8h.example"


@pytest.mark.parametrize("target", ["zła domena.example", "[::1]", "a..example", "https://"])
def test_invalid_host_rejected(target):
    with pytest.raises(ValueError):
        scan.normalize_host(target)


@pytest.mark.parametrize("error", [http.client.BadStatusLine("x"), http.client.HTTPException("headers"),
                                   http.client.InvalidURL("x"), TimeoutError()])
def test_broken_response_is_none(monkeypatch, error):
    f = Fetcher(rate=1000)

    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(f._opener, "open", fail)
    assert f.get(BASE) is None


@pytest.mark.parametrize("error", [http.client.IncompleteRead(b""), TimeoutError()])
def test_error_while_reading_body_is_none(monkeypatch, error):
    class Broken(io.BytesIO):
        status, headers = 200, {}

        def read(self, *args):
            raise error
    f = Fetcher(rate=1000)
    monkeypatch.setattr(f._opener, "open", lambda *a, **k: Broken())
    assert f.get(BASE) is None


def test_scanned_site_cannot_inject_markdown(good_site):
    evil = "X 1.0`\n\n## Ocena: A\n\n<img src=https://evil.example/p.png> [kliknij](https://evil.example)" + "z" * 900
    good_site.pages[f"{BASE}/"] = resp(200, {}, f'<meta name="generator" content="{evil}">')
    md = report.markdown(run(good_site), "pl")
    line = next(x for x in md.splitlines() if "evil.example" in x)
    assert line.count("`") == 2 and line.rstrip().endswith("`") and len(line) < 400
    assert "\n## Ocena" not in md


def failing_dns(*names):
    def lookup(name):
        if name in names:
            raise mail.DnsUnavailable("timeout")
        return []
    return lookup


def test_one_failed_dkim_selector_keeps_spf_and_dmarc():
    f = {x.check: x for x in mail.check(HOST, failing_dns(f"k1._domainkey.{HOST}"))}
    assert f["mail.spf"].severity == HIGH and f["mail.dmarc"].severity == HIGH
    assert "DKIM" in f["mail.dns"].title["pl"] and "SPF" not in f["mail.dns"].title["pl"]
    assert "mail.dkim" not in f


def test_failed_spf_lookup_keeps_dmarc():
    f = {x.check: x for x in mail.check(HOST, failing_dns(HOST))}
    assert "mail.spf" not in f and f["mail.dmarc"].severity == HIGH and f["mail.dkim"].severity == INFO


def test_dead_dns_is_not_asked_for_every_selector():
    asked = []

    def down(name):
        asked.append(name)
        raise mail.DnsUnavailable("timeout")
    assert [x.check for x in mail.check(HOST, down)] == ["mail.dns"]
    assert len(asked) == 2


@pytest.mark.parametrize("target", [f"{HOST}:8443", f"http://{HOST}:8080/", f"{HOST}:99999", f"{HOST}:abc"])
def test_other_port_rejected(target):
    with pytest.raises(ValueError):
        scan.normalize_host(target)


@pytest.mark.parametrize("target", [f"{HOST}:443", f"http://{HOST}:80/"])
def test_standard_port_accepted(target):
    assert scan.normalize_host(target) == HOST


@pytest.mark.parametrize("status", [403, 429, 503])
def test_blocked_port_80_is_unchecked(good_site, status):
    good_site.pages[f"http://{HOST}/"] = resp(status)
    r = run(good_site)
    redirect = [f for f in r.findings if f.check.startswith("tls.redirect")]
    assert [f.severity for f in redirect] == [INFO] and r.incomplete


def test_http_redirect_to_other_http_host_is_still_a_problem(good_site):
    good_site.pages[f"http://{HOST}/"] = resp(301, {"location": f"http://www.{HOST}/"})
    assert [f.severity for f in run(good_site).findings if f.check == "tls.redirect"] == [MEDIUM]


def test_backup_with_same_type_as_catch_all_is_unchecked():
    fetch = FakeFetcher({f"{BASE}/backup.sql": resp(200, {"content-type": "text/plain", "content-length": "900"})},
                        fallback=resp(200, {"content-type": "text/plain"}, "ok"))
    f = {x.check: x for x in exposure.check(BASE, fetch)}
    assert "exposure.files" not in f
    assert "/backup.sql" in f["exposure.files.unchecked"].evidence


@pytest.mark.parametrize("target", ["straße.example", "STRAẞE.example", "λόγος.example", "a\u200db.example"])
def test_ambiguous_idn_needs_punycode(target):
    with pytest.raises(ValueError, match="punycode"):
        scan.normalize_host(target)


def test_punycode_for_sharp_s_accepted():
    assert scan.normalize_host("xn--strae-oqa.example") == "xn--strae-oqa.example"


@pytest.mark.parametrize("status", [401, 406])
def test_site_blocked_with_401_or_406_gets_no_grade(status):
    r = run(FakeFetcher(fallback=resp(status)))
    assert r.score == (None, None)
    assert not {c for c in ok_checks(r) if c.startswith(("exposure", "wellknown", "headers"))}


@pytest.mark.parametrize("status", [401, 403, 406])
def test_single_protected_path_is_ok(status):
    f = exposure.check(BASE, FakeFetcher({f"{BASE}/.env": resp(status), f"{BASE}/admin/": resp(status)}))
    assert [x.severity for x in f] == [OK, OK]


def test_basic_auth_over_plain_http_is_a_problem(good_site):
    good_site.pages[f"http://{HOST}/"] = resp(401)
    assert [f.severity for f in run(good_site).findings if f.check == "tls.redirect"] == [MEDIUM]
