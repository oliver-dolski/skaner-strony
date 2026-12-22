import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from conftest import NOW, FakeFetcher, dns_good, tls_ok
from skaner_strony import cli, scan
from skaner_strony.http import USER_AGENT, Fetcher


def test_fetcher_refuses_other_methods():
    with pytest.raises(ValueError):
        Fetcher().request("https://firma.example/", "POST")


def test_user_agent_has_no_personal_data():
    assert "@" not in USER_AGENT and "oliver" not in USER_AGENT.lower()


def test_rate_limit_spacing(monkeypatch):
    f = Fetcher(rate=2.0)
    slept = []
    clock = iter([0.0, 0.0, 0.1, 0.5])
    monkeypatch.setattr("skaner_strony.http.time.monotonic", lambda: next(clock))
    monkeypatch.setattr("skaner_strony.http.time.sleep", slept.append)
    f._wait()
    f._wait()
    assert slept and abs(slept[0] - 0.4) < 1e-9


def test_cli_writes_four_files(tmp_path, monkeypatch, good_site):
    real_run = scan.run
    monkeypatch.setattr(scan, "run", lambda host, fetcher: real_run(
        host, fetcher=good_site, dns_txt=dns_good, tls_probe=tls_ok, now=NOW))
    assert cli.main(["firma.example", "--out", str(tmp_path)]) == 0
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["firma.example-20261221-1200.en.html", "firma.example-20261221-1200.en.md",
                     "firma.example-20261221-1200.pl.html", "firma.example-20261221-1200.pl.md"]


def test_cli_rejects_high_rate():
    with pytest.raises(SystemExit):
        cli.main(["firma.example", "--rate", "50"])


def test_help_survives_windows_console_encoding():
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    r = subprocess.run([sys.executable, "-m", "skaner_strony", "--help"], env=env, capture_output=True)
    assert r.returncode == 0, r.stderr


def test_build_requires_setuptools_with_spdx_license_support():
    text = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "MIT"' in text
    assert int(re.search(r"setuptools>=(\d+)", text).group(1)) >= 77


def test_whole_response_has_a_deadline(monkeypatch):
    f = Fetcher(rate=1000, max_time=0.1)
    release = threading.Event()

    def drip(*args, **kwargs):
        release.wait(5)
        raise TimeoutError
    monkeypatch.setattr(f._opener, "open", drip)
    start = time.perf_counter()
    try:
        assert f.get("https://firma.example/") is None
        assert time.perf_counter() - start < 2
    finally:
        release.set()
