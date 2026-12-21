import json
import sys

from allowmap.cli import main
from allowmap.engine import matches

FETCH = (
    "import urllib.request, urllib.error\n"
    "for u in {urls!r}:\n"
    "    try:\n"
    "        urllib.request.urlopen(u, timeout=10)\n"
    "    except urllib.error.HTTPError as e:\n"
    "        print(u, e.code)\n"
)


def fetch_cmd(*urls):
    return [sys.executable, "-c", FETCH.format(urls=list(urls))]


def test_run_show_export_verify(tmp_path, monkeypatch, capfd):
    monkeypatch.chdir(tmp_path)
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(var, raising=False)
    cmd = fetch_cmd("http://pkgs.allowmap.invalid/a", "http://cdn.allowmap.invalid/b")
    assert main(["run", "--label", "install", "--no-strace", "--", *cmd]) == 0
    data = json.loads((tmp_path / ".allowmap.json").read_text())
    assert set(data["hosts"]) == {"pkgs.allowmap.invalid", "cdn.allowmap.invalid"}
    assert data["commands"][0]["label"] == "install"

    assert main([]) == 0
    assert "pkgs.allowmap.invalid" in capfd.readouterr().out

    assert main(["export", "claude", "--write"]) == 0
    settings = json.loads((tmp_path / ".claude" / "settings.local.json").read_text())
    assert "cdn.allowmap.invalid" in settings["sandbox"]["network"]["allowedDomains"]

    capfd.readouterr()
    assert main(["verify", "--no-strace", "--", *cmd]) == 0
    other = fetch_cmd("http://pkgs.allowmap.invalid/a", "http://evil.allowmap.invalid/x")
    assert main(["verify", "--no-strace", "--", *other]) == 1
    captured = capfd.readouterr()
    assert "evil.allowmap.invalid/x 403" in captured.out
    assert "evil.allowmap.invalid" in captured.err


def test_write_needs_claude(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["export", "codex", "--write"]) == 2


def test_missing_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["run"]) == 2


def test_matches():
    allow = {"github.com", "*.githubusercontent.com"}
    assert matches("github.com", allow) and matches("raw.githubusercontent.com", allow)
    assert not matches("api.github.com", allow) and not matches("githubusercontent.com", allow)
