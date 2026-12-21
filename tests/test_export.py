import json
import shutil
import subprocess
import sys

import pytest

from allowmap import export as ex
from allowmap.store import Store


def store():
    s = Store()
    s.add("registry.npmjs.org", 443, "CONNECT", "install")
    s.add("github.com", 443, "CONNECT", "install")
    s.add("api.stripe.com", 443, "direct", "test", bypass=True)
    s.add("151.101.0.223", 443, "direct", "test", bypass=True)
    return s


def test_claude_snippet():
    data = json.loads(ex.claude(store()))
    assert data["sandbox"]["network"]["allowedDomains"] == [
        "github.com",
        "api.stripe.com",
        "registry.npmjs.org",
    ]


def test_merge_claude_keeps_other_settings(tmp_path):
    path = tmp_path / ".claude" / "settings.local.json"
    path.parent.mkdir()
    path.write_text(
        json.dumps(
            {
                "permissions": {"allow": ["Bash(npm test)"]},
                "sandbox": {"network": {"allowedDomains": ["github.com"]}},
            }
        )
    )
    added = ex.merge_claude(path, store())
    data = json.loads(path.read_text())
    assert data["permissions"] == {"allow": ["Bash(npm test)"]}
    assert data["sandbox"]["network"]["allowedDomains"] == [
        "github.com",
        "api.stripe.com",
        "registry.npmjs.org",
    ]
    assert added == ["api.stripe.com", "registry.npmjs.org"]


def test_codex_and_text():
    assert ex.codex(store()).splitlines() == [
        "github.com",
        "api.stripe.com",
        "registry.npmjs.org",
    ]
    text = ex.text(store())
    assert "skipped the proxy (test)" in text and "install" in text


@pytest.mark.skipif(shutil.which("bash") is None or sys.platform == "win32", reason="needs a real bash")
def test_devcontainer_script_is_valid_bash(tmp_path):
    script = tmp_path / "fw.sh"
    script.write_text(ex.devcontainer(store()))
    subprocess.run(["bash", "-n", str(script)], check=True)
    assert "  registry.npmjs.org" in script.read_text() and "151.101" not in script.read_text()


def test_store_roundtrip(tmp_path):
    path = tmp_path / "a.json"
    s = store()
    s.save(path)
    again = Store.load(path)
    assert again.entries["api.stripe.com"].bypass == {"test"}
    assert again.entries["github.com"].ports == {443}
