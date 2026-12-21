"""Run a command behind the recording proxy (and strace, when available)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from allowmap import trace as tr
from allowmap.proxy import Hit, RecordingProxy, Upstream, child_env


@dataclass
class Result:
    returncode: int | None
    seconds: float
    hits: list[Hit] = field(default_factory=list)
    direct: list[tr.Direct] = field(default_factory=list)
    queries: set[str] = field(default_factory=set)
    traced: bool = False
    output: str = ""


def run(
    argv: list[str],
    cwd: Path,
    base_env: dict[str, str] | None = None,
    allow: set[str] | None = None,
    use_strace: bool = True,
    timeout: float | None = None,
    capture: bool = False,
) -> Result:
    """Run argv with every proxy setting pointing at a local recording proxy.

    allow: if given, hosts outside the set are refused (verify mode).
    """
    env = dict(base_env if base_env is not None else os.environ)
    upstream = Upstream.from_env(env)

    def decide(host: str) -> bool:
        return allow is None or matches(host, allow)

    with (
        RecordingProxy(upstream, decide) as proxy,
        tempfile.TemporaryDirectory(prefix="allowmap-") as tmp,
    ):
        log = str(Path(tmp) / "strace.log")
        wrap = tr.wrapper(log) if use_strace else []
        program = shutil.which(argv[0], path=env.get("PATH")) or argv[0]
        start = time.monotonic()
        try:
            proc = subprocess.run(
                [*wrap, program, *argv[1:]],
                cwd=cwd,
                env=child_env(env, proxy.url),
                timeout=timeout,
                capture_output=capture,
                text=capture,
                encoding="utf-8" if capture else None,
                errors="replace" if capture else None,
            )
            code = proc.returncode
            out = (proc.stdout or "") + (proc.stderr or "") if capture else ""
        except subprocess.TimeoutExpired:
            code, out = None, ""
        except FileNotFoundError:
            code, out = 127, f"allowmap: command not found: {argv[0]}\n"
        seconds = time.monotonic() - start
        result = Result(code, seconds, list(proxy.hits), traced=bool(wrap), output=out)
        if wrap and Path(log).exists():
            parsed = tr.parse_log(Path(log).read_text(encoding="utf-8", errors="replace"))
            result.direct = tr.bypasses(parsed, tr.resolvers())
            result.queries = parsed.queries
        return result


def matches(host: str, allow: set[str]) -> bool:
    """Exact host, or a `*.example.com` entry for any subdomain (the same rule Claude Code uses)."""
    host = host.lower()
    if host in allow:
        return True
    for entry in allow:
        if entry.startswith("*.") and host.endswith(entry[1:]):
            return True
    return False
