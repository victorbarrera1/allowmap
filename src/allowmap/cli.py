"""allowmap: record the hosts your commands need, then export sandbox allowlists."""

from __future__ import annotations

import argparse
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path

from allowmap import __version__
from allowmap import export as ex
from allowmap.engine import matches, run
from allowmap.store import DEFAULT_FILE, Store
from allowmap.trace import strace_path

DESCRIPTION = """Record the hosts a command really talks to, and turn them into the allowlist
for Claude Code's sandbox, a Codex cloud environment or a devcontainer firewall.

  allowmap run -- npm ci              record (adds to .allowmap.json)
  allowmap run --label test -- npm test
  allowmap                            show what was recorded
  allowmap export claude --write      add the hosts to .claude/settings.local.json
  allowmap export codex               one domain per line, for Codex cloud
  allowmap export devcontainer > .devcontainer/init-firewall.sh
  allowmap verify -- npm test         re-run with only those hosts allowed
"""


def _command(args: list[str]) -> list[str]:
    if args[:1] == ["--"]:
        args = args[1:]
    if len(args) == 1 and " " in args[0]:
        args = shlex.split(args[0])
    return args


def _paint(text: str, code: str) -> str:
    import os

    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() and not os.environ.get("NO_COLOR") else text


def cmd_run(a: argparse.Namespace) -> int:
    argv = _command(a.command)
    if not argv:
        print("allowmap run: give a command after --", file=sys.stderr)
        return 2
    path = Path(a.file)
    store = Store.load(path)
    label = a.label or Path(argv[0]).name
    if not a.no_strace and not strace_path() and sys.platform.startswith("linux"):
        print(
            "allowmap: strace not found; connections that skip the proxy won't be seen",
            file=sys.stderr,
        )
    res = run(argv, Path.cwd(), use_strace=not a.no_strace, timeout=a.timeout)
    for hit in res.hits:
        store.add(hit.host, hit.port, hit.method, label)
    for d in res.direct:
        store.add(d.name or d.ip, d.port, "direct", label, bypass=True)
    store.commands.append(
        {
            "label": label,
            "command": shlex.join(argv),
            "exit": res.returncode,
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    )
    store.save(path)
    hosts = sorted({h.host for h in res.hits})
    print(file=sys.stderr)
    print(
        _paint(
            f"allowmap: {len(hosts)} host(s) through the proxy, {len(res.direct)} direct",
            "1",
        ),
        file=sys.stderr,
    )
    for h in hosts:
        print(f"  {h}", file=sys.stderr)
    for d in res.direct:
        name = d.name or d.ip
        print(_paint(f"  {name}:{d.port}  ⚠ skipped the proxy", "33"), file=sys.stderr)
    if res.direct:
        print(
            "  Programs that skip the proxy fail inside proxy-based sandboxes (Claude Code's Bash sandbox),\n"
            "  even for allowed hosts. Run them outside the sandbox or configure their proxy.",
            file=sys.stderr,
        )
    print(f"  saved to {path}", file=sys.stderr)
    return res.returncode if res.returncode is not None else 124


def cmd_show(a: argparse.Namespace) -> int:
    store = Store.load(Path(a.file))
    if not store.entries:
        print(f"Nothing recorded yet. Try: allowmap run -- <your install or test command>  ({a.file})")
        return 0
    print(f"{len(store.entries)} host(s) from {len(store.commands)} command(s) in {a.file}:\n")
    print(ex.text(store), end="")
    return 0


def cmd_export(a: argparse.Namespace) -> int:
    store = Store.load(Path(a.file))
    if a.write:
        if a.format != "claude":
            print("allowmap: --write only works with the claude format", file=sys.stderr)
            return 2
        target = Path(a.write)
        added = ex.merge_claude(target, store)
        print(f"Added {len(added)} host(s) to sandbox.network.allowedDomains in {target}")
        for h in added:
            print(f"  + {h}")
        bypass = [e.host for e in store.entries.values() if e.bypass]
        if bypass:
            print("Note: these skipped the proxy, so allowing them may not be enough: " + ", ".join(bypass))
        return 0
    print(ex.render(a.format, store), end="")
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    argv = _command(a.command)
    if not argv:
        print("allowmap verify: give a command after --", file=sys.stderr)
        return 2
    store = Store.load(Path(a.file))
    allow = set(ex.domains(store)) | set(a.allow)
    res = run(argv, Path.cwd(), allow=allow, use_strace=not a.no_strace, timeout=a.timeout)
    blocked = sorted({h.host for h in res.hits if not h.allowed})
    print(file=sys.stderr)
    if blocked:
        print(
            _paint(f"allowmap: {len(blocked)} host(s) were refused:", "31"),
            file=sys.stderr,
        )
        for h in blocked:
            print(f"  {h}", file=sys.stderr)
        print(
            "  Record them with `allowmap run`, or check why the command needs them.",
            file=sys.stderr,
        )
    else:
        print(
            _paint(
                f"allowmap: every request stayed inside the {len(allow)} allowed host(s)",
                "32",
            ),
            file=sys.stderr,
        )
    direct = [d for d in res.direct if not matches(d.name or d.ip, allow)]
    for d in direct:
        print(
            _paint(f"  {d.name or d.ip}:{d.port}  ⚠ went out without the proxy", "33"),
            file=sys.stderr,
        )
    if blocked or direct:
        return 1
    return res.returncode if res.returncode is not None else 124


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="allowmap",
        description=DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"allowmap {__version__}")
    p.add_argument(
        "-f",
        "--file",
        default=DEFAULT_FILE,
        help=f"where hosts are stored (default: {DEFAULT_FILE})",
    )
    sub = p.add_subparsers(dest="cmd")

    r = sub.add_parser("run", help="run a command and record the hosts it reaches")
    r.add_argument(
        "--label",
        help="name for this step, such as install or test (default: the program name)",
    )
    r.add_argument(
        "--no-strace",
        action="store_true",
        help="don't look for connections that skip the proxy",
    )
    r.add_argument("--timeout", type=float, help="stop the command after this many seconds")
    r.add_argument("command", nargs=argparse.REMAINDER)
    r.set_defaults(func=cmd_run)

    s = sub.add_parser("show", help="list recorded hosts (the default)")
    s.set_defaults(func=cmd_show)

    e = sub.add_parser("export", help="print an allowlist for a sandbox")
    e.add_argument("format", choices=ex.FORMATS)
    e.add_argument(
        "--write",
        nargs="?",
        const=".claude/settings.local.json",
        metavar="PATH",
        help="claude only: merge into a settings file (default: .claude/settings.local.json)",
    )
    e.set_defaults(func=cmd_export)

    v = sub.add_parser("verify", help="re-run a command allowing only the recorded hosts")
    v.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="HOST",
        help="also allow this host (or *.domain)",
    )
    v.add_argument("--no-strace", action="store_true")
    v.add_argument("--timeout", type=float)
    v.add_argument("command", nargs=argparse.REMAINDER)
    v.set_defaults(func=cmd_verify)
    return p


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    args = p.parse_args(argv)
    if not args.cmd:
        args.func = cmd_show
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
