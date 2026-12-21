"""The allowmap file: every host seen, by which command, and whether it skipped the proxy."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_FILE = ".allowmap.json"


@dataclass
class Entry:
    host: str
    ports: set[int] = field(default_factory=set)
    methods: set[str] = field(default_factory=set)
    labels: set[str] = field(default_factory=set)
    count: int = 0
    bypass: set[str] = field(default_factory=set)  # labels of commands that connected without the proxy


@dataclass
class Store:
    entries: dict[str, Entry] = field(default_factory=dict)
    commands: list[dict] = field(default_factory=list)

    def add(self, host: str, port: int, method: str, label: str, bypass: bool = False) -> None:
        e = self.entries.setdefault(host, Entry(host))
        e.ports.add(port)
        if method:
            e.methods.add(method)
        if label:
            e.labels.add(label)
        e.count += 1
        if bypass:
            e.bypass.add(label)

    def hosts(self) -> list[str]:
        return sorted(self.entries, key=_sort_key)

    def to_json(self) -> str:
        data = {
            "version": 1,
            "hosts": {
                h: {
                    "ports": sorted(e.ports),
                    "methods": sorted(e.methods),
                    "labels": sorted(e.labels),
                    "count": e.count,
                    **({"bypass": sorted(e.bypass)} if e.bypass else {}),
                }
                for h, e in sorted(self.entries.items(), key=lambda kv: _sort_key(kv[0]))
            },
            "commands": self.commands,
        }
        return json.dumps(data, indent=2) + "\n"

    @classmethod
    def load(cls, path: Path) -> Store:
        store = cls()
        if not path.exists():
            return store
        data = json.loads(path.read_text(encoding="utf-8"))
        for host, info in data.get("hosts", {}).items():
            store.entries[host] = Entry(
                host,
                set(info.get("ports", [])),
                set(info.get("methods", [])),
                set(info.get("labels", [])),
                int(info.get("count", 0)),
                set(info.get("bypass") or []),
            )
        store.commands = list(data.get("commands", []))
        return store

    def save(self, path: Path) -> None:
        path.write_text(self.to_json(), encoding="utf-8")


def _sort_key(host: str) -> tuple:
    """Group hosts by their parent domain: files.pythonhosted.org next to pypi.org is less useful
    than registry.npmjs.org next to npmjs.com."""
    labels = host.split(".")
    return (tuple(reversed(labels[-2:])), tuple(reversed(labels)))


def is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
