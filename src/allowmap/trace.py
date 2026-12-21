"""Catch connections that skip the proxy, using strace on Linux.

Some programs ignore HTTPS_PROXY: database drivers, gRPC clients, some SDKs, anything that
opens raw sockets. In a sandbox that only lets traffic out through a proxy (Claude Code's
Bash sandbox works this way) those programs fail even for hosts you allowed. strace shows
their connect() calls and the DNS questions they ask, so allowmap can name them.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache

HEX = re.compile(r'"((?:\\x[0-9a-f]{2})+)"')
CONNECT = re.compile(r"connect\(\d+, \{sa_family=AF_INET6?, (?:sin6?_port)=htons\((\d+)\),")
ADDR = re.compile(r'(?:inet_addr|inet_pton\(AF_INET6, )\("((?:\\x[0-9a-f]{2})+)"')
ADDR_PLAIN = re.compile(r'inet_addr\("([0-9.]+)"\)|inet_pton\(AF_INET6, "([0-9a-f:.]+)"')


@dataclass
class Direct:
    ip: str
    port: int
    name: str | None = None


@dataclass
class Trace:
    connects: list[Direct] = field(default_factory=list)
    queries: set[str] = field(default_factory=set)
    answers: dict[str, str] = field(default_factory=dict)  # ip -> name


@lru_cache(maxsize=1)
def strace_path() -> str | None:
    tool = shutil.which("strace")
    if not tool:
        return None
    try:
        ok = subprocess.run(
            [tool, "-f", "-qq", "-o", "/dev/null", "true"],
            capture_output=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return tool if ok.returncode == 0 else None


def wrapper(log: str) -> list[str]:
    tool = strace_path()
    if not tool:
        return []
    calls = "connect,sendto,sendmsg,sendmmsg,recvfrom,recvmsg,recvmmsg"
    return [
        tool,
        "-f",
        "-qq",
        "-e",
        f"trace={calls}",
        "-e",
        "signal=none",
        "-s",
        "1024",
        "-xx",
        "-o",
        log,
        "--",
    ]


def _bytes(hexstr: str) -> bytes:
    return bytes(int(h, 16) for h in hexstr.split("\\x")[1:])


def _name(packet: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    labels: list[str] = []
    end = None
    while offset < len(packet) and depth < 20:
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if end is None:
                end = offset + 2
            offset = pointer
            depth += 1
            continue
        labels.append(packet[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    return ".".join(labels).lower(), (end if end is not None else offset)


def parse_dns(packet: bytes) -> tuple[str | None, dict[str, str]]:
    """Return (question name, {answer ip: name}) for a DNS message, or (None, {})."""
    if len(packet) < 12:
        return None, {}
    _id, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if qd != 1 or flags & 0x7800:  # one question, standard query opcode
        return None, {}
    try:
        qname, offset = _name(packet, 12)
        offset += 4
        if not qname or not re.fullmatch(r"[a-z0-9_.-]+", qname):
            return None, {}
        answers: dict[str, str] = {}
        if flags & 0x8000:  # response
            for _ in range(an):
                _rname, offset = _name(packet, offset)
                rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", packet[offset : offset + 10])
                offset += 10
                rdata = packet[offset : offset + rdlen]
                offset += rdlen
                if rtype == 1 and rdlen == 4:
                    answers[str(ipaddress.IPv4Address(rdata))] = qname
                elif rtype == 28 and rdlen == 16:
                    answers[str(ipaddress.IPv6Address(rdata))] = qname
        return qname, answers
    except (struct.error, ValueError, IndexError):
        return None, {}


def _ip(line: str) -> str | None:
    m = ADDR.search(line)
    if m:
        raw = _bytes(m.group(1)).decode("ascii", "replace")
        return raw
    m = ADDR_PLAIN.search(line)
    if m:
        return m.group(1) or m.group(2)
    return None


def parse_log(text: str) -> Trace:
    trace = Trace()
    for line in text.splitlines():
        call = line.split("(", 1)[0].split()[-1] if "(" in line else ""
        if call == "connect":
            m = CONNECT.search(line)
            ip = _ip(line)
            if m and ip:
                trace.connects.append(Direct(ip, int(m.group(1))))
        elif call.startswith(("send", "recv")):
            for chunk in HEX.findall(line):
                qname, answers = parse_dns(_bytes(chunk))
                if qname:
                    if call.startswith("send"):
                        trace.queries.add(qname)
                    trace.answers.update(answers)
    return trace


def public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast)


def bypasses(trace: Trace, resolvers: set[str]) -> list[Direct]:
    """Connections that went straight out instead of through the proxy (DNS servers excluded)."""
    out: dict[tuple[str, int], Direct] = {}
    for c in trace.connects:
        if not public(c.ip) or c.ip in resolvers or c.port == 53:
            continue
        c.name = trace.answers.get(c.ip)
        out.setdefault((c.name or c.ip, c.port), c)
    return list(out.values())


def resolvers() -> set[str]:
    found: set[str] = set()
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    found.add(parts[1])
    except OSError:
        pass
    return found
