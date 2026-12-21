"""A small HTTP(S) proxy that writes down every host it is asked to reach.

HTTPS goes through CONNECT tunnels, so nothing is decrypted and no certificate is needed:
the proxy only sees the host name and port. Plain HTTP requests are forwarded as they are.
If the machine already uses a proxy (HTTPS_PROXY), requests are chained to it.
"""

from __future__ import annotations

import base64
import select
import socket
import socketserver
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit


@dataclass
class Hit:
    host: str
    port: int
    method: str
    allowed: bool = True


@dataclass
class Upstream:
    host: str
    port: int
    auth: str | None = None
    no_proxy: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Upstream | None:
        url = env.get("HTTPS_PROXY") or env.get("https_proxy") or env.get("HTTP_PROXY") or env.get("http_proxy")
        if not url:
            return None
        if "://" not in url:
            url = "http://" + url
        parts = urlsplit(url)
        if parts.scheme not in ("http", "") or not parts.hostname:
            return None
        auth = None
        if parts.username:
            raw = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
            auth = base64.b64encode(raw.encode()).decode()
        no_proxy = [
            h.strip().lower() for h in (env.get("NO_PROXY") or env.get("no_proxy") or "").split(",") if h.strip()
        ]
        return cls(parts.hostname, parts.port or 80, auth, no_proxy)

    def bypass(self, host: str) -> bool:
        host = host.lower()
        for entry in self.no_proxy:
            if entry == "*":
                return True
            entry = entry.lstrip("*")
            if "/" in entry:  # CIDR ranges: only meaningful for IP literals; skip
                continue
            if entry.startswith("."):
                if host.endswith(entry) or host == entry[1:]:
                    return True
            elif host == entry or host.endswith("." + entry):
                return True
        return False


def normalize(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def split_hostport(value: str, default: int) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
        return normalize(host), int(port) if port.isdigit() else default
    if value.count(":") == 1:
        host, port = value.split(":")
        return normalize(host), int(port) if port.isdigit() else default
    return normalize(value), default


class _Handler(socketserver.StreamRequestHandler):
    server: RecordingProxy

    def handle(self) -> None:
        try:
            head = self._read_head()
        except OSError:
            return
        if not head:
            return
        first, _, rest = head.partition(b"\r\n")
        try:
            method, target, version = first.decode("latin-1").split(" ", 2)
        except ValueError:
            return
        if method.upper() == "CONNECT":
            host, port = split_hostport(target, 443)
            self._tunnel(host, port)
        else:
            self._forward(method.upper(), target, version, rest)

    def _read_head(self) -> bytes:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.connection.recv(65536)
            if not chunk:
                return b""
            data += chunk
            if len(data) > 1 << 20:
                return b""
        self._extra = data.split(b"\r\n\r\n", 1)[1]
        return data.split(b"\r\n\r\n", 1)[0]

    def _deny(self, host: str, port: int, method: str) -> bool:
        allowed = self.server.decide(host)
        self.server.record(Hit(host, port, method, allowed))
        if not allowed:
            body = f"allowmap: {host} is not on the allowlist\n".encode()
            self.connection.sendall(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
        return not allowed

    def _open(self, host: str, port: int) -> tuple[socket.socket, bytes]:
        """Connect to host:port, through the upstream proxy if there is one."""
        up = self.server.upstream
        if up and not up.bypass(host):
            sock = socket.create_connection((up.host, up.port), timeout=30)
            auth = f"Proxy-Authorization: Basic {up.auth}\r\n" if up.auth else ""
            sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n".encode())
            reply = b""
            while b"\r\n\r\n" not in reply:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                reply += chunk
            status = reply.split(b" ", 2)[1:2]
            if status != [b"200"]:
                sock.close()
                raise ConnectionError(reply.split(b"\r\n", 1)[0].decode("latin-1", "replace"))
            return sock, reply.split(b"\r\n\r\n", 1)[1]
        return socket.create_connection((host, port), timeout=30), b""

    def _tunnel(self, host: str, port: int) -> None:
        if self._deny(host, port, "CONNECT"):
            return
        try:
            remote, early = self._open(host, port)
        except (OSError, ConnectionError) as exc:
            self.connection.sendall(f"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nallowmap: {exc}\n".encode())
            return
        self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if early:
            self.connection.sendall(early)
        if self._extra:
            remote.sendall(self._extra)
        self._pipe(remote)

    def _forward(self, method: str, target: str, version: str, rest: bytes) -> None:
        parts = urlsplit(target)
        if not parts.hostname:
            return
        host, port = normalize(parts.hostname), parts.port or 80
        if self._deny(host, port, method):
            return
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        headers = [h for h in rest.split(b"\r\n") if h and not h.lower().startswith(b"proxy-")]
        request = f"{method} {path} {version}\r\n".encode() + b"\r\n".join(headers) + b"\r\n\r\n" + self._extra
        try:
            remote, _ = self._open(host, port)
        except (OSError, ConnectionError) as exc:
            self.connection.sendall(f"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nallowmap: {exc}\n".encode())
            return
        remote.sendall(request)
        self._pipe(remote)

    def _pipe(self, remote: socket.socket) -> None:
        sockets = [self.connection, remote]
        try:
            while True:
                readable, _, broken = select.select(sockets, [], sockets, 120)
                if broken or not readable:
                    return
                for s in readable:
                    data = s.recv(65536)
                    if not data:
                        return
                    (remote if s is self.connection else self.connection).sendall(data)
        except OSError:
            return
        finally:
            remote.close()


class RecordingProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        upstream: Upstream | None = None,
        decide: Callable[[str], bool] = lambda _host: True,
    ) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.upstream = upstream
        self.decide = decide
        self.hits: list[Hit] = []
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def record(self, hit: Hit) -> None:
        with self._lock:
            self.hits.append(hit)

    def __enter__(self) -> RecordingProxy:
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.shutdown()
        self.server_close()


PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "npm_config_proxy",
    "npm_config_https_proxy",
    "YARN_HTTP_PROXY",
    "YARN_HTTPS_PROXY",
    "GLOBAL_AGENT_HTTP_PROXY",
    "GLOBAL_AGENT_HTTPS_PROXY",
    "CARGO_HTTP_PROXY",
)
NO_PROXY_VARS = ("NO_PROXY", "no_proxy", "npm_config_noproxy", "GLOBAL_AGENT_NO_PROXY")


def child_env(base: dict[str, str], proxy_url: str) -> dict[str, str]:
    """Point every common proxy setting at the recording proxy."""
    env = dict(base)
    for var in PROXY_VARS:
        env[var] = proxy_url
    for var in NO_PROXY_VARS:
        env[var] = "localhost,127.0.0.1,::1"
    return env
