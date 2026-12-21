import socket
import threading
import urllib.error
import urllib.request

from allowmap.proxy import RecordingProxy, Upstream, child_env, split_hostport


def echo_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            data = conn.recv(1024)
            if data.startswith(b"GET "):
                body = b"hello"
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" + body)
            else:
                conn.sendall(b"echo:" + data)
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def connect_through(proxy_port, target):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    reply = s.recv(4096)
    return s, reply


def test_connect_tunnel_records_and_relays():
    srv = echo_server()
    port = srv.getsockname()[1]
    with RecordingProxy() as proxy:
        s, reply = connect_through(proxy.server_address[1], f"127.0.0.1:{port}")
        assert reply.startswith(b"HTTP/1.1 200")
        s.sendall(b"ping")
        assert s.recv(100) == b"echo:ping"
        s.close()
    assert [(h.host, h.port, h.method) for h in proxy.hits] == [("127.0.0.1", port, "CONNECT")]
    srv.close()


def test_plain_http_is_forwarded():
    srv = echo_server()
    port = srv.getsockname()[1]
    with RecordingProxy() as proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy.url}))
        body = opener.open(f"http://127.0.0.1:{port}/x?y=1", timeout=5).read()
    assert body == b"hello"
    assert proxy.hits[0].method == "GET"
    srv.close()


def test_refused_host_gets_403():
    with RecordingProxy(decide=lambda h: h == "ok.test") as proxy:
        _, reply = connect_through(proxy.server_address[1], "blocked.test:443")
    assert reply.startswith(b"HTTP/1.1 403")
    assert proxy.hits[0].allowed is False


def test_unreachable_host_is_still_recorded():
    with RecordingProxy() as proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy.url}))
        try:
            opener.open("http://does-not-exist.invalid/", timeout=10)
        except urllib.error.HTTPError as exc:
            assert exc.code == 502
    assert proxy.hits[0].host == "does-not-exist.invalid"


def test_chains_to_upstream_proxy():
    srv = echo_server()
    port = srv.getsockname()[1]
    with RecordingProxy() as outer:
        up = Upstream("127.0.0.1", outer.server_address[1])
        with RecordingProxy(upstream=up) as inner:
            s, reply = connect_through(inner.server_address[1], f"127.0.0.1:{port}")
            assert reply.startswith(b"HTTP/1.1 200")
            s.sendall(b"hi")
            assert s.recv(100) == b"echo:hi"
            s.close()
    assert inner.hits and outer.hits
    srv.close()


def test_upstream_from_env_and_no_proxy():
    up = Upstream.from_env(
        {
            "HTTPS_PROXY": "http://u:p%40ss@proxy.local:3128",
            "NO_PROXY": ".internal,pypi.org",
        }
    )
    assert (up.host, up.port) == ("proxy.local", 3128) and up.auth
    assert up.bypass("files.internal") and up.bypass("pypi.org") and up.bypass("www.pypi.org")
    assert not up.bypass("npmjs.org")
    assert Upstream.from_env({}) is None


def test_child_env_points_everything_at_proxy():
    env = child_env({"PATH": "/bin", "NO_PROXY": "pypi.org"}, "http://127.0.0.1:9")
    assert env["HTTPS_PROXY"] == env["https_proxy"] == env["npm_config_https_proxy"] == "http://127.0.0.1:9"
    assert env["NO_PROXY"] == "localhost,127.0.0.1,::1"


def test_split_hostport():
    assert split_hostport("Example.COM:8443", 443) == ("example.com", 8443)
    assert split_hostport("[::1]:443", 1) == ("::1", 443)
    assert split_hostport("host", 443) == ("host", 443)
