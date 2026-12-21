import struct
import subprocess
import sys

import pytest

from allowmap import trace as tr

LOG = r"""20073 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("\x32\x30\x33\x2e\x30\x2e\x31\x31\x33\x2e\x35\x33")}, 16) = 0
20073 sendmmsg(3, [{msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="\x90\x43\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04\x70\x79\x70\x69\x03\x6f\x72\x67\x00\x00\x01\x00\x01", iov_len=26}], msg_iovlen=1}, msg_len=26}], 1, MSG_NOSIGNAL) = 1
20073 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("\x31\x35\x31\x2e\x31\x30\x31\x2e\x30\x2e\x32\x32\x33")}, 16) = 0
20073 connect(4, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("\x31\x32\x37\x2e\x30\x2e\x30\x2e\x31")}, 16) = 0
"""


def dns_response(name, ip):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes(int(x) for x in ip.split("."))
    return header + q + struct.pack("!HH", 1, 1) + answer


def test_parse_dns_question_and_answer():
    name, answers = tr.parse_dns(dns_response("pypi.org", "151.101.0.223"))
    assert name == "pypi.org" and answers == {"151.101.0.223": "pypi.org"}
    assert tr.parse_dns(b"\x00" * 5) == (None, {})


def test_parse_log_names_direct_connections():
    hexed = "".join(f"\\x{b:02x}" for b in dns_response("pypi.org", "151.101.0.223"))
    log = LOG + f'20073 recvfrom(3, "{hexed}", 2048, 0, NULL, NULL) = 42\n'
    parsed = tr.parse_log(log)
    assert parsed.queries == {"pypi.org"}
    direct = tr.bypasses(parsed, {"203.0.113.53"})
    assert [(d.name, d.ip, d.port) for d in direct] == [("pypi.org", "151.101.0.223", 443)]


def test_public():
    assert tr.public("151.101.0.223") and not tr.public("127.0.0.1") and not tr.public("::1")
    assert not tr.public("not-an-ip")


@pytest.mark.skipif(not tr.strace_path(), reason="strace not available")
def test_real_strace_sees_udp_connect(tmp_path):
    log = tmp_path / "s.log"
    code = "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('192.0.2.7', 9999))"
    subprocess.run([*tr.wrapper(str(log)), sys.executable, "-c", code], check=True)
    parsed = tr.parse_log(log.read_text())
    assert any(c.ip == "192.0.2.7" and c.port == 9999 for c in parsed.connects)
