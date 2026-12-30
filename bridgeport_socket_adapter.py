from __future__ import annotations
import json
import os
import socket
import struct
from pathlib import Path
from typing import Any, Dict

MAX_FRAME_BYTES = 65536
HDR_STRUCT = struct.Struct("!I")


def send_frame(conn: socket.socket, obj: Dict[str, Any]) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_FRAME_BYTES:
        raise ValueError("frame_too_large")
    conn.sendall(HDR_STRUCT.pack(len(data)) + data)


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected_eof")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(conn: socket.socket) -> Dict[str, Any]:
    hdr = recv_exact(conn, HDR_STRUCT.size)
    (length,) = HDR_STRUCT.unpack(hdr)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ValueError("invalid_frame_length")
    body = recv_exact(conn, length)
    return json.loads(body.decode("utf-8"))


class LocalSocketBrokerAdapter:
    name = "local_socket"

    def __init__(self, endpoint: str, use_unix: bool = True, timeout: float = 5.0) -> None:
        self.endpoint = endpoint
        self.use_unix = use_unix
        self.timeout = timeout

    def execute(self, action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self.use_unix:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect(self.endpoint)
        else:
            host, port_s = self.endpoint.rsplit(":", 1)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, int(port_s)))
        with sock:
            send_frame(sock, {"action": action, "payload": payload})
            return recv_frame(sock)


def bind_unix_socket_0660(sock_path: str) -> socket.socket:
    path = Path(sock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    os.chmod(path, 0o660)
    srv.listen(16)
    return srv


def bind_loopback_tcp(host: str = "127.0.0.1", port: int = 0) -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(16)
    return srv