"""Framing over TCP: each frame is a 4-byte big-endian length followed by UTF-8 JSON.

TCP is a byte stream, so one recv() is not one message; the length prefix
lets the receiver read exactly one frame at a time.
"""

import base64
import json
import socket
import struct

MAX_FRAME = 1 << 20  # 1 MiB


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def send_frame(sock: socket.socket, frame: dict) -> None:
    body = json.dumps(frame).encode()
    sock.sendall(struct.pack(">I", len(body)) + body)


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:git 
            return None
        buf += chunk
    return buf


def recv_frame(sock: socket.socket) -> dict | None:
    """Returns the next frame, or None when the peer closed the connection."""
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME:
        raise ValueError(f"frame too large ({length} bytes)")
    body = _recv_exact(sock, length)
    if body is None:
        return None
    return json.loads(body)
