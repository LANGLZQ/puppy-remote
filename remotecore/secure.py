"""加密通道（纯标准库）：X25519 临时密钥交换 + SHAKE-256 流加密 + HMAC。

复用小狗传文件的思路并诚实说明：这是标准库自研组合，不是 TLS、
未经第三方审计；防局域网窃听/篡改，身份靠指纹核对（TOFU）。
每帧 Encrypt-then-MAC，计数器递增防重放。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import struct
from pathlib import Path

_P = 2 ** 255 - 19
_A24 = 121665
MAX_FRAME = 8 * 1024 * 1024


def x25519(private: bytes, u: int = 9) -> bytes:
    k = bytearray(private)
    if len(k) != 32:
        raise ValueError("X25519 私钥必须是 32 字节")
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def shared_secret(private: bytes, peer_pub: bytes) -> bytes:
    u = int.from_bytes(peer_pub, "little") & ((1 << 255) - 1)
    secret = x25519(private, u)
    if secret == b"\x00" * 32:
        raise ValueError("对方公钥无效")
    return secret


def hkdf(secret: bytes, info: bytes, length: int = 32,
         salt: bytes = b"puppy-remote") -> bytes:
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def fingerprint_of(pub: bytes) -> str:
    return hashlib.sha256(pub).hexdigest()[:16]


def device_code_of(pub: bytes) -> str:
    """9 位设备码（由身份公钥派生，稳定不变，像 RustDesk/向日葵设备号）。"""
    n = int.from_bytes(hashlib.sha256(b"device-code" + pub).digest()[:8],
                       "big") % 900_000_000 + 100_000_000
    s = str(n)
    return f"{s[:3]} {s[3:6]} {s[6:]}"


class Identity:
    def __init__(self, private: bytes | None = None):
        self.private = private or secrets.token_bytes(32)
        self.public = x25519(self.private)
        self.fingerprint = fingerprint_of(self.public)
        self.device_code = device_code_of(self.public)


def default_identity_path() -> Path:
    return Path.home() / ".puppy-remote" / "identity.json"


def load_or_create_identity(path: Path | None = None) -> Identity:
    path = Path(path) if path else default_identity_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return Identity(bytes.fromhex(data["private"]))
    except (OSError, ValueError, KeyError):
        pass
    identity = Identity()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"private": identity.private.hex()}),
                        encoding="utf-8")
        os.chmod(path, 0o600)
    except OSError:
        pass
    return identity


def _keystream(enc_key: bytes, counter: int, length: int) -> bytes:
    return hashlib.shake_256(b"puppy-remote-enc-v1" + enc_key
                             + counter.to_bytes(8, "big")).digest(length)


def _xor(data: bytes, stream: bytes) -> bytes:
    if not data:
        return b""
    return (int.from_bytes(data, "big")
            ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


class SecureChannel:
    """加密帧：[4B 长度][密文][32B HMAC]。"""

    def __init__(self, sock, send_enc, send_mac, recv_enc, recv_mac):
        self.sock = sock
        self._send_enc, self._send_mac = send_enc, send_mac
        self._recv_enc, self._recv_mac = recv_enc, recv_mac
        self._send_ctr = 0
        self._recv_ctr = 0
        self._buffer = bytearray()

    def send_frame(self, data: bytes) -> None:
        if len(data) > MAX_FRAME:
            raise ValueError("帧太大")
        cipher = _xor(data, _keystream(self._send_enc, self._send_ctr,
                                        len(data)))
        tag = hmac.new(self._send_mac,
                       self._send_ctr.to_bytes(8, "big")
                       + struct.pack(">I", len(cipher)) + cipher,
                       hashlib.sha256).digest()
        self._send_ctr += 1
        self.sock.sendall(struct.pack(">I", len(cipher)) + cipher + tag)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buffer) < n:
            chunk = self.sock.recv(256 * 1024)
            if not chunk:
                raise ConnectionError("对方断开了连接")
            self._buffer += chunk
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out

    def recv_frame(self) -> bytes:
        (length,) = struct.unpack(">I", self._read_exact(4))
        if length > MAX_FRAME:
            raise ConnectionError("帧长度异常，已断开")
        cipher = self._read_exact(length)
        tag = self._read_exact(32)
        expect = hmac.new(self._recv_mac,
                          self._recv_ctr.to_bytes(8, "big")
                          + struct.pack(">I", length) + cipher,
                          hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise ConnectionError("加密校验失败（篡改或不可信），已断开")
        plain = _xor(cipher, _keystream(self._recv_enc, self._recv_ctr,
                                         length))
        self._recv_ctr += 1
        return plain

    def send_msg(self, obj: dict, payload: bytes = b"") -> None:
        head = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_frame(struct.pack(">I", len(head)) + head + payload)

    def recv_msg(self) -> tuple[dict, bytes]:
        raw = self.recv_frame()
        (hlen,) = struct.unpack(">I", raw[:4])
        return json.loads(raw[4:4 + hlen].decode("utf-8")), raw[4 + hlen:]


def session_keys(shared: bytes, transcript: bytes, initiator: bool):
    material = hkdf(shared, b"session:" + hashlib.sha256(transcript).digest(),
                    length=128)
    parts = [material[i:i + 32] for i in range(0, 128, 32)]
    if initiator:
        return tuple(parts)
    return parts[2], parts[3], parts[0], parts[1]
