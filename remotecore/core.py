"""小狗远程核心：局域网发现、设备码+验证码配对、本机确认、加密会话。

安全模型（学 RustDesk/向日葵/ToDesk，防诈骗优先）：
- 被控端生成 6 位动态验证码（10 分钟过期、错 5 次锁定 5 分钟）；
- 验证码不发明文：控制端用 HMAC 证明自己知道验证码；
- 验证码对了还要被控端本机点「允许」（可设只读/权限子集）；
- 会话 X25519 临时密钥加密；身份指纹可核对；
- 无人值守固定密码默认关，开启需强密码且界面醒目警告。
不是 RustDesk 全功能：无公网中继/打洞，只做局域网直连（+手动 IP）。
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import queue
import secrets
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from . import secure
from .features import (QUALITY_PROFILES, ConnectionStats, DeviceBook,
                       FileProgress, SessionRecorder, audio_support,
                       enumerate_displays, extract_recording_frames,
                       privacy_support, quality_profile, read_recording,
                       recording_info)
from .input_inject import NullInjector, lock_screen, make_injector
from .v12 import QualityAdvisor, TransferQueue, export_log, sanitize


DISCOVERY_PORT = 47820
HOST_PORT = 47821
MAGIC = "puppy-remote/1"
MAX_CLIPBOARD = 200_000
MAX_FILE = 512 * 1024 * 1024
CHUNK = 256 * 1024
PERMISSIONS = ("view", "control", "clipboard", "files", "chat")
MAX_CHAT = 2000


# ---------- 日志 ----------
class ConnectionLog:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else \
            Path.home() / ".puppy-remote" / "connections.jsonl"
        self.entries: list[dict] = []

    def add(self, event: str, **kw) -> dict:
        # 验证码/密码等敏感键绝不进日志（导出再剔一层）
        entry = sanitize({"ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                          "event": event, **kw})
        self.entries.append(entry)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return entry

    def all_entries(self) -> list[dict]:
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            file_entries = [json.loads(x) for x in lines if x.strip()]
        except (OSError, ValueError):
            file_entries = []
        return file_entries if file_entries else list(self.entries)

    def export(self, fmt: str = "json", out: Path | None = None) -> str:
        text = export_log(self.all_entries(), fmt)
        if out:
            Path(out).parent.mkdir(parents=True, exist_ok=True)
            Path(out).write_text(text, encoding="utf-8")
        return text

    def recent(self, n: int = 50) -> list[dict]:
        if self.entries:
            return self.entries[-n:]
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            return [json.loads(x) for x in lines[-n:]]
        except (OSError, ValueError):
            return []


# ---------- 验证码 ----------
class VerificationCode:
    """动态验证码：过期、尝试上限、锁定。"""

    def __init__(self, ttl: float = 600, max_attempts: int = 5,
                 lock_seconds: float = 300, clock=time.time):
        self.ttl, self.max_attempts = ttl, max_attempts
        self.lock_seconds, self.clock = lock_seconds, clock
        self.attempts = 0
        self.locked_until = 0.0
        self.regenerate()

    def regenerate(self) -> str:
        self.code = f"{secrets.randbelow(900000) + 100000}"
        self.expires_at = self.clock() + self.ttl
        self.attempts = 0
        return self.code

    @property
    def expired(self) -> bool:
        return self.clock() > self.expires_at

    @property
    def locked(self) -> bool:
        return self.clock() < self.locked_until

    def proof_for(self, transcript: bytes) -> str:
        return hmac.new(self.code.encode(), b"proof:" + transcript,
                        hashlib.sha256).hexdigest()

    def check_proof(self, transcript: bytes, proof: str) -> tuple[bool, str]:
        if self.locked:
            return False, "尝试次数过多，已锁定，请稍后再试"
        if self.expired:
            return False, "验证码已过期，请让对方刷新验证码"
        expect = self.proof_for(transcript)
        if hmac.compare_digest(expect, proof or ""):
            self.attempts = 0
            return True, "ok"
        self.attempts += 1
        if self.attempts >= self.max_attempts:
            self.locked_until = self.clock() + self.lock_seconds
            self.regenerate()
            return False, "验证码错误次数过多，已锁定并刷新验证码"
        return False, "验证码错误"


def client_proof(code: str, transcript: bytes) -> str:
    return hmac.new(code.strip().encode(), b"proof:" + transcript,
                    hashlib.sha256).hexdigest()


# ---------- 画面 ----------
class AdaptiveQuality:
    """按发送耗时自适应帧率/画质（学 Sunshine/RustDesk 降档保流畅）。"""

    def __init__(self, fps: float = 15, quality: int = 70, scale: float = 1.0,
                 profile: str = "auto"):
        self.fps, self.quality, self.scale = fps, quality, scale
        self.profile = "auto"
        self.max_fps, self.max_quality, self.max_scale = 30, 85, 1.0
        if profile != "auto":
            self.apply_profile(profile)

    def apply_profile(self, name: str) -> dict:
        """手动档位：流畅/均衡/高清/自动，档位内仍自适应但不越上限。"""
        prof = quality_profile(name)
        self.profile = prof["name"]
        self.fps, self.quality, self.scale = (prof["fps"], prof["quality"],
                                              prof["scale"])
        self.max_fps = prof["max_fps"]
        self.max_quality = prof["max_quality"]
        self.max_scale = prof["max_scale"]
        return self.snapshot()

    def snapshot(self) -> dict:
        return {"profile": self.profile, "fps": self.fps,
                "quality": self.quality, "scale": self.scale}

    def observe(self, send_seconds: float, frame_bytes: int) -> None:
        budget = 1.0 / max(self.fps, 1)
        if send_seconds > budget * 1.5:  # 太慢：降画质/缩放/帧率
            self.quality = max(30, self.quality - 10)
            if self.quality <= 40:
                self.scale = max(0.5, round(self.scale - 0.1, 2))
            self.fps = max(5, self.fps - 2)
        elif send_seconds < budget * 0.4 and self.quality < 85:
            self.quality = min(self.max_quality, self.quality + 5)
            self.scale = min(self.max_scale, round(self.scale + 0.05, 2))
            self.fps = min(self.max_fps, self.fps + 1)


class TileEncoder:
    """分块差分：只发变化的块（静态画面近零流量，学 RustDesk 思路）。"""

    def __init__(self, tile: int = 128):
        self.tile = tile
        self._hashes: dict[tuple[int, int], str] = {}
        self._size: tuple[int, int] | None = None

    def encode(self, img) -> dict:
        """img: PIL Image。返回 {w,h,tiles:[(x,y,jpeg_bytes)]}"""
        w, h = img.size
        if self._size != (w, h):
            self._hashes.clear()
            self._size = (w, h)
        tiles = []
        for y in range(0, h, self.tile):
            for x in range(0, w, self.tile):
                box = (x, y, min(x + self.tile, w), min(y + self.tile, h))
                crop = img.crop(box)
                digest = hashlib.sha256(crop.tobytes()).hexdigest()
                if self._hashes.get((x, y)) != digest:
                    self._hashes[(x, y)] = digest
                    buf = io.BytesIO()
                    crop.convert("RGB").save(buf, "JPEG", quality=75)
                    tiles.append((x, y, buf.getvalue()))
        return {"w": w, "h": h, "tiles": tiles}

    @staticmethod
    def decode(prev, packet: dict):
        from PIL import Image
        if prev is None or prev.size != (packet["w"], packet["h"]):
            prev = Image.new("RGB", (packet["w"], packet["h"]))
        for x, y, data in packet["tiles"]:
            prev.paste(Image.open(io.BytesIO(data)), (x, y))
        return prev


def capture_screen(scale: float = 1.0, quality: int = 70, bbox=None):
    """截屏并 JPEG 编码；bbox 指定多屏中的一块。无显示时抛错诚实说明。"""
    try:
        from PIL import ImageGrab
    except ImportError as e:
        raise RuntimeError("屏幕捕获需要 Pillow：pip install Pillow") from e
    try:
        img = ImageGrab.grab(bbox=tuple(bbox) if bbox else None,
                             all_screens=bool(bbox))
    except TypeError:  # 非 Windows 的 Pillow 不支持 all_screens
        img = ImageGrab.grab(bbox=tuple(bbox) if bbox else None)
    if scale < 1.0:
        img = img.resize((max(1, int(img.width * scale)),
                          max(1, int(img.height * scale))))
    buf = io.BytesIO()
    img.convert("RGB").save(buf, "JPEG", quality=quality)
    return buf.getvalue(), img.size


def synthetic_frame(seq: int, w: int = 320, h: int = 200) -> bytes:
    """测试用合成画面（渐变+序号块），不依赖真显示器。"""
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (w, h), (30, 60, 120))
    d = ImageDraw.Draw(img)
    d.rectangle([10 + seq * 5 % 200, 10, 60 + seq * 5 % 200, 60],
                fill=(255, 180, 0))
    d.text((10, h - 30), f"frame {seq}", fill=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=80)
    return buf.getvalue()


# ---------- 剪贴板 ----------
class ClipboardSync:
    """文本剪贴板同步，哈希防回环。"""

    def __init__(self):
        self._last_hash = ""

    def should_send(self, text: str) -> bool:
        if not text or len(text) > MAX_CLIPBOARD:
            return False
        digest = hashlib.sha256(text.encode()).hexdigest()
        if digest == self._last_hash:
            return False
        self._last_hash = digest
        return True

    def received(self, text: str) -> str:
        self._last_hash = hashlib.sha256(text.encode()).hexdigest()
        return text


def safe_filename(name: str) -> str:
    base = Path(str(name).replace("\\", "/")).name.strip()
    if not base or base in (".", ".."):
        raise ValueError("文件名无效")
    return base


def unique_path(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / safe_filename(name)
    stem, suffix, i = p.stem, p.suffix, 1
    while p.exists():
        p = directory / f"{stem} ({i}){suffix}"
        i += 1
    return p


# ---------- 键鼠共享（KVM 基础） ----------
@dataclass
class KvmShare:
    """Deskflow/Synergy 式：鼠标穿过屏幕边缘切到另一台，热键切回。

    本版做边缘判定+状态机+剪贴板随切换同步；全局抓键鼠需平台权限，
    GUI 在共享窗口内捕获事件转发（诚实说明，非系统级无缝）。
    """
    layout: str = "right"  # 远程屏在本机哪侧
    active: str = "local"
    clipboard: ClipboardSync = field(default_factory=ClipboardSync)
    dead_zone_px: int = 0      # 角落死区：防点关闭按钮时误穿屏（Deskflow）
    switch_delay_ms: int = 0   # 贴边停留多久才切，防误撞（Deskflow）
    locked: bool = False       # 锁定当前屏（游戏/全屏时不穿屏）
    _edge_since: float | None = field(default=None, repr=False)

    def _hit(self, side: str, x: int, y: int, w: int, h: int) -> bool:
        dz = self.dead_zone_px
        if side in ("left", "right") and dz and (y < dz or y > h - dz):
            return False
        if side in ("top", "bottom") and dz and (x < dz or x > w - dz):
            return False
        return {"right": x >= w - 1, "left": x <= 0,
                "bottom": y >= h - 1, "top": y <= 0}.get(side, False)

    def check_edge(self, x: int, y: int, w: int, h: int,
                   now: float | None = None) -> str | None:
        """贴边切换；远程态贴对侧边切回本机。死区/延迟/锁定防误切。"""
        if self.locked:
            self._edge_since = None
            return None
        opposite = {"right": "left", "left": "right",
                    "bottom": "top", "top": "bottom"}
        side = self.layout if self.active == "local" else opposite[self.layout]
        if not self._hit(side, x, y, w, h):
            self._edge_since = None
            return None
        now = time.time() if now is None else now
        if self.switch_delay_ms:
            if self._edge_since is None:
                self._edge_since = now
                return None
            if (now - self._edge_since) * 1000 < self.switch_delay_ms:
                return None
        self._edge_since = None
        self.active = "remote" if self.active == "local" else "local"
        return self.active

    def toggle_lock(self) -> bool:
        self.locked = not self.locked
        self._edge_since = None
        return self.locked

    def hotkey_switch(self) -> str:
        self.active = "local" if self.active == "remote" else "remote"
        return self.active

    def should_forward(self) -> bool:
        return self.active == "remote"


# ---------- 发现 ----------
def discovery_packet(identity: secure.Identity, name: str, port: int) -> bytes:
    return json.dumps({"magic": MAGIC, "kind": "announce", "name": name,
                       "device_code": identity.device_code,
                       "fingerprint": identity.fingerprint,
                       "port": port}).encode()


def parse_discovery(data: bytes) -> dict | None:
    try:
        obj = json.loads(data.decode())
    except (ValueError, UnicodeDecodeError):
        return None
    if obj.get("magic") != MAGIC or obj.get("kind") not in ("announce", "query"):
        return None
    return obj


def discover(timeout: float = 2.0, port: int = DISCOVERY_PORT) -> list[dict]:
    """UDP 广播查询 + 收集应答。沙箱禁 UDP 时返回空，不报错。"""
    found: dict[str, dict] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.3)
        sock.sendto(json.dumps({"magic": MAGIC, "kind": "query"}).encode(),
                    ("255.255.255.255", port))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            obj = parse_discovery(data)
            if obj and obj["kind"] == "announce":
                obj["ip"] = addr[0]
                found[obj.get("fingerprint", addr[0])] = obj
        sock.close()
    except OSError:
        pass
    return list(found.values())


def normalize_fingerprint(fp: str) -> str:
    return "".join(str(fp or "").split()).replace(":", "").lower()

def list_shared_dir(root, rel: str = "", limit: int = 500) -> dict:
    """双栏文件浏览的被控端目录列表（学 AnyDesk/CrossDesk File Manager）：
    严格限制在共享根目录内，.. 穿越/符号链接逃逸一律拒绝；
    只返回名称/类型/大小，不返回根外绝对路径。"""
    root = Path(root).resolve()
    rel = str(rel or "").replace("\\", "/").strip("/")
    target = (root / rel).resolve() if rel else root
    if target != root and root not in target.parents:
        raise ValueError("路径超出共享目录，已拒绝")
    if not target.is_dir():
        raise ValueError("目录不存在")
    entries = []
    for child in sorted(target.iterdir(),
                        key=lambda c: (not c.is_dir(), c.name.lower())):
        try:
            is_dir = child.is_dir()
            entries.append({"name": child.name, "dir": is_dir,
                            "size": 0 if is_dir else child.stat().st_size})
        except OSError:
            continue
        if len(entries) >= limit:
            break
    return {"path": "" if target == root else
            target.relative_to(root).as_posix(),
            "entries": entries, "truncated": len(entries) >= limit}

# ---------- 会话 ----------
@dataclass
class HostConfig:
    name: str = socket.gethostname()
    port: int = HOST_PORT
    permissions: tuple = PERMISSIONS
    require_confirm: bool = True
    quality_profile: str = "auto"      # 默认画质档位
    displays: list | None = None       # None=自动枚举；测试可注入多屏
    privacy_supported: bool | None = None  # None=按平台探测
    receive_dir: Path = field(
        default_factory=lambda: Path.home() / "Downloads" / "puppy-remote")
    trusted_fingerprints: tuple = ()  # 非空=只允许名单内指纹（学 RustDesk ID 白名单）
    file_root: Path | None = None     # 文件浏览共享根，None=receive_dir
    unattended_password: str = ""  # 默认关；开启=固定密码免确认（高风险）


class RemoteHost:
    """被控端：监听、配对、本机确认、推画面、收键鼠/剪贴板/文件。"""

    def __init__(self, config: HostConfig | None = None,
                 identity: secure.Identity | None = None,
                 confirm=None, injector=None, log: ConnectionLog | None = None,
                 frame_source=None):
        self.config = config or HostConfig()
        self.identity = identity or secure.load_or_create_identity()
        self.code = VerificationCode()
        self.confirm = confirm  # callable(peer:dict)->set[str]|None 权限或拒绝
        self.injector = injector if injector is not None else make_injector()
        self.log = log or ConnectionLog()
        self.frame_source = frame_source  # callable(seq)->(jpeg,(w,h)) 测试注入
        self.clipboard = ClipboardSync()
        self.received_clipboard: list[str] = []
        self.received_chats: list[dict] = []
        self._channel = None
        self._peer_name = ""
        self.received_files: list[Path] = []
        self._srv: socket.socket | None = None
        self._stop = threading.Event()
        self._session_sock: socket.socket | None = None
        self._discovery_stop = threading.Event()
        self.displays = (self.config.displays
                         if self.config.displays is not None
                         else enumerate_displays())
        self.selected_display = 0
        self.privacy_on = False
        self.peer_recording = False
        self.session_stats = ConnectionStats()
        self.quality_state: dict = {}
        self.on_privacy_change = None  # GUI 回调：本地黑屏窗口开关

    @property
    def device_code(self) -> str:
        return self.identity.device_code

    def privacy_available(self) -> tuple[bool, str]:
        if self.config.privacy_supported is not None:
            return (bool(self.config.privacy_supported),
                    "测试注入" if self.config.privacy_supported
                    else "配置禁用隐私屏")
        return privacy_support()

    def set_privacy(self, on: bool, source: str = "local") -> tuple[bool, str]:
        """隐私屏基础：本地黑屏（GUI 覆盖窗口+捕获排除），远端画面继续。
        平台不支持时诚实拒绝，绝不假黑屏。断开会话自动关闭。"""
        if on:
            ok, reason = self.privacy_available()
            if not ok:
                return False, reason
        self.privacy_on = bool(on)
        self.log.add("privacy_on" if on else "privacy_off", source=source)
        if self.on_privacy_change:
            try:
                self.on_privacy_change(self.privacy_on)
            except Exception:
                pass
        return True, "隐私屏已开启" if on else "隐私屏已关闭"

    def display_by_index(self, index: int) -> dict | None:
        for d in self.displays:
            if d.get("index") == index:
                return d
        return None

    def start(self) -> int:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("0.0.0.0", self.config.port))
        self._srv.listen(4)
        self._srv.settimeout(0.5)
        self.config.port = self._srv.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        threading.Thread(target=self._discovery_loop, daemon=True).start()
        self.log.add("host_start", device_code=self.device_code,
                     port=self.config.port)
        return self.config.port

    def stop(self) -> None:
        self._stop.set()
        self._discovery_stop.set()
        self.disconnect_session()
        if self._srv:
            try:
                self._srv.close()
            except OSError:
                pass

    def disconnect_session(self) -> None:
        if self._session_sock:
            try:
                self._session_sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._session_sock = None
            self.log.add("session_disconnected_by_host")

    def _discovery_loop(self) -> None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", DISCOVERY_PORT))
            sock.settimeout(0.5)
        except OSError:
            return
        while not self._discovery_stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            obj = parse_discovery(data)
            if obj and obj["kind"] == "query":
                try:
                    sock.sendto(discovery_packet(self.identity,
                                                 self.config.name,
                                                 self.config.port), addr)
                except OSError:
                    pass
        sock.close()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._srv.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn, addr),
                             daemon=True).start()

    @staticmethod
    def _send_line(sock, obj: dict) -> None:
        sock.sendall(json.dumps(obj).encode() + b"\n")

    @staticmethod
    def _recv_line(sock, limit: int = 65536) -> dict:
        buf = b""
        while b"\n" not in buf and len(buf) < limit:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("对方断开")
            buf += chunk
        return json.loads(buf.split(b"\n")[0].decode())

    def _handle(self, conn: socket.socket, addr) -> None:
        conn.settimeout(30)
        try:
            hello = self._recv_line(conn)
            if hello.get("magic") != MAGIC:
                self._send_line(conn, {"ok": False, "error": "协议不匹配"})
                return
            eph_priv = secrets.token_bytes(32)
            eph_pub = secure.x25519(eph_priv)
            nonce = secrets.token_hex(16)
            self._send_line(conn, {
                "magic": MAGIC, "name": self.config.name,
                "device_code": self.device_code,
                "fingerprint": self.identity.fingerprint,
                "identity_pub": self.identity.public.hex(),
                "eph_pub": eph_pub.hex(), "nonce": nonce,
                "displays": self.displays,
                "quality_profiles": list(QUALITY_PROFILES),
                "privacy_supported": self.privacy_available()[0],
                "audio": audio_support(),
                "features": ["quality", "multi_display", "recording",
                             "privacy", "stats", "file_resume",
                             "chat", "file_list"]})
            auth = self._recv_line(conn)
            transcript = (nonce + hello.get("name", "")
                          + auth.get("identity_pub", "")).encode()
            # 验证码证明 或 无人值守固定密码证明
            ok, reason = self.code.check_proof(transcript,
                                               auth.get("proof", ""))
            unattended = False
            if not ok and self.config.unattended_password:
                expect = client_proof(self.config.unattended_password,
                                      transcript)
                if hmac.compare_digest(expect, auth.get("proof", "")):
                    ok, unattended = True, True
            if not ok:
                self.log.add("auth_rejected", ip=addr[0], reason=reason,
                             peer=hello.get("name"))
                self._send_line(conn, {"ok": False, "error": reason})
                return
            # 指纹由对方身份公钥派生校验，不信任自报值（防冒充可信设备）
            try:
                peer_fp = secure.fingerprint_of(
                    bytes.fromhex(auth.get("identity_pub", "")))
            except ValueError:
                peer_fp = ""
            peer = {"name": hello.get("name", "未知设备"), "ip": addr[0],
                    "fingerprint": peer_fp,
                    "requested": auth.get("permissions", list(PERMISSIONS))}
            trusted = {normalize_fingerprint(f) for f in
                       self.config.trusted_fingerprints if str(f).strip()}
            if trusted and normalize_fingerprint(peer_fp) not in trusted:
                self.log.add("trusted_rejected", ip=addr[0],
                             peer=peer["name"], fingerprint=peer_fp)
                self._send_line(conn, {"ok": False, "error":
                    "不在被控端可信设备名单内，连接已拒绝"})
                return
            granted = set(self.config.permissions)
            if self.config.require_confirm and not unattended:
                if self.confirm is None:
                    granted = None  # 无确认通道=拒绝，安全默认
                else:
                    granted = self.confirm(peer)
                if not granted:
                    self.log.add("confirm_rejected", **peer)
                    self._send_line(conn, {"ok": False,
                                           "error": "对方拒绝了连接"})
                    return
                granted = set(granted) & set(self.config.permissions)
            shared = secure.shared_secret(
                eph_priv, bytes.fromhex(auth["eph_pub"]))
            keys = secure.session_keys(shared, transcript, initiator=False)
            channel = secure.SecureChannel(conn, *keys)
            self._send_line(conn, {"ok": True,
                                   "permissions": sorted(granted)})
            self._session_sock = conn
            self._channel = channel
            self._peer_name = peer["name"]
            self.log.add("session_start", permissions=sorted(granted),
                         unattended=unattended, **peer)
            self._session(channel, granted)
            if self.privacy_on:
                self.set_privacy(False, source="session_end")
            self.peer_recording = False
            self._channel = None
            self.log.add("session_end", peer=peer["name"])
        except (OSError, ValueError, KeyError, ConnectionError) as e:
            self.log.add("session_error", ip=addr[0], error=str(e)[:200])
        finally:
            try:
                conn.close()
            except OSError:
                pass
            if self._session_sock is conn:
                self._session_sock = None

    def send_chat(self, text: str) -> bool:
        """被控端在已确认会话内回消息（学 AnyDesk/TeamViewer 会话聊天）。
        聊天内容不落盘、不进日志。"""
        text = str(text or "").strip()[:MAX_CHAT]
        if not text or self._channel is None:
            return False
        self._channel.send_msg({"type": "chat",
                                "from": self.config.name},
                               text.encode())
        return True

    def _session(self, channel: secure.SecureChannel, granted: set) -> None:
        quality = AdaptiveQuality(profile=self.config.quality_profile)
        self.quality_state = quality.snapshot()
        self.session_stats = ConnectionStats()
        seq = 0
        channel.sock.settimeout(0.2)
        last_frame = 0.0
        while not self._stop.is_set():
            now = time.time()
            if "view" in granted and now - last_frame >= 1.0 / quality.fps:
                last_frame = now
                try:
                    disp = self.display_by_index(self.selected_display) or {}
                    if self.frame_source:
                        jpeg, size = self.frame_source(seq)
                    else:
                        jpeg, size = capture_screen(
                            quality.scale, quality.quality,
                            bbox=disp.get("bbox"))
                    t0 = time.time()
                    channel.send_msg(
                        {"type": "frame", "seq": seq,
                         "w": size[0], "h": size[1],
                         "display": self.selected_display,
                         "profile": quality.profile,
                         "privacy": self.privacy_on}, jpeg)
                    self.session_stats.record_frame(len(jpeg))
                    quality.observe(time.time() - t0, len(jpeg))
                    self.quality_state = quality.snapshot()
                    seq += 1
                except (RuntimeError, OSError):
                    pass  # 无显示器时只做剪贴板/文件
            try:
                msg, payload = channel.recv_msg()
            except socket.timeout:
                continue
            kind = msg.get("type")
            if kind == "disconnect":
                break
            if kind == "ping":
                channel.send_msg({"type": "pong", "seq": msg.get("seq"),
                                  "host_stats": self.session_stats.snapshot()})
            elif kind == "quality":
                if "view" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予看画面权限，不能调画质"})
                else:
                    try:
                        state = quality.apply_profile(msg.get("profile", ""))
                        self.quality_state = state
                        channel.send_msg({"type": "quality_ack", **state})
                    except ValueError as e:
                        channel.send_msg({"type": "error", "error": str(e)})
            elif kind == "select_display":
                if "view" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予看画面权限，不能切屏"})
                else:
                    disp = self.display_by_index(msg.get("index"))
                    if disp is None:
                        channel.send_msg(
                            {"type": "error",
                             "error": f"没有这块显示器：{msg.get('index')}"})
                    else:
                        self.selected_display = disp["index"]
                        channel.send_msg({"type": "display_ack",
                                          "display": disp})
            elif kind == "privacy":
                # 控制端请求开隐私屏需控制权限；被控端本地随时可关
                if msg.get("on") and "control" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予控制权限，不能开隐私屏"})
                else:
                    ok, reason = self.set_privacy(bool(msg.get("on")),
                                                  source="remote")
                    channel.send_msg({"type": "privacy_ack", "ok": ok,
                                      "on": self.privacy_on,
                                      "error": "" if ok else reason})
            elif kind == "recording_notice":
                self.peer_recording = bool(msg.get("on"))
                self.log.add("peer_recording_on" if self.peer_recording
                             else "peer_recording_off")
                channel.send_msg({"type": "recording_ack",
                                  "on": self.peer_recording})
            elif kind == "audio_request":
                channel.send_msg({"type": "error",
                                  "error": audio_support()["reason"]})
            elif kind == "input":
                if "control" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "只读模式：未授予控制权限"})
                else:
                    try:
                        self.injector.apply(msg.get("event", {}))
                    except Exception as e:
                        channel.send_msg({"type": "error", "error": str(e)})
            elif kind == "clipboard":
                if "clipboard" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予剪贴板权限"})
                else:
                    text = payload.decode("utf-8", "replace")[:MAX_CLIPBOARD]
                    self.received_clipboard.append(
                        self.clipboard.received(text))
                    channel.send_msg({"type": "clipboard_ack"})
            elif kind == "file":
                if "files" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予文件权限"})
                    continue
                self._receive_file(channel, msg)
            elif kind == "chat":
                if "chat" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予会话聊天权限"})
                else:
                    text = payload.decode("utf-8", "replace")[:MAX_CHAT]
                    if text.strip():
                        self.received_chats.append(
                            {"from": self._peer_name, "text": text,
                             "ts": time.strftime("%H:%M:%S")})
                        # 日志只记字数，绝不记聊天内容
                        self.log.add("chat_received", chars=len(text))
                    channel.send_msg({"type": "chat_ack"})
            elif kind == "file_list":
                if "files" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予文件权限，不能浏览目录"})
                else:
                    try:
                        root = self.config.file_root or \
                            self.config.receive_dir
                        Path(root).mkdir(parents=True, exist_ok=True)
                        listing = list_shared_dir(root, msg.get("path", ""))
                        channel.send_msg({"type": "file_list_ack",
                                          **listing})
                    except (ValueError, OSError) as e:
                        channel.send_msg({"type": "error", "error": str(e)})
            elif kind == "lock":
                if "control" not in granted:
                    channel.send_msg({"type": "error",
                                      "error": "未授予控制权限，不能锁屏"})
                else:
                    try:
                        lock_screen()
                        channel.send_msg({"type": "locked"})
                    except Exception as e:
                        channel.send_msg({"type": "error", "error": str(e)})

    def _receive_file(self, channel, msg: dict) -> None:
        """收文件：先握手告知断点偏移，再收剩余部分。

        中断时保留 .part+元数据（同名+同 SHA-256+同大小才续），
        重连重发同一文件自动续传；完整 SHA-256 校验通过才落正式名，
        同名不覆盖。续传不绕过权限：进这里前已查 files 权限。
        """
        size = int(msg.get("size", 0))
        if size < 0 or size > MAX_FILE:
            channel.send_msg({"type": "error", "error": "文件太大或无效"})
            return
        name = safe_filename(msg["name"])
        receive_dir = Path(self.config.receive_dir)
        part_dir = receive_dir / ".puppy-part"
        part_dir.mkdir(parents=True, exist_ok=True)
        part = part_dir / (name + ".part")
        meta_path = part_dir / (name + ".json")
        offset = 0
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        if (part.exists() and meta.get("sha256") == msg.get("sha256")
                and meta.get("size") == size):
            offset = min(part.stat().st_size, size)
        else:
            part.unlink(missing_ok=True)
            offset = 0
        meta_path.write_text(json.dumps(
            {"name": name, "size": size, "sha256": msg.get("sha256")}),
            encoding="utf-8")
        channel.send_msg({"type": "file_ready", "offset": offset,
                          "resumed": offset > 0, "size": size})
        remaining = size - offset
        try:
            with part.open("ab" if offset else "wb") as f:
                while remaining > 0:
                    chunk_msg, payload = channel.recv_msg()
                    if chunk_msg.get("type") != "file_chunk":
                        raise ConnectionError("文件传输中断")
                    payload = payload[:remaining]
                    f.write(payload)
                    remaining -= len(payload)
        except Exception:
            got = part.stat().st_size if part.exists() else 0
            self.log.add("file_interrupted", name=name, received=got,
                         size=size)
            raise
        digest = hashlib.sha256()
        with part.open("rb") as f:
            for chunk in iter(lambda: f.read(CHUNK), b""):
                digest.update(chunk)
        if digest.hexdigest() != msg.get("sha256"):
            part.unlink(missing_ok=True)
            meta_path.unlink(missing_ok=True)
            channel.send_msg({"type": "error",
                              "error": "文件校验失败已删除，请重发"})
            return
        path = unique_path(receive_dir, name)
        part.replace(path)
        meta_path.unlink(missing_ok=True)
        self.received_files.append(path)
        self.log.add("file_received", name=path.name, size=size,
                     resumed_from=offset)
        channel.send_msg({"type": "file_ack", "name": path.name,
                          "size": size, "resumed_from": offset})


class RemoteClient:
    """控制端：输设备码/IP+验证码连接，收画面，发键鼠/剪贴板/文件。

    v1.1：后台读线程统一收消息并分发——画面帧只保留最新几帧（防积压）、
    文件握手/确认直达等待者、其余进收件箱；统计与录制在读线程里做，
    界面卡顿也不丢统计。验证码只用于本次配对证明，绝不落盘。
    """

    def __init__(self, identity: secure.Identity | None = None,
                 name: str = socket.gethostname(),
                 device_book: DeviceBook | None = None,
                 log: ConnectionLog | None = None):
        self.identity = identity or secure.load_or_create_identity()
        self.name = name
        self.channel: secure.SecureChannel | None = None
        self.permissions: set = set()
        self.peer: dict = {}
        self.clipboard = ClipboardSync()
        self.received_chats: list[dict] = []
        self.stats = ConnectionStats()
        self.device_book = device_book
        self.log = log
        self.advisor = QualityAdvisor()
        self.transfer_queue = TransferQueue()
        self.recorder: SessionRecorder | None = None
        self._lock = threading.Lock()
        self._inbox: queue.Queue = queue.Queue()
        self._frames: deque = deque(maxlen=3)
        self._frames_cond = threading.Condition()
        self._file_waiter: queue.Queue | None = None
        self._reader: threading.Thread | None = None
        self._closed = threading.Event()
        self._ping_sent: dict = {}

    def connect(self, ip: str, code: str, port: int = HOST_PORT,
                permissions=PERMISSIONS, timeout: float = 15) -> dict:
        """连接尝试自动记最近设备+日志（不记验证码）；成功/失败都记，
        但不改变验证码 HMAC 证明与被控端本机确认的原流程。"""
        try:
            info = self._connect_once(ip, code, port=port,
                                      permissions=permissions,
                                      timeout=timeout)
        except Exception as e:
            if self.device_book is not None:
                self.device_book.record_attempt(ip=ip, result="failed")
            if self.log is not None:
                self.log.add("connect_failed", ip=ip, result="failed",
                             error=str(e)[:200])
            raise
        if self.log is not None:
            self.log.add("connect_success", ip=ip, result="success",
                         name=info["peer"].get("name", ""),
                         device_code=info["peer"].get("device_code", ""),
                         fingerprint=info["peer"].get("fingerprint", ""),
                         permissions=info["permissions"])
        return info

    def _connect_once(self, ip: str, code: str, port: int = HOST_PORT,
                      permissions=PERMISSIONS, timeout: float = 15) -> dict:
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.settimeout(timeout)
        RemoteHost._send_line(sock, {"magic": MAGIC, "name": self.name})
        hello = RemoteHost._recv_line(sock)
        if hello.get("magic") != MAGIC:
            raise ConnectionError("对方不是小狗远程")
        # 校验被控端指纹确由其身份公钥派生，防冒充
        try:
            derived = secure.fingerprint_of(
                bytes.fromhex(hello.get("identity_pub", "")))
        except ValueError:
            derived = ""
        if derived and hello.get("fingerprint") and \
                normalize_fingerprint(derived) != \
                normalize_fingerprint(hello["fingerprint"]):
            sock.close()
            raise PermissionError("对方指纹与身份公钥不一致，疑似冒充，已拒绝")
        eph_priv = secrets.token_bytes(32)
        transcript = (hello["nonce"] + self.name
                      + self.identity.public.hex()).encode()
        RemoteHost._send_line(sock, {
            "identity_pub": self.identity.public.hex(),
            "fingerprint": self.identity.fingerprint,
            "eph_pub": secure.x25519(eph_priv).hex(),
            "proof": client_proof(code, transcript),
            "permissions": list(permissions)})
        reply = RemoteHost._recv_line(sock)
        if not reply.get("ok"):
            sock.close()
            raise PermissionError(reply.get("error", "连接被拒绝"))
        shared = secure.shared_secret(eph_priv,
                                      bytes.fromhex(hello["eph_pub"]))
        keys = secure.session_keys(shared, transcript, initiator=True)
        self.channel = secure.SecureChannel(sock, *keys)
        self.permissions = set(reply.get("permissions", []))
        self.peer = hello
        self.stats = ConnectionStats()
        self._closed.clear()
        sock.settimeout(None)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        if self.device_book is not None:
            self.device_book.remember(
                name=hello.get("name", ""), ip=ip,
                device_code=hello.get("device_code", ""),
                fingerprint=hello.get("fingerprint", ""))
        return {"peer": hello, "permissions": sorted(self.permissions)}

    def _read_loop(self) -> None:
        try:
            while not self._closed.is_set() and self.channel:
                msg, payload = self.channel.recv_msg()
                kind = msg.get("type")
                if kind == "frame":
                    self.stats.record_frame(len(payload), seq=msg.get("seq"))
                    self.advisor.record_frame(len(payload), seq=msg.get("seq"))
                    if self.recorder:
                        self.recorder.record(payload)
                    with self._frames_cond:
                        self._frames.append((msg, payload))
                        self._frames_cond.notify_all()
                elif kind == "pong":
                    sent = self._ping_sent.pop(msg.get("seq"), None)
                    if sent is not None:
                        self.stats.record_rtt((time.time() - sent) * 1000)
                        self.advisor.record_rtt((time.time() - sent) * 1000)
                    self._inbox.put((msg, payload))
                elif kind in ("file_ready", "file_ack") and self._file_waiter:
                    self._file_waiter.put((msg, payload))
                    if kind == "file_ack":
                        self._inbox.put((msg, payload))  # 界面也能看到完成
                elif kind == "display_ack":
                    with self._frames_cond:
                        self._frames.clear()  # 切屏后丢弃旧屏待显示帧
                    self._inbox.put((msg, payload))
                elif kind == "chat":
                    text = payload.decode("utf-8", "replace")[:MAX_CHAT]
                    self.received_chats.append(
                        {"from": msg.get("from", ""), "text": text,
                         "ts": time.strftime("%H:%M:%S")})
                    self._inbox.put((msg, payload))
                elif kind == "error" and self._file_waiter:
                    self._file_waiter.put((msg, payload))
                else:
                    self._inbox.put((msg, payload))
        except Exception:
            pass
        finally:
            self._closed.set()
            with self._frames_cond:
                self._frames_cond.notify_all()
            if self._file_waiter:
                self._file_waiter.put(({"type": "error",
                                        "error": "连接已断开"}, b""))

    def _send(self, msg: dict, payload: bytes = b"") -> None:
        if not self.channel:
            raise ConnectionError("未连接")
        with self._lock:
            self.channel.send_msg(msg, payload)

    def recv(self, timeout: float = 5) -> tuple[dict, bytes]:
        """优先取非画面消息（确认/错误不被画面淹没），其次最新画面帧。"""
        deadline = time.time() + timeout
        while True:
            try:
                return self._inbox.get_nowait()
            except queue.Empty:
                pass
            with self._frames_cond:
                if self._frames:
                    return self._frames.popleft()
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise socket.timeout("接收超时")
                self._frames_cond.wait(min(remaining, 0.2))
            if self._closed.is_set() and self._inbox.empty():
                with self._frames_cond:
                    if self._frames:
                        return self._frames.popleft()
                raise ConnectionError("连接已断开")

    def send_input(self, event: dict) -> None:
        self._send({"type": "input", "event": event})

    def send_chat(self, text: str) -> bool:
        """会话聊天（需被控端授予 chat 权限；内容不落盘）。"""
        text = str(text or "").strip()
        if not text:
            return False
        if len(text) > MAX_CHAT:
            raise ValueError(f"聊天消息超过 {MAX_CHAT} 字上限")
        self._send({"type": "chat"}, text.encode())
        return True

    def list_remote_files(self, path: str = "", timeout: float = 10) -> dict:
        """浏览被控端共享目录（需 files 权限；根外路径对方会拒绝）。"""
        self._send({"type": "file_list", "path": path})
        deadline = time.time() + timeout
        stash = []
        try:
            while time.time() < deadline:
                msg, payload = self.recv(
                    timeout=max(0.5, deadline - time.time()))
                if msg.get("type") == "file_list_ack":
                    return msg
                if msg.get("type") == "error":
                    raise PermissionError(msg.get("error", "目录浏览被拒绝"))
                stash.append((msg, payload))
            raise TimeoutError("目录浏览超时")
        finally:
            for item in stash:
                self._inbox.put(item)

    def send_clipboard(self, text: str) -> bool:
        if not self.clipboard.should_send(text):
            return False
        self._send({"type": "clipboard"}, text.encode())
        return True

    # ----- v1.1 会话控制 -----
    def set_quality(self, profile: str) -> None:
        quality_profile(profile)  # 本地先校验，非法档位不发
        self._send({"type": "quality", "profile": profile})

    def select_display(self, index: int) -> None:
        self._send({"type": "select_display", "index": int(index)})

    def set_privacy(self, on: bool) -> None:
        self._send({"type": "privacy", "on": bool(on)})

    def request_audio(self) -> None:
        self._send({"type": "audio_request"})

    def start_recording(self, path: Path) -> dict:
        if self.recorder:
            raise RuntimeError("已在录制中")
        self.recorder = SessionRecorder(Path(path),
                                        peer=self.peer.get("name", ""))
        try:
            self._send({"type": "recording_notice", "on": True})
        except (ConnectionError, OSError):
            pass
        return {"path": str(path), "recording": True}

    def stop_recording(self) -> dict:
        if not self.recorder:
            return {"recording": False, "frames": 0}
        info = self.recorder.close()
        self.recorder = None
        try:
            self._send({"type": "recording_notice", "on": False})
        except (ConnectionError, OSError):
            pass
        return {"recording": False, **info}

    def send_file(self, path: Path, progress_cb=None) -> dict:
        """发文件：进度回调 + 断点续传握手（对方已收部分不重发）。"""
        path = Path(path)
        data_hash = hashlib.sha256()
        size = path.stat().st_size
        if size > MAX_FILE:
            raise ValueError("文件超过 512MB 上限")
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(CHUNK), b""):
                data_hash.update(chunk)
        waiter: queue.Queue = queue.Queue()
        self._file_waiter = waiter
        try:
            self._send({"type": "file", "name": path.name, "size": size,
                        "sha256": data_hash.hexdigest()})
            msg, _ = waiter.get(timeout=30)
            if msg.get("type") == "error":
                raise PermissionError(msg.get("error", "对方拒绝接收文件"))
            offset = int(msg.get("offset", 0))
            if offset < 0 or offset > size:
                raise ConnectionError("对方返回的断点偏移无效")
            progress = FileProgress(size, already=offset)
            if progress_cb:
                progress_cb(progress.snapshot())
            with path.open("rb") as f:
                f.seek(offset)
                for chunk in iter(lambda: f.read(CHUNK), b""):
                    self._send({"type": "file_chunk"}, chunk)
                    snap = progress.advance(len(chunk))
                    if progress_cb:
                        progress_cb(snap)
            msg, _ = waiter.get(timeout=600)
            if msg.get("type") == "error":
                raise ConnectionError(
                    msg.get("error", "文件传输失败")
                    + "；重连后重发同一文件可断点续传")
            return {"name": msg.get("name", path.name), "size": size,
                    "resumed_from": offset,
                    "percent": 100.0}
        finally:
            self._file_waiter = None

    def send_files_queued(self, paths, progress_cb=None) -> list[dict]:
        """多文件入队顺序真发送（暂停/取消/重试见 TransferQueue）。"""
        for path in paths:
            self.transfer_queue.enqueue(Path(path))
        return self.transfer_queue.run_all(
            lambda p, cb: self.send_file(p, progress_cb=cb),
            progress_cb=progress_cb)

    def quality_advice(self, current: str = "balanced") -> dict:
        return self.advisor.recommend(current)

    def ping(self) -> None:
        seq = int(time.time() * 1000)
        self._ping_sent[seq] = time.time()
        self._send({"type": "ping", "seq": seq})

    def lock_remote(self) -> None:
        self._send({"type": "lock"})

    def disconnect(self) -> None:
        if self.recorder:
            self.stop_recording()
        try:
            self._send({"type": "disconnect"})
        except (ConnectionError, OSError):
            pass
        self._closed.set()
        if self.channel:
            try:
                self.channel.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.channel.sock.close()
            except OSError:
                pass
            self.channel = None
