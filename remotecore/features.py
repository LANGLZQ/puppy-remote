"""v1.1 新增能力：画质档位、多显示器、连接统计、会话录制、
常用设备/最近连接、文件进度、隐私屏/远程声音能力探测。

诚实原则：做不到的（真·黑掉物理屏需虚拟显示驱动、系统声音回环
捕获需平台音频 API+编解码）明确返回不可用原因，绝不假装成功。
"""
from __future__ import annotations

import json
import platform
import re
import shutil
import struct
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

# ---------- 画质档位（学 TeamViewer/AnyDesk 优化速度/均衡/优化画质） ----------
QUALITY_PROFILES = {
    "auto":     {"label": "自动", "fps": 15, "quality": 70, "scale": 1.0,
                 "max_fps": 30, "max_quality": 85, "max_scale": 1.0},
    "smooth":   {"label": "流畅", "fps": 20, "quality": 45, "scale": 0.6,
                 "max_fps": 24, "max_quality": 55, "max_scale": 0.75},
    "balanced": {"label": "均衡", "fps": 15, "quality": 70, "scale": 0.85,
                 "max_fps": 20, "max_quality": 78, "max_scale": 0.9},
    "hd":       {"label": "高清", "fps": 10, "quality": 90, "scale": 1.0,
                 "max_fps": 15, "max_quality": 92, "max_scale": 1.0},
}


def quality_profile(name: str) -> dict:
    key = str(name or "auto").strip().lower()
    aliases = {"流畅": "smooth", "均衡": "balanced", "高清": "hd",
               "自动": "auto", "speed": "smooth", "quality": "hd"}
    key = aliases.get(key, key)
    if key not in QUALITY_PROFILES:
        raise ValueError(f"未知画质档位：{name}（可选 auto/smooth/balanced/hd）")
    return {"name": key, **QUALITY_PROFILES[key]}


# ---------- 多显示器枚举 ----------
def parse_xrandr(text: str) -> list[dict]:
    """解析 `xrandr --query` 输出（纯函数，可测）。"""
    displays = []
    for line in text.splitlines():
        m = re.match(r"^(\S+) connected( primary)? (\d+)x(\d+)\+(\d+)\+(\d+)",
                     line)
        if not m:
            continue
        name, primary, w, h, x, y = m.groups()
        w, h, x, y = int(w), int(h), int(x), int(y)
        displays.append({"index": len(displays), "name": name,
                         "bbox": [x, y, x + w, y + h],
                         "width": w, "height": h,
                         "primary": bool(primary), "selectable": True})
    return displays


def _windows_displays() -> list[dict]:
    import ctypes
    from ctypes import wintypes

    class RECT(ctypes.Structure):
        _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                    ("right", wintypes.LONG), ("bottom", wintypes.LONG)]

    class MONITORINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", RECT),
                    ("rcWork", RECT), ("dwFlags", wintypes.DWORD)]

    found: list[dict] = []
    proc_type = ctypes.WINFUNCTYPE(
        wintypes.BOOL, wintypes.HMONITOR, wintypes.HDC,
        ctypes.POINTER(RECT), wintypes.LPARAM)

    def cb(hmon, _hdc, _rect, _lparam):
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        if ctypes.windll.user32.GetMonitorInfoW(hmon, ctypes.byref(info)):
            r = info.rcMonitor
            found.append({"index": len(found),
                          "name": f"显示器 {len(found) + 1}",
                          "bbox": [r.left, r.top, r.right, r.bottom],
                          "width": r.right - r.left,
                          "height": r.bottom - r.top,
                          "primary": bool(info.dwFlags & 1),
                          "selectable": True})
        return True

    ctypes.windll.user32.EnumDisplayMonitors(None, None, proc_type(cb), 0)
    return found


def enumerate_displays() -> list[dict]:
    """枚举画面源。能拿到每块屏坐标的平台可真正只截一块屏；
    拿不到时诚实退回「主显示器（全屏）」单源，不假装多屏。"""
    system = platform.system()
    displays: list[dict] = []
    try:
        if system == "Windows":
            displays = _windows_displays()
        elif system == "Linux" and shutil.which("xrandr"):
            out = subprocess.run(["xrandr", "--query"], capture_output=True,
                                 text=True, timeout=3)
            displays = parse_xrandr(out.stdout)
    except Exception:
        displays = []
    if not displays:
        note = {"Darwin": "macOS 本版未枚举多屏坐标，只截主屏",
                "Linux": "未检测到 xrandr（Wayland/无显示），只截全屏"}.get(
                    system, "未能枚举多屏，只截全屏")
        return [{"index": 0, "name": "主显示器（全屏）", "bbox": None,
                 "primary": True, "selectable": True, "note": note}]
    if len(displays) > 1:
        xs = [d["bbox"][0] for d in displays]
        ys = [d["bbox"][1] for d in displays]
        xe = [d["bbox"][2] for d in displays]
        ye = [d["bbox"][3] for d in displays]
        displays.append({"index": -1, "name": "全部显示器",
                         "bbox": [min(xs), min(ys), max(xe), max(ye)],
                         "width": max(xe) - min(xs),
                         "height": max(ye) - min(ys),
                         "primary": False, "selectable": True})
    return displays


# ---------- 连接质量统计（学 Moonlight/Sunshine 性能浮层） ----------
class ConnectionStats:
    """帧率/带宽/RTT/抖动统计，时钟可注入便于测试。"""

    def __init__(self, clock=time.time, window: float = 5.0):
        self.clock, self.window = clock, window
        self._frames: deque = deque()       # (ts, bytes)
        self._rtts: deque = deque(maxlen=50)
        self.total_frames = 0
        self.total_bytes = 0
        self.dropped_frames = 0
        self._last_seq = None
        self.started_at = clock()

    def record_frame(self, nbytes: int, ts: float | None = None,
                     seq: int | None = None) -> None:
        ts = self.clock() if ts is None else ts
        if seq is not None:
            if self._last_seq is not None and seq > self._last_seq + 1:
                self.dropped_frames += seq - self._last_seq - 1
            if self._last_seq is None or seq > self._last_seq:
                self._last_seq = seq
        self._frames.append((ts, int(nbytes)))
        self.total_frames += 1
        self.total_bytes += int(nbytes)
        self._prune(ts)

    def record_rtt(self, rtt_ms: float) -> None:
        if 0 <= rtt_ms < 60_000:
            self._rtts.append(float(rtt_ms))

    def _prune(self, now: float) -> None:
        while self._frames and now - self._frames[0][0] > self.window:
            self._frames.popleft()

    def snapshot(self) -> dict:
        now = self.clock()
        self._prune(now)
        span = (now - self._frames[0][0]) if len(self._frames) > 1 else 0
        fps = (len(self._frames) - 1) / span if span > 0 else 0.0
        win_bytes = sum(b for _, b in self._frames)
        kbps = win_bytes * 8 / span / 1000 if span > 0 else 0.0
        rtts = list(self._rtts)
        avg_rtt = sum(rtts) / len(rtts) if rtts else None
        jitter = (sum(abs(rtts[i] - rtts[i - 1])
                      for i in range(1, len(rtts))) / (len(rtts) - 1)
                  if len(rtts) > 1 else 0.0)
        if avg_rtt is None:
            grade = "未知"
        elif avg_rtt < 30 and fps >= 10:
            grade = "优秀"
        elif avg_rtt < 100:
            grade = "良好"
        elif avg_rtt < 250:
            grade = "一般"
        else:
            grade = "较差"
        return {"fps": round(fps, 1), "kbps": round(kbps),
                "mbps": round(kbps / 1000, 2),
                "rtt_ms": round(avg_rtt, 1) if avg_rtt is not None else None,
                "jitter_ms": round(jitter, 1), "grade": grade,
                "total_frames": self.total_frames,
                "dropped_frames": self.dropped_frames,
                "drop_rate": round(self.dropped_frames /
                                   max(1, self.total_frames
                                       + self.dropped_frames), 4),
                "total_mb": round(self.total_bytes / 1048576, 2),
                "duration_s": round(now - self.started_at, 1)}

    def summary_text(self) -> str:
        s = self.snapshot()
        rtt = f"{s['rtt_ms']}ms" if s["rtt_ms"] is not None else "—"
        return (f"延迟 {rtt} · {s['fps']} fps · {s['mbps']} Mbps · "
                f"丢帧 {s['dropped_frames']} · 质量{s['grade']}")


# ---------- 会话录制（学 TeamViewer/RustDesk 本地录制） ----------
REC_MAGIC = "puppy-remote-recording/1"


class SessionRecorder:
    """把收到的 JPEG 画面帧存本地文件，可回放/导出帧图。

    格式：一行 JSON 头 + 每帧 struct('>dI', 相对秒, 长度) + JPEG。
    只录画面不录键鼠/剪贴板；开启时控制端会通知被控端并写日志。
    """

    def __init__(self, path: Path, peer: str = ""):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f = self.path.open("wb")
        self._t0 = time.time()
        self.frames = 0
        header = {"magic": REC_MAGIC, "peer": peer,
                  "started": time.strftime("%Y-%m-%d %H:%M:%S")}
        self._f.write(json.dumps(header, ensure_ascii=False).encode() + b"\n")
        self._lock = threading.Lock()

    def record(self, jpeg: bytes, ts: float | None = None) -> None:
        with self._lock:
            if self._f.closed:
                return
            offset = (ts if ts is not None else time.time()) - self._t0
            self._f.write(struct.pack(">dI", max(0.0, offset), len(jpeg)))
            self._f.write(jpeg)
            self.frames += 1

    def close(self) -> dict:
        with self._lock:
            if not self._f.closed:
                self._f.close()
        return {"path": str(self.path), "frames": self.frames,
                "size": self.path.stat().st_size if self.path.exists() else 0}


def read_recording(path: Path):
    """回放：生成 (相对秒, jpeg_bytes)；校验文件头。"""
    with Path(path).open("rb") as f:
        header = json.loads(f.readline().decode())
        if header.get("magic") != REC_MAGIC:
            raise ValueError("不是小狗远程录制文件")
        while True:
            raw = f.read(struct.calcsize(">dI"))
            if len(raw) < struct.calcsize(">dI"):
                return
            offset, length = struct.unpack(">dI", raw)
            jpeg = f.read(length)
            if len(jpeg) < length:
                return
            yield offset, jpeg


def recording_info(path: Path) -> dict:
    frames = list(read_recording(path))
    return {"path": str(path), "frames": len(frames),
            "duration_s": round(frames[-1][0], 1) if frames else 0,
            "size": Path(path).stat().st_size}


def extract_recording_frames(path: Path, out_dir: Path) -> int:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    n = 0
    for _offset, jpeg in read_recording(path):
        (out_dir / f"frame_{n:05d}.jpg").write_bytes(jpeg)
        n += 1
    return n


# ---------- 地址簿 + 最近设备（学 RustDesk/AnyDesk/ToDesk） ----------
class DeviceBook:
    """本地地址簿：增删改查、分组/标签/备注、收藏、最近设备。

    安全：只存名称/IP/设备码/指纹/分组/标签/备注等非敏感信息；
    验证码/密码/访问码一律丢弃、绝不落盘（重连仍须现输验证码
    并经被控端本机确认）。
    """

    FIELDS = ("name", "ip", "device_code", "fingerprint", "group",
              "tags", "note")
    _SENSITIVE = {"code", "password", "verification_code", "access_code",
                  "proof", "token", "secret"}

    def __init__(self, path: Path | None = None, cap: int = 200,
                 clock=time.time):
        self.path = Path(path) if path else \
            Path.home() / ".puppy-remote" / "devices.json"
        self.cap, self.clock = cap, clock
        self.entries: list[dict] = [self._clean(e) for e in self._load()]

    @classmethod
    def _clean(cls, e: dict) -> dict:
        e = {k: v for k, v in e.items()
             if str(k).lower() not in cls._SENSITIVE}
        e.setdefault("group", "")
        e.setdefault("note", "")
        tags = e.get("tags") or []
        e["tags"] = [str(t).strip() for t in
                     (tags.split(",") if isinstance(tags, str) else tags)
                     if str(t).strip()]
        e.setdefault("favorite", False)
        e.setdefault("connect_count", 0)
        e.setdefault("attempt_count", 0)
        return e

    def _load(self) -> list[dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return [e for e in data if isinstance(e, dict)]
        except (OSError, ValueError):
            return []

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(
                [self._clean(e) for e in self.entries],
                ensure_ascii=False, indent=1), encoding="utf-8")
        except OSError:
            pass

    @staticmethod
    def _key(entry: dict) -> str:
        return (entry.get("fingerprint") or entry.get("device_code")
                or entry.get("ip") or "")

    def _find(self, key: str) -> dict | None:
        return next((e for e in self.entries
                     if key and key in (self._key(e), e.get("ip"),
                                        e.get("device_code"),
                                        e.get("name"))), None)

    def get(self, key: str) -> dict | None:
        e = self._find(key)
        return dict(e) if e else None

    def _now(self):
        ts = self.clock()
        return ts, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))

    def add(self, name: str = "", ip: str = "", device_code: str = "",
            fingerprint: str = "", group: str = "", tags=None,
            note: str = "", favorite: bool = False, **_ignored) -> dict:
        """新增/合并一条地址簿记录（敏感 kwargs 一律丢弃）。"""
        entry = self._clean({"name": name, "ip": ip,
                             "device_code": device_code,
                             "fingerprint": fingerprint, "group": group,
                             "tags": tags or [], "note": note,
                             "favorite": favorite})
        old = self._find(self._key(entry)) if self._key(entry) else None
        if old is not None:
            for k, v in entry.items():
                if v not in ("", [], False):
                    old[k] = v
            self._save()
            return old
        self.entries.append(entry)
        self.entries = self.entries[-self.cap:]
        self._save()
        return entry

    def update(self, key: str, **fields) -> dict | None:
        e = self._find(key)
        if e is None:
            return None
        fields = {k: v for k, v in fields.items()
                  if k in self.FIELDS + ("favorite",)}
        e.update(self._clean({**e, **fields}))
        self._save()
        return e

    def remember(self, name: str = "", ip: str = "", device_code: str = "",
                 fingerprint: str = "", **_ignored) -> dict:
        """连接成功自动记录（保留原分组/标签/备注/收藏）。"""
        ts, text = self._now()
        entry = self.add(name=name, ip=ip, device_code=device_code,
                         fingerprint=fingerprint)
        entry.update(last_seen=text, last_seen_ts=ts,
                     last_attempt=text, last_attempt_ts=ts,
                     last_result="success",
                     connect_count=int(entry.get("connect_count", 0)) + 1,
                     attempt_count=int(entry.get("attempt_count", 0)) + 1)
        self._save()
        return entry

    def record_attempt(self, ip: str = "", name: str = "",
                       device_code: str = "", fingerprint: str = "",
                       result: str = "failed", **_ignored) -> dict:
        """连接尝试（成功或失败）自动进最近设备；不记验证码。"""
        if result == "success":
            return self.remember(name=name, ip=ip,
                                 device_code=device_code,
                                 fingerprint=fingerprint)
        ts, text = self._now()
        entry = self.add(name=name, ip=ip, device_code=device_code,
                         fingerprint=fingerprint)
        entry.update(last_attempt=text, last_attempt_ts=ts,
                     last_result=result,
                     attempt_count=int(entry.get("attempt_count", 0)) + 1)
        self._save()
        return entry

    def recent(self, limit: int = 20) -> list[dict]:
        """最近设备：按最近尝试/成功时间倒序。"""
        items = [e for e in self.entries
                 if e.get("last_attempt_ts") or e.get("last_seen_ts")
                 or e.get("last_seen")]
        return sorted(items, key=lambda e: max(
            e.get("last_attempt_ts") or 0, e.get("last_seen_ts") or 0),
            reverse=True)[:limit]

    def search(self, query: str = "", group: str = "",
               tag: str = "") -> list[dict]:
        q = str(query).strip().lower()
        out = []
        for e in self.entries:
            if group and e.get("group") != group:
                continue
            if tag and tag not in e.get("tags", []):
                continue
            hay = " ".join(str(e.get(k, "")) for k in self.FIELDS).lower() \
                + " " + " ".join(e.get("tags", [])).lower()
            if q and q not in hay:
                continue
            out.append(e)
        return out

    def groups(self) -> list[str]:
        return sorted({e["group"] for e in self.entries if e.get("group")})

    def tags(self) -> list[str]:
        return sorted({t for e in self.entries for t in e.get("tags", [])})

    def set_favorite(self, key: str, favorite: bool = True) -> bool:
        e = self._find(key)
        if e is None:
            return False
        e["favorite"] = favorite
        self._save()
        return True

    def remove(self, key: str) -> bool:
        e = self._find(key)
        if e is None:
            return False
        self.entries.remove(e)
        self._save()
        return True

    def list(self, favorites_first: bool = True) -> list[dict]:
        items = sorted(self.entries, key=lambda e: max(
            e.get("last_attempt_ts") or 0, e.get("last_seen_ts") or 0),
            reverse=True)
        if favorites_first:
            items = sorted(items, key=lambda e: not e.get("favorite"))
        return items


# ---------- 文件传输进度 ----------
class FileProgress:
    """进度/速度/剩余时间；断点续传时已传部分计入百分比。"""

    def __init__(self, total: int, already: int = 0, clock=time.time):
        self.total, self.done = int(total), int(already)
        self.already = int(already)
        self.clock = clock
        self._t0 = clock()
        self._last_cb = 0.0

    def advance(self, nbytes: int) -> dict:
        self.done = min(self.total, self.done + int(nbytes)) \
            if self.total else self.done + int(nbytes)
        return self.snapshot()

    def snapshot(self) -> dict:
        elapsed = max(0.001, self.clock() - self._t0)
        sent = max(0, self.done - self.already)
        speed = sent / elapsed
        remaining = max(0, self.total - self.done)
        return {"done": self.done, "total": self.total,
                "percent": round(100 * self.done / self.total, 1)
                if self.total else 100.0,
                "speed_bps": round(speed),
                "eta_s": round(remaining / speed, 1) if speed > 0 else None,
                "resumed_from": self.already}

    def text(self) -> str:
        s = self.snapshot()
        mb = 1048576
        eta = f"约剩 {s['eta_s']} 秒" if s["eta_s"] is not None else ""
        resumed = f"（断点续传，已跳过 {self.already // 1024} KB）" \
            if self.already else ""
        return (f"{s['percent']}%  {s['done'] / mb:.1f}/{s['total'] / mb:.1f} MB"
                f"  {s['speed_bps'] / mb:.1f} MB/s {eta}{resumed}")


# ---------- 隐私屏 / 远程声音能力探测（诚实占位） ----------
def privacy_support() -> tuple[bool, str]:
    """真隐私屏=本地黑屏但远端仍看得到画面，需要把黑屏窗口排除出
    捕获。Windows 10 2004+ 有 WDA_EXCLUDEFROMCAPTURE 可做；其余平台
    无等价公开 API（需虚拟显示驱动），诚实报不可用而非假黑屏。"""
    system = platform.system()
    if system == "Windows":
        return True, "Windows：黑屏窗口用 WDA_EXCLUDEFROMCAPTURE 排除捕获"
    if system == "Darwin":
        return False, ("macOS：无公开的捕获排除 API（需虚拟显示驱动），"
                       "本版隐私屏不可用；可改用只读+锁屏")
    return False, ("Linux：X11/Wayland 无捕获排除 API，黑屏窗口会被一起"
                   "截走，本版隐私屏不可用；可改用只读+锁屏")


def audio_support() -> dict:
    """远程声音：需系统回环捕获+编码+播放，标准库都没有。"""
    system = platform.system()
    need = {"Windows": "WASAPI loopback 回环捕获 + Opus 编解码",
            "Darwin": "ScreenCaptureKit 系统音频 + Opus 编解码",
            "Linux": "PulseAudio/PipeWire monitor 源 + Opus 编解码"}.get(
                system, "平台回环捕获 + Opus 编解码")
    return {"available": False,
            "reason": f"远程声音本版不可用：需要{need}，Python 标准库"
                      f"无音频捕获/播放，引入前不假装有声。"}
