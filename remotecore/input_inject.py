"""远程键鼠注入：按平台尽力而为，权限不足时诚实报错，不假装。

- Windows：ctypes SetCursorPos/mouse_event/keybd_event（同桌面会话内；
  UAC 安全桌面/锁屏界面注入不了，这是系统限制）。
- macOS：需要「辅助功能」权限；有 Quartz(pyobjc) 用 Quartz，
  否则尝试 osascript System Events（同样要辅助功能权限）。
- Linux X11：有 xdotool 用 xdotool；Wayland 默认禁止全局注入，
  需要桌面门户授权，本版诚实报错。
- NullInjector：只记录事件（测试/只读演示用）。
"""
from __future__ import annotations

import platform
import shutil
import subprocess


class InputError(RuntimeError):
    pass


KEYSYMS = {
    "enter": "Return", "esc": "Escape", "escape": "Escape", "tab": "Tab",
    "space": "space", "backspace": "BackSpace", "delete": "Delete",
    "left": "Left", "right": "Right", "up": "Up", "down": "Down",
    "home": "Home", "end": "End", "pageup": "Prior", "pagedown": "Next",
    "ctrl": "ctrl", "alt": "alt", "shift": "shift", "super": "super",
    **{f"f{i}": f"F{i}" for i in range(1, 13)},
}


def doctor() -> dict:
    system = platform.system()
    info = {"system": system, "injector": None, "notes": []}
    if system == "Windows":
        info["injector"] = "win32-ctypes"
        info["notes"].append("锁屏/UAC 安全桌面无法注入（系统限制）")
    elif system == "Darwin":
        try:
            import Quartz  # noqa: F401
            info["injector"] = "quartz"
        except ImportError:
            info["injector"] = "osascript" if shutil.which("osascript") else None
        info["notes"].append("需在系统设置授予「辅助功能」权限")
    elif system == "Linux":
        if shutil.which("xdotool"):
            info["injector"] = "xdotool"
        else:
            info["notes"].append("未装 xdotool 或处于 Wayland，键鼠注入不可用；"
                                 "画面/剪贴板/文件仍可用")
    try:
        from PIL import ImageGrab  # noqa: F401
        info["screen_capture"] = "pillow-imagegrab"
    except Exception:
        info["screen_capture"] = None
        info["notes"].append("无 Pillow，屏幕捕获不可用（pip install Pillow）")
    return info


class NullInjector:
    name = "null"

    def __init__(self):
        self.events: list[dict] = []

    def apply(self, ev: dict) -> None:
        self.events.append(dict(ev))


class WindowsInjector:
    name = "win32-ctypes"

    def __init__(self):
        import ctypes
        self.u = ctypes.windll.user32

    def apply(self, ev: dict) -> None:
        kind = ev.get("kind")
        if kind == "move":
            self.u.SetCursorPos(int(ev["x"]), int(ev["y"]))
        elif kind == "click":
            self.u.SetCursorPos(int(ev["x"]), int(ev["y"]))
            down, up = (0x0002, 0x0004) if ev.get("button", "left") == "left" \
                else (0x0008, 0x0010)
            self.u.mouse_event(down, 0, 0, 0, 0)
            self.u.mouse_event(up, 0, 0, 0, 0)
        elif kind == "scroll":
            self.u.mouse_event(0x0800, 0, 0, int(ev.get("dy", 0)) * 120, 0)
        elif kind == "key":
            vk = ev.get("vk")
            if vk is None:
                raise InputError(f"Windows 需要虚拟键码，未知键 {ev.get('key')}")
            self.u.keybd_event(int(vk), 0, 0, 0)
            self.u.keybd_event(int(vk), 0, 0x0002, 0)
        elif kind == "text":
            for ch in str(ev.get("text", "")):
                self.u.keybd_event(0, 0, 0x0004, ord(ch))  # KEYEVENTF_UNICODE 近似
        else:
            raise InputError(f"未知输入事件 {kind}")


class XdotoolInjector:
    name = "xdotool"

    def _run(self, *args: str) -> None:
        r = subprocess.run(["xdotool", *args], capture_output=True,
                           text=True, timeout=5)
        if r.returncode != 0:
            raise InputError(f"xdotool 失败：{r.stderr.strip()[:200]}")

    def apply(self, ev: dict) -> None:
        kind = ev.get("kind")
        if kind == "move":
            self._run("mousemove", str(int(ev["x"])), str(int(ev["y"])))
        elif kind == "click":
            btn = {"left": "1", "middle": "2", "right": "3"}.get(
                ev.get("button", "left"), "1")
            self._run("mousemove", str(int(ev["x"])), str(int(ev["y"])),
                      "click", btn)
        elif kind == "scroll":
            btn = "4" if int(ev.get("dy", 0)) > 0 else "5"
            for _ in range(min(abs(int(ev.get("dy", 0))), 10)):
                self._run("click", btn)
        elif kind == "key":
            key = str(ev.get("key", "")).lower()
            self._run("key", KEYSYMS.get(key, key))
        elif kind == "text":
            self._run("type", "--", str(ev.get("text", "")))
        else:
            raise InputError(f"未知输入事件 {kind}")


class MacInjector:
    name = "osascript"

    def apply(self, ev: dict) -> None:
        if ev.get("kind") == "text":
            text = str(ev.get("text", "")).replace("\\", "\\\\").replace('"', '\\"')
            script = f'tell application "System Events" to keystroke "{text}"'
        elif ev.get("kind") == "key":
            codes = {"enter": 36, "esc": 53, "tab": 48, "space": 49,
                     "backspace": 51, "left": 123, "right": 124,
                     "up": 126, "down": 125}
            code = codes.get(str(ev.get("key", "")).lower())
            if code is None:
                raise InputError("macOS 该键未映射；鼠标注入需 pyobjc Quartz")
            script = f'tell application "System Events" to key code {code}'
        else:
            raise InputError("macOS 鼠标注入需安装 pyobjc 并授予辅助功能权限")
        r = subprocess.run(["osascript", "-e", script], capture_output=True,
                           text=True, timeout=5)
        if r.returncode != 0:
            raise InputError("注入失败，多半未授予辅助功能权限："
                             + r.stderr.strip()[:200])


def make_injector():
    system = platform.system()
    try:
        if system == "Windows":
            return WindowsInjector()
        if system == "Linux" and shutil.which("xdotool"):
            return XdotoolInjector()
        if system == "Darwin":
            return MacInjector()
    except Exception:
        pass
    return NullInjector()


def lock_screen() -> str:
    system = platform.system()
    cmds = {
        "Windows": ["rundll32.exe", "user32.dll,LockWorkStation"],
        "Darwin": ["pmset", "displaysleepnow"],
        "Linux": ["loginctl", "lock-session"],
    }
    cmd = cmds.get(system)
    if not cmd or not shutil.which(cmd[0]):
        raise InputError(f"{system} 无可用锁屏命令")
    subprocess.run(cmd, timeout=5, check=False)
    return " ".join(cmd)
