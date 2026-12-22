"""v1.2：文件传输队列、画质自适应建议、连接日志导出。

安全红线：本模块不保存验证码/密码/访问码；日志导出前递归剔除
敏感键；队列/重连不绕过验证码与本机确认（仍走 RemoteClient.connect）。
"""
from __future__ import annotations

import csv
import io
import json
import threading
import time
import uuid
from pathlib import Path

SENSITIVE_KEYS = {"code", "password", "verification_code", "access_code",
                  "proof", "token", "secret", "验证码", "密码", "访问码"}
QUALITY_ORDER = ["smooth", "balanced", "hd"]  # 低→高


def sanitize(obj):
    """递归剔除敏感键（日志/地址簿落盘与导出共用）。"""
    if isinstance(obj, dict):
        return {k: sanitize(v) for k, v in obj.items()
                if str(k).lower() not in SENSITIVE_KEYS}
    if isinstance(obj, (list, tuple)):
        return [sanitize(v) for v in obj]
    return obj


# ---------- 文件传输队列 ----------
class TransferPaused(Exception):
    pass


class TransferCancelled(Exception):
    pass


class TransferQueue:
    """队列状态机：queued→running→done/failed；可暂停/恢复/取消/重试。

    真传输由 sender(path, progress_cb)->dict 完成（对接
    RemoteClient.send_file，含断点续传）。运行中暂停/取消是协作式：
    progress_cb 在下一分块回调时抛 TransferPaused/Cancelled 中止本次
    发送，已传部分保留在被控端 .part，恢复/重试重发时断点续传。
    """

    STATES = ("queued", "running", "paused", "done", "failed", "cancelled")

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.tasks: list[dict] = []
        self._lock = threading.Lock()
        if self.path:
            self._load()

    def _load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            for t in data if isinstance(data, list) else []:
                if isinstance(t, dict) and t.get("path"):
                    t = sanitize(t)
                    if t.get("state") == "running":  # 上次中断
                        t["state"] = "paused"
                    self.tasks.append(t)
        except (OSError, ValueError):
            pass

    def _save(self):
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(sanitize(self.tasks),
                                            ensure_ascii=False, indent=1),
                                 encoding="utf-8")
        except OSError:
            pass

    def enqueue(self, file_path, size: int | None = None) -> dict:
        p = Path(file_path)
        task = {"id": uuid.uuid4().hex[:8], "path": str(p), "name": p.name,
                "size": int(size if size is not None else
                            (p.stat().st_size if p.exists() else 0)),
                "state": "queued", "percent": 0.0, "done_bytes": 0,
                "speed_bps": 0, "eta_s": None, "attempts": 0,
                "error": "", "result": None,
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        with self._lock:
            self.tasks.append(task)
            self._save()
        return task

    def get(self, task_id: str) -> dict | None:
        return next((t for t in self.tasks if t["id"] == task_id), None)

    def _set(self, task_id, **kw) -> bool:
        t = self.get(task_id)
        if not t:
            return False
        t.update(kw)
        self._save()
        return True

    def pause(self, task_id: str) -> bool:
        t = self.get(task_id)
        if t and t["state"] in ("queued", "running"):
            return self._set(task_id, state="paused")
        return False

    def resume(self, task_id: str) -> bool:
        t = self.get(task_id)
        if t and t["state"] in ("paused", "failed", "cancelled"):
            return self._set(task_id, state="queued", error="")
        return False

    retry = resume

    def cancel(self, task_id: str) -> bool:
        t = self.get(task_id)
        if t and t["state"] in ("queued", "running", "paused"):
            return self._set(task_id, state="cancelled")
        return False

    def remove(self, task_id: str) -> bool:
        before = len(self.tasks)
        self.tasks = [t for t in self.tasks
                      if not (t["id"] == task_id
                              and t["state"] != "running")]
        if len(self.tasks) != before:
            self._save()
            return True
        return False

    def clear_finished(self) -> int:
        before = len(self.tasks)
        self.tasks = [t for t in self.tasks
                      if t["state"] not in ("done", "cancelled")]
        self._save()
        return before - len(self.tasks)

    def summary(self) -> dict:
        counts = {s: 0 for s in self.STATES}
        for t in self.tasks:
            counts[t["state"]] = counts.get(t["state"], 0) + 1
        return {"total": len(self.tasks), **counts}

    def run_next(self, sender, progress_cb=None) -> dict | None:
        """取队首 queued 真发送；无可跑任务返回 None。"""
        task = next((t for t in self.tasks if t["state"] == "queued"), None)
        if not task:
            return None
        task.update(state="running", attempts=task["attempts"] + 1, error="")
        self._save()

        def _progress(snap):
            task.update(percent=snap.get("percent", task["percent"]),
                        done_bytes=snap.get("done", task["done_bytes"]),
                        speed_bps=snap.get("speed_bps", 0),
                        eta_s=snap.get("eta_s"))
            if progress_cb:
                progress_cb(task, snap)
            if task["state"] == "paused":
                raise TransferPaused(task["name"])
            if task["state"] == "cancelled":
                raise TransferCancelled(task["name"])

        try:
            result = sender(Path(task["path"]), _progress)
        except TransferPaused:
            self._save()
            return task
        except TransferCancelled:
            self._save()
            return task
        except Exception as e:  # 失败保留，可重试（断点续传）
            if task["state"] == "running":
                task.update(state="failed", error=str(e)[:300])
            self._save()
            return task
        if task["state"] == "running":
            task.update(state="done", percent=100.0,
                        done_bytes=task["size"], result=sanitize(result))
        self._save()
        return task

    def run_all(self, sender, progress_cb=None) -> list[dict]:
        done = []
        while True:
            task = self.run_next(sender, progress_cb)
            if task is None:
                return done
            done.append(task)
            if task["state"] in ("paused", "cancelled"):
                # 队首被暂停/取消不堵后续 queued，继续跑下一个
                continue


# ---------- 画质自适应统计/建议（纯逻辑） ----------
class QualityAdvisor:
    """帧率/码率/延迟/丢帧统计 + 档位建议（带迟滞，防抖动乱跳）。

    丢帧按帧序号缺口计；建议只给方向（升/降/保持），实际切换仍由
    用户或既有 AdaptiveQuality 在档位上限内完成，不越档位上限。
    """

    def __init__(self, clock=time.time, window: float = 5.0):
        self.clock, self.window = clock, window
        self._frames: list[tuple[float, int]] = []
        self._rtts: list[float] = []
        self._last_seq: int | None = None
        self.received = 0
        self.dropped = 0
        self.total_bytes = 0

    def record_frame(self, nbytes: int, seq: int | None = None,
                     ts: float | None = None) -> None:
        ts = self.clock() if ts is None else ts
        if seq is not None:
            if self._last_seq is not None and seq > self._last_seq + 1:
                self.dropped += seq - self._last_seq - 1
            if self._last_seq is None or seq > self._last_seq:
                self._last_seq = seq
        self.received += 1
        self.total_bytes += int(nbytes)
        self._frames.append((ts, int(nbytes)))
        self._frames = [f for f in self._frames if ts - f[0] <= self.window]

    def record_rtt(self, rtt_ms: float) -> None:
        if 0 <= rtt_ms < 60_000:
            self._rtts = (self._rtts + [float(rtt_ms)])[-50:]

    def snapshot(self) -> dict:
        now = self.clock()
        frames = [f for f in self._frames if now - f[0] <= self.window]
        span = (now - frames[0][0]) if len(frames) > 1 else 0
        fps = (len(frames) - 1) / span if span > 0 else 0.0
        kbps = sum(b for _, b in frames) * 8 / span / 1000 if span > 0 else 0
        rtt = sum(self._rtts) / len(self._rtts) if self._rtts else None
        jitter = (sum(abs(self._rtts[i] - self._rtts[i - 1])
                      for i in range(1, len(self._rtts)))
                  / (len(self._rtts) - 1) if len(self._rtts) > 1 else 0.0)
        expected = self.received + self.dropped
        return {"fps": round(fps, 1), "kbps": round(kbps),
                "mbps": round(kbps / 1000, 2),
                "rtt_ms": round(rtt, 1) if rtt is not None else None,
                "jitter_ms": round(jitter, 1),
                "received_frames": self.received,
                "dropped_frames": self.dropped,
                "drop_rate": round(self.dropped / expected, 4)
                if expected else 0.0}

    def recommend(self, current: str = "balanced") -> dict:
        """返回 {action: upgrade|downgrade|keep, profile, reason}。"""
        s = self.snapshot()
        cur = current if current in QUALITY_ORDER else "balanced"
        idx = QUALITY_ORDER.index(cur)
        if self.received < 10 or s["rtt_ms"] is None:
            return {"action": "keep", "profile": cur,
                    "reason": "样本不足，先保持档位", **s}
        bad = (s["rtt_ms"] > 250 or s["drop_rate"] > 0.10
               or (s["fps"] > 0 and s["fps"] < 5))
        if bad and idx > 0:
            return {"action": "downgrade", "profile": QUALITY_ORDER[idx - 1],
                    "reason": (f"延迟 {s['rtt_ms']}ms/丢帧率 "
                               f"{s['drop_rate']:.0%}/帧率 {s['fps']}，"
                               "建议降档保流畅"), **s}
        good = s["rtt_ms"] < 50 and s["drop_rate"] < 0.01 and s["fps"] >= 10
        if good and idx < len(QUALITY_ORDER) - 1:
            return {"action": "upgrade", "profile": QUALITY_ORDER[idx + 1],
                    "reason": "延迟低、无丢帧、帧率足，可升档提画质", **s}
        return {"action": "keep", "profile": cur,
                "reason": "网络与当前档位匹配", **s}


# ---------- 连接日志导出 ----------
LOG_FIELDS = ("ts", "event", "name", "peer", "ip", "device_code",
              "fingerprint", "result", "reason", "error", "permissions")


def export_log(entries: list[dict], fmt: str = "json") -> str:
    """导出 CSV/JSON；时间/设备/结果保留，验证码等敏感键一律剔除。"""
    clean = [sanitize(e) for e in entries if isinstance(e, dict)]
    fmt = str(fmt).lower()
    if fmt == "json":
        return json.dumps(clean, ensure_ascii=False, indent=1)
    if fmt == "csv":
        extra = sorted({k for e in clean for k in e} - set(LOG_FIELDS))
        fields = list(LOG_FIELDS) + extra
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fields,
                                extrasaction="ignore")
        writer.writeheader()
        for e in clean:
            writer.writerow({k: (json.dumps(v, ensure_ascii=False)
                                 if isinstance(v, (list, dict)) else v)
                             for k, v in e.items()})
        return buf.getvalue()
    raise ValueError(f"未知导出格式：{fmt}（可选 csv/json）")
