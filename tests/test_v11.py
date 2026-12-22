import hashlib
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from remotecore import secure
from remotecore.core import (AdaptiveQuality, ConnectionLog, ConnectionStats,
                             DeviceBook, FileProgress, HostConfig, KvmShare,
                             RemoteClient, RemoteHost, SessionRecorder,
                             audio_support, extract_recording_frames,
                             privacy_support, quality_profile,
                             read_recording, recording_info, synthetic_frame)
from remotecore.features import parse_xrandr
from remotecore.input_inject import NullInjector

ALL = {"view", "control", "clipboard", "files"}
DISPLAYS = [
    {"index": 0, "name": "主屏", "bbox": [0, 0, 1920, 1080],
     "width": 1920, "height": 1080, "primary": True, "selectable": True},
    {"index": 1, "name": "副屏", "bbox": [1920, 0, 3200, 1024],
     "width": 1280, "height": 1024, "primary": False, "selectable": True},
    {"index": -1, "name": "全部显示器", "bbox": [0, 0, 3200, 1080],
     "width": 3200, "height": 1080, "primary": False, "selectable": True},
]


def make_host(tmp, confirm=lambda peer: set(ALL), **cfg_kw):
    cfg = HostConfig(port=0, receive_dir=Path(tmp),
                     displays=DISPLAYS, **cfg_kw)
    host = RemoteHost(cfg, identity=secure.Identity(), confirm=confirm,
                      injector=NullInjector(),
                      log=ConnectionLog(Path(tmp) / "log.jsonl"),
                      frame_source=lambda seq: (synthetic_frame(seq),
                                                (320, 200)))
    host.start()
    return host


def recv_until(client, kind, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        msg, payload = client.recv(timeout=max(0.5, end - time.time()))
        if msg.get("type") == kind:
            return msg, payload
    raise AssertionError(f"没等到 {kind}")


class TestQualityProfiles(unittest.TestCase):
    def test_profiles_and_caps(self):
        q = AdaptiveQuality()
        state = q.apply_profile("smooth")
        self.assertEqual((state["profile"], q.quality), ("smooth", 45))
        for _ in range(20):  # 再快也不能越过流畅档上限
            q.observe(0.001, 1000)
        self.assertLessEqual(q.quality, 55)
        self.assertLessEqual(q.scale, 0.75)
        q.apply_profile("高清")
        self.assertEqual((q.profile, q.quality, q.scale), ("hd", 90, 1.0))
        with self.assertRaises(ValueError):
            quality_profile("ultra")


class TestDisplays(unittest.TestCase):
    def test_parse_xrandr(self):
        text = ("HDMI-1 connected primary 1920x1080+0+0 527mm x 296mm\n"
                "DP-1 connected 1280x1024+1920+0 376mm x 301mm\n"
                "VGA-1 disconnected\n")
        ds = parse_xrandr(text)
        self.assertEqual(len(ds), 2)
        self.assertTrue(ds[0]["primary"])
        self.assertEqual(ds[1]["bbox"], [1920, 0, 3200, 1024])


class TestStats(unittest.TestCase):
    def test_fps_bandwidth_rtt(self):
        now = [100.0]
        st = ConnectionStats(clock=lambda: now[0])
        for i in range(11):
            st.record_frame(100_000, ts=100.0 + i * 0.1)
        now[0] = 101.0
        st.record_rtt(10)
        st.record_rtt(20)
        snap = st.snapshot()
        self.assertAlmostEqual(snap["fps"], 10.0, places=0)
        self.assertGreater(snap["mbps"], 7)
        self.assertEqual(snap["rtt_ms"], 15.0)
        self.assertEqual(snap["grade"], "优秀")
        self.assertIn("fps", st.summary_text())


class TestRecorder(unittest.TestCase):
    def test_record_replay_extract(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "s.puprec"
            rec = SessionRecorder(path, peer="pc")
            for i in range(3):
                rec.record(synthetic_frame(i))
            info = rec.close()
            self.assertEqual(info["frames"], 3)
            frames = list(read_recording(path))
            self.assertEqual(len(frames), 3)
            self.assertTrue(frames[0][1].startswith(b"\xff\xd8"))
            self.assertEqual(recording_info(path)["frames"], 3)
            self.assertEqual(
                extract_recording_frames(path, Path(d) / "out"), 3)
            bad = Path(d) / "bad.puprec"
            bad.write_text('{"magic":"nope"}\n')
            with self.assertRaises(ValueError):
                list(read_recording(bad))


class TestDeviceBook(unittest.TestCase):
    def test_favorites_recent_no_code_stored(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "devices.json"
            book = DeviceBook(path)
            book.remember(name="台式机", ip="192.168.1.20",
                          device_code="111 222 333", fingerprint="AA",
                          code="123456", password="secret")
            book.remember(name="笔记本", ip="192.168.1.21",
                          device_code="444 555 666", fingerprint="BB")
            book.remember(name="台式机", ip="192.168.1.20",
                          device_code="111 222 333", fingerprint="AA")
            raw = path.read_text()
            self.assertNotIn("123456", raw)   # 验证码绝不落盘
            self.assertNotIn("secret", raw)
            entries = book.list()
            self.assertEqual(entries[0]["name"], "台式机")  # 最近在前
            self.assertEqual(entries[0]["connect_count"], 2)
            book.set_favorite("BB")
            self.assertEqual(book.list()[0]["name"], "笔记本")  # 收藏优先
            self.assertTrue(DeviceBook(path).list()[0]["favorite"])
            self.assertTrue(book.remove("BB"))
            self.assertEqual(len(book.list()), 1)


class TestFileProgress(unittest.TestCase):
    def test_percent_speed_resume(self):
        now = [0.0]
        fp = FileProgress(1000, already=400, clock=lambda: now[0])
        now[0] = 1.0
        snap = fp.advance(300)
        self.assertEqual(snap["percent"], 70.0)
        self.assertEqual(snap["resumed_from"], 400)
        self.assertEqual(snap["speed_bps"], 300)
        self.assertIn("断点续传", fp.text())


class TestKvmEnhance(unittest.TestCase):
    def test_dead_zone_delay_lock_return(self):
        k = KvmShare(layout="right", dead_zone_px=48, switch_delay_ms=150)
        self.assertIsNone(k.check_edge(799, 10, 800, 600, now=0))  # 角落死区
        self.assertIsNone(k.check_edge(799, 300, 800, 600, now=0))  # 刚贴边
        self.assertIsNone(k.check_edge(799, 300, 800, 600, now=0.1))
        self.assertEqual(k.check_edge(799, 300, 800, 600, now=0.2), "remote")
        # 远程态贴对侧边切回
        self.assertIsNone(k.check_edge(0, 300, 800, 600, now=1.0))
        self.assertEqual(k.check_edge(0, 300, 800, 600, now=1.2), "local")
        k.toggle_lock()
        self.assertIsNone(k.check_edge(799, 300, 800, 600, now=5.0))
        self.assertEqual(k.hotkey_switch(), "remote")  # 热键不受锁限制


class TestHonestPlaceholders(unittest.TestCase):
    def test_audio_and_privacy_reasons(self):
        audio = audio_support()
        self.assertFalse(audio["available"])
        self.assertIn("不可用", audio["reason"])
        ok, reason = privacy_support()
        self.assertIsInstance(ok, bool)
        self.assertTrue(reason)


class TestLoopbackV11(unittest.TestCase):
    def test_quality_display_privacy_audio_stats(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, privacy_supported=True)
            try:
                client = RemoteClient(identity=secure.Identity(), name="ctrl")
                info = client.connect("127.0.0.1", host.code.code,
                                      port=host.config.port)
                self.assertEqual(len(info["peer"]["displays"]), 3)
                client.set_quality("hd")
                ack, _ = recv_until(client, "quality_ack")
                self.assertEqual((ack["profile"], ack["quality"]), ("hd", 90))
                client.select_display(1)
                ack, _ = recv_until(client, "display_ack")
                self.assertEqual(ack["display"]["name"], "副屏")
                msg, _ = recv_until(client, "frame")
                self.assertEqual(msg["display"], 1)
                self.assertEqual(msg["profile"], "hd")
                client.select_display(99)
                msg, _ = recv_until(client, "error")
                self.assertIn("没有这块显示器", msg["error"])
                client.set_privacy(True)
                ack, _ = recv_until(client, "privacy_ack")
                self.assertTrue(ack["ok"] and host.privacy_on)
                client.request_audio()
                msg, _ = recv_until(client, "error")
                self.assertIn("远程声音本版不可用", msg["error"])
                client.ping()
                recv_until(client, "pong")
                time.sleep(0.1)
                self.assertIsNotNone(client.stats.snapshot()["rtt_ms"])
                client.disconnect()
                time.sleep(0.3)
                self.assertFalse(host.privacy_on)  # 断开自动关隐私屏
            finally:
                host.stop()

    def test_readonly_cannot_quality_or_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"clipboard"},
                             privacy_supported=True)
            try:
                client = RemoteClient(identity=secure.Identity())
                client.connect("127.0.0.1", host.code.code,
                               port=host.config.port)
                client.set_quality("hd")
                msg, _ = recv_until(client, "error")
                self.assertIn("看画面", msg["error"])
                client.set_privacy(True)
                msg, _ = recv_until(client, "error")
                self.assertIn("控制权限", msg["error"])
                self.assertFalse(host.privacy_on)
                client.disconnect()
            finally:
                host.stop()

    def test_recording_notifies_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp)
            try:
                client = RemoteClient(identity=secure.Identity())
                client.connect("127.0.0.1", host.code.code,
                               port=host.config.port)
                rec_path = Path(tmp) / "rec.puprec"
                client.start_recording(rec_path)
                recv_until(client, "recording_ack")
                self.assertTrue(host.peer_recording)
                time.sleep(0.5)
                info = client.stop_recording()
                self.assertGreater(info["frames"], 0)
                self.assertEqual(recording_info(rec_path)["frames"],
                                 info["frames"])
                client.disconnect()
            finally:
                host.stop()

    def test_file_progress_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp)
            try:
                src = Path(tmp) / "big.bin"
                data = bytes(range(256)) * 4000  # ~1MB，多块
                src.write_bytes(data)
                # 模拟上次中断：预置 .part 前 40% + 元数据
                part_dir = Path(tmp) / ".puppy-part"
                part_dir.mkdir()
                cut = len(data) * 2 // 5
                (part_dir / "big.bin.part").write_bytes(data[:cut])
                (part_dir / "big.bin.json").write_text(json.dumps({
                    "name": "big.bin", "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()}))
                client = RemoteClient(identity=secure.Identity())
                client.connect("127.0.0.1", host.code.code,
                               port=host.config.port)
                seen = []
                result = client.send_file(src, progress_cb=seen.append)
                self.assertEqual(result["resumed_from"], cut)
                self.assertTrue(seen and seen[0]["percent"] > 39)
                self.assertEqual(seen[-1]["percent"], 100.0)
                received = host.received_files[0]
                self.assertEqual(received.read_bytes(), data)
                self.assertFalse((part_dir / "big.bin.part").exists())
                client.disconnect()
            finally:
                host.stop()

    def test_device_book_written_on_connect(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp)
            try:
                book = DeviceBook(Path(tmp) / "devices.json")
                client = RemoteClient(identity=secure.Identity(),
                                      device_book=book)
                client.connect("127.0.0.1", host.code.code,
                               port=host.config.port)
                entries = book.list()
                self.assertEqual(entries[0]["ip"], "127.0.0.1")
                self.assertNotIn(host.code.code,
                                 (Path(tmp) / "devices.json").read_text())
                client.disconnect()
            finally:
                host.stop()


if __name__ == "__main__":
    unittest.main()
