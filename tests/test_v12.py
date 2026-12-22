import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from remotecore import secure
from remotecore.core import (ConnectionLog, DeviceBook, HostConfig,
                             RemoteClient, RemoteHost, synthetic_frame)
from remotecore.input_inject import NullInjector
from remotecore.v12 import (QualityAdvisor, TransferQueue, export_log)

ALL = {"view", "control", "clipboard", "files"}


def make_host(tmp, confirm=lambda peer: set(ALL)):
    cfg = HostConfig(port=0, receive_dir=Path(tmp))
    host = RemoteHost(cfg, identity=secure.Identity(), confirm=confirm,
                      injector=NullInjector(),
                      log=ConnectionLog(Path(tmp) / "host.jsonl"),
                      frame_source=lambda seq: (synthetic_frame(seq),
                                                (320, 200)))
    host.start()
    return host


class TestAddressBook(unittest.TestCase):
    def test_crud_group_tags_note_persist_no_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "devices.json"
            book = DeviceBook(path)
            e = book.add(name="家里台式机", ip="192.168.1.20",
                         device_code="123456789", group="家里",
                         tags="台式机,常用", note="书房",
                         code="654321", password="secret")
            self.assertEqual(e["tags"], ["台式机", "常用"])
            book.update("192.168.1.20", group="公司", note="工位")
            self.assertEqual(book.search("工位")[0]["group"], "公司")
            self.assertEqual(len(book.search("", group="公司", tag="常用")), 1)
            self.assertEqual(book.groups(), ["公司"])
            self.assertIn("常用", book.tags())
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("654321", raw)
            self.assertNotIn("secret", raw)
            book2 = DeviceBook(path)  # 持久化
            self.assertEqual(book2.get("123456789")["note"], "工位")
            self.assertTrue(book2.remove("192.168.1.20"))
            self.assertEqual(book2.entries, [])

    def test_recent_attempts_sorted_and_preserves_book_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = [1000.0]
            book = DeviceBook(Path(tmp) / "d.json", clock=lambda: now[0])
            book.add(name="A", ip="10.0.0.1", group="家里", tags=["x"],
                     note="备注")
            book.record_attempt(ip="10.0.0.1", result="failed")
            now[0] = 2000.0
            book.record_attempt(ip="10.0.0.2", name="B", result="failed")
            now[0] = 3000.0
            book.remember(name="A", ip="10.0.0.1")
            recent = book.recent()
            self.assertEqual([e["ip"] for e in recent],
                             ["10.0.0.1", "10.0.0.2"])
            self.assertEqual(recent[0]["last_result"], "success")
            self.assertEqual(recent[0]["group"], "家里")  # 不被覆盖
            self.assertEqual(recent[0]["note"], "备注")
            self.assertEqual(recent[1]["last_result"], "failed")


class TestTransferQueue(unittest.TestCase):
    def test_state_machine_pause_cancel_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "a.bin"
            f.write_bytes(b"x" * 100)
            q = TransferQueue(Path(tmp) / "q.json")
            t1 = q.enqueue(f)
            t2 = q.enqueue(f)
            self.assertTrue(q.pause(t1["id"]))
            self.assertTrue(q.cancel(t2["id"]))
            self.assertIsNone(q.run_next(lambda p, cb: {}))
            self.assertTrue(q.resume(t1["id"]))
            done = q.run_next(lambda p, cb: (cb({"percent": 50, "done": 50}),
                                             {"name": "a.bin"})[1])
            self.assertEqual(done["state"], "done")
            self.assertEqual(done["percent"], 100.0)
            # 失败→重试
            t3 = q.enqueue(f)
            q.run_next(lambda p, cb: (_ for _ in ()).throw(OSError("断网")))
            self.assertEqual(q.get(t3["id"])["state"], "failed")
            self.assertTrue(q.retry(t3["id"]))
            self.assertEqual(q.run_next(lambda p, cb: {})["state"], "done")
            self.assertEqual(TransferQueue(Path(tmp) / "q.json")
                             .summary()["done"], 2)

    def test_pause_during_run_aborts_via_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "a.bin"
            f.write_bytes(b"x" * 10)
            q = TransferQueue()
            t = q.enqueue(f)

            def sender(p, cb):
                q.pause(t["id"])
                cb({"percent": 10, "done": 1})  # 应抛 TransferPaused
                return {}

            self.assertEqual(q.run_next(sender)["state"], "paused")


class TestQualityAdvisor(unittest.TestCase):
    def test_dropped_and_recommendations(self):
        now = [0.0]
        adv = QualityAdvisor(clock=lambda: now[0])
        for seq in range(20):
            now[0] = seq * 0.05
            adv.record_frame(10000, seq=seq)
            adv.record_rtt(20)
        s = adv.snapshot()
        self.assertEqual(s["dropped_frames"], 0)
        self.assertGreater(s["fps"], 10)
        self.assertEqual(adv.recommend("balanced")["action"], "upgrade")

        bad = QualityAdvisor(clock=lambda: now[0])
        for i, seq in enumerate(range(0, 40, 2)):  # 丢一半帧
            now[0] = 100 + i * 0.2
            bad.record_frame(1000, seq=seq)
            bad.record_rtt(400)
        rec = bad.recommend("hd")
        self.assertGreater(rec["dropped_frames"], 0)
        self.assertEqual((rec["action"], rec["profile"]),
                         ("downgrade", "balanced"))
        self.assertEqual(QualityAdvisor().recommend()["action"], "keep")


class TestLogExport(unittest.TestCase):
    def test_csv_json_no_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = ConnectionLog(Path(tmp) / "log.jsonl")
            log.add("connect_success", ip="10.0.0.1", name="A",
                    result="success", code="123456", password="x")
            log.add("connect_failed", ip="10.0.0.2", result="failed",
                    error="验证码错误")
            js = log.export("json", Path(tmp) / "out.json")
            data = json.loads(js)
            self.assertEqual(len(data), 2)
            self.assertNotIn("123456", js)
            rows = list(csv.DictReader(io.StringIO(log.export("csv"))))
            self.assertEqual(rows[0]["event"], "connect_success")
            self.assertNotIn("code", rows[0])
            with self.assertRaises(ValueError):
                export_log([], "xml")


class TestSecurityNotBypassed(unittest.TestCase):
    def test_recent_reconnect_still_needs_code_and_confirm(self):
        """地址簿/最近设备只填 IP：错验证码被拒、本机拒绝被拒、
        正确验证码+本机确认才通；尝试自动记最近且不存验证码。"""
        with tempfile.TemporaryDirectory() as tmp:
            book = DeviceBook(Path(tmp) / "devices.json")
            book.add(name="目标", ip="127.0.0.1", group="家里")
            log = ConnectionLog(Path(tmp) / "client.jsonl")
            host = make_host(tmp)
            try:
                client = RemoteClient(identity=secure.Identity(),
                                      device_book=book, log=log)
                wrong = "000000" if host.code.code != "000000" else "111111"
                with self.assertRaises(PermissionError):
                    client.connect("127.0.0.1", wrong, port=host.config.port)
                self.assertEqual(book.recent()[0]["last_result"], "failed")
                info = client.connect("127.0.0.1", host.code.code,
                                      port=host.config.port)
                self.assertIn("view", info["permissions"])
                # 队列真传（本地回环）
                f = Path(tmp) / "hello.txt"
                f.write_bytes(b"queue-transfer" * 100)
                tasks = client.send_files_queued([f, f])
                self.assertEqual([t["state"] for t in tasks],
                                 ["done", "done"])
                client.disconnect()
            finally:
                host.stop()
            raw = (Path(tmp) / "devices.json").read_text(encoding="utf-8")
            self.assertNotIn(host.code.code, raw)
            exported = log.export("csv")
            self.assertNotIn(host.code.code, exported)
            self.assertIn("connect_success", exported)

            # 本机拒绝：验证码对了也连不上
            host2 = make_host(tmp, confirm=lambda peer: None)
            try:
                client2 = RemoteClient(identity=secure.Identity(),
                                       device_book=book)
                with self.assertRaises(PermissionError):
                    client2.connect("127.0.0.1", host2.code.code,
                                    port=host2.config.port)
            finally:
                host2.stop()


if __name__ == "__main__":
    unittest.main()
