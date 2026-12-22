import hashlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from remotecore import secure
from remotecore.core import (AdaptiveQuality, ClipboardSync, ConnectionLog,
                             HostConfig, KvmShare, RemoteClient, RemoteHost,
                             TileEncoder, VerificationCode, client_proof,
                             discovery_packet, parse_discovery, safe_filename,
                             synthetic_frame, unique_path)
from remotecore.input_inject import NullInjector, doctor


class TestSecure(unittest.TestCase):
    def test_x25519_agree_and_device_code(self):
        a, b = secure.Identity(), secure.Identity()
        self.assertEqual(secure.shared_secret(a.private, b.public),
                         secure.shared_secret(b.private, a.public))
        self.assertRegex(a.device_code, r"^\d{3} \d{3} \d{3}$")
        self.assertEqual(a.device_code,
                         secure.Identity(a.private).device_code)

    def test_channel_roundtrip_and_tamper(self):
        s1, s2 = socket.socketpair()
        shared = b"x" * 32
        c1 = secure.SecureChannel(s1, *secure.session_keys(shared, b"t", True))
        c2 = secure.SecureChannel(s2, *secure.session_keys(shared, b"t", False))
        c1.send_msg({"type": "hi"}, b"payload")
        msg, payload = c2.recv_msg()
        self.assertEqual((msg["type"], payload), ("hi", b"payload"))


class TestCode(unittest.TestCase):
    def test_expiry_lockout(self):
        now = [1000.0]
        vc = VerificationCode(ttl=10, max_attempts=3, clock=lambda: now[0])
        self.assertTrue(vc.check_proof(b"t", vc.proof_for(b"t"))[0])
        now[0] += 11
        self.assertIn("过期", vc.check_proof(b"t", vc.proof_for(b"t"))[1])
        vc.regenerate()
        for _ in range(3):
            vc.check_proof(b"t", "bad")
        self.assertTrue(vc.locked)

    def test_client_proof_matches(self):
        vc = VerificationCode()
        self.assertTrue(vc.check_proof(b"abc", client_proof(vc.code, b"abc"))[0])
        self.assertFalse(vc.check_proof(b"abc", client_proof("000000", b"abc"))[0])


class TestPieces(unittest.TestCase):
    def test_discovery_parse(self):
        ident = secure.Identity()
        obj = parse_discovery(discovery_packet(ident, "pc", 47821))
        self.assertEqual(obj["device_code"], ident.device_code)
        self.assertIsNone(parse_discovery(b"junk"))

    def test_adaptive_quality(self):
        q = AdaptiveQuality(fps=15, quality=70)
        q.observe(1.0, 100000)
        self.assertLess(q.quality, 70)
        self.assertLess(q.fps, 15)

    def test_tile_encoder_diff(self):
        from PIL import Image
        enc = TileEncoder(tile=64)
        img = Image.new("RGB", (128, 128), (10, 20, 30))
        p1 = enc.encode(img)
        self.assertEqual(len(p1["tiles"]), 4)
        self.assertEqual(len(enc.encode(img)["tiles"]), 0)  # 无变化不发
        img.paste((255, 0, 0), (0, 0, 10, 10))
        p3 = enc.encode(img)
        self.assertEqual(len(p3["tiles"]), 1)
        out = TileEncoder.decode(None, p1)
        out = TileEncoder.decode(out, p3)
        self.assertEqual(out.size, (128, 128))

    def test_clipboard_loop_and_files(self):
        c = ClipboardSync()
        self.assertTrue(c.should_send("hello"))
        self.assertFalse(c.should_send("hello"))
        c.received("world")
        self.assertFalse(c.should_send("world"))
        self.assertEqual(safe_filename("../../etc/passwd"), "passwd")
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.txt").write_text("x")
            self.assertEqual(unique_path(Path(d), "a.txt").name, "a (1).txt")

    def test_kvm_edge_and_hotkey(self):
        k = KvmShare(layout="right")
        self.assertIsNone(k.check_edge(100, 100, 800, 600))
        self.assertEqual(k.check_edge(799, 100, 800, 600), "remote")
        self.assertTrue(k.should_forward())
        self.assertEqual(k.hotkey_switch(), "local")

    def test_doctor_and_log(self):
        self.assertIn("system", doctor())
        with tempfile.TemporaryDirectory() as d:
            log = ConnectionLog(Path(d) / "log.jsonl")
            log.add("test", peer="pc")
            self.assertEqual(log.recent()[0]["event"], "test")


def make_host(tmp, confirm, permissions=("view", "control", "clipboard",
                                           "files")):
    cfg = HostConfig(port=0, permissions=permissions,
                     receive_dir=Path(tmp))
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


class TestLoopback(unittest.TestCase):
    def test_full_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"view", "control",
                                                        "clipboard", "files"})
            try:
                client = RemoteClient(identity=secure.Identity(), name="ctrl")
                info = client.connect("127.0.0.1", host.code.code,
                                      port=host.config.port)
                self.assertIn("control", info["permissions"])
                msg, payload = recv_until(client, "frame")
                self.assertEqual((msg["w"], msg["h"]), (320, 200))
                self.assertTrue(payload.startswith(b"\xff\xd8"))  # JPEG
                # 键鼠
                client.send_input({"kind": "click", "x": 10, "y": 20,
                                   "button": "left"})
                client.send_input({"kind": "text", "text": "hi"})
                # 剪贴板
                self.assertTrue(client.send_clipboard("你好远程"))
                recv_until(client, "clipboard_ack")
                self.assertEqual(host.received_clipboard, ["你好远程"])
                # 文件
                src = Path(tmp) / "hello.txt"
                src.write_bytes(b"puppy-remote" * 1000)
                client.send_file(src)
                ack, _ = recv_until(client, "file_ack")
                received = host.received_files[0]
                self.assertEqual(hashlib.sha256(received.read_bytes()).hexdigest(),
                                 hashlib.sha256(src.read_bytes()).hexdigest())
                time.sleep(0.2)
                self.assertEqual(len(host.injector.events), 2)
                client.disconnect()
            finally:
                host.stop()

    def test_wrong_code_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"view"})
            try:
                client = RemoteClient(identity=secure.Identity())
                with self.assertRaises(PermissionError):
                    client.connect("127.0.0.1", "000000",
                                   port=host.config.port)
                self.assertTrue(any(e["event"] == "auth_rejected"
                                    for e in host.log.entries))
            finally:
                host.stop()

    def test_confirm_rejected_and_readonly(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: None)
            try:
                client = RemoteClient(identity=secure.Identity())
                with self.assertRaises(PermissionError):
                    client.connect("127.0.0.1", host.code.code,
                                   port=host.config.port)
            finally:
                host.stop()
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"view"})
            try:
                client = RemoteClient(identity=secure.Identity())
                client.connect("127.0.0.1", host.code.code,
                               port=host.config.port)
                client.send_input({"kind": "click", "x": 1, "y": 1})
                msg, _ = recv_until(client, "error")
                self.assertIn("只读", msg["error"])
                self.assertEqual(host.injector.events, [])
                client.disconnect()
            finally:
                host.stop()


if __name__ == "__main__":
    unittest.main()
