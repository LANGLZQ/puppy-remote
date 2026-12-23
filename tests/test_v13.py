import os, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from remotecore import __version__, secure
from remotecore.core import (ConnectionLog, HostConfig, RemoteClient,
    RemoteHost, list_shared_dir, normalize_fingerprint, synthetic_frame)
from remotecore.input_inject import NullInjector

def make_host(tmp, confirm, perms=("view","control","clipboard","files","chat"),
              trusted=(), file_root=None):
    cfg = HostConfig(port=0, permissions=perms, receive_dir=Path(tmp),
                     trusted_fingerprints=trusted, file_root=file_root)
    host = RemoteHost(cfg, identity=secure.Identity(), confirm=confirm,
                      injector=NullInjector(),
                      log=ConnectionLog(Path(tmp)/"log.jsonl"),
                      frame_source=lambda seq: (synthetic_frame(seq),(320,200)))
    host.start(); return host

def recv_until(client, kind, timeout=8):
    end = time.time()+timeout
    while time.time() < end:
        msg, payload = client.recv(timeout=max(0.5, end-time.time()))
        if msg.get("type") == kind: return msg, payload
    raise AssertionError(kind)

class V13(unittest.TestCase):
    def test_version(self): self.assertEqual(__version__, "1.3.0")
    def test_list_shared_dir_confined(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d); (p/"a.txt").write_text("hi"); (p/"sub").mkdir()
            (p/"sub"/"b.txt").write_text("x")
            self.assertEqual([e["name"] for e in list_shared_dir(p)["entries"]],
                             ["sub", "a.txt"])
            self.assertEqual(list_shared_dir(p, "sub")["path"], "sub")
            for bad in ("../", "sub/../../etc", "/etc"):
                with self.assertRaises(ValueError): list_shared_dir(p, bad)
        self.assertEqual(normalize_fingerprint("AB: CD"), "abcd")
    def test_chat_and_file_list_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/"shared"; root.mkdir()
            (root/"note.txt").write_text("hello")
            host = make_host(tmp, confirm=lambda peer: {"view","files","chat"},
                             file_root=root)
            try:
                client = RemoteClient(identity=secure.Identity(), name="ctrl")
                client.connect("127.0.0.1", host.code.code, port=host.config.port)
                self.assertTrue(client.send_chat("你好，被控端"))
                recv_until(client, "chat_ack")
                self.assertEqual(host.received_chats[0]["text"], "你好，被控端")
                # 日志不含聊天内容
                self.assertNotIn("你好，被控端",
                                 str(host.log.entries))
                self.assertTrue(host.send_chat("收到"))
                msg, payload = recv_until(client, "chat")
                self.assertEqual(payload.decode(), "收到")
                listing = client.list_remote_files("")
                self.assertEqual([e["name"] for e in listing["entries"]],
                                 ["note.txt"])
                with self.assertRaises(PermissionError):
                    client.list_remote_files("../")
                with self.assertRaises(ValueError):
                    client.send_chat("x"*2001)
                client.disconnect()
            finally: host.stop()
    def test_chat_permission_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"view"})
            try:
                client = RemoteClient(identity=secure.Identity())
                client.connect("127.0.0.1", host.code.code, port=host.config.port)
                client.send_chat("不该到")
                msg, _ = recv_until(client, "error")
                self.assertIn("聊天", msg["error"])
                self.assertEqual(host.received_chats, [])
                client.disconnect()
            finally: host.stop()
    def test_trusted_fingerprint_gate(self):
        ident = secure.Identity()
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"view"},
                             trusted=("deadbeefdeadbeef",))
            try:
                client = RemoteClient(identity=ident)
                with self.assertRaises(PermissionError) as cm:
                    client.connect("127.0.0.1", host.code.code,
                                   port=host.config.port)
                self.assertIn("可信", str(cm.exception))
                self.assertTrue(any(e["event"] == "trusted_rejected"
                                    for e in host.log.entries))
            finally: host.stop()
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"view","chat"},
                             trusted=(ident.fingerprint,))
            try:
                client = RemoteClient(identity=ident)
                info = client.connect("127.0.0.1", host.code.code,
                                      port=host.config.port)
                self.assertIn("chat", info["permissions"])
                client.disconnect()
            finally: host.stop()
    def test_wrong_code_still_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = make_host(tmp, confirm=lambda peer: {"view","chat"},
                             trusted=())
            try:
                client = RemoteClient(identity=secure.Identity())
                with self.assertRaises(PermissionError):
                    client.connect("127.0.0.1", "000000", port=host.config.port)
            finally: host.stop()
if __name__ == "__main__": unittest.main()
