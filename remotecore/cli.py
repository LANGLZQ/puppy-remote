"""命令行：host / connect / discover / identity / doctor / log / gui。"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from pathlib import Path

from . import __version__
from .core import (PERMISSIONS, ConnectionLog, DeviceBook, HostConfig,
                   RemoteClient, RemoteHost, audio_support, discover,
                   enumerate_displays, extract_recording_frames,
                   privacy_support, recording_info)
from .input_inject import doctor
from .secure import load_or_create_identity


def _confirm(peer: dict):
    print(f"\n⚠️  {peer['name']}（{peer['ip']}，指纹 {peer['fingerprint']}）"
          f"请求连接。\n只允许你认识的人！陌生人让你装远程软件报验证码，"
          f"多半是诈骗。")
    ans = input("允许？[y=全部 / r=只读 / n=拒绝] ").strip().lower()
    if ans == "y":
        return set(PERMISSIONS)
    if ans == "r":
        return {"view", "chat"}
    return None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="puppy-remote", description="小狗远程")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("identity", help="看本机设备码与指纹")
    sub.add_parser("discover", help="局域网发现设备")
    sub.add_parser("doctor", help="检查截屏/键鼠注入权限")
    lg = sub.add_parser("log", help="连接日志（--export 导出 CSV/JSON）")
    lg.add_argument("--export", default="", metavar="文件")
    lg.add_argument("--format", default="json", choices=["csv", "json"])
    lg.add_argument("-n", type=int, default=50)
    sub.add_parser("version")
    sub.add_parser("gui")
    sub.add_parser("displays", help="枚举本机显示器/画面源")
    dv = sub.add_parser("devices", help="常用设备收藏与最近连接（不存验证码）")
    dv.add_argument("--favorite", default="", metavar="IP或设备码")
    dv.add_argument("--remove", default="", metavar="IP或设备码")
    dv.add_argument("--add", action="store_true", help="新增地址簿条目")
    dv.add_argument("--update", default="", metavar="IP或设备码/名称")
    dv.add_argument("--name", default=""); dv.add_argument("--ip", default="")
    dv.add_argument("--device-code", default="")
    dv.add_argument("--group", default=""); dv.add_argument("--tags", default="")
    dv.add_argument("--note", default="")
    dv.add_argument("--search", default=""); dv.add_argument("--tag", default="")
    dv.add_argument("--recent", action="store_true", help="只看最近设备")
    dv.add_argument("--groups", action="store_true")
    ri = sub.add_parser("recording-info", help="查看会话录制文件")
    ri.add_argument("path")
    rx = sub.add_parser("recording-extract", help="把录制导出为帧图")
    rx.add_argument("path")
    rx.add_argument("out_dir")
    h = sub.add_parser("host", help="被控端：显示设备码+验证码等待连接")
    h.add_argument("--port", type=int, default=47821)
    h.add_argument("--readonly", action="store_true")
    h.add_argument("--receive-dir", default="")
    h.add_argument("--trusted", action="append", default=[],
                   help="可信设备指纹（可重复；非空时只允许名单内设备）")
    h.add_argument("--file-root", default="",
                   help="文件浏览共享根目录（默认接收目录，根外不可见）")
    h.add_argument("--quality", default="auto",
                   choices=["auto", "smooth", "balanced", "hd"],
                   help="默认画质档位")
    c = sub.add_parser("connect", help="控制端：连接对方")
    c.add_argument("ip")
    c.add_argument("--port", type=int, default=47821)
    c.add_argument("--code", default="", help="对方验证码（不填则隐藏输入）")
    c.add_argument("--send-file", action="append", default=[], help="可重复，多文件入队顺序发送")
    c.add_argument("--clipboard", default="")
    c.add_argument("--quality", default="",
                   choices=["", "auto", "smooth", "balanced", "hd"],
                   help="画质档位：流畅/均衡/高清")
    c.add_argument("--display", type=int, default=None,
                   help="选择对方显示器序号（见连接时打印的列表）")
    c.add_argument("--chat", default="", help="连接后发一条会话聊天")
    c.add_argument("--list-files", default=None, metavar="相对路径",
                   help="浏览对方共享目录（如 '' 或 sub）后退出画面等待")
    c.add_argument("--record", default="",
                   help="把画面录制到本地 .puprec 文件（会通知被控端）")
    args = p.parse_args(argv)
    cmd = args.cmd or "gui"

    if cmd == "version":
        print(__version__)
        return 0
    if cmd == "identity":
        ident = load_or_create_identity()
        print(f"设备码：{ident.device_code}\n指纹：{ident.fingerprint}")
        return 0
    if cmd == "discover":
        devices = discover()
        if not devices:
            print("没发现设备（对方要先开被控端；手动输 IP 也行）")
        for d in devices:
            print(f"{d['name']}  {d['ip']}:{d['port']}  设备码 {d['device_code']}")
        return 0
    if cmd == "doctor":
        info = doctor()
        info["displays"] = enumerate_displays()
        info["privacy_screen"] = {"supported": privacy_support()[0],
                                  "note": privacy_support()[1]}
        info["remote_audio"] = audio_support()
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    if cmd == "displays":
        for d in enumerate_displays():
            print(json.dumps(d, ensure_ascii=False))
        return 0
    if cmd == "devices":
        book = DeviceBook()
        fields = dict(name=args.name, ip=args.ip,
                      device_code=args.device_code, group=args.group,
                      tags=args.tags, note=args.note)
        if args.add:
            e = book.add(**{k: v for k, v in fields.items() if v})
            print(f"已加入地址簿：{e.get('name')} {e.get('ip')} "
                  f"分组 {e.get('group') or '—'} 标签 {e.get('tags')}"
                  "（不保存验证码/访问码）")
        if args.update:
            e = book.update(args.update,
                            **{k: v for k, v in fields.items() if v})
            print(f"已更新：{e}" if e else "没找到该设备")
        if args.favorite:
            print("已收藏" if book.set_favorite(args.favorite)
                  else "没找到该设备")
        if args.remove:
            print("已删除" if book.remove(args.remove) else "没找到该设备")
        if args.groups:
            print("分组：" + ("、".join(book.groups()) or "（无）"))
            print("标签：" + ("、".join(book.tags()) or "（无）"))
        entries = (book.recent() if args.recent else
                   book.search(args.search, group=args.group, tag=args.tag)
                   if (args.search or args.tag) else book.list())
        for e in entries:
            print(f"{'★' if e.get('favorite') else '☆'} {e.get('name')}  "
                  f"{e.get('ip')}  设备码 {e.get('device_code')}  "
                  f"分组 {e.get('group') or '—'} 标签 {','.join(e.get('tags', [])) or '—'} "
                  f"备注 {e.get('note') or '—'}  上次 {e.get('last_seen')}  "
                  f"最近尝试 {e.get('last_attempt')}({e.get('last_result')})  "
                  f"共连 {e.get('connect_count')} 次")
        if not entries:
            print("暂无记录（连接尝试/成功后自动记最近，验证码不保存）")
        return 0
    if cmd == "recording-info":
        print(json.dumps(recording_info(Path(args.path)),
                         ensure_ascii=False, indent=2))
        return 0
    if cmd == "recording-extract":
        n = extract_recording_frames(Path(args.path), Path(args.out_dir))
        print(f"已导出 {n} 帧到 {args.out_dir}")
        return 0
    if cmd == "log":
        log = ConnectionLog()
        if args.export:
            log.export(args.format, Path(args.export))
            print(f"已导出 {len(log.all_entries())} 条到 {args.export}"
                  "（不含验证码/密码）")
            return 0
        for e in log.recent(args.n):
            print(json.dumps(e, ensure_ascii=False))
        return 0
    if cmd == "host":
        cfg = HostConfig(port=args.port, quality_profile=args.quality,
                         trusted_fingerprints=tuple(args.trusted))
        if args.readonly:
            cfg.permissions = ("view", "chat")
        if args.receive_dir:
            cfg.receive_dir = Path(args.receive_dir)
        if args.file_root:
            cfg.file_root = Path(args.file_root)
        host = RemoteHost(cfg, confirm=_confirm)
        host.start()
        print(f"设备码：{host.device_code}\n验证码：{host.code.code}"
              f"（10 分钟有效，错 5 次锁定）\n"
              f"画面源：{[d['name'] for d in host.displays]}\n"
              f"⚠️ 只把验证码给认识的人。Ctrl+C 停止。")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            host.stop()
        return 0
    if cmd == "connect":
        code = args.code or getpass.getpass("对方验证码：")
        client = RemoteClient(device_book=DeviceBook(), log=ConnectionLog())
        try:
            info = client.connect(args.ip, code, port=args.port)
        except (PermissionError, OSError) as e:
            print(f"连接失败：{e}", file=sys.stderr)
            return 1
        print(f"已连接 {info['peer']['name']}，权限 {info['permissions']}")
        print(f"对方显示器：{[(d['index'], d['name']) for d in info['peer'].get('displays', [])]}")
        if args.quality:
            client.set_quality(args.quality)
        if args.display is not None:
            client.select_display(args.display)
        if args.record:
            client.start_recording(Path(args.record))
            print(f"录制中 → {args.record}（已通知被控端）")
        if args.clipboard:
            client.send_clipboard(args.clipboard)
            print("剪贴板已发送")
        if args.chat:
            client.send_chat(args.chat)
            print("聊天已发送（内容不落盘）")
        if args.list_files is not None:
            try:
                listing = client.list_remote_files(args.list_files)
                print(f"对方共享目录 /{listing['path']}:")
                for e in listing["entries"]:
                    print(("📁 " if e["dir"] else "📄 ") + e["name"]
                          + ("" if e["dir"] else f"  {e['size']} 字节"))
                if not listing["entries"]:
                    print("（空目录）")
            except (PermissionError, TimeoutError) as e:
                print(f"目录浏览失败：{e}", file=sys.stderr)
        if args.send_file:
            def _qprogress(task, snap):
                print(f"队列 {task['name']} {snap['percent']:.0f}%")
            results = client.send_files_queued(
                [Path(x) for x in args.send_file], progress_cb=_qprogress)
            for t in results:
                print(f"队列任务 {t['name']}：{t['state']}"
                      + (f"（{t['error']}）" if t["error"] else ""))
            args.send_file = []  # 已由队列发送，下方单文件分支跳过
        if False:
            last = [-1]

            def _progress(snap):
                pct = int(snap["percent"])
                if pct != last[0] and pct % 10 == 0:
                    last[0] = pct
                    print(f"文件 {pct}% · "
                          f"{snap['speed_bps'] / 1048576:.1f} MB/s")
            print(client.send_file(Path(args.send_file),
                                   progress_cb=_progress))
        # 收几帧验证画面
        frames = 0
        try:
            while frames < 3:
                msg, payload = client.recv(timeout=5)
                if msg.get("type") == "frame":
                    frames += 1
                    print(f"画面帧 {msg['seq']} {msg['w']}x{msg['h']} "
                          f"{len(payload)} 字节")
                elif msg.get("type") in ("file_ack", "clipboard_ack",
                                         "quality_ack", "display_ack",
                                         "chat_ack", "error"):
                    print(msg)
        except (TimeoutError, OSError) as e:
            print(f"（画面接收结束：{e}）")
        client.ping()
        time.sleep(0.3)
        print("连接质量：" + client.stats.summary_text())
        advice = client.quality_advice(args.quality or "balanced")
        print(f"画质建议：{advice['action']} → {advice['profile']}"
              f"（{advice['reason']}）")
        if args.record:
            print("录制已保存：" + str(client.stop_recording()))
        client.disconnect()
        return 0
    from .gui import run_gui
    run_gui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
