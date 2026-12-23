"""图形界面：被控端 / 控制端 / 键鼠共享 / 日志，深浅色。"""
from __future__ import annotations

import io
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from .core import (PERMISSIONS, ConnectionLog, DeviceBook, HostConfig,
                   KvmShare, RemoteClient, RemoteHost, audio_support,
                   discover, enumerate_displays, privacy_support)
from .v12 import TransferQueue
from .input_inject import doctor

PERM_LABELS = {"view": "看画面", "control": "键鼠控制（能操作本机！）",
               "clipboard": "剪贴板", "files": "文件传输",
               "chat": "会话聊天"}
QUALITY_LABELS = {"自动": "auto", "流畅": "smooth",
                  "均衡": "balanced", "高清": "hd"}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("小狗远程 v1.3.0")
        self.geometry("980x700")
        self.dark = False
        self.host: RemoteHost | None = None
        self.client: RemoteClient | None = None
        self.kvm = KvmShare(dead_zone_px=48, switch_delay_ms=150)
        self.book = DeviceBook()
        self.queue = TransferQueue()
        self._privacy_q: queue.Queue = queue.Queue()
        self._privacy_overlay = None
        self._poll_count = 0
        self._display_map: dict[str, int] = {}
        self._confirm_q: queue.Queue = queue.Queue()
        self._frame_q: queue.Queue = queue.Queue(maxsize=2)
        self._photo = None
        self._build()
        self.after(200, self._poll)

    def _build(self):
        top = ttk.Frame(self)
        top.pack(fill="x", padx=8, pady=6)
        ttk.Label(top, text="🐶 小狗远程（局域网）",
                  font=("", 14, "bold")).pack(side="left")
        ttk.Button(top, text="深/浅色", command=self._toggle).pack(side="right")
        ttk.Label(self, text="⚠️ 只把验证码给认识的人；陌生人让你装远程软件"
                             "报验证码，多半是诈骗。",
                  foreground="#c0392b").pack(fill="x", padx=8)
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=6)
        self._host_tab(nb)
        self._client_tab(nb)
        self._kvm_tab(nb)
        self._log_tab(nb)
        self.status = tk.Label(self, text="● 就绪（未连接）", relief="sunken",
                               bg="#5d6d7e", fg="#ffffff", anchor="w",
                               font=("", 11, "bold"))
        self.status.pack(fill="x", side="bottom")

    def _set_status(self, text: str, state: str = "idle"):
        colors = {"idle": "#5d6d7e", "host": "#2471a3", "ok": "#1e8449",
                  "warn": "#b7950b", "bad": "#c0392b", "rec": "#922b21"}
        self.status.config(text=text, bg=colors.get(state, colors["idle"]))

    def _toggle(self):
        self.dark = not self.dark
        bg = "#222222" if self.dark else "#f0f0f0"
        fg = "#eeeeee" if self.dark else "#111111"
        self.configure(bg=bg)
        style = ttk.Style(self)
        style.configure(".", background=bg, foreground=fg)
        style.configure("TLabel", background=bg, foreground=fg)
        style.configure("TFrame", background=bg)
        style.configure("TNotebook", background=bg)

    # ---------- 被控端 ----------
    def _host_tab(self, nb):
        f = ttk.Frame(nb)
        nb.add(f, text="被控端（让别人连我）")
        self.host_info = ttk.Label(f, text="未开启", font=("", 16, "bold"))
        self.host_info.pack(pady=12)
        self.perm_vars = {}
        row = ttk.Frame(f)
        row.pack()
        for perm in PERMISSIONS:
            var = tk.BooleanVar(value=True)
            self.perm_vars[perm] = var
            ttk.Checkbutton(row, text=PERM_LABELS[perm],
                            variable=var).pack(side="left", padx=6)
        btns = ttk.Frame(f)
        btns.pack(pady=10)
        ttk.Button(btns, text="开启被控", command=self._start_host).pack(
            side="left", padx=4)
        ttk.Button(btns, text="刷新验证码",
                   command=self._refresh_code).pack(side="left", padx=4)
        ttk.Button(btns, text="断开当前连接",
                   command=lambda: self.host and self.host.disconnect_session()
                   ).pack(side="left", padx=4)
        ttk.Button(btns, text="停止被控", command=self._stop_host).pack(
            side="left", padx=4)
        ttk.Label(f, text="连接时本机会弹窗确认，可逐项勾选权限；"
                          "验证码 10 分钟过期、错 5 次锁定。").pack()
        displays = enumerate_displays()
        ttk.Label(f, text="本机画面源：" + "、".join(
            d["name"] + (f"（{d['note']}）" if d.get("note") else "")
            for d in displays)).pack(pady=4)
        prow = ttk.Frame(f)
        prow.pack(pady=6)
        self.privacy_btn = ttk.Button(prow, text="开启隐私屏（本地黑屏）",
                                      command=self._toggle_privacy_local)
        self.privacy_btn.pack(side="left", padx=4)
        ok, reason = privacy_support()
        ttk.Label(prow, text=reason if not ok else
                  "远端仍能看画面，本地旁人看不到").pack(side="left")
        self.host_state = ttk.Label(f, text="", foreground="#922b21",
                                    font=("", 11, "bold"))
        self.host_state.pack(pady=4)
        crow = ttk.Frame(f); crow.pack(fill="x", padx=8, pady=4)
        ttk.Label(crow, text="会话聊天").pack(side="left")
        self.host_chat_var = tk.StringVar()
        ttk.Entry(crow, textvariable=self.host_chat_var).pack(
            side="left", fill="x", expand=True, padx=4)
        ttk.Button(crow, text="发送", command=self._host_send_chat).pack(
            side="left")
        self.host_chat_list = tk.Listbox(f, height=4)
        self.host_chat_list.pack(fill="x", padx=8)
        self._host_chat_seen = 0

    def _host_send_chat(self):
        text = self.host_chat_var.get().strip()
        if text and self.host and self.host.send_chat(text):
            self.host_chat_list.insert("end", f"我：{text}")
            self.host_chat_var.set("")
        elif text:
            messagebox.showwarning("会话聊天", "还没有已连接的会话")

    def _confirm_cb(self, peer):
        """在 host 线程被调用：投递到 GUI 线程等用户点选。"""
        result: queue.Queue = queue.Queue()
        self._confirm_q.put((peer, result))
        try:
            return result.get(timeout=60)
        except queue.Empty:
            return None

    def _start_host(self):
        if self.host:
            return
        perms = tuple(p for p, v in self.perm_vars.items() if v.get())
        self.host = RemoteHost(HostConfig(permissions=perms),
                               confirm=self._confirm_cb)
        self.host.on_privacy_change = \
            lambda on: self._privacy_q.put(on)
        self.host.start()
        self._show_host_info()
        self._set_status("● 被控已开启，等待连接（验证码只给认识的人）",
                         "host")

    def _show_host_info(self):
        if self.host:
            self.host_info.config(
                text=f"设备码 {self.host.device_code}    "
                     f"验证码 {self.host.code.code}")

    def _refresh_code(self):
        if self.host:
            self.host.code.regenerate()
            self._show_host_info()

    def _stop_host(self):
        if self.host:
            self.host.stop()
            self.host = None
            self.host_info.config(text="未开启")
            self._close_privacy_overlay()
            self._set_status("● 就绪（被控已停止）")

    def _toggle_privacy_local(self):
        if not self.host:
            messagebox.showwarning("小狗远程", "先开启被控")
            return
        ok, reason = self.host.set_privacy(not self.host.privacy_on,
                                           source="local")
        if not ok:
            messagebox.showwarning("隐私屏不可用", reason)

    def _apply_privacy_overlay(self, on: bool):
        self.privacy_btn.config(
            text="关闭隐私屏" if on else "开启隐私屏（本地黑屏）")
        if not on:
            self._close_privacy_overlay()
            return
        if self._privacy_overlay:
            return
        overlay = tk.Toplevel(self)
        overlay.attributes("-fullscreen", True)
        overlay.configure(bg="black")
        tk.Label(overlay, text="隐私屏已开启\n远端正在操作，本地画面已隐藏\n"
                               "按 Esc 或点击此处关闭隐私屏",
                 bg="black", fg="#888888", font=("", 16)).pack(expand=True)
        overlay.bind("<Escape>", lambda e: self.host
                     and self.host.set_privacy(False, source="local"))
        overlay.bind("<Button-1>", lambda e: self.host
                     and self.host.set_privacy(False, source="local"))
        overlay.update()
        # Windows：把黑屏窗口排除出捕获，远端才能继续看到真实画面；
        # 排除失败就立刻撤掉，绝不假装隐私屏（否则远端也只看到黑屏）。
        import platform as _pf
        if _pf.system() == "Windows":
            try:
                import ctypes
                hwnd = overlay.winfo_id()
                if not ctypes.windll.user32.SetWindowDisplayAffinity(
                        hwnd, 0x11):  # WDA_EXCLUDEFROMCAPTURE
                    raise OSError("SetWindowDisplayAffinity 失败")
            except Exception as e:
                overlay.destroy()
                if self.host:
                    self.host.privacy_on = False
                messagebox.showwarning(
                    "隐私屏不可用",
                    f"无法把黑屏排除出画面捕获（{e}），已取消，"
                    "避免远端也只看到黑屏。")
                return
        self._privacy_overlay = overlay

    def _close_privacy_overlay(self):
        if self._privacy_overlay:
            try:
                self._privacy_overlay.destroy()
            except tk.TclError:
                pass
            self._privacy_overlay = None

    # ---------- 控制端 ----------
    def _client_tab(self, nb):
        f = ttk.Frame(nb)
        nb.add(f, text="控制端（连别人）")
        row = ttk.Frame(f)
        row.pack(fill="x", padx=8, pady=6)
        ttk.Label(row, text="对方 IP").pack(side="left")
        self.ip_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.ip_var, width=18).pack(side="left")
        ttk.Label(row, text="验证码").pack(side="left", padx=(8, 0))
        self.code_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.code_var, width=10,
                  show="•").pack(side="left")
        ttk.Button(row, text="发现设备", command=self._discover).pack(
            side="left", padx=6)
        ttk.Button(row, text="连接", command=self._connect).pack(side="left")
        ttk.Button(row, text="断开", command=self._disconnect).pack(
            side="left", padx=6)
        self.devices = tk.Listbox(f, height=4)
        self.devices.pack(fill="x", padx=8)
        self.devices.bind("<<ListboxSelect>>", self._pick_device)
        # 常用设备收藏 + 最近连接（不存验证码）
        brow = ttk.Frame(f)
        brow.pack(fill="x", padx=8, pady=(4, 0))
        ttk.Label(brow, text="★ 地址簿 / 最近设备（双击填 IP；重连仍须现输验证码，不保存验证码）",
                  font=("", 10, "bold")).pack(side="left")
        ttk.Button(brow, text="一键重连", command=self._reconnect_book
                   ).pack(side="right")
        ttk.Button(brow, text="新增/编辑", command=self._edit_book
                   ).pack(side="right", padx=4)
        ttk.Button(brow, text="收藏/取消收藏",
                   command=self._toggle_favorite).pack(side="right")
        ttk.Button(brow, text="删除记录",
                   command=self._remove_book_entry).pack(side="right", padx=4)
        self.book_list = tk.Listbox(f, height=3)
        self.book_list.pack(fill="x", padx=8)
        self.book_list.bind("<Double-Button-1>", self._pick_book)
        self._refresh_book()
        # 会话工具栏：画质档位 / 显示器 / 统计
        trow = ttk.Frame(f)
        trow.pack(fill="x", padx=8, pady=4)
        ttk.Label(trow, text="画质").pack(side="left")
        self.quality_var = tk.StringVar(value="自动")
        qbox = ttk.Combobox(trow, textvariable=self.quality_var, width=7,
                            state="readonly",
                            values=list(QUALITY_LABELS))
        qbox.pack(side="left", padx=4)
        qbox.bind("<<ComboboxSelected>>", self._change_quality)
        ttk.Label(trow, text="显示器").pack(side="left", padx=(8, 0))
        self.display_var = tk.StringVar(value="（连接后可选）")
        self.display_box = ttk.Combobox(
            trow, textvariable=self.display_var, width=18, state="readonly",
            values=["（连接后可选）"])
        self.display_box.pack(side="left", padx=4)
        self.display_box.bind("<<ComboboxSelected>>", self._change_display)
        self.stats_label = ttk.Label(trow, text="延迟 — · — fps · — Mbps",
                                     font=("", 10, "bold"))
        self.stats_label.pack(side="left", padx=10)
        self.view = tk.Label(f, text="（连接后这里显示对方画面，"
                                     "点击画面发送鼠标）", bg="#333333",
                             fg="#ffffff")
        self.view.pack(fill="both", expand=True, padx=8, pady=6)
        self.view.bind("<Button-1>", lambda e: self._click(e, "left"))
        self.view.bind("<Button-3>", lambda e: self._click(e, "right"))
        self.view.bind("<MouseWheel>",
                       lambda e: self.client and self.client.send_input(
                           {"kind": "scroll", "dy": 1 if e.delta > 0 else -1}))
        row2 = ttk.Frame(f)
        row2.pack(fill="x", padx=8, pady=4)
        ttk.Button(row2, text="发送剪贴板文字",
                   command=self._send_clip).pack(side="left")
        ttk.Button(row2, text="发送文件", command=self._send_file).pack(
            side="left", padx=6)
        ttk.Button(row2, text="锁对方屏",
                   command=lambda: self.client and self.client.lock_remote()
                   ).pack(side="left")
        self.record_btn = ttk.Button(row2, text="● 开始录制",
                                     command=self._toggle_record)
        self.record_btn.pack(side="left", padx=6)
        ttk.Button(row2, text="请求隐私屏",
                   command=lambda: self.client
                   and self.client.set_privacy(True)).pack(side="left")
        ttk.Button(row2, text="远程声音",
                   command=lambda: messagebox.showinfo(
                       "远程声音", audio_support()["reason"])).pack(
            side="left", padx=6)
        self.file_progress = ttk.Progressbar(f, maximum=100)
        self.file_progress.pack(fill="x", padx=8, pady=2)
        self.file_label = ttk.Label(f, text="")
        self.file_label.pack(fill="x", padx=8)
        qrow = ttk.Frame(f)
        qrow.pack(fill="x", padx=8, pady=(4, 0))
        ttk.Label(qrow, text="文件传输队列", font=("", 10, "bold")
                  ).pack(side="left")
        for label, cmd in (("暂停", "pause"), ("恢复/重试", "resume"),
                           ("取消", "cancel"), ("清除已完成", "clear")):
            ttk.Button(qrow, text=label,
                       command=lambda c=cmd: self._queue_action(c)
                       ).pack(side="right", padx=2)
        self.queue_list = tk.Listbox(f, height=3)
        self.queue_list.pack(fill="x", padx=8)
        self._refresh_queue()
        crow = ttk.Frame(f); crow.pack(fill="x", padx=8, pady=4)
        ttk.Label(crow, text="会话聊天").pack(side="left")
        self.chat_var = tk.StringVar()
        ttk.Entry(crow, textvariable=self.chat_var).pack(
            side="left", fill="x", expand=True, padx=4)
        ttk.Button(crow, text="发送", command=self._send_chat).pack(side="left")
        ttk.Button(crow, text="浏览对方共享目录",
                   command=self._list_remote_files).pack(side="left", padx=4)
        self.chat_list = tk.Listbox(f, height=3)
        self.chat_list.pack(fill="x", padx=8)

    def _refresh_book(self):
        self._book_entries = self.book.list()
        self.book_list.delete(0, "end")
        for e in self._book_entries:
            star = "★" if e.get("favorite") else "☆"
            self.book_list.insert(
                "end", f"{star} {e.get('name') or '设备'}  {e.get('ip')}  "
                       f"设备码 {e.get('device_code')}  "
                       f"[{e.get('group') or '未分组'}] "
                       f"{','.join(e.get('tags', []))} {e.get('note') or ''} "
                       f"最近 {e.get('last_attempt') or e.get('last_seen')}"
                       f"({e.get('last_result') or ''})")

    def _selected_book(self):
        sel = self.book_list.curselection()
        if sel and sel[0] < len(getattr(self, "_book_entries", [])):
            return self._book_entries[sel[0]]
        return None

    def _pick_book(self, _event):
        entry = self._selected_book()
        if entry:
            self.ip_var.set(entry.get("ip", ""))
            self._set_status(f"已填入 {entry.get('name')} 的 IP，"
                             "请输入对方本次验证码（验证码不保存）")

    def _toggle_favorite(self):
        entry = self._selected_book()
        if entry:
            key = entry.get("fingerprint") or entry.get("ip")
            self.book.set_favorite(key, not entry.get("favorite"))
            self._refresh_book()

    def _remove_book_entry(self):
        entry = self._selected_book()
        if entry:
            self.book.remove(entry.get("fingerprint") or entry.get("ip"))
            self._refresh_book()

    def _reconnect_book(self):
        """一键重连入口：只填 IP 并聚焦验证码，绝不保存/自动填验证码，
        仍走验证码证明 + 被控端本机确认原流程。"""
        entry = self._selected_book()
        if entry:
            self.ip_var.set(entry.get("ip", ""))
            self.code_var.set("")
            self._set_status("已填入最近设备 IP，请输入对方本次验证码"
                             "（验证码不保存，对方仍需本机确认）", "warn")

    def _edit_book(self):
        entry = self._selected_book() or {}
        name = simpledialog.askstring("地址簿", "名称", initialvalue=entry.get("name", ""), parent=self)
        if name is None:
            return
        ip = simpledialog.askstring("地址簿", "IP", initialvalue=entry.get("ip", "") or self.ip_var.get(), parent=self)
        group = simpledialog.askstring("地址簿", "分组（如 家里/公司）", initialvalue=entry.get("group", ""), parent=self)
        tags = simpledialog.askstring("地址簿", "标签（逗号分隔）", initialvalue=",".join(entry.get("tags", [])), parent=self)
        note = simpledialog.askstring("地址簿", "备注（勿填验证码/密码）", initialvalue=entry.get("note", ""), parent=self)
        fields = dict(name=name, ip=ip or "", group=group or "",
                      tags=tags or "", note=note or "")
        if entry:
            self.book.update(entry.get("fingerprint") or entry.get("ip"), **fields)
        else:
            self.book.add(**fields)
        self._refresh_book()

    def _refresh_queue(self):
        if not hasattr(self, "queue_list"):
            return
        self.queue_list.delete(0, "end")
        for t in self.queue.tasks:
            self.queue_list.insert(
                "end", f"{t['name']}  {t['state']}  {t['percent']:.0f}%"
                       + (f"  {t['error']}" if t["error"] else ""))

    def _queue_action(self, action):
        if action == "clear":
            self.queue.clear_finished()
        else:
            sel = self.queue_list.curselection()
            if sel and sel[0] < len(self.queue.tasks):
                getattr(self.queue, action)(self.queue.tasks[sel[0]]["id"])
                if action == "resume" and self.client:
                    self._run_queue()
        self._refresh_queue()

    def _run_queue(self):
        client = self.client
        if not client:
            return
        client.transfer_queue = self.queue
        def progress(task, snap):
            self.after(0, self._refresh_queue)
            self.after(0, lambda: self.file_progress.config(
                value=snap["percent"]))
        def work():
            self.queue.run_all(
                lambda p, cb: client.send_file(p, progress_cb=cb),
                progress_cb=progress)
            self.after(0, self._refresh_queue)
        threading.Thread(target=work, daemon=True).start()

    def _change_quality(self, _event=None):
        if self.client:
            self.client.set_quality(QUALITY_LABELS[self.quality_var.get()])
            self._set_status(f"画质切换为「{self.quality_var.get()}」…",
                             "ok")

    def _change_display(self, _event=None):
        index = self._display_map.get(self.display_var.get())
        if self.client and index is not None:
            self.client.select_display(index)

    def _toggle_record(self):
        if not self.client:
            messagebox.showwarning("小狗远程", "先连接对方再录制")
            return
        if self.client.recorder:
            info = self.client.stop_recording()
            self.record_btn.config(text="● 开始录制")
            self._set_status(f"录制已保存 {info['path']}（{info['frames']} 帧）",
                             "ok")
            return
        path = filedialog.asksaveasfilename(
            title="保存会话录制（仅画面，本地文件）",
            defaultextension=".puprec",
            filetypes=[("小狗远程录制", "*.puprec")])
        if not path:
            return
        self.client.start_recording(Path(path))
        self.record_btn.config(text="■ 停止录制")
        self._set_status("● 录制中（已通知被控端）", "rec")

    def _discover(self):
        self.status.config(text="发现中…")

        def work():
            found = discover()
            self.after(0, lambda: self._show_devices(found))
        threading.Thread(target=work, daemon=True).start()

    def _show_devices(self, found):
        self.devices.delete(0, "end")
        self._found = found
        for d in found:
            self.devices.insert("end", f"{d['name']}  {d['ip']}  "
                                       f"设备码 {d['device_code']}")
        self.status.config(text=f"发现 {len(found)} 台设备" if found
                           else "没发现设备，可手动输 IP")

    def _pick_device(self, _event):
        sel = self.devices.curselection()
        if sel and getattr(self, "_found", None):
            self.ip_var.set(self._found[sel[0]]["ip"])

    def _connect(self):
        ip, code = self.ip_var.get().strip(), self.code_var.get().strip()
        if not ip or not code:
            messagebox.showwarning("小狗远程", "填对方 IP 和验证码")
            return

        def work():
            client = RemoteClient(device_book=self.book, log=ConnectionLog())
            try:
                info = client.connect(ip, code)
            except Exception as e:
                self.after(0, self._refresh_book)
                self.after(0, lambda: messagebox.showerror(
                    "连接失败", str(e)))
                return
            self.client = client
            self.after(0, lambda: self._on_connected(info))
            threading.Thread(target=self._recv_loop, daemon=True).start()
        threading.Thread(target=work, daemon=True).start()

    def _on_connected(self, info):
        peer = info["peer"]
        self._set_status(
            f"● 已连接 {peer['name']}（设备码 {peer.get('device_code')}）"
            f" 权限 {info['permissions']}", "ok")
        displays = peer.get("displays") or []
        self._display_map = {}
        labels = []
        for d in displays:
            label = d["name"] + (f" {d['width']}x{d['height']}"
                                 if d.get("width") else "")
            self._display_map[label] = d["index"]
            labels.append(label)
        if labels:
            self.display_box.config(values=labels)
            self.display_var.set(labels[0])
        self._refresh_book()
        if self.quality_var.get() != "自动":
            self._change_quality()

    def _recv_loop(self):
        while self.client:
            try:
                msg, payload = self.client.recv(timeout=10)
            except Exception:
                break
            if msg.get("type") == "frame":
                try:
                    self._frame_q.put_nowait((msg, payload))
                except queue.Full:
                    pass
            elif msg.get("type") == "chat":
                text = payload.decode("utf-8", "replace")
                self.after(0, lambda t=text, m=msg: self.chat_list.insert(
                    "end", f"{m.get('from', '对方')}：{t}"))
            elif msg.get("type") in ("error", "quality_ack", "display_ack",
                                     "privacy_ack", "file_ack",
                                     "recording_ack", "locked", "chat_ack"):
                self.after(0, lambda m=msg: self._on_ack(m))

    def _on_ack(self, msg):
        kind = msg.get("type")
        if kind == "error":
            self._set_status("⚠️ " + msg.get("error", ""), "warn")
        elif kind == "quality_ack":
            self._set_status(f"● 画质 {msg.get('profile')}：{msg.get('fps')} "
                             f"fps / 质量 {msg.get('quality')} / "
                             f"缩放 {msg.get('scale')}", "ok")
        elif kind == "display_ack":
            self._set_status(f"● 已切换到 {msg['display']['name']}", "ok")
        elif kind == "privacy_ack":
            if msg.get("ok"):
                self._set_status("● 对方隐私屏"
                                 + ("已开启" if msg.get("on") else "已关闭"),
                                 "ok")
            else:
                self._set_status("⚠️ " + msg.get("error", "隐私屏不可用"),
                                 "warn")
        elif kind == "file_ack":
            resumed = msg.get("resumed_from") or 0
            self.file_progress.config(value=100)
            self.file_label.config(
                text=f"文件已送达：{msg.get('name')}"
                     + (f"（断点续传跳过 {resumed // 1024} KB）"
                        if resumed else ""))
            self._set_status(f"● 文件已送达 {msg.get('name')}", "ok")
        elif kind == "locked":
            self._set_status("● 对方已锁屏", "ok")

    def _disconnect(self):
        if self.client:
            self.client.disconnect()
            self.client = None
            self.record_btn.config(text="● 开始录制")
            self.stats_label.config(text="延迟 — · — fps · — Mbps")
            self._set_status("● 已断开")

    def _click(self, event, button):
        if self.client:
            self.client.send_input({"kind": "click", "x": event.x,
                                    "y": event.y, "button": button})

    def _send_clip(self):
        if not self.client:
            return
        try:
            text = self.clipboard_get()
        except tk.TclError:
            text = ""
        if text and self.client.send_clipboard(text):
            self.status.config(text="剪贴板已发送")

    def _send_chat(self):
        text = self.chat_var.get().strip()
        if not text or not self.client:
            return
        try:
            if self.client.send_chat(text):
                self.chat_list.insert("end", f"我：{text}")
                self.chat_var.set("")
        except ValueError as e:
            messagebox.showwarning("会话聊天", str(e))
    def _list_remote_files(self):
        if not self.client:
            return
        def work():
            try:
                listing = self.client.list_remote_files("")
                lines = [("📁 " if e["dir"] else "📄 ") + e["name"]
                         for e in listing["entries"]] or ["（共享目录为空）"]
            except Exception as e:
                lines = [f"浏览失败：{e}"]
            self.after(0, lambda: [self.chat_list.insert("end", x)
                                   for x in lines])
        threading.Thread(target=work, daemon=True).start()
    def _send_file(self):
        if not self.client:
            return
        paths = filedialog.askopenfilenames(title="选择文件（可多选入队）")
        if not paths:
            return
        for path in paths:
            self.queue.enqueue(Path(path))
        self._refresh_queue()
        self._run_queue()
        self._set_status(f"{len(paths)} 个文件已入队顺序发送", "ok")

    # ---------- 键鼠共享 ----------
    def _kvm_tab(self, nb):
        f = ttk.Frame(nb)
        nb.add(f, text="键鼠共享")
        ttk.Label(f, text="一套键鼠控制两台电脑（Deskflow 式基础版）：\n"
                          "先在控制端连上对方，再把鼠标移到共享区边缘"
                          "切到远程，热键按钮切回。\n"
                          "注：系统级全局无缝穿屏需平台权限，本版在"
                          "共享区内捕获转发。\n防误切：贴边停留 150ms 才切、"
                          "角落 48px 死区不切（防点关闭按钮误穿屏），"
                          "也可锁定当前屏。").pack(padx=8, pady=8)
        row = ttk.Frame(f)
        row.pack()
        ttk.Label(row, text="远程屏位置").pack(side="left")
        self.kvm_layout = tk.StringVar(value="right")
        ttk.Combobox(row, textvariable=self.kvm_layout, width=8,
                     values=["right", "left", "top", "bottom"]).pack(
            side="left")
        ttk.Button(row, text="热键切换 (Ctrl+Alt+L)",
                   command=self._kvm_switch).pack(side="left", padx=8)
        self.kvm_lock_btn = ttk.Button(row, text="锁定当前屏",
                                       command=self._kvm_lock)
        self.kvm_lock_btn.pack(side="left")
        self.kvm_state = ttk.Label(f, text="当前：本机", font=("", 14, "bold"))
        self.kvm_state.pack(pady=8)
        self.kvm_area = tk.Label(f, text="共享捕获区：鼠标移到右边缘切远程",
                                 bg="#444444", fg="#ffffff", height=8)
        self.kvm_area.pack(fill="both", expand=True, padx=8, pady=6)
        self.kvm_area.bind("<Motion>", self._kvm_motion)
        self.bind_all("<Control-Alt-l>", lambda e: self._kvm_switch())

    def _kvm_switch(self):
        self.kvm.layout = self.kvm_layout.get()
        active = self.kvm.hotkey_switch()
        self.kvm_state.config(text="当前：" + ("远程" if active == "remote"
                                              else "本机"))

    def _kvm_lock(self):
        locked = self.kvm.toggle_lock()
        self.kvm_lock_btn.config(text="解锁穿屏" if locked else "锁定当前屏")
        self.kvm_state.config(
            text=("当前：" + ("远程" if self.kvm.active == "remote" else "本机")
                  + ("（已锁定，不穿屏）" if locked else "")))

    def _kvm_motion(self, event):
        self.kvm.layout = self.kvm_layout.get()
        hit = self.kvm.check_edge(event.x, event.y,
                                  self.kvm_area.winfo_width(),
                                  self.kvm_area.winfo_height())
        if hit:
            self.kvm_state.config(
                text="当前：" + ("远程" if hit == "remote" else "本机"))
        if self.kvm.should_forward() and self.client:
            self.client.send_input({"kind": "move", "x": event.x,
                                    "y": event.y})

    # ---------- 日志 ----------
    def _log_tab(self, nb):
        f = ttk.Frame(nb)
        nb.add(f, text="日志/诊断")
        row = ttk.Frame(f)
        row.pack(pady=6)
        ttk.Button(row, text="刷新日志", command=self._show_log).pack(side="left", padx=4)
        ttk.Button(row, text="导出 CSV", command=lambda: self._export_log("csv")).pack(side="left", padx=4)
        ttk.Button(row, text="导出 JSON", command=lambda: self._export_log("json")).pack(side="left", padx=4)
        self.log_text = tk.Text(f, height=18)
        self.log_text.pack(fill="both", expand=True, padx=8)
        ttk.Label(f, text=f"诊断：{doctor()}").pack(padx=8, pady=6)

    def _export_log(self, fmt):
        path = filedialog.asksaveasfilename(
            title=f"导出连接日志（{fmt}，不含验证码）",
            defaultextension=f".{fmt}", filetypes=[(fmt.upper(), f"*.{fmt}")])
        if path:
            ConnectionLog().export(fmt, Path(path))
            self._set_status(f"日志已导出 {path}", "ok")

    def _show_log(self):
        lines = [str(e) for e in ConnectionLog().recent(50)]
        self.log_text.delete("1.0", "end")
        self.log_text.insert("end", "\n".join(lines) or "（暂无日志）")

    # ---------- 轮询：确认弹窗 + 画面 ----------
    def _confirm_dialog(self, peer, result):
        """本机确认弹窗：逐项勾权限，默认全勾但可改只读；不认识就拒绝。"""
        dlg = tk.Toplevel(self)
        dlg.title("连接请求 — 请确认")
        dlg.transient(self)
        dlg.grab_set()
        tk.Label(dlg, text=f"{peer['name']}（{peer['ip']}）请求连接本机",
                 font=("", 13, "bold")).pack(padx=16, pady=(12, 2))
        tk.Label(dlg, text=f"对方指纹 {peer['fingerprint']}",
                 fg="#555555").pack(padx=16)
        tk.Label(dlg, text="⚠️ 不认识的人一律拒绝！陌生人让你装远程软件"
                           "报验证码，多半是诈骗。",
                 fg="#c0392b", font=("", 11, "bold")).pack(padx=16, pady=6)
        vars_ = {}
        for perm in PERMISSIONS:
            var = tk.BooleanVar(value=True)
            vars_[perm] = var
            ttk.Checkbutton(dlg, text=PERM_LABELS[perm],
                            variable=var).pack(anchor="w", padx=24)

        def finish(granted):
            result.put(granted)
            dlg.destroy()
        row = ttk.Frame(dlg)
        row.pack(pady=12)
        ttk.Button(row, text="按勾选允许",
                   command=lambda: finish({k for k, v in vars_.items()
                                           if v.get()})).pack(
            side="left", padx=4)
        ttk.Button(row, text="只读看画面",
                   command=lambda: finish({"view", "chat"})).pack(
            side="left", padx=4)
        ttk.Button(row, text="拒绝",
                   command=lambda: finish(None)).pack(side="left", padx=4)
        dlg.protocol("WM_DELETE_WINDOW", lambda: finish(None))

    def _poll(self):
        self._poll_count += 1
        while not self._confirm_q.empty():
            peer, result = self._confirm_q.get_nowait()
            self._confirm_dialog(peer, result)
        while not self._privacy_q.empty():
            self._apply_privacy_overlay(self._privacy_q.get_nowait())
        if self.host:
            notes = []
            if self.host.privacy_on:
                notes.append("隐私屏开启中")
            if self.host.peer_recording:
                notes.append("● 对方正在录制画面")
            self.host_state.config(text=" · ".join(notes))
            while self._host_chat_seen < len(self.host.received_chats):
                c = self.host.received_chats[self._host_chat_seen]
                self._host_chat_seen += 1
                self.host_chat_list.insert(
                    "end", f"{c['from']}：{c['text']}")
        if self.client:
            if self._poll_count % 10 == 0:  # 约每 2 秒测一次延迟
                try:
                    self.client.ping()
                except Exception:
                    pass
            advice = self.client.quality_advice(
                QUALITY_LABELS.get(self.quality_var.get(), "balanced")
                if self.quality_var.get() != "自动" else "balanced")
            self.stats_label.config(
                text=self.client.stats.summary_text()
                + (f" · 建议{advice['profile']}"
                   if advice["action"] != "keep" else ""))
        try:
            msg, payload = self._frame_q.get_nowait()
            from PIL import Image, ImageTk
            img = Image.open(io.BytesIO(payload))
            img.thumbnail((920, 460))
            self._photo = ImageTk.PhotoImage(img)
            self.view.config(image=self._photo, text="")
        except queue.Empty:
            pass
        except Exception:
            pass
        self.after(200, self._poll)

def run_gui() -> None:
    App().mainloop()
