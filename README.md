# 小狗远程 puppy-remote

局域网远程桌面：设备码 + 动态验证码 + 本机确认 + 加密传输。
**无广告、无会员、无账号。** 不是 RustDesk 全功能——本版只做局域网直连，
没有公网中继/打洞，异地远程请配合自己的 VPN/Tailscale 等组网使用。

> ⚠️ 安全提醒：只把验证码给认识的人。陌生人（自称客服/公安/退款）
> 让你装远程软件并报验证码，多半是诈骗，一律拒绝。

## 功能（v1.3.0）

- **设备发现**：UDP 广播自动发现同局域网设备，也可手动输 IP
- **配对**：9 位设备码（身份公钥派生，稳定不变）+ 6 位动态验证码
  （10 分钟过期、错 5 次锁定 5 分钟、验证码不发明文，HMAC 证明）
- **本机确认**：验证码对了还要被控端弹窗确认，逐项勾权限：
  看画面 / 键鼠控制 / 剪贴板 / 文件传输，也可一键只读或拒绝；
  弹窗显示对方指纹并保留防诈骗提醒
- **画面与画质档位**：截图帧 JPEG 传输；自动/流畅/均衡/高清四档
  会话中实时切换不断线，档位内按带宽自适应且不越上限；
  分块差分编码（静态画面只发变化块）
- **多显示器选择（基础）**：Windows 枚举每块屏、Linux 解析 xrandr，
  可只看一块屏或全部；macOS/Wayland 拿不到每屏坐标时诚实退回
  全屏单源并在界面标注，不假装多屏
- **连接质量统计**：延迟 RTT / 帧率 / 带宽 / 抖动 / 质量等级，
  GUI 统计条实时显示，CLI 连接结束打印汇总
- **会话录制**：画面帧存本地 `.puprec` 文件，可查帧数/时长、
  导出帧图回放；开启时通知被控端并写日志，被控端显示录制提示
- **隐私屏（基础）**：Windows 本地黑屏但远端照常看
  （黑屏窗口排除出画面捕获），Esc/点击退出、断开自动关闭；
  macOS/Linux 无捕获排除 API，明确报不可用、绝不假黑屏
- **地址簿**：设备增删改查、分组/标签/备注、★收藏、搜索筛选，
  GUI 新增/编辑 + CLI `devices --add/--update/--search/--groups`；
  只存名称/IP/设备码/指纹/分组/标签/备注，**绝不保存验证码/
  密码/访问码**（落盘前剔除敏感键）
- **最近设备**：连接尝试/成功自动记录、按时间倒序、一键重连
  只填 IP 并清空验证码框——仍须现输验证码 + 被控端本机确认，
  不绕过原安全流程
- **文件传输队列**：多文件入队顺序真发送，暂停/恢复/取消/
  失败重试、进度/速度/剩余时间；运行中暂停为协作式中止，
  恢复/重试靠断点续传只传剩余部分；GUI 队列列表 + CLI 多个
  `--send-file` 入队
- **画质自适应统计**：帧率/码率/延迟/抖动/丢帧（帧序号缺口）
  统计 + 升/降档建议逻辑（样本不足不乱建议），GUI 统计条与
  CLI 连接结束展示
- **连接日志导出**：记录时间/设备/结果（成功/失败都记），
  导出 CSV/JSON（GUI 日志页按钮 + CLI `log --export`）；
  日志与导出均不含验证码/密码明文
- **远程键鼠**：点击/移动/滚轮/按键/文本。平台限制诚实说明：
  Windows 同会话可用（锁屏/UAC 注入不了）；macOS 需辅助功能权限
  （鼠标需 pyobjc）；Linux X11 需 xdotool，Wayland 默认不可注入
- **剪贴板同步**：文本互传，哈希防回环
- **文件传输**：进度条/速度/剩余时间；分块 + SHA-256 校验，
  防路径穿越、同名不覆盖；中断保留断点，重连重发同一文件
  只传剩余部分（断点续传）
- **键鼠共享（基础）**：Deskflow 式边缘切换 + 热键，角落死区与
  贴边延迟防误穿屏、可锁定当前屏、贴对侧边切回；共享区内捕获
  转发（非系统级全局无缝穿屏）
- **远程声音**：本版不可用并明确说明原因——需要系统回环捕获
  （WASAPI/ScreenCaptureKit/PulseAudio monitor）+ Opus 编解码，
  标准库没有，引入前不假装有声
- **加密**：X25519 临时密钥 + SHAKE-256 流加密 + HMAC 防篡改
  （标准库自研组合，非 TLS、未经审计；身份指纹可核对）
- **会话聊天（v1.3，学 AnyDesk/TeamViewer）**：chat 独立权限（确认弹窗
  可勾选，只读模式默认含聊天），双向消息、2000 字上限，内容不落盘、
  日志只记字数；GUI 双端聊天框 + CLI connect --chat
- **可信设备名单（v1.3，学 RustDesk ID 白名单）**：host --trusted <指纹>
  可重复，非空时名单外设备在确认弹窗前直接拒绝；指纹改由对方身份公钥
  派生校验（不再信任自报值，防冒充），控制端也校验被控端指纹
- **共享目录浏览（v1.3，学 AnyDesk/CrossDesk 双栏文件）**：需 files 权限，
  只列共享根（--file-root，默认接收目录）内文件，.. 穿越/根外路径拒绝，
  不暴露根外绝对路径；CLI connect --list-files、GUI 浏览按钮。
  仍是单向发送队列+目录列表，无拖放/远程下载
- **连接日志**、一键断开、远程锁屏（需控制权限）、连接状态彩色横幅
- 无人值守固定密码：默认关，代码层支持，开启前请设强密码并知风险

## 用法

```bash
pip install Pillow          # 截屏/显示画面需要
python puppy_remote.py gui  # 图形界面（默认）
python puppy_remote.py host --quality balanced   # 被控端
python puppy_remote.py discover
python puppy_remote.py connect 192.168.1.20 --code 123456 \
    --quality smooth --display 1 --record session.puprec \
    --send-file a.zip --send-file b.pdf   # 多文件入队顺序发送
python puppy_remote.py devices --add --name 家里台式机 --ip 192.168.1.20 \
    --group 家里 --tags 台式机,常用 --note 书房   # 地址簿增删改查/分组标签
python puppy_remote.py devices --recent   # 最近设备（尝试/成功自动记）
python puppy_remote.py log --export log.csv --format csv  # 日志导出
python puppy_remote.py displays           # 本机画面源
python puppy_remote.py recording-info session.puprec
python puppy_remote.py recording-extract session.puprec frames/
python puppy_remote.py host --trusted <对方指纹> --file-root ~/共享文件夹
python puppy_remote.py connect 192.168.1.20 --code 123456 --chat "你好" --list-files ""
python puppy_remote.py identity / doctor / log / version
```

两台电脑装同一软件（建议同为 v1.3.0，聊天/目录浏览需两端一致）：
被控端开启后把设备码/验证码告诉对方，控制端输对方 IP + 验证码，
被控端弹窗勾好权限点允许即可。

## 短板与路线

- 无公网中继/打洞/异地直连（后续研究自建中继）
- 画面是 JPEG 帧非 H.264 硬件编码，帧率/延迟不及 RustDesk/Sunshine
- 远程声音未做（缺回环捕获+Opus，见上）；隐私屏仅 Windows 真可用，
  且不能阻断本地键鼠输入（需驱动）；多屏坐标 macOS/Wayland 未枚举
- 文件是单向发送队列+进度续传+共享目录列表，无 CrossDesk/AnyDesk 式双栏拖放/远程下载；
  队列暂停为协作式（下一分块中止），非协议级即时暂停
- macOS/Linux 键鼠注入受系统权限限制（见上）；加密未经第三方审计
- v1.3.0 验证范围：39 个自动化测试（含聊天/可信名单/目录穿越拒绝回环）+ 双实例本地回环自用实测 +
  GUI Xvfb 离屏截图；未做真机双机（Windows/macOS）实测

## 开发

```bash
python -m unittest discover -s tests -v   # 39 个测试
python build.py   # PyInstaller 打包
```

同类软件搜索与逐家优点记录见 [RESEARCH.md](RESEARCH.md)。
