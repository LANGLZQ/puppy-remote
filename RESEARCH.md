# 搜索学习记录（2026-12-22）

## 来源
- 网页横评：掘金向日葵/ToDesk/UU远程/TeamViewer/RustDesk 五家实测
  （免安装协助、动态验证码+固定码、免费墙、设备列表）；阿里云
  CrossDesk 教程（ID/IP 双模式、双栏文件、隐私屏）；局域网远程控制
  产品页（同网发现、好友确认、30 帧、剪贴板、TLS+指纹）。
- GitHub 生态：rustdesk/rustdesk（自建中继、Ed25519+ChaCha20、
  文件传输、多屏）、deskflow/deskflow 与 lan-mouse（键鼠共享）、
  Sunshine/Moonlight（低延迟串流、PIN 配对）、FreeRDP/xrdp；
  Tether PR 汇总 RustDesk/Deskflow/Mouse Without Borders/Sunshine
  的硬件编码、KVM 热键、隐私模式、会话录制。

## 学了什么 → 落地
- RustDesk/向日葵/ToDesk 设备码+动态验证码 → 9 位设备码+6 位
  动态验证码（过期/锁定）；验证码 HMAC 证明不发明文。
- 本机确认/只读 → 弹窗全部允许/只读/拒绝，权限四分勾选。
- RustDesk 加密与指纹 → X25519 临时密钥+流加密+HMAC，指纹核对。
- 静态画面省带宽 → 分块差分编码；Sunshine 降档保流畅 → 自适应
  帧率/画质/缩放。
- Deskflow 键鼠共享 → 边缘切换状态机+热键（基础版，诚实标注）。
- 剪贴板/文件/日志/锁屏/断开 → 全部落地；防诈骗醒目提醒。

## 不学
广告、会员限速限画质、账号绑定、静默无人值守默认开。

## v1.1.0 追加搜索（2026-12-22，browser.search 实查）

### 来源
- RustDesk：https://opensourcepicks.com/apps/rustdesk/ 、
  https://digi-tools.info/articles/rustdesk-review 、
  https://alternativeto.net/software/rustdesk/about/
- 向日葵/ToDesk/UU 横评：https://segmentfault.com/a/1190000047355652?utm_source=sf-similar-article
- TeamViewer 官方：https://www.teamviewer.com/tw/global/support/knowledge-base/teamviewer-classic/remote-control/in-session-features/remote-session-toolbar-on-windows/ 、
  https://www.teamviewer.com:443/ru/global/support/knowledge-base/teamviewer-classic/remote-control/in-session-features/record-a-remote-session/
- Deskflow/Synergy：https://easykvm.app/kvm-software-alternatives.html 、
  https://korben.info/en/deskflow-share-mouse-keyboard-multiple-pcs.html 、
  https://trendswheel.com/apps/best-free-mouse-keyboard-sharing-kvm-software-barrier-input-leap-deskflow
- Sunshine/Moonlight 生态：https://github.com/MoreOrLessSoftware/moonlight-android/releases 、
  https://github.com/ryudtakano/sunshine-moonlight-add-usb-connect/blob/HEAD/moonlight-vplus/README_EN.md
- CrossDesk：https://github.com/kunkundi/crossdesk/blob/mcp/README_ZH.md 、
  https://raw.githubusercontent.com/kunkundi/crossdesk/mcp/docs/USER_GUIDE.md 、
  https://www.maocou.com/crossdesk
- AnyDesk：https://support.anydesk.com/address-book 、
  https://support.anydesk.com/advanced-options

### 逐家抽优点 → v1.1 落地
- RustDesk：多显示器切换、隐私模式、本地会话录制、逐会话权限开关、
  文件/剪贴板/音频 → 多屏选择、隐私屏基础、会话录制、权限勾选弹窗。
- 向日葵：设备列表与成熟被控体验 → 常用/最近设备列表（本地，不绑账号）。
- ToDesk：隐私屏（黑屏+退出机制）、文件中心最近记录、多屏/虚拟屏
  思路 → 隐私屏 Esc/点击退出、文件进度与续传提示；虚拟屏需驱动不做。
- TeamViewer：画质三档（优化速度/自动/优化画质）、活动显示器切换、
  会话录制开始/暂停/停止、电脑声音开关 → 流畅/均衡/高清/自动四档、
  显示器下拉、录制；声音诚实占位说明缺回环捕获+Opus。
- Deskflow/Synergy：贴边切换+热键、死区防误切、switchDelay 贴边延迟、
  锁屏同步/锁定当前屏、剪贴板随切换 → KVM 角落死区 48px、贴边
  150ms、锁定当前屏、贴对侧边切回。
- Sunshine/Moonlight：低延迟优先、性能浮层（fps/码率/延迟/抖动/丢帧）、
  会话中实时调码率 → 连接质量统计条（延迟/fps/Mbps/质量等级）、
  会话中实时切画质档不断线。
- CrossDesk：双栏文件+任务进度/取消、隐私屏模式分级（提示画面/纯黑/
  关实体屏）、被控中状态指示、断开锁屏、可信设备指纹 → 文件进度条+
  断点续传、被控状态/录制提示、指纹确认弹窗；双栏浏览未做（见短板）。
- AnyDesk：收藏星标+最近会话+局域网发现三列表、画质档（最佳质量/
  均衡）、隐私模式黑屏+阻断本地输入 → ★收藏/最近连接双击填 IP、
  画质档；本地输入阻断需驱动，未做并诚实标注。

### 不学（保持）
广告、会员限速/限画质/虚拟屏收费墙、账号绑定与云端地址簿、
静默无人值守默认开、把验证码/密码存进设备簿。

## v1.2.0 追加搜索（2026-12-22，browser.search 实查）

### 来源
- RustDesk：https://www.maocou.com/rustdesk 、https://opensourcepicks.com/apps/rustdesk/ 、https://rustdeskapp.com/faq/
- AnyDesk 官方：https://support.anydesk.com/address-book 、https://support.anydesk.com/file-manager-and-file-transfer
- 向日葵/ToDesk/TeamViewer 横评：https://www.cnesa.cn/12306.html 、https://post.smzdm.com/p/akk76g34/

### 逐家抽优点 → v1.2 落地
- RustDesk：主页最近会话+地址簿点选即连、地址簿标签/别名组织、
  审计日志（连接/文件传输记录）、画质四档+自适应码率、批量文件
  传输与断点续传 → 本地地址簿分组/标签/备注、最近设备、连接日志
  CSV/JSON 导出、丢帧统计+升降档建议、多文件传输队列。
  没做：云端/共享地址簿、Server Pro 审计后台（绑账号/付费，不学）、
  VP8/VP9/AV1 硬件编码（仍 JPEG 帧，诚实短板）。
- AnyDesk：收藏/最近会话/发现/地址簿四列表、标签过滤、右键编辑、
  双栏 File Manager → 地址簿搜索/分组/标签筛选、最近设备一键
  重连、队列列表。没做：双栏目录浏览、剪贴板文件复制粘贴、
  云端共享地址簿（许可证/账号墙不学）。
- 向日葵/ToDesk：我的/公司/家用/最近连接分类、设备备注分组删除、
  最近连接直达、文件权限单独勾选 → 分组（家里/公司）+备注+
  最近设备；文件权限勾选沿用 v1.1。没做：免密连接/账号设备
  绑定（削弱确认模型，明确不学）、会员画质墙。
- TeamViewer：事件日志按类型筛选导出 CSV（企业版）、画质档 →
  本地日志免费导出 CSV/JSON、画质建议。没做：企业审计后台。

### 不学（保持）
广告、会员限速/限画质、账号绑定与云端地址簿、免密/静默无人值守
默认开、把验证码/密码/访问码存进地址簿或日志。开源只学优点自写，
未复制 RustDesk（AGPL）等任何代码。

---
# v1.3.0 早轮调研（2026-12-23，browser.search 实查，只学思路不抄代码）
来源：RustDesk 1.5.0–1.5.5 发布汇总（starstruk/neowin/openpick：ID
白名单、临时密码轮换、请求批准、剪贴板模式）、AnyDesk 功能页（会话
聊天/双栏文件/隐私屏）、ToDesk 鸿蒙 PC 实测（掘金：文件互传双栏/
触控/隐私屏/权限勾选）、开源远程横评（hotrepo：TailRemote/CrossDesk/
RustDesk/Sunshine、tidyhow CrossDesk：双栏文件/DeskHub）、Android
远程横评（remotewing/trendswheel：Sunshine+Moonlight 低延迟）。
| 对象 | 抽的优点 | 落地 |
|---|---|---|
| RustDesk 1.5 | ID 白名单、请求批准、临时密码轮换 | 可信指纹名单（确认前拒绝）；验证码模型不变 |
| AnyDesk | 会话聊天、双栏 File Manager、隐私屏 | 会话聊天（独立权限）、共享目录列表 |
| ToDesk/向日葵 | 文件互传双栏、权限勾选、隐私屏 | 目录浏览权限门控；勾选/隐私屏已有 |
| CrossDesk | 双栏文件+任务、LAN 直连 IP | 共享根列表+穿越拒绝（拖放/下载未做） |
| TeamViewer | 会话聊天、画质档、事件日志 | 聊天；画质/日志已有 |
| Sunshine/Moonlight/Deskflow | 低延迟统计、键鼠共享 | 已有统计/KVM，本轮不重复 |
没做：公网中继/打洞、H.264 硬编、远程声音、双栏拖放与远程下载、
虚拟屏/驱动级输入阻断。不学免密连接/账号绑定/会员限速/存验证码。
开源只学优点自写，未复制 RustDesk(AGPL)/CrossDesk(GPL) 等任何代码。
