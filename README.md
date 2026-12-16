# SBClaude — Claude 本地安全网络保护装置（Windows / macOS）

[![Cross-Platform CI](https://github.com/sjy301/SBClaude/actions/workflows/ci.yml/badge.svg)](https://github.com/sjy301/SBClaude/actions/workflows/ci.yml)
[![Build Native Desktop App](https://github.com/sjy301/SBClaude/actions/workflows/build-app.yml/badge.svg)](https://github.com/sjy301/SBClaude/actions/workflows/build-app.yml)

> 开箱即用的本地 **Claude Desktop（桌面版）+ 付费 Claude Code CLI** 网络防封、防 IP 泄露与多账号同屏隔离装置。  
> **单账号直接用，多账号一键扩展；全程无黑框，自带图形保护台与桌面快捷方式，零第三方 Python 依赖。**

> [!IMPORTANT]
> **免责与使用声明**：本项目**仅提供一种本地网络隔离与防泄露的技术参考方法，不保证 100% 防封号**（账号风控还受支付方式、注册资料、使用行为及平台策略变化影响）。**本工具无法去除本机硬件指纹（显卡/CPU/系统内核等），同一台电脑多开数量过多可能存在账号关联风险**，高价值账号请使用独立虚拟机隔离。**本项目不提供任何代理服务、住宅 IP 或节点，所有住宅 IP、代理节点与订阅均需用户自行合规准备。**  
> **注册与支付提示**：可用 Proton 邮箱实现注册多个免费账号；**本工具无法保证支付不弹 KYC，目前网页直付除非有实体卡否则大概率触发 KYC，请自行寻找方法嘻嘻。**

---

## 🤖 懒人最推荐：直接让 AI 帮你部署并手把手带你用

如果你电脑上装了 AI 编程助手（Antigravity / Cursor / Claude Code / Codex / Windsurf 等），下载解压本仓库后，把下面这句话直接发给 AI 即可：

```text
请完整阅读当前目录下的 AI_DEPLOY_GUIDE.md 和 README.md，按照里面的 Phase 0 到 Phase 5 严格执行，帮我在这台电脑上部署 SBClaude，并一步步引导我完成住宅代理配置、指纹浏览器注册、桌面端安全登录和防漏验收。
```

- 📘 **完整保姆级图文文字说明书**（含指纹浏览器注册、`claude://` 回调接力登录桌面端、付费 CLI 与多号防关联铁律）：[**`docs/USAGE_GUIDE.md`**](docs/USAGE_GUIDE.md)
- 🤖 **AI 助手专用自动部署与带教手册**：[**`AI_DEPLOY_GUIDE.md`**](AI_DEPLOY_GUIDE.md)
- 🔀 **Clash Verge 全局分流与防 DNS/WebRTC 泄露参考脚本（可选，仅供参考）**：[**`examples/clash-verge/`**](examples/clash-verge/README.md)

---

## 核心能力一览（v2.4 双版本 · 逼近虚拟机级隔离的 6 维极限加固）

- **双版本交付（原生桌面 App + 轻量源码网页版）**：既可直接从 Releases 下载 **免装 Python 的 Windows `SBClaude.exe` 便携包 / macOS `SBClaude.app` DMG**，也可下载轻量源码版（<1 MB、0 第三方依赖）在应用窗口或普通浏览器中使用。
- **全新悬浮顶栏轻盈 Studio 工作台**：顶部悬浮磨砂导航条 + 冰雾白 12 栏 Bento 布局 + 盾牌正下方 12 国矢量 SVG 国旗出口卡片 + 浅色事件日志时间轴（告别黑框、100% 离线零外部 CDN），自带概览台 **「⚡ 一键检测并修复」** 自愈舱，6 大分区：**概览台 / 账号中心 / 线路池 / 网络防御 / 环境清理 / 使用必读**。
- **账号中心与本地额度可视化**：每张账号卡集中展示登录邮箱（自动识别 `profile/.claude.json`）、订阅等级（`Pro` / `Max` / `Free`）、**5 小时与每周额度进度条**（本地读取 + 经槽位专属代理安全刷新）、绑定出口 IP 与国家旗帜，以及**独立沙箱目录路径（`slots/<id>/`）、磁盘占用 MB 与一键打开文件夹**。
- **静态住宅 IP 池 + 可选 Clash 中转订阅 + 自建节点直连三选一**：
  - **自建加密节点直连**：已有自建 VLESS-Reality / Hysteria2 / Trojan 节点的用户**无需导入任何机场订阅**，直接填写即可开跑。
  - **静态住宅 IP + 订阅中转链**：支持导入 Clash 订阅（URL / YAML，DPAPI / Keychain 加密存储）、显示订阅已用流量与到期时间、并发 TCP 测速并一键作为前置跳板自动拼装 `dialer-proxy` 链式配置。
  - **备用静态住宅 IP 池**：预先加密囤入备用静态住宅 IP（支持到期倒计时提醒与在线探测），开新号时一键绑定无需重填密码。
- **内置防护分流规则 + 实时域名/Claude 专线出口命中显示**：
  - 每槽位内置轻量 Mihomo 自动注入 **24 个 Anthropic/Claude 核心与遥测域名 → `CLAUDE-DEDICATED`**、Anthropic IPv4 CIDR 兜底、硬拒绝 `downloads.claude.ai`、QUIC UDP/443、WebRTC STUN/TURN UDP 与 IPv6/私网 CIDR，无需改动宿主机 Clash 配置。
  - 概览台与流量页实时展示 **Claude 专线独立命中监控** + **全域名路由命中流（如 `google.com ──► SLOT-PROXY`、`api.anthropic.com ──► CLAUDE-DEDICATED`、`downloads.claude.ai ──► REJECT`）** 与可筛选彩色审计日志。
- **单号即用 & 多号完全隔离**：支持仅配置 1 个主力号开箱即用，也支持并排开启多个账号槽位（`slot-1`、`slot-2`…）。每个槽位拥有独立本地端口、独立住宅出口 IP（禁止重复绑定）、独立二进制副本、独立 `desktop-data` / `browser-data` / `profile` / `APPDATA` / `TEMP` 目录。
- **Fail-Closed 内核级防火墙死锁（Windows）& PF 锚点（macOS）**：
  - Windows 下采用**数学补集端口锁**：封禁非 `127.0.0.1` 的全部 IPv4、全部 IPv6、全部回环 UDP，以及回环 TCP 的 `1..(Port-1)` 与 `(Port+1)..65535`，仅放行本槽位专属端口，杜绝串号与直连漏网；支持一键施加/修复或单槽移除规则。
  - 凭据使用系统原生保险库加密落盘（Windows DPAPI / macOS Keychain），`slots.json` / `ip_pool.json` / `subscriptions.json` 零明文密码。
- **独立绿色下载官方客户端（Desktop + 付费 Claude Code CLI）**：
  - 全程经由您的独立住宅代理下载官方发行包，校验 **SHA-1 / SHA-256** 与 **Anthropic 官方数字签名**（Windows Authenticode / macOS `codesign`），绿色解压到 `desktop-template/` 与 `cli-template/`，不污染系统安装目录，不触碰 `Squirrel.exe`。
  - 付费用户可直接在保护台一键拉起受防火墙死锁、全套防封环境变量与 `permissions.deny` 红线保护的 **Claude Code CLI** 终端。
- **100% 白盒安全归档清理 + 磁盘空间管理 + 内置新手使用必读**：
  - **零黑盒、永不静默删除**：一键扫描旧 Claude 残留、未受保护快捷方式与全局 `claude` 命令，全部展示完整路径供勾选并安全移入 `cleanup-archive-*` / `reset-archive-*`；配套可视化磁盘占用条与历史归档目录管理。
  - **内置零穿帮指纹浏览器（双模式）+ 注册前 IP 纯净度排雷 + 失败一键清零/换 IP 重试**：
    - **双模式防穿帮**：默认启用 **「真机零穿帮模式」**（主线程 === WebWorker 100% 一致，同步屏蔽电池/网络/媒体设备 UUID 枚举、Blink 原生对齐出口时区/语言/坐标、零 `Runtime.enable`、启动**仅打开 `https://ip.net.coffee` 绝不自动打开 `claude.ai`**）；按需可切 **「多号差异化模式」**（同系统显卡/屏幕/Canvas/Audio 差异化 + Blob Worker 同步）。
    - **浏览器实时抓流 + 双平台看门狗秒杀**：指纹浏览器进程同样纳入 Windows / macOS 实时 TCP/UDP 抓流审计（仅放行本槽位代理与回环 CDP 守护端口），任何异常外连或裸 UDP 立即强杀拉闸。
    - **注册前排雷 & 失败重试**：一键预检出口是否被标为机房 (`hosting`)/代理 (`proxy`) 以及 `claude.ai` 是否返回 Cloudflare 拦截；注册失败可一键清空 `browser-data/` 换新指纹，**未登录槽位还支持直接一键换绑新 IP 重试**（已登录老号依然后端硬锁出口 IP 防串号）。
    - **进程级虚拟环境隔离**：每个槽位自动生成独立空白 `gitconfig`（`GIT_CONFIG_GLOBAL` + `GIT_CONFIG_NOSYSTEM=1`）、独立 XDG/npm 缓存目录与全栈代理环境变量；Mihomo 内置全量 `NETWORK,UDP,REJECT`、`100.64.0.0/10` CGNAT 阻断与国内 DoH 硬拒绝。**注：极高价值主力号或大规模多开仍建议搭配 AdsPower 或独立虚拟机。**
  - **实时看门狗 + 11 项深度体检（环形评分）+ 严格模式 & 一键安全升级 + 开机静默自启**。

---

## 架构总览

```mermaid
flowchart LR
  User["桌面无黑框图标 / 保护台 (127.0.0.1:18865)"] --> Gate["6 维 Fail-Closed 启动门禁"]
  Gate --> WD["槽位看门狗 (断网/休眠/漂移即强杀)"]
  WD --> Proxy["独立代理 (轻量 Mihomo / 内置转发器)<br/>127.0.0.1:18101+ (禁 UDP443/IPv6/自动更新)"]
  WD --> App["隔离 Claude Desktop<br/>+ 付费 Claude Code CLI"]
  App -- "Windows 补集防火墙死锁<br/>仅放行专属 127.0.0.1:Port" --> Proxy
  Proxy --> ResIP["独立住宅出口 IP (按槽位锁死防串号)"]
```

---

## 快速上手：双版本自由选择（App 独立版 & 轻量网页版）

SBClaude 从 **v2.2** 起共用同一套核心代码与轻盈工作台 UI，提供**两种使用形态**，功能 100% 一致：

| 版本 | 适合人群 | 获取方式 | 启动方式 |
|---|---|---|---|
| **版本 A：原生桌面 App 版（免装 Python）** | **纯小白 / 开箱即用** | 前往 [GitHub Releases](https://github.com/sjy301/SBClaude/releases) 下载 `SBClaude-Windows-x64.zip` 或 `SBClaude-macOS-arm64.dmg` | Windows 解压双击 **`SBClaude.exe`**；macOS 拖入应用程序双击 **`SBClaude.app`**（原生 WebView2 / WKWebView 窗口） |
| **版本 B：轻量源码 / 网页版（< 1 MB，0 第三方依赖）** | 熟悉环境 / 希望浏览器直用或审计源码 | 下载仓库 Source `.zip` 或 `git clone`（需本机 Python 3.10+） | **应用窗**：双击 `启动-Claude保护台.vbs` / `start-macos.command`；**纯浏览器网页**：双击 `启动-网页轻量版.bat` / `start-web-macos.command` |

> [!NOTE]
> **关于开源独立 App 首次运行提示**：由于个人开源项目未购买商业代码签名证书，Windows 首次双击 `SBClaude.exe` 若弹出 SmartScreen 蓝框，点击「更多信息 → 仍要运行」即可；macOS 首次打开 `SBClaude.app` 若提示「无法验证开发者」，请右键点击应用选「打开」或在终端执行 `xattr -cr /Applications/SBClaude.app`。如果介意未签名提示，直接使用**版本 B（纯源码轻量网页版）**即可。

### 通用准备工作
- **Windows 10 / 11** 或 **macOS (Apple Silicon / Intel)**（版本 A 免装 Python；版本 B 需 Python 3.10+，无需 `pip install`）
- 一条纯净、非受限地区的独立静态住宅 IP（支持**自建 VLESS-Reality / Hysteria2 / Trojan 节点直连（免机场订阅）**，也支持导入 Clash 中转订阅自动拼装 `dialer-proxy` 链式落地）
- （可选）若使用独立轻量 Mihomo 引擎，安装 Clash Verge 或将 `mihomo` 放入 `runtime/` 即可自动识别；无 Mihomo 也可直接选「零依赖桥接」模式。

### 4 步完成安全防护
1. **新建账号槽位**：点击右上角 **「+ 新建账号」**，按你的线路任选「自建直连节点」或「住宅 IP + 订阅中转链」，点击 **「实测出口」** 自动识别出口公网 IP、国家旗帜与时区。
2. **下载官方受保护客户端（必须从此下载！）**：在概览台底部点击 **「⬇️ 下载 / 更新桌面版」**（付费 Claude Code 用户按需下载命令行工具）。**请勿使用官网默认安装包或客户端内自动更新**，否则会绕过防火墙死锁。
3. **一键检测并施加防火墙死锁**：点击概览台 **「⚡ 一键检测并修复」**（Windows 请允许管理员 UAC 弹窗），自动自愈防封变量、刷新本机 DNS 缓存并施加内核级数学补集防火墙死锁。
4. **同出口验 IP 并登录**：点击 **「🛡️ 指纹浏览器」** 自动打开 `https://ip.net.coffee` 核验出口纯度、DNS、WebRTC 与指纹（注册失败可点旁边的 **⚙️** 一键清空重来；严肃多号仍建议搭配 **AdsPower** 绑定 `127.0.0.1:端口`），核验通过后再手动访问完成登录并投递 `claude://` 回调链接即可！

### macOS 轻量版补充命令（仅版本 B 源码模式需要）
```bash
chmod +x start-macos.command start-web-macos.command scripts/macos/*.sh
bash scripts/macos/create_app_launchers.sh
# （可选）额外叠加系统级 PF 锚点规则：
sudo bash scripts/macos/apply_pf_lock.sh <slot_id> <local_port>
```

---

## 安全登录建议（重要）
- 首次登录账号时，Claude 会要求通过浏览器完成邮箱或 Google 登录授权。
- 本工具内置了 **脏浏览器拦截器（`BROWSER` 环境变量）**，防止 Claude 直接拉起您日常暴露真实 IP 的系统浏览器。
- 请在保护台点击 **「🌐 登录环境 / 复制代理」**，在独立指纹浏览器（如 AdsPower）中绑定当前槽位的 `http://127.0.0.1:<端口>` 完成网页授权，再将浏览器弹出的 `claude://...` 回调链接粘贴回保护台的 **「🔗 投递 claude:// 链接」**（单号模式也可在环境设置中直接绑定系统 `claude://` 到安全入口）。

---

## 坦诚声明与能力边界

1. **宿主机同屏多开的硬件指纹边界**：SBClaude 通过独立出口 IP、独立本地端口、内核补集防火墙死锁、独立二进制副本与独立目录/Cookie 实现了完整的**网络层 + 软件层隔离**，足以覆盖日常单号防封与多号分担额度的绝大多数场景；但在同一台物理宿主机上直接多开桌面端时，底层显卡 WebGL、CPU 核心数、屏幕参数仍属于同一台机器。若您管理极高价值且**绝对不允许任何硬件关联**的账号，建议为高价值账号单独使用虚拟机（VirtualBox / VMware）隔离。
2. **数据安全承诺 & 一键撤销系统改动**：SBClaude 的清理、模板升级与槽位重置功能**全部采用安全归档（移动至 `*-archive-*` / `backup-shortcuts/`）**，永不静默永久删除用户数据。若以后不再使用，可运行 `scripts/windows/Revert-SystemChanges.ps1`（管理员权限）或 `scripts/macos/revert_system_changes.sh` 一键干净撤回本工具创建的防火墙规则/PF 锚点与开机自启。
3. **跨平台验证说明**：本项目已在 GitHub Actions 的 **真实 `windows-latest` 与真实 Apple Silicon `macos-latest`** 环境中自动运行全量单元测试与脚本静态语法校验（见顶部 CI 状态徽章）；涉及图形交互（macOS `.app` 双击 / Keychain 弹窗 / UAC 弹窗）欢迎社区实机反馈。

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源，仅供个人合规网络隔离与隐私保护使用，请遵守 Anthropic 服务条款与当地法律法规。
