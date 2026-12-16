# AI_DEPLOY_GUIDE.md — AI 编程助手自动部署与带教手册

> **给用户的说明**：把下面这句话直接发给任意 AI 编程助手（Antigravity / Cursor / Claude Code / Codex / Windsurf / Cline 等），AI 就会自动阅读本文件、检查你的电脑环境、帮你完成部署，并一步步引导你注册和登录 Claude：
>
> ```text
> 请完整阅读当前目录下的 AI_DEPLOY_GUIDE.md 和 README.md，按照里面的 Phase 0 到 Phase 5 严格执行，帮我在这台电脑上部署 SBClaude，并一步步引导我完成住宅代理配置、指纹浏览器注册、桌面端安全登录和防漏验收。
> ```

---

## ⚠️ 给 AI 助手的硬性行为准则（必须严格遵守）

0. **先向用户说明免责边界**：开始部署前务必提醒用户——本项目**仅提供技术参考方法，不保证一定防封**；**无法去除本机硬件指纹，同机多开数量太多可能存在关联风险**；且**不包含任何 IP 或代理节点，住宅 IP 与节点需用户自行准备**。
1. **严禁擅自删除任何文件**：禁止执行 `rm`、`del`、`Remove-Item`、`shutil.rmtree` 等永久删除命令；清理旧 Claude 残留或旧快捷方式**必须调用项目自带的归档接口/脚本**（移动到 `cleanup-archive-*` / `backup-shortcuts/`）。
2. **严禁向用户索要或记录明文代理密码**：不要让用户把代理账号密码或节点完整订阅链接直接粘贴到云端聊天窗口！应引导用户启动本地 `http://127.0.0.1:18865` 保护台，由用户**在本地浏览器表单里自行粘贴并点击保存**（自动经 Windows DPAPI / macOS Keychain 加密）。
3. **严禁修改用户现有代理软件配置**：不要去改用户已有的 Clash Verge / Mihomo / V2Ray 配置、系统全局代理或与 `SBSBClaude_*` 无关的防火墙规则。
4. **Windows Shell 兼容规则**：在 Windows PowerShell 5.1 中不要使用 `&&` 或 `||` 连接命令，统一用 `;` 并检查 `$LASTEXITCODE`；所有执行脚本需尊重管理员权限弹窗（UAC）和用户手动确认。
5. **分阶段交互引导**：每完成一个 Phase，用简明中文向用户汇报检查结果，给出清晰的下 1 步动作，等用户确认后再进入需要人工操作的阶段（如 UAC、浏览器注册、`claude://` 回调）。

---

## 项目核心结构速览（供 AI 快速定位）

- 保护台入口：`core/panel_server.py`（监听 `127.0.0.1:18865`，支持 `--no-browser`）
- 槽位守护与启动：`core/slot_watchdog.py`（支持 `--launch-default`、`--slot <id>`、`--launch-cli`、`--uri <claude://...>`）
- 6 维门禁与防火墙校验：`core/slot_guard.py`
- 11 项深度防漏体检与实时抓流：`core/slot_audit.py`
- 旧残留扫描与归档：`core/env_cleaner.py`
- 官方桌面端 & 付费 CLI 独立下载器：`core/template_downloader.py`
- Windows 无黑框启动与脚本：`启动-Claude保护台.vbs`、`scripts/windows/Create-Shortcuts.ps1`、`scripts/windows/Apply-Firewall-Lock.ps1`
- macOS 无黑框启动与脚本：`start-macos.command`、`scripts/macos/create_app_launchers.sh`、`scripts/macos/apply_pf_lock.sh`
- 自动化自检测试：`tests/test_claudeguard.py`

---

## Phase 0：只读环境自检（AI 自动执行）

向用户说明「正在只读体检您的电脑环境」，然后按操作系统执行对应只读检查：

### Windows (PowerShell)
```powershell
python --version
python -B -c "import sys; assert sys.version_info >= (3, 10), 'Need Python 3.10+'; print('Python OK:', sys.executable)"
python -B -c "import sys; sys.path.insert(0, 'core'); import env_cleaner, platform_util, slot_mihomo; print('OS_TZ:', platform_util.get_os_timezone_and_region()); print('MIHOMO:', slot_mihomo.find_source_mihomo() or 'NONE (use bridge mode)'); print('RESIDUE:', env_cleaner.scan_legacy_residue(check_system=True)['summary'])"
```

### macOS (bash/zsh)
```bash
python3 --version
python3 -B -c "import sys; assert sys.version_info >= (3, 10), 'Need Python 3.10+'; print('Python OK:', sys.executable)"
python3 -B -c "import sys; sys.path.insert(0, 'core'); import env_cleaner, platform_util, slot_mihomo; print('OS_TZ:', platform_util.get_os_timezone_and_region()); print('MIHOMO:', slot_mihomo.find_source_mihomo() or 'NONE (use bridge mode)'); print('RESIDUE:', env_cleaner.scan_legacy_residue(check_system=True)['summary'])"
```

### AI 判断与分支动作
- 若 **Python < 3.10 或未安装**：暂停并引导用户安装 Python 3.10+（Windows 务必勾选 `Add Python to PATH`），装好后再继续。
- 若检测到 **已有 Mihomo / Clash Verge**：告诉用户后续建槽位优先选 **「独立轻量 Mihomo」** 模式（支持 Reality / Hy2 / `dialer-proxy` / 四段式）；若未检测到，告知用户既可将 `mihomo` 放入 `runtime/`，也可直接用零依赖的 **「内置本地转发器 (bridge)」** 模式。
- 若检测到 **旧 Claude 残留或裸奔快捷方式**：向用户列出发现的项目，说明将在下一步引导其在保护台一键安全归档（不会永久删除）。
- 顺手跑一次内置单元测试验证本机运行库完整：
  - Windows：`python -B -m unittest discover -s tests -p "test_*.py"`
  - macOS：`python3 -B -m unittest discover -s tests -p "test_*.py"`

---

## Phase 1：启动无黑框保护台 & 生成桌面快捷方式

征得用户同意后执行：

### Windows
1. 生成桌面无黑框快捷方式（若 Phase 0 发现旧裸奔快捷方式且用户同意接管，加上 `-TakeoverUnprotected`）：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows\Create-Shortcuts.ps1"
   ```
2. 无黑框拉起本地保护台：
   ```powershell
   wscript.exe "启动-Claude保护台.vbs"
   ```
3. 等待 1–2 秒后，用只读检查确认 `http://127.0.0.1:18865/api/overview` 返回 `200 OK`。

### macOS
1. 赋权并生成原生 `.app` 图标（无终端黑框）：
   ```bash
   chmod +x start-macos.command scripts/macos/*.sh
   bash scripts/macos/create_app_launchers.sh
   ```
2. 启动保护台：
   ```bash
   open "$HOME/Applications/Claude 网络保护台.app"
   ```

告诉用户：**「保护台已打开（`http://127.0.0.1:18865`）。若刚才检测到旧 Claude 残留，请先点右上角『🧹 环境清理与快捷方式』→『📦 一键安全归档选中残留』；如需开机后台静默保护，可点顶部『🚀 开机自启』。」**

---

## Phase 2：引导用户配置第 1 个账号槽位 & 下载官方模板

向用户发送以下清晰步骤（**提醒用户直接在保护台网页操作，不要把代理密码发给 AI**）：

1. 在保护台点击 **「➕ 新建账号槽位」**：
   - 保持默认 ID `slot-1` 与自动分配端口（如 `18101`）。
   - 选择代理模式（优先 **独立轻量 Mihomo**；无 Mihomo 则选 **内置本地转发器**）。
   - 粘贴自己的**独享住宅代理配置**（Clash 节点 YAML 或单行 `IP:端口:用户名:密码`）。
   - 点击 **「🔍 实测出口」**，确认返回绿色公网 IP 且地理归属不是受限地区，确认无误后点 **「保存并初始化槽位」**。
2. 回到主界面，点击 **「⬇️ 下载官方桌面模板」**（如果是付费 Claude Code 用户，同时点击右侧 **「⬇️ 下载官方 CLI」**），等待进度条到 100%。
3. 完成后回复「已保存并下载好模板」。

### AI 核验命令（用户回复后执行，只读）
```powershell
# Windows (macOS 换用 python3)
python -B -c "import urllib.request, json; d = json.loads(urllib.request.urlopen('http://127.0.0.1:18865/api/overview').read()); print('slots:', [(s['id'], s['local_port'], s['exe_ready'], s['cli_ready'], s['firewall']['summary']) for s in d['slots']]); print('tpl:', d['template']['ready'], d['template']['version']); print('cli_tpl:', d['cli_template']['ready'], d['cli_template']['version'])"
```

---

## Phase 3：施加内核防火墙死锁 & 6 维门禁核验

- **Windows**：引导用户在保护台点击 **「🧱 施加防火墙死锁」**，并在 Windows 管理员 UAC 弹窗中点击 **「是」**。
- **macOS**：告知用户进程级隔离已就绪；若需叠加系统级 PF 锚点，可复制保护台生成的 `sudo bash scripts/macos/apply_pf_lock.sh <slot_id> <port>` 在终端执行一次。
- 引导用户点击 **「🔍 6 维门禁复检」**，确认 6 项均通过（若系统时区与出口 IP 时区不同，提示用户可选择继续使用进程内 `TZ` 注入，或按提示命令同步系统时区）。

---

## Phase 4：手把手带教——指纹浏览器注册与桌面端安全登录

向用户完整呈现以下引导清单（根据用户情况判断：已有账号跳过注册步骤，新号完整执行）：

1. **启动桌面端与专属代理端口**：
   - 在保护台点击 **「🚀 受保护启动桌面端」**，等待桌面端弹出登录界面（此时 `127.0.0.1:<槽位端口>` 已在线）。
2. **准备同 IP 隔离登录浏览器（内置系统自适应指纹浏览器，严肃多号仍推荐 AdsPower）**：
   - **开箱内置方案**：直接在保护台点 **「🛡️ 指纹浏览器」**（Windows 自动配真 Windows 指纹、macOS 自动配真 macOS 指纹、Blink 原生对齐出口时区/语言/坐标，启动后**仅自动打开 `https://ip.net.coffee` 供验收，绝不自动打开 `claude.ai`**；注册失败可点旁边 **⚙️** 一键清空 Cookie/缓存并换新指纹重来；务必向用户说明：**极高价值主力号或大规模严肃多开仍建议搭配 AdsPower 等专业指纹浏览器**）。
   - **多号/高价值推荐方案（AdsPower）**：在保护台点击 **「🌐 AdsPower / 复制代理」**，复制本地代理地址 `http://127.0.0.1:<槽位端口>`，在指纹浏览器里新建独立环境（命名为 `Claude-slot-1`）：
     - 代理类型选 **HTTP**，主机填 `127.0.0.1`，端口填本槽位端口（如 `18101`），账号密码留空。
     - 点 **检查代理**，**必须确认测出的出口 IP 与保护台绑定的出口 IP 完全一致**。
     - 时区/语言选跟随 IP，关闭或替换 WebRTC。
3. **注册账号 / 订阅付费**：
   - 打开该指纹浏览器访问 `https://claude.ai`，在里面完成邮箱注册、收验证码、接码和（如需）升级 Pro/Max 订阅。
   - **切记不要在日常 Chrome / Edge 里打开任何 Claude 页面或登录邮件链接！**
4. **安全登录本机桌面端（`claude://` 回调接力）**：
   - 在受保护的 Claude 桌面端点击登录（若触发脏浏览器拦截器属正常现象，说明已帮你拦下日常浏览器）。
   - 将邮箱收到的登录链接或登录 URL **粘贴进上面那个指纹浏览器**完成授权。
   - 授权完成后，在指纹浏览器的「Open Claude」按钮上**右键 → 复制链接地址**（`claude://...` 开头）。
   - 回到 SBClaude 保护台点击 **「🔗 投递 `claude://` 链接」**，粘贴并确认 → 桌面端立即完成登录！
5. **（可选）付费 Claude Code CLI 登录**：
   - 在保护台填入项目路径 → 点击 **「💻 启动付费 Claude Code」** → 把终端给出的登录链接同样粘贴进**同一个指纹浏览器**授权，再将授权码粘贴回终端。

---

## Phase 5：最终防漏验收（AI 只读核验）

用户完成登录后，引导用户在保护台点击 **「🩺 11项深度体检」**，同时 AI 可通过只读本地 API 帮忙复核实时连接是否零泄露：

```powershell
# Windows (macOS 换用 python3；将 slot-1 替换为用户的实际槽位 ID)
python -B -c "import urllib.request, json; d = json.loads(urllib.request.urlopen('http://127.0.0.1:18865/api/slot/connections?slot_id=slot-1').read()); print('running:', d['running'], 'safe_conns:', d['established_safe'], 'unsafe:', d['unsafe_count'], 'udp:', d['udp_count'])"
```

### 验收通过标准
- `unsafe == 0` 且 `udp == 0`（所有活跃外连 100% 只连 `127.0.0.1:<槽位端口>`）。
- 11 项深度体检核心安全项全绿（若系统时区与出口不同，仅第 6 项可能提示宿主机时区差异，向用户解释已做进程级 `TZ` 注入，并告知如需彻底对齐可执行哪条时区命令）。
- 告知用户今后日常只需直接双击桌面 **`Claude 桌面版 (安全防护)`** 图标即可安全使用；如需多开第 2 个号，**必须准备第 2 条不同的住宅 IP + 第 2 个独立的指纹浏览器环境**，在保护台点「➕ 新建账号槽位」重复 Phase 2–5 即可。

---

## 常见报错 AI 速查诊断表

| 报错关键词 | 根因 | AI 引导动作 |
| --- | --- | --- |
| `预期出口 IP 必须是公网 IPv4 地址` | 用户填了内网 IP、保留测试 IP 或带端口的文本 | 提醒用户点击输入框旁的「🔍 实测出口」自动填入纯公网 IPv4 |
| `出口位于受限地区` / `高危受限归属国` | 代理出口落在 CN/HK/MO/RU 等受限国家 | 明确告知必须更换美/日/新/欧等可用地区住宅代理 |
| `双接口出口不一致` | 动态代理轮换池或 IPv6 泄露 | 建议换静态单出口住宅 IP |
| `未检测到 Mihomo 内核` | 本机没装 Clash Verge 且 `runtime/` 为空 | 引导切换为「内置本地转发器 (bridge)」模式，或把 `mihomo` 放进 `runtime/` |
| `Fail-Closed 拦截：请先点击「施加防火墙死锁」` | 新建槽位或更新模板后未重刷防火墙规则 | 引导点「🧱 施加防火墙死锁」并同意 Windows UAC |
| `防火墙校验未全部通过` | 用户取消了 UAC，或第三方安全软件禁用了 Windows Defender 防火墙 | 确认重新允许 UAC，并检查系统 Windows 防火墙三项配置文件已启用 |
| `槽位已拉闸锁定` | 看门狗检测到断网/换 IP/急停 | 确认代理恢复后点「🔄 复检并解锁」 |
| 点击桌面图标没反应 | Python 未加入 PATH | 运行 `python --version` 检查 PATH，确认后重试 `启动-Claude保护台.vbs` |
