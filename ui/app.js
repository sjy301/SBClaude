/* SBClaude v2.0 — Offline Local Workbench Controller (Zero External Dependencies) */
"use strict";

const STATE = {
  data: null,
  selectedSlotId: null,
  selectedDimKey: null,
  view: "overview",
  routeSubTab: "ips",        // ips | subs | rules
  netSubTab: "monitor",      // monitor | traffic | firewall | host
  cleanSubTab: "residue",    // residue | disk
  hitFilter: "all",          // all | claude | blocked
  logFilter: "ALL",          // ALL | OK | WARN | ERROR
  nodeRegion: "ALL",
  nodeQuery: "",
  routeHits: null,
  liveConns: null,
  routesData: null,
  subsData: [],
  envScan: null,
  diskData: null,
  editingSlotId: null,
  bindingPoolId: null,
  routeStyle: "self_hosted",
  subInputMode: "url",
  clashTplContent: "",
  inputs: {
    cliCwd: "",
    uriVal: "",
    browserUrl: "https://claude.ai",
  },
  busyQuotaSlots: new Set(),
};

const VIEW_META = {
  overview: { title: "概览台", sub: "核心状态、6 维安全矩阵、Claude 专线命中流与实时日志" },
  accounts: { title: "账号中心", sub: "独立邮箱识别、5 小时/每周额度监控、沙箱目录与一键启动" },
  routes:   { title: "线路池", sub: "静态住宅 IP 池、可选中转订阅测速、自建节点与内置防护规则" },
  network:  { title: "网络防御", sub: "11 项深度防泄漏体检、实时抓流、数学补集防火墙死锁与 DNS/时区" },
  cleanup:  { title: "环境清理", sub: "100% 白盒安全归档（绝不永久删除），磁盘空间与历史归档一目了然" },
  guide:    { title: "使用必读", sub: "新手 5 分钟上手清单、防封红线声明、自建 vs 链式与常见问题" },
};

const ROUTE_STYLE_LABELS = {
  self_hosted: "自建直连加密节点",
  chain_relay: "住宅 IP + 订阅中转链",
  bridge: "内置零依赖转发器",
  external: "外部本地端口",
};

const BUILTIN_RULES_PREVIEW = [
  { group: "REJECT", kind: "更新防篡改", rule: "DOMAIN-SUFFIX, downloads.claude.ai -> REJECT", desc: "阻断桌面端静默拉取未加墙新版本" },
  { group: "REJECT", kind: "防 QUIC 绕过", rule: "UDP / 443 -> REJECT", desc: "禁用 HTTP/3 UDP 直连，强制走 TCP 代理隧道" },
  { group: "REJECT", kind: "防 WebRTC 泄露", rule: "UDP / 3478, 3479, 5349, 19302, 19305 -> REJECT", desc: "封死 STUN/TURN 探针泄露真实宽带 IP" },
  { group: "REJECT", kind: "防 IPv6 / 私网穿透", rule: "IP-CIDR6 ::/0, 2607:6bc0::/48, RFC1918 -> REJECT", desc: "阻断 IPv6 与私网侧信道回环探测" },
  { group: "CLAUDE", kind: "Claude 专线域名", rule: "24 个 Anthropic/Claude 核心与遥测域名 -> CLAUDE-DEDICATED", desc: "claude.ai, anthropic.com, claudeusercontent.com 等全量走专属落地" },
  { group: "CLAUDE", kind: "Anthropic IP 段", rule: "160.79.104.0/21, 153.61.224.0/22 -> CLAUDE-DEDICATED", desc: "按目标 IPv4 CIDR 兜底，防止直连 IP 逃逸" },
  { group: "PROXY",  kind: "默认全量出口", rule: "MATCH -> SLOT-PROXY", desc: "其余所有常规域名同样锁定在当前槽位出口，杜绝分流不一致" },
];

/* ---------- Helpers ---------- */
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
}

function countryFlag(cc) {
  const code = String(cc || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return "🌐";
  return String.fromCodePoint(0x1F1E6 + code.charCodeAt(0) - 65, 0x1F1E6 + code.charCodeAt(1) - 65);
}

function daysUntil(dateStr) {
  if (!dateStr || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return null;
  const target = new Date(dateStr + "T00:00:00");
  if (Number.isNaN(target.getTime())) return null;
  return Math.ceil((target.getTime() - Date.now()) / 86400000);
}

function toast(msg, isErr = false) {
  const stack = document.getElementById("toastStack");
  if (!stack) return;
  const el = document.createElement("div");
  el.className = "toast-item" + (isErr ? " err" : "");
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s ease";
    setTimeout(() => el.remove(), 260);
  }, isErr ? 5200 : 3400);
}

async function api(url, opts = {}) {
  const res = await fetch(url, { headers: { "Content-Type": "application/json" }, ...opts });
  const j = await res.json().catch(() => ({}));
  if (!res.ok || j.ok === false) throw new Error(j.error || `请求失败 (${res.status})`);
  return j;
}

function activeSlot() {
  const slots = (STATE.data && STATE.data.slots) || [];
  if (!slots.length) return null;
  let found = slots.find(s => s.id === STATE.selectedSlotId);
  if (!found) {
    found = slots.find(s => s.is_default) || slots[0];
    STATE.selectedSlotId = found.id;
  }
  return found;
}

function isTypingInView() {
  const el = document.activeElement;
  if (!el) return false;
  const tag = el.tagName;
  if (tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT") return false;
  return Boolean(el.closest("#viewMount"));
}

function copyText(text, okMsg = "已复制到剪贴板 ✅") {
  navigator.clipboard.writeText(String(text || ""))
    .then(() => toast(okMsg))
    .catch(() => toast("剪贴板复制失败，请手动复制", true));
}

function toggleMobileRail() {
  document.getElementById("sidebarRail").classList.toggle("open");
}

function openModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.add("open");
}

function closeModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.remove("open");
}

/* ---------- Navigation & Data Sync ---------- */
function switchView(viewName) {
  if (!VIEW_META[viewName]) return;
  STATE.view = viewName;
  document.getElementById("sidebarRail").classList.remove("open");
  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.getElementById("pageTitle").textContent = VIEW_META[viewName].title;
  document.getElementById("pageSub").textContent = VIEW_META[viewName].sub;
  const mount = document.getElementById("viewMount");
  mount.classList.remove("view-enter");
  void mount.offsetWidth;
  mount.classList.add("view-enter");
  renderCurrentView();
  fetchViewSupplements();
}

function selectSlot(sid) {
  STATE.selectedSlotId = sid;
  STATE.selectedDimKey = null;
  STATE.routeHits = null;
  STATE.liveConns = null;
  renderCurrentView();
  fetchViewSupplements();
}

async function refreshAll(silent = false) {
  try {
    STATE.data = await api("/api/overview");
    if (!STATE.selectedSlotId && STATE.data.slots && STATE.data.slots.length) {
      STATE.selectedSlotId = STATE.data.default_slot_id || STATE.data.slots[0].id;
    }
    updateChrome();
    if (!silent || !isTypingInView()) {
      renderCurrentView();
    }
    await fetchViewSupplements(silent);
  } catch (e) {
    if (!silent) toast("连接保护台失败：" + e.message, true);
  }
}

async function fetchViewSupplements(silent = false) {
  const s = activeSlot();
  try {
    if (STATE.view === "overview" && s) {
      STATE.routeHits = await api("/api/slot/route_hits?slot_id=" + encodeURIComponent(s.id));
      if (!silent || !isTypingInView()) renderRouteHitsSection();
    } else if (STATE.view === "routes") {
      const [rt, sb] = await Promise.all([api("/api/routes/overview"), api("/api/subs/list")]);
      STATE.routesData = rt;
      STATE.subsData = sb.subscriptions || [];
      if (!silent || !isTypingInView()) renderCurrentView();
    } else if (STATE.view === "network" && s) {
      if (STATE.netSubTab === "traffic") {
        const [cn, rh] = await Promise.all([
          api("/api/slot/connections?slot_id=" + encodeURIComponent(s.id)),
          api("/api/slot/route_hits?slot_id=" + encodeURIComponent(s.id)),
        ]);
        STATE.liveConns = cn;
        STATE.routeHits = rh;
        if (!silent || !isTypingInView()) renderCurrentView();
      } else if (STATE.netSubTab === "host") {
        STATE.envScan = await api("/api/env/scan?slot_id=" + encodeURIComponent(s.id));
        if (!silent || !isTypingInView()) renderCurrentView();
      }
    } else if (STATE.view === "cleanup") {
      const sidQ = s ? ("?slot_id=" + encodeURIComponent(s.id)) : "";
      const [es, dk] = await Promise.all([api("/api/env/scan" + sidQ), api("/api/disk/overview")]);
      STATE.envScan = es;
      STATE.diskData = dk;
      if (!silent || !isTypingInView()) renderCurrentView();
    }
  } catch (_e) {
    // non-fatal background poll error
  }
}

/* ---------- Topbar & Sidebar Chrome ---------- */
function updateChrome() {
  const d = STATE.data;
  if (!d) return;
  const slots = d.slots || [];
  const runningCnt = slots.filter(x => x.runtime && x.runtime.any_running).length;
  const lockedCnt = slots.filter(x => x.lock_state && x.lock_state.locked).length;
  const resItems = ((d.env_quick || {}).residue || {}).items || [];

  document.getElementById("nbAccounts").textContent = String(slots.length);
  document.getElementById("nbRoutes").textContent = String(slots.length + (d.ip_pool_count || 0));

  const nbClean = document.getElementById("nbCleanup");
  nbClean.textContent = resItems.length ? String(resItems.length) : "";
  nbClean.classList.toggle("warn", resItems.length > 0);

  const nbNet = document.getElementById("nbNetwork");
  nbNet.textContent = lockedCnt > 0 ? "锁" : "";
  nbNet.classList.toggle("warn", lockedCnt > 0);

  document.getElementById("osChip").textContent = d.platform === "windows" ? "Windows" : (d.platform === "macos" ? "macOS" : d.platform);

  const envChip = document.getElementById("envChip");
  envChip.className = "meta-chip clickable " + (resItems.length === 0 ? "ok" : "warn");
  envChip.textContent = resItems.length === 0 ? "本机环境纯净" : `发现 ${resItems.length} 处旧残留`;

  const pulse = document.getElementById("railPulse");
  const title = document.getElementById("railStatusTitle");
  const meta = document.getElementById("railStatusMeta");
  if (lockedCnt > 0) {
    pulse.className = "pulse-dot err";
    title.textContent = `${lockedCnt} 个槽位已拉闸`;
  } else if (runningCnt > 0) {
    pulse.className = "pulse-dot safe";
    title.textContent = `${runningCnt} 个槽位守护运行中`;
  } else {
    pulse.className = "pulse-dot warn";
    title.textContent = slots.length ? `${slots.length} 个槽位待命就绪` : "等待配置首个槽位";
  }
  meta.textContent = `${d.mihomo_ready ? "Mihomo 就绪" : "内置转发模式"} · ${d.host_route_ip || "127.0.0.1"}`;

  const autoBtn = document.getElementById("btnAutostartRail");
  autoBtn.classList.toggle("on", Boolean(d.autostart_enabled));
  autoBtn.textContent = d.autostart_enabled ? "自启: 开" : "自启: 关";

  const strictBtn = document.getElementById("btnStrictRail");
  strictBtn.classList.toggle("strict-on", Boolean(d.strict_mode));
  strictBtn.textContent = d.strict_mode ? "严格: 开" : "严格: 关";

  const upg = d.upgrade_state || {};
  const upgBtn = document.getElementById("btnSafeUpgTop");
  upgBtn.disabled = Boolean(upg.running);
  const upgBanner = document.getElementById("globalUpgradeBanner");
  if (upg.running || (upg.stage && upg.stage !== "idle" && upg.message)) {
    const cls = upg.ok === false ? "err" : (upg.ok === true ? "ok" : "info");
    upgBanner.innerHTML = `<div class="callout ${cls}">
      <div style="flex:1">
        <strong>安全升级：${esc(upg.message || "")}</strong>
        ${upg.running ? `<div class="prog-bar"><div style="width:${Number(upg.percent || 10)}%"></div></div>` : ""}
      </div>
    </div>`;
  } else {
    upgBanner.innerHTML = "";
  }
}

/* ---------- Master View Router ---------- */
function renderCurrentView() {
  const mount = document.getElementById("viewMount");
  if (!STATE.data) {
    mount.innerHTML = `<div class="empty-state"><p>正在加载 SBClaude 本地保护内核...</p></div>`;
    return;
  }
  switch (STATE.view) {
    case "overview": mount.innerHTML = renderOverviewHTML(); break;
    case "accounts": mount.innerHTML = renderAccountsHTML(); break;
    case "routes":   mount.innerHTML = renderRoutesHTML(); break;
    case "network":  mount.innerHTML = renderNetworkHTML(); break;
    case "cleanup":  mount.innerHTML = renderCleanupHTML(); break;
    case "guide":    mount.innerHTML = renderGuideHTML(); break;
    default:         mount.innerHTML = renderOverviewHTML();
  }
}

/* ---------- VIEW 1: OVERVIEW ---------- */
function renderSlotSelectorBar() {
  const slots = (STATE.data && STATE.data.slots) || [];
  if (!slots.length) return "";
  return `<div class="slot-bar">
    ${slots.map(s => {
      const dotCls = s.lock_state.locked ? "err" : (s.runtime.any_running ? "safe" : "warn");
      return `<button class="slot-pill ${s.id === STATE.selectedSlotId ? "active" : ""}" onclick="selectSlot('${esc(s.id)}')">
        <span class="pulse-dot ${dotCls}"></span>
        <span>${esc(s.name)}</span>
        <span class="mono" style="opacity:.7;font-size:11px">:${s.local_port}</span>
        ${s.is_default ? `<span class="badge brand" style="padding:1px 6px;font-size:10px">默认</span>` : ""}
      </button>`;
    }).join("")}
    <button class="btn sm soft" onclick="openSlotModal(null)">+ 新增账号</button>
  </div>`;
}

function renderShieldRadarSVG(stateKind) {
  const strokeMain = stateKind === "safe" ? "#15845E" : (stateKind === "locked" ? "#C8352B" : "#C96442");
  const gradA = stateKind === "safe" ? "#26AE7D" : (stateKind === "locked" ? "#E24E43" : "#E3845E");
  const gradB = stateKind === "safe" ? "#116E4E" : (stateKind === "locked" ? "#A8241B" : "#B14E2E");
  const caption = stateKind === "safe" ? "守护运行中" : (stateKind === "locked" ? "已拉闸锁定" : "待命就绪");
  return `<div class="shield-stage">
    <div class="shield-radar ${stateKind}">
      <div class="radar-ring"></div>
      <div class="radar-ring r2"></div>
      <svg class="shield-core-svg" viewBox="0 0 120 120" aria-hidden="true">
        <defs>
          <linearGradient id="heroGrad_${stateKind}" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="${gradA}"/>
            <stop offset="100%" stop-color="${gradB}"/>
          </linearGradient>
        </defs>
        <circle cx="60" cy="60" r="54" fill="none" stroke="${strokeMain}" stroke-opacity="0.24" stroke-width="1.5" stroke-dasharray="6 6" class="shield-orbit-ring"/>
        <circle cx="60" cy="60" r="45" fill="none" stroke="${strokeMain}" stroke-opacity="0.14" stroke-width="1"/>
        <path d="M60 18 L92 31 V59 C92 79 78.5 93.8 60 101 C41.5 93.8 28 79 28 59 V31 Z" fill="url(#heroGrad_${stateKind})"/>
        <g stroke="#FFFDF9" stroke-width="3.6" stroke-linecap="round" class="shield-star-burst">
          <line x1="60" y1="38" x2="60" y2="78"/>
          <line x1="40" y1="58" x2="80" y2="58"/>
          <line x1="46" y1="44" x2="74" y2="72"/>
          <line x1="74" y1="44" x2="46" y2="72"/>
        </g>
        <circle cx="60" cy="58" r="4.5" fill="#FFFDF9"/>
      </svg>
    </div>
    <div class="shield-caption ${stateKind}">${caption}</div>
  </div>`;
}

function buildSixDims(s) {
  const gateDims = (s.last_gate && s.last_gate.dims) || [];
  if (gateDims.length) return gateDims;
  const tzOk = s.tz_check && s.tz_check.ok;
  return [
    { key: "tz", title: "时区与地区", ok: tzOk, status: tzOk ? "ok" : "warn", summary: tzOk ? "与出口一致" : "待对齐", detail: (s.tz_check && s.tz_check.summary) || "点击 6 维体检确认" },
    { key: "traffic", title: "专属端口", ok: s.port_alive, status: s.port_alive ? "ok" : "warn", summary: s.port_alive ? "端口在线" : "未启动", detail: `127.0.0.1:${s.local_port} (${ROUTE_STYLE_LABELS[s.route_style] || s.mode})` },
    { key: "dns", title: "DNS·IPv6·WebRTC", ok: s.firewall.ok, status: s.firewall.ok ? "ok" : "err", summary: s.firewall.ok ? "已阻断" : "未上锁", detail: "禁用非代理 UDP、WebRTC STUN、QUIC/443 与全部 IPv6 流量" },
    { key: "fw", title: "防火墙死锁", ok: s.firewall.ok, status: s.firewall.ok ? "ok" : "err", summary: s.firewall.summary, detail: `数学补集封禁除 127.0.0.1:${s.local_port} 外全部 TCP/UDP/IPv6 出站` },
    { key: "ip", title: "绑定出口 IP", ok: !s.lock_state.locked, status: s.lock_state.locked ? "err" : "ok", summary: s.expected_exit_ip, detail: `48h 切换次数=${s.cnt_48h}；运行中漂移立即强杀拉闸` },
    { key: "cli", title: "Claude Code CLI", ok: s.cli_ready, status: s.cli_ready ? "ok" : "warn", summary: s.cli_ready ? "隔离已就绪" : "可选未同步", detail: `独立锁墙副本 ${s.cli_exe_name} 与受控环境变量` },
  ];
}

function renderOverviewHTML() {
  const d = STATE.data;
  const s = activeSlot();
  if (!s) {
    return `<div class="empty-state">
      ${renderShieldRadarSVG("standby")}
      <h2>欢迎使用 SBClaude v2.0 本地网络工作台</h2>
      <p>为每个 Claude 桌面端与付费 CLI 提供独立沙箱目录、独立本地代理端口与内核级数学补集防火墙死锁。支持「自建加密节点直连」与「静态住宅 IP + 订阅中转链」，100% 本机离线运行。</p>
      <div class="action-bar" style="justify-content:center">
        <button class="btn primary" onclick="openSlotModal(null)">+ 新建首个隔离账号槽位</button>
        <button class="btn soft" onclick="switchView('guide')">📖 先看新手使用必读</button>
      </div>
    </div>`;
  }

  const stateKind = s.lock_state.locked ? "locked" : (s.runtime.any_running ? "safe" : "standby");
  const acct = s.account || {};
  const geo = s.geo || {};
  const flag = countryFlag(geo.countryCode);
  const geoTxt = geo.countryCode ? `${flag} ${geo.countryCode}${geo.city ? " · " + geo.city : ""}` : "🌐 待探测地区";
  const dims = buildSixDims(s);
  const activeDim = dims.find(x => x.key === STATE.selectedDimKey) || dims[0];
  const tpl = d.template || {};
  const cliTpl = d.cli_template || {};
  const dl = d.download_state || {};
  const cdl = d.cli_download_state || {};

  return `
    ${renderSlotSelectorBar()}
    <div class="card">
      <div class="hero-grid">
        ${renderShieldRadarSVG(stateKind)}
        <div>
          <div class="hero-top-row">
            <h2 class="hero-name">${esc(s.name)}</h2>
            ${s.is_default ? `<span class="badge brand">默认主槽</span>` : ""}
            ${acct.plan_label ? `<span class="badge dark">${esc(acct.plan_label)}</span>` : ""}
            <span class="badge">${esc(ROUTE_STYLE_LABELS[s.route_style] || s.mode)}</span>
            <span class="badge ${s.logged_in.logged_in ? "jade" : "amber"}">${s.logged_in.logged_in ? "已登录" : "待登录"}</span>
            <span class="ip-capsule" style="margin-left:auto" onclick="copyText('${esc(s.expected_exit_ip)}','已复制绑定出口 IP')" title="点击复制出口 IP">
              <span>${geoTxt}</span>
              <span>${esc(s.expected_exit_ip)}</span>
            </span>
          </div>
          ${acct.email ? `<div class="acct-email" style="margin-bottom:4px">登录账号：${esc(acct.email)}</div>` : ""}
          <div class="route-line">
            <span>本地专属通道</span>
            <strong>127.0.0.1:${s.local_port}</strong>
            <span>──►</span>
            <strong>${esc(s.expected_exit_ip)}</strong>
            <span style="opacity:.6">|</span>
            <span>48h 变更 ${s.cnt_48h} 次</span>
            <span style="opacity:.6">|</span>
            <span>${esc(s.tz)}</span>
          </div>

          ${s.lock_state.locked ? `<div class="callout err"><div><strong>已触发 Fail-Closed 拉闸锁定：</strong>${esc(s.lock_state.reason || "")}</div><button class="btn sm primary" onclick="checkSlot('${esc(s.id)}', true)">复检并解锁</button></div>` : ""}
          ${!s.firewall.ok ? `<div class="callout warn"><div><strong>尚未施加内核防火墙死锁（${esc(s.firewall.summary)}）：</strong>为防裸连，启动将被硬拦截。</div><button class="btn sm primary" onclick="applyFirewall('${esc(s.id)}')">立即施加死锁</button></div>` : ""}
          ${s.tz_check && !s.tz_check.ok ? `<div class="callout warn"><div><strong>系统时区提醒：</strong>${esc(s.tz_check.summary)}</div><button class="btn sm soft" onclick="syncOsTimezone('${esc((geo.timezone || s.tz))}')">一键同步时区</button></div>` : ""}

          <div class="action-bar">
            ${s.runtime.running
              ? `<button class="btn jade" onclick="startDesktop('${esc(s.id)}')">切回桌面窗口</button>
                 <button class="btn danger" onclick="stopSlot('${esc(s.id)}')">停止本槽位</button>`
              : `<button class="btn primary" onclick="startDesktop('${esc(s.id)}')" ${(!s.exe_ready || !s.firewall.ok || s.lock_state.locked) ? "disabled" : ""}>🚀 安全启动桌面端</button>`}
            <button class="btn soft" onclick="launchCliPrompt('${esc(s.id)}')" ${(!s.firewall.ok || s.lock_state.locked) ? "disabled" : ""}>&gt;_ 启动 CLI</button>
            <span class="split-group">
              <button class="btn soft split-left" onclick="openIsolatedBrowser('${esc(s.id)}')">🌐 隔离浏览器</button>
              <button class="btn soft split-right" onclick="openAdsPower('${esc(s.id)}')" title="打开专业指纹浏览器 AdsPower 并复制本地端口">AdsPower</button>
            </span>
            <button class="btn soft" onclick="checkSlot('${esc(s.id)}', false)">6 维门禁复检</button>
            <button class="btn ghost" onclick="openSlotFolder('${esc(s.id)}', '')">📁 打开沙箱</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 6-Dim Security Matrix -->
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">6 维 Fail-Closed 安全矩阵</h3>
        <div class="action-bar">
          <button class="btn sm soft" onclick="runDeepAudit('${esc(s.id)}')">🩺 11 项深度体检</button>
          <button class="btn sm ghost" onclick="copyDiagnosticReport()">📋 复制脱敏诊断</button>
        </div>
      </div>
      <div class="dims-6">
        ${dims.map(dm => {
          const st = dm.status || (dm.ok ? "ok" : "err");
          const sel = activeDim && activeDim.key === dm.key ? "selected" : "";
          return `<div class="dim-tile ${st} ${sel}" onclick="selectDim('${esc(dm.key)}')">
            <div class="dim-k">${esc(dm.title)}</div>
            <div class="dim-v">${esc(dm.summary)}</div>
          </div>`;
        }).join("")}
      </div>
      ${activeDim ? `<div class="dim-drawer"><strong>${esc(activeDim.title)}：</strong>${esc(activeDim.detail || activeDim.summary)}</div>` : ""}
    </div>

    <!-- Live Claude Route-Hit Telemetry + Logs -->
    <div class="telemetry-split">
      <div class="card" id="routeHitsCard">${buildRouteHitsInnerHTML()}</div>
      <div class="card">
        <div class="card-head">
          <h3 class="card-title">护盾实时审计日志</h3>
          <div class="action-bar">
            ${["ALL", "OK", "WARN", "ERROR"].map(lv => `<button class="btn xs ${STATE.logFilter === lv ? "primary" : "ghost"}" onclick="setLogFilter('${lv}')">${lv === "ALL" ? "全部" : lv}</button>`).join("")}
          </div>
        </div>
        <div class="console-box" id="shieldLogBox">${renderLogsInnerHTML(s)}</div>
      </div>
    </div>

    <!-- Official Dual Templates -->
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">官方双模板中心（严格经专属代理安全拉取）</h3>
          <div class="card-sub">彻底阻断官方自动更新防穿墙；需要升级时点击顶部「安全升级」自动停机验签并重锁防火墙</div>
        </div>
        <button class="btn sm primary" onclick="runSafeUpgrade()">⬆️ 一键安全升级</button>
      </div>
      <div class="grid-2">
        <div class="route-card">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong>官方桌面端模板</strong>
            <span class="badge ${tpl.ready ? "jade" : "amber"}">${tpl.ready ? ("已就绪 v" + esc(tpl.version || "?")) : "尚未下载"}</span>
          </div>
          <div class="card-sub">${dl.running ? esc(dl.message) : (s.exe_ready ? `当前槽位副本 ${esc(s.exe_name)} 已同步` : "下载后自动同步到每个隔离账号槽位")}</div>
          ${dl.running ? `<div class="prog-bar"><div style="width:${Number(dl.percent || 5)}%"></div></div>` : ""}
          <div class="action-bar">
            <button class="btn sm primary" onclick="downloadDesktopTemplate()" ${dl.running ? "disabled" : ""}>⬇️ 下载/更新桌面模板</button>
            <button class="btn sm soft" onclick="rebuildSlotDesktop('${esc(s.id)}')" ${!tpl.ready ? "disabled" : ""}>同步到当前槽位</button>
          </div>
        </div>
        <div class="route-card">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong>付费 Claude Code CLI 模板（可选）</strong>
            <span class="badge ${cliTpl.ready ? "jade" : ""}">${cliTpl.ready ? ("已就绪 v" + esc(cliTpl.version || "?")) : "按需下载"}</span>
          </div>
          <div class="card-sub">${cdl.running ? esc(cdl.message) : (s.cli_ready ? `当前槽位已锁墙 ${esc(s.cli_exe_name)}` : "仅 Pro/Max/API 付费用户需要，免费版无需下载")}</div>
          ${cdl.running ? `<div class="prog-bar"><div style="width:${Number(cdl.percent || 5)}%"></div></div>` : ""}
          <div class="action-bar">
            <button class="btn sm soft" onclick="downloadCliTemplate()" ${cdl.running ? "disabled" : ""}>⬇️ 下载/更新官方 CLI</button>
            <button class="btn sm ghost" onclick="syncSlotCli('${esc(s.id)}')" ${!cliTpl.ready ? "disabled" : ""}>同步到当前槽位</button>
          </div>
        </div>
      </div>
    </div>
  `;
}

function buildRouteHitsInnerHTML() {
  const s = activeSlot();
  const rh = STATE.routeHits || { claude_hits: [], all_hits: [], blocked_hits: [], counts: { total: 0, claude: 0, blocked: 0, active_conns: 0 } };
  const claudeHits = rh.claude_hits || [];
  let list = rh.all_hits || [];
  if (STATE.hitFilter === "claude") list = claudeHits;
  else if (STATE.hitFilter === "blocked") list = rh.blocked_hits || [];

  const renderRow = (h) => {
    const rowCls = h.blocked ? "blocked" : (h.is_claude ? "claude" : "");
    const tgtCls = h.blocked ? "blocked" : (h.is_claude ? "claude" : "");
    const hostDisp = h.port ? `${h.host}:${h.port}` : h.host;
    return `<div class="hit-row ${rowCls}" title="${esc(h.rule || "")}">
      <span class="hit-time">${esc(h.at)}</span>
      <span class="hit-domain">${esc(hostDisp)}</span>
      <span class="hit-arrow">──►</span>
      <span class="hit-target ${tgtCls}">${esc(h.target)}</span>
    </div>`;
  };

  return `
    <div class="card-head">
      <h3 class="card-title">实时分流与出口命中流</h3>
      <div class="action-bar">
        <span class="badge brand">Claude ${rh.counts.claude || 0}</span>
        <span class="badge ruby">拦截 ${rh.counts.blocked || 0}</span>
        <button class="btn xs soft" onclick="fetchViewSupplements(false)">刷新</button>
      </div>
    </div>

    <!-- Dedicated Claude Channel Monitor -->
    <div class="claude-hit-box">
      <div class="claude-hit-head">
        <strong style="color:var(--brand-hover)">✦ Claude 专线独立监控（内置 24 域 + Anthropic IPv4 兜底）</strong>
        <span class="badge ${s && s.port_alive ? "jade" : ""}">${s && s.port_alive ? ("活跃连接 " + (rh.counts.active_conns || 0)) : "待启动监听"}</span>
      </div>
      <div class="rule-tags">
        <span class="rule-tag">claude.ai / anthropic.com → CLAUDE-DEDICATED</span>
        <span class="rule-tag reject">downloads.claude.ai → REJECT</span>
        <span class="rule-tag reject">QUIC / WebRTC STUN / IPv6 → REJECT</span>
      </div>
      <div class="hit-list compact">
        ${claudeHits.length
          ? claudeHits.slice(0, 12).map(renderRow).join("")
          : `<div class="card-sub" style="padding:8px 4px">启动当前槽位桌面端、CLI 或隔离浏览器访问 claude.ai 后，此处将实时显示每条 Claude 请求命中的出口节点与拦截记录。</div>`}
      </div>
    </div>

    <!-- General Domain Route-Hit Stream -->
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;gap:8px;flex-wrap:wrap">
      <strong style="font-size:12.5px">全域名出口命中记录（如 google.com ──► 代理节点）</strong>
      <div class="action-bar">
        <button class="btn xs ${STATE.hitFilter === "all" ? "primary" : "ghost"}" onclick="setHitFilter('all')">全部 (${rh.counts.total || 0})</button>
        <button class="btn xs ${STATE.hitFilter === "claude" ? "primary" : "ghost"}" onclick="setHitFilter('claude')">仅 Claude</button>
        <button class="btn xs ${STATE.hitFilter === "blocked" ? "primary" : "ghost"}" onclick="setHitFilter('blocked')">已拦截</button>
      </div>
    </div>
    <div class="hit-list">
      ${list.length
        ? list.slice(0, 35).map(renderRow).join("")
        : `<div class="card-sub" style="padding:12px 4px">暂无命中记录。内置独立 Mihomo 与转发器会自动记录每个域名的路由去向（无需修改宿主机 Clash）。</div>`}
    </div>
  `;
}

function renderRouteHitsSection() {
  const el = document.getElementById("routeHitsCard");
  if (el) el.innerHTML = buildRouteHitsInnerHTML();
}

function renderLogsInnerHTML(s) {
  const logs = (s && s.logs) || [];
  const filtered = STATE.logFilter === "ALL" ? logs : logs.filter(ln => ln.includes("[" + STATE.logFilter + "]"));
  if (!filtered.length) return `<div style="opacity:.6">暂无匹配日志记录。</div>`;
  return filtered.slice(-80).map(ln => {
    const cls = ln.includes("[ERROR]") ? "log-ERROR" : (ln.includes("[WARN]") ? "log-WARN" : (ln.includes("[OK]") ? "log-OK" : "log-INFO"));
    return `<div class="${cls}">${esc(ln)}</div>`;
  }).join("");
}

function setHitFilter(f) { STATE.hitFilter = f; renderRouteHitsSection(); }
function setLogFilter(lv) { STATE.logFilter = lv; const box = document.getElementById("shieldLogBox"); if (box) box.innerHTML = renderLogsInnerHTML(activeSlot()); renderCurrentView(); }
function selectDim(key) { STATE.selectedDimKey = key; renderCurrentView(); }

/* ---------- VIEW 2: ACCOUNTS CENTER ---------- */
function quotaFillClass(pct) {
  if (pct == null) return "empty";
  if (pct >= 90) return "ruby";
  if (pct >= 70) return "amber";
  return "";
}

function renderAccountsHTML() {
  const slots = (STATE.data && STATE.data.slots) || [];
  const totalMb = slots.reduce((acc, s) => acc + Number(((s.account || {}).folder || {}).size_mb || 0), 0).toFixed(1);
  const runningCnt = slots.filter(s => s.runtime.any_running).length;
  const loggedCnt = slots.filter(s => s.logged_in.logged_in).length;

  return `
    <div class="card" style="padding:14px 18px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
        <div class="action-bar">
          <span class="badge dark">共 ${slots.length} 个隔离账号</span>
          <span class="badge jade">运行中 ${runningCnt}</span>
          <span class="badge brand">已登录 ${loggedCnt}</span>
          <span class="badge">沙箱占用 ${totalMb} MB</span>
        </div>
        <div class="action-bar">
          <button class="btn sm soft" onclick="switchView('routes')">管理静态 IP 池</button>
          <button class="btn sm primary" onclick="openSlotModal(null)">+ 新建隔离账号</button>
        </div>
      </div>
    </div>

    ${!slots.length ? `<div class="empty-state">
      <h2>还没有配置隔离账号</h2>
      <p>点击右上角「新建隔离账号」，为每个 Claude 账号绑定独立静态住宅 IP、独立本地端口和独立磁盘沙箱目录。</p>
      <button class="btn primary" onclick="openSlotModal(null)">+ 新建首个账号</button>
    </div>` : slots.map(s => renderSingleAccountCard(s)).join("")}
  `;
}

function renderSingleAccountCard(s) {
  const acct = s.account || {};
  const q = acct.quota || {};
  const folder = acct.folder || {};
  const geo = s.geo || {};
  const flag = countryFlag(geo.countryCode);
  const expDays = daysUntil(s.expire_at);
  const initial = (s.name || s.id || "C").trim().slice(0, 1).toUpperCase();
  const cardCls = s.lock_state.locked ? "locked" : (s.runtime.any_running ? "running" : "");
  const fhPct = q.five_hour_pct;
  const sdPct = q.seven_day_pct;
  const isBusyQ = STATE.busyQuotaSlots.has(s.id);

  return `<div class="acct-card ${cardCls}">
    <div class="acct-top">
      <div class="acct-identity">
        <div class="acct-avatar ${s.runtime.any_running ? "running" : ""}">${esc(initial)}</div>
        <div>
          <div class="acct-name-row">
            <span class="acct-name">${esc(s.name)}</span>
            ${s.is_default ? `<span class="badge brand">默认主槽</span>` : ""}
            <span class="badge ${s.runtime.any_running ? "jade" : (s.lock_state.locked ? "ruby" : "")}">
              ${s.lock_state.locked ? "已拉闸" : (s.runtime.any_running ? "运行中" : "已隔离待命")}
            </span>
            <span class="badge ${s.logged_in.logged_in ? "jade" : "amber"}">${s.logged_in.logged_in ? "身份已登录" : "未登录"}</span>
            ${acct.plan_label ? `<span class="badge dark">${esc(acct.plan_label)}</span>` : ""}
            <span class="badge">${flag} ${esc(geo.countryCode || "IP")}${geo.city ? " · " + esc(geo.city) : ""}</span>
            ${s.expire_at ? `<span class="badge ${expDays !== null && expDays <= 7 ? "ruby" : ""}">到期 ${esc(s.expire_at)}</span>` : ""}
          </div>
          <div class="acct-email">
            ${acct.email ? esc(acct.email) : "未检测到邮箱（CLI 登录自动识别，或点编辑手动备注）"}
            · 端口 <strong class="mono">127.0.0.1:${s.local_port}</strong>
            · ${esc(ROUTE_STYLE_LABELS[s.route_style] || s.mode)}
          </div>
        </div>
      </div>

      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="ip-capsule ${s.firewall.ok ? "" : "warn"}" onclick="copyText('${esc(s.expected_exit_ip)}','已复制出口 IP')" title="点击复制出口 IP">
          <span>${flag}</span>
          <span>${esc(s.expected_exit_ip)}</span>
        </span>
      </div>
    </div>

    <!-- 5h & Weekly Quota Bars -->
    <div class="quota-strip">
      <div class="quota-item">
        <div class="quota-label-row">
          <span>5 小时额度</span>
          <span class="mono">${fhPct != null ? `已用 ${fhPct}%` : "暂无数据"}</span>
        </div>
        <div class="quota-track"><div class="quota-fill ${quotaFillClass(fhPct)}" style="width:${fhPct != null ? fhPct : 0}%"></div></div>
      </div>
      <div class="quota-item">
        <div class="quota-label-row">
          <span>每周额度</span>
          <span class="mono">${sdPct != null ? `已用 ${sdPct}%` : "暂无数据"}</span>
        </div>
        <div class="quota-track"><div class="quota-fill ${quotaFillClass(sdPct)}" style="width:${sdPct != null ? sdPct : 0}%"></div></div>
      </div>
      <div style="display:flex;flex-direction:column;align-items:flex-end;gap:4px">
        <button class="btn xs soft" onclick="refreshSlotQuota('${esc(s.id)}')" ${isBusyQ ? "disabled" : ""} title="经本槽位专属代理刷新额度（绝不直连本机 IP）">
          <svg class="ic ic-sm ${isBusyQ ? "spin" : ""}" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.6-6.3M21 4v5h-5"/></svg>
          <span>刷新额度</span>
        </button>
        <span style="font-size:10.5px;color:var(--muted)">${q.updated_at ? `${q.source === "oauth_live" ? "OAuth 实时" : "桌面快照"} ${esc(q.updated_at)}` : "登录后自动采集"}</span>
      </div>
    </div>

    <!-- Independent Sandbox Directory Strip -->
    <div class="folder-strip">
      <div class="folder-path">
        <strong>📁 独立沙箱目录：</strong>
        <span title="${esc(folder.root || "")}">${esc(folder.rel || ("slots/" + s.id + "/"))}</span>
        <span class="badge">${Number(folder.size_mb || 0).toFixed(1)} MB</span>
      </div>
      <div class="folder-sub-chips">
        ${(folder.subdirs || []).filter(x => x.exists).map(sub => `<span class="sub-size-chip">${esc(sub.label)} ${sub.size_mb}MB</span>`).join("")}
        <button class="btn xs soft" onclick="openSlotFolder('${esc(s.id)}', '')">打开文件夹</button>
      </div>
    </div>

    <!-- Pill Action Row -->
    <div class="action-bar">
      ${s.runtime.running
        ? `<button class="btn sm jade" onclick="startDesktop('${esc(s.id)}')">桌面端 (运行中)</button>
           <button class="btn sm danger" onclick="stopSlot('${esc(s.id)}')">停止</button>`
        : `<button class="btn sm primary" onclick="startDesktop('${esc(s.id)}')" ${(!s.exe_ready || !s.firewall.ok || s.lock_state.locked) ? "disabled" : ""}>桌面端</button>`}
      <button class="btn sm soft" onclick="launchCliPrompt('${esc(s.id)}')" ${(!s.firewall.ok || s.lock_state.locked) ? "disabled" : ""}>&lt;&gt; 命令行</button>
      <span class="split-group">
        <button class="btn sm soft split-left" onclick="openIsolatedBrowser('${esc(s.id)}')">🌐 隔离浏览器</button>
        <button class="btn sm soft split-right" onclick="openAdsPower('${esc(s.id)}')">AdsPower</button>
      </span>
      ${!s.firewall.ok ? `<button class="btn sm primary" onclick="applyFirewall('${esc(s.id)}')">🧱 施加死锁</button>` : ""}
      ${!s.is_default ? `<button class="btn sm ghost" onclick="setDefaultSlot('${esc(s.id)}')">设为默认</button>` : ""}
      <button class="btn sm ghost" onclick="resetSlotArchive('${esc(s.id)}')">归档重置</button>
      <button class="btn sm ghost" onclick="openSlotModal('${esc(s.id)}')">编辑</button>
      <button class="btn sm danger" style="margin-left:auto" onclick="removeSlot('${esc(s.id)}')">移出</button>
    </div>
  </div>`;
}

/* ---------- VIEW 3: ROUTES & SUBSCRIPTIONS ---------- */
function setRouteSubTab(tab) {
  STATE.routeSubTab = tab;
  renderCurrentView();
}

function renderRoutesHTML() {
  const rt = STATE.routesData || { bound: [], standby: [] };
  const subs = STATE.subsData || [];
  const totalIps = (rt.bound || []).length + (rt.standby || []).length;

  return `
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:4px">
      <div class="subtabs">
        <button class="subtab ${STATE.routeSubTab === "ips" ? "active" : ""}" onclick="setRouteSubTab('ips')">静态住宅 IP 池 <span class="badge">${totalIps}</span></button>
        <button class="subtab ${STATE.routeSubTab === "subs" ? "active" : ""}" onclick="setRouteSubTab('subs')">中转订阅与节点 <span class="badge">${subs.length}</span></button>
        <button class="subtab ${STATE.routeSubTab === "rules" ? "active" : ""}" onclick="setRouteSubTab('rules')">内置防护分流规则</button>
      </div>
      <div class="action-bar">
        ${STATE.routeSubTab === "ips"
          ? `<button class="btn sm primary" onclick="openPoolModal()">+ 添加备用静态住宅 IP</button>`
          : (STATE.routeSubTab === "subs"
              ? `<button class="btn sm primary" onclick="openSubModal()">+ 导入中转订阅</button>`
              : `<button class="btn sm soft" onclick="viewClashTemplate('Script.js')">查看 Script.js</button>
                 <button class="btn sm soft" onclick="viewClashTemplate('Merge.yaml')">查看 Merge.yaml</button>`)}
      </div>
    </div>

    ${STATE.routeSubTab === "ips" ? renderRoutesIpsTab(rt)
      : (STATE.routeSubTab === "subs" ? renderRoutesSubsTab(subs) : renderRoutesRulesTab())}
  `;
}

function renderRoutesIpsTab(rt) {
  const bound = rt.bound || [];
  const standby = rt.standby || [];
  return `
    <div class="callout info">
      <div><strong>双架构自由选择：</strong>如果你自己搭建了 VLESS-Reality / Hysteria2 / Trojan 住宅落地节点，<strong>无需导入任何机场订阅</strong>，直接添加 IP 或新建账号即可；如需「机场中转 + 住宅 IP 落地链式」，可先在「中转订阅与节点」中导入订阅。</div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">已绑定账号的静态住宅 IP（${bound.length}）</h3>
          <div class="card-sub">严格一槽一 IP 强绑定，杜绝多号共用同一出口</div>
        </div>
      </div>
      ${!bound.length ? `<div class="card-sub">暂无已绑定账号的线路，点击右上角「新建账号」开始配置。</div>` : `
        <div class="grid-2">
          ${bound.map(b => {
            const g = b.geo || {};
            const flag = countryFlag(g.countryCode);
            const expD = daysUntil(b.expire_at);
            return `<div class="route-card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
                <strong class="mono" style="font-size:15px">${flag} ${esc(b.expected_exit_ip)}</strong>
                <span class="badge jade">已绑定 ${esc(b.slot_name)}</span>
              </div>
              <div class="action-bar">
                <span class="badge">${esc(g.countryCode || "未知")}${g.city ? " · " + esc(g.city) : ""}</span>
                <span class="badge">${esc(ROUTE_STYLE_LABELS[b.route_style] || b.mode)}</span>
                <span class="badge mono">127.0.0.1:${b.local_port}</span>
                ${b.expire_at ? `<span class="badge ${expD !== null && expD <= 7 ? "ruby" : ""}">到期 ${esc(b.expire_at)}</span>` : ""}
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;margin-top:4px">
                <span class="card-sub mono" style="font-size:11.5px">${esc(b.upstream_display || "")}</span>
                <button class="btn xs soft" onclick="probeRoute('slot','${esc(b.slot_id)}')">🔍 实测在线</button>
              </div>
            </div>`;
          }).join("")}
        </div>`}
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">备用静态住宅 IP 池（${standby.length}）</h3>
          <div class="card-sub">提前录入加密保存，开新号时一键绑定，无需重复粘贴账号密码</div>
        </div>
        <button class="btn sm soft" onclick="openPoolModal()">+ 添加备用 IP</button>
      </div>
      ${!standby.length ? `<div class="card-sub">备用池暂无静态住宅 IP。点击「+ 添加备用 IP」预先囤入干净家宽节点。</div>` : `
        <div class="grid-2">
          ${standby.map(it => {
            const g = it.geo || {};
            const flag = countryFlag(g.countryCode);
            const expD = daysUntil(it.expire_at);
            return `<div class="route-card standby">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
                <div>
                  <strong class="mono" style="font-size:15px">${flag} ${esc(it.expected_exit_ip)}</strong>
                  <div class="card-sub">${esc(it.label)}</div>
                </div>
                <span class="badge amber">备用未使用</span>
              </div>
              <div class="action-bar">
                <span class="badge">${esc(g.countryCode || "待测")}${g.city ? " · " + esc(g.city) : ""}</span>
                <span class="badge">${esc(it.mode)}</span>
                ${it.expire_at ? `<span class="badge ${expD !== null && expD <= 7 ? "ruby" : ""}">到期 ${esc(it.expire_at)}</span>` : ""}
              </div>
              <div class="action-bar" style="margin-top:4px">
                <button class="btn xs primary" onclick="bindPoolToNewSlot('${esc(it.id)}')">⚡ 一键绑定到新账号</button>
                <button class="btn xs soft" onclick="probeRoute('pool','${esc(it.id)}')">探针测试</button>
                <button class="btn xs danger" style="margin-left:auto" onclick="removePoolItem('${esc(it.id)}')">移出</button>
              </div>
            </div>`;
          }).join("")}
        </div>`}
    </div>
  `;
}

function renderRoutesSubsTab(subs) {
  const activeSub = subs.find(x => x.active) || subs[0] || null;
  const allNodes = activeSub ? (activeSub.nodes_meta || []) : [];
  const regionCounts = {};
  allNodes.forEach(n => {
    const k = n.region_label || "其他";
    regionCounts[k] = (regionCounts[k] || 0) + 1;
  });
  const q = (STATE.nodeQuery || "").trim().toLowerCase();
  const visibleNodes = allNodes.filter(n => {
    if (STATE.nodeRegion !== "ALL" && (n.region_label || "其他") !== STATE.nodeRegion) return false;
    if (q && !String(n.name || "").toLowerCase().includes(q) && !String(n.type || "").toLowerCase().includes(q)) return false;
    return true;
  });

  return `
    <div class="callout info">
      <div><strong>关于中转订阅：</strong>此模块类似轻量内置 Clash 节点池，用于导入中转节点、TCP 测速并一键作为静态住宅 IP 的前置跳板（<code>dialer-proxy</code>）。<strong>如果你自建直连加密节点，完全不需要导入订阅。</strong></div>
    </div>

    <div class="grid-3" style="margin-bottom:16px">
      ${subs.map(sb => {
        const ui = sb.userinfo || {};
        const hasTraffic = ui.total_gb > 0;
        return `<div class="sub-card ${sb.active ? "active" : ""}">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <strong>${esc(sb.name)}</strong>
            ${sb.active ? `<span class="badge jade">当前选中</span>` : `<span class="badge">${sb.source_type === "url" ? "URL 订阅" : "YAML 节点"}</span>`}
          </div>
          <div class="card-sub">节点数 <strong>${sb.node_count}</strong> · 更新于 ${esc(sb.updated_at || "-")}${ui.expire_str ? " · 到期 " + esc(ui.expire_str) : ""}</div>
          ${hasTraffic ? `<div>
            <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted)">
              <span>已用流量</span><span class="mono">${ui.used_gb} GB / ${ui.total_gb} GB</span>
            </div>
            <div class="prog-bar"><div style="width:${Math.min(100, Number(ui.used_pct || 0))}%"></div></div>
          </div>` : ""}
          <div class="action-bar" style="margin-top:auto">
            ${sb.source_type === "url" ? `<button class="btn xs soft" onclick="refreshSub('${esc(sb.id)}')">🔄 更新</button>` : ""}
            ${!sb.active ? `<button class="btn xs soft" onclick="setActiveSub('${esc(sb.id)}')">设为当前</button>` : ""}
            <button class="btn xs danger" style="margin-left:auto" onclick="removeSub('${esc(sb.id)}')">移除</button>
          </div>
        </div>`;
      }).join("")}
      <div class="sub-card" style="border-style:dashed;justify-content:center;align-items:center;cursor:pointer;min-height:142px" onclick="openSubModal()">
        <strong style="color:var(--brand)">+ 导入新中转订阅</strong>
        <span class="card-sub">支持 Clash URL 或直接粘贴 YAML</span>
      </div>
    </div>

    ${activeSub ? `<div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">前置中转节点列表 · ${esc(activeSub.name)}（${visibleNodes.length}/${allNodes.length}）</h3>
          <div class="card-sub">点击任意低延迟节点，直接用它作为前置跳板配对静态住宅 IP 新建账号</div>
        </div>
        <div class="action-bar">
          <input id="subNodeSearchInput" style="padding:6px 10px;border:1px solid var(--border-strong);border-radius:8px;font-size:12px;width:165px" placeholder="搜索节点名/协议..." value="${esc(STATE.nodeQuery)}" oninput="onSubNodeQueryInput(this.value)" />
          <button class="btn sm primary" id="btnTestSubLat" onclick="testSubLatency('${esc(activeSub.id)}')">⚡ 全节点测速</button>
        </div>
      </div>

      <div class="action-bar" style="margin-bottom:12px">
        <button class="btn xs ${STATE.nodeRegion === "ALL" ? "primary" : "soft"}" onclick="STATE.nodeRegion='ALL';renderCurrentView()">全部 (${allNodes.length})</button>
        ${Object.keys(regionCounts).map(rk => `<button class="btn xs ${STATE.nodeRegion === rk ? "primary" : "soft"}" onclick="STATE.nodeRegion='${esc(rk)}';renderCurrentView()">${esc(rk)} (${regionCounts[rk]})</button>`).join("")}
      </div>

      <div class="grid-3" id="subNodeGrid">
        ${buildSubNodeTilesHTML(activeSub, visibleNodes)}
      </div>
    </div>` : ""}
  `;
}

function buildSubNodeTilesHTML(activeSub, visibleNodes) {
  if (!visibleNodes.length) {
    return `<div class="card-sub" style="grid-column:1/-1;padding:12px 4px">没有匹配当前筛选条件的节点。</div>`;
  }
  return visibleNodes.map(n => {
    const ms = n.latency_ms;
    const latCls = ms == null ? "idle" : (ms < 0 ? "bad" : (ms <= 140 ? "fast" : "mid"));
    const latTxt = ms == null ? "未测" : (ms < 0 ? "超时" : `${ms}ms`);
    return `<div class="node-tile" onclick="useRelayForNewSlot('${esc(activeSub.id)}', '${esc(n.name)}')" title="点击设为链式前置中转节点">
      <div class="node-top">
        <span class="node-name">${countryFlag(n.region_code)} ${esc(n.name)}</span>
        <span class="lat-pill ${latCls}">${latTxt}</span>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center">
        <span class="badge" style="font-size:10px">${esc((n.type || "").toUpperCase())} :${n.port}</span>
        <span style="font-size:11px;color:var(--brand);font-weight:700">选作前置 ➔</span>
      </div>
    </div>`;
  }).join("");
}

function onSubNodeQueryInput(val) {
  STATE.nodeQuery = val;
  const grid = document.getElementById("subNodeGrid");
  const subs = STATE.subsData || [];
  const activeSub = subs.find(x => x.active) || subs[0] || null;
  if (!grid || !activeSub) return;
  const q = String(val || "").trim().toLowerCase();
  const visible = (activeSub.nodes_meta || []).filter(n => {
    if (STATE.nodeRegion !== "ALL" && (n.region_label || "其他") !== STATE.nodeRegion) return false;
    if (q && !String(n.name || "").toLowerCase().includes(q) && !String(n.type || "").toLowerCase().includes(q)) return false;
    return true;
  });
  grid.innerHTML = buildSubNodeTilesHTML(activeSub, visible);
}

function renderRoutesRulesTab() {
  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">✦ SBClaude 内置槽位级防护分流规则（自动生效，零配置）</h3>
          <div class="card-sub">每启动一个隔离槽位，内置轻量 Mihomo 均自动注入以下防护规则，不修改宿主机 Clash Verge 配置</div>
        </div>
        <span class="badge jade">已内置启用</span>
      </div>
      <table class="data-tbl">
        <thead><tr><th>策略组</th><th>防护类别</th><th>核心规则</th><th>作用说明</th></tr></thead>
        <tbody>
          ${BUILTIN_RULES_PREVIEW.map(r => `<tr>
            <td><span class="badge ${r.group === "REJECT" ? "ruby" : (r.group === "CLAUDE" ? "brand" : "jade")}">${esc(r.group)}</span></td>
            <td><strong>${esc(r.kind)}</strong></td>
            <td class="mono" style="font-size:11.5px">${esc(r.rule)}</td>
            <td style="color:var(--muted)">${esc(r.desc)}</td>
          </tr>`).join("")}
        </tbody>
      </table>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">宿主机 Clash Verge 分流参考模板（可选）</h3>
          <div class="card-sub">如果你希望宿主机常规浏览器也共享同样的防泄露分流思路，可一键复制本仓库内置的脱敏模板（仅供参考，需按自身节点名调整）</div>
        </div>
        <div class="action-bar">
          <button class="btn sm primary" onclick="viewClashTemplate('Script.js')">预览 / 复制 Script.js</button>
          <button class="btn sm soft" onclick="viewClashTemplate('Merge.yaml')">预览 / 复制 Merge.yaml</button>
        </div>
      </div>
    </div>
  `;
}

/* ---------- VIEW 4: NETWORK DEFENSE ---------- */
function setNetSubTab(tab) {
  STATE.netSubTab = tab;
  renderCurrentView();
  fetchViewSupplements();
}

function renderNetworkHTML() {
  const s = activeSlot();
  return `
    ${renderSlotSelectorBar()}
    <div class="subtabs">
      <button class="subtab ${STATE.netSubTab === "monitor" ? "active" : ""}" onclick="setNetSubTab('monitor')">防泄漏监控</button>
      <button class="subtab ${STATE.netSubTab === "traffic" ? "active" : ""}" onclick="setNetSubTab('traffic')">实时流量抓流</button>
      <button class="subtab ${STATE.netSubTab === "firewall" ? "active" : ""}" onclick="setNetSubTab('firewall')">防火墙死锁</button>
      <button class="subtab ${STATE.netSubTab === "host" ? "active" : ""}" onclick="setNetSubTab('host')">本机网络与 DNS</button>
    </div>

    ${!s && STATE.netSubTab !== "host"
      ? `<div class="empty-state"><p>请先创建一个账号槽位，再执行网络防御体检与抓流监控。</p><button class="btn primary" onclick="openSlotModal(null)">+ 新建账号槽位</button></div>`
      : (STATE.netSubTab === "monitor" ? renderNetMonitorTab(s)
        : (STATE.netSubTab === "traffic" ? renderNetTrafficTab(s)
          : (STATE.netSubTab === "firewall" ? renderNetFirewallTab(s) : renderNetHostTab(s))))}
  `;
}

function renderNetMonitorTab(s) {
  const audit = s.last_audit;
  const passed = audit ? audit.passed : 0;
  const total = audit ? audit.total : 11;
  const pct = total ? Math.round((passed / total) * 100) : 0;
  const circ = 2 * Math.PI * 38;
  const offset = circ * (1 - pct / 100);
  const ringColor = !audit ? "#C8BEB0" : (audit.ok ? "#15845E" : "#C8352B");

  return `<div class="card">
    <div class="audit-hero">
      <div class="ring-wrap">
        <svg viewBox="0 0 92 92" width="92" height="92">
          <circle cx="46" cy="46" r="38" fill="none" stroke="#EAE2D6" stroke-width="8"/>
          <circle cx="46" cy="46" r="38" fill="none" stroke="${ringColor}" stroke-width="8" stroke-linecap="round"
            stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 46 46)" style="transition:stroke-dashoffset .55s ease"/>
        </svg>
        <div class="ring-label">${audit ? `${passed}/${total}` : "--"}<span>深度体检</span></div>
      </div>
      <div style="flex:1">
        <h3 style="margin:0 0 4px">11 项全链路防泄漏深度体检 · ${esc(s.name)}</h3>
        <div class="card-sub">${audit ? `上次检查时间：${esc(audit.checked_at || "")} · 覆盖本地端口、实测出口、DNS/IPv6/WebRTC、防火墙补集、更新阻断与活跃外连审计` : "尚未运行深度体检。建议每次新增或换线后跑一次 11 项全检（运行中系统也会每 30 分钟自动巡检）。"}</div>
        <div class="action-bar" style="margin-top:12px">
          <button class="btn primary" onclick="runDeepAudit('${esc(s.id)}')">🩺 立即执行 11 项体检</button>
          <button class="btn soft" onclick="checkSlot('${esc(s.id)}', false)">6 维门禁复检</button>
          <button class="btn ghost" onclick="copyDiagnosticReport()">📋 复制脱敏诊断报告</button>
        </div>
      </div>
    </div>
    ${audit && audit.items ? `<div class="audit-grid" style="margin-top:16px">
      ${audit.items.map(it => `<div class="audit-row ${it.ok ? "ok" : "err"}">
        <div style="font-weight:800;margin-bottom:3px">${it.ok ? "✓" : "✕"} ${esc(it.title)}</div>
        <div class="mono" style="font-size:11.5px;color:var(--ink-2)">${esc(it.detail)}</div>
      </div>`).join("")}
    </div>` : ""}
  </div>`;
}

function renderNetTrafficTab(s) {
  const cn = STATE.liveConns || { connections: [], safe_count: 0, unsafe_count: 0, udp_count: 0, running: false };
  const conns = cn.connections || [];
  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">实时 OS 套接字抓流审计 · ${esc(s.name)}</h3>
          <div class="card-sub">验证该槽位所有进程仅连向 127.0.0.1:${s.local_port}，零非专属外连、零裸 UDP</div>
        </div>
        <div class="action-bar">
          <span class="badge jade">安全 TCP ${cn.safe_count || 0}</span>
          <span class="badge ${(cn.unsafe_count || 0) > 0 ? "ruby" : ""}">异常外连 ${cn.unsafe_count || 0}</span>
          <span class="badge ${(cn.udp_count || 0) > 0 ? "ruby" : ""}">裸 UDP ${cn.udp_count || 0}</span>
          <button class="btn sm soft" onclick="fetchViewSupplements(false)">刷新抓流</button>
          ${s.runtime.any_running ? `<button class="btn sm danger" onclick="stopSlot('${esc(s.id)}')">⏹ 停止槽位</button>` : ""}
        </div>
      </div>
      ${!conns.length ? `<div class="card-sub">当前槽位暂无活跃网络连接（启动桌面端或 CLI 后将实时列出每条 OS 级连接）。</div>` : `
        <table class="data-tbl">
          <thead><tr><th>进程</th><th>PID</th><th>协议</th><th>远端目标</th><th>状态</th></tr></thead>
          <tbody>
            ${conns.slice(0, 40).map(c => `<tr>
              <td class="mono">${esc(c.process || s.exe_name)}</td>
              <td class="mono">${esc(c.pid)}</td>
              <td class="mono">${esc(c.proto || "TCP")}</td>
              <td class="mono">${esc(c.remote)}</td>
              <td><span class="badge ${c.safe ? "jade" : "ruby"}">${c.safe ? "安全专属通道" : "异常外连"}</span></td>
            </tr>`).join("")}
          </tbody>
        </table>`}
    </div>

    <div class="card" id="routeHitsCard">${buildRouteHitsInnerHTML()}</div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">定向投递 claude:// 登录回调（防多号串号）</h3>
          <div class="card-sub">在隔离浏览器或 AdsPower 完成邮箱登录后，复制 claude:// 回调链接粘贴到此处定向投递给当前槽位</div>
        </div>
      </div>
      <div class="input-with-btn">
        <input id="uriInputBox" placeholder="claude://claude.ai/login/..." value="${esc(STATE.inputs.uriVal)}" oninput="STATE.inputs.uriVal=this.value" />
        <button class="btn primary" onclick="deliverClaudeUri('${esc(s.id)}')">定向投递</button>
      </div>
    </div>
  `;
}

function renderNetFirewallTab(s) {
  const d = STATE.data;
  const fw = s.firewall || {};
  const isWin = d.platform === "windows";
  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">数学补集内核防火墙死锁 · ${esc(s.name)}</h3>
          <div class="card-sub">${isWin ? "Windows Defender 出站死锁：封禁全部公网 IPv4、全部 IPv6、回环 UDP 及除专属端口外全部 1..65535 端口" : "macOS 进程强锁 + 系统级 PF 锚点 + 实时 lsof 防漏看门狗"}</div>
        </div>
        <span class="badge ${fw.ok ? "jade" : "ruby"}">${fw.ok ? "死锁生效中" : "未完整上锁"} (${fw.covered || 0}/${fw.total || 0})</span>
      </div>
      <div class="action-bar" style="margin-bottom:14px">
        <button class="btn primary" onclick="applyFirewall('${esc(s.id)}')">🧱 重新施加 / 修复死锁</button>
        <button class="btn soft" onclick="removeFirewall('${esc(s.id)}')">🔓 移除当前槽位规则</button>
        <button class="btn danger" style="margin-left:auto" onclick="emergencyKillAll()">🚨 紧急拉闸（强杀并锁定全部槽位）</button>
      </div>
      <div class="grid-4">
        <div class="route-card"><span class="card-sub">公网 IPv4 阻断</span><strong>0.0.0.0-126.* / 128.*-255.*</strong></div>
        <div class="route-card"><span class="card-sub">IPv6 阻断</span><strong>::2 - ffff::ffff 全封</strong></div>
        <div class="route-card"><span class="card-sub">回环 UDP 阻断</span><strong>127.0.0.0/8 UDP 全封</strong></div>
        <div class="route-card"><span class="card-sub">补集端口放行</span><strong class="mono">仅放行 127.0.0.1:${s.local_port}</strong></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">严格拦截模式</h3>
            <div class="card-sub">开启后，系统时区不匹配或存在旧 Claude 残留也将直接硬拦截启动</div>
          </div>
          <button class="btn sm ${d.strict_mode ? "primary" : "soft"}" onclick="toggleStrictMode()">${d.strict_mode ? "已开启" : "已关闭"}</button>
        </div>
      </div>
      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">开机静默自启</h3>
            <div class="card-sub">登录系统后后台静默启动保护台与游离进程猎手，不弹黑框</div>
          </div>
          <button class="btn sm ${d.autostart_enabled ? "jade" : "soft"}" onclick="toggleAutostart()">${d.autostart_enabled ? "已开启" : "已关闭"}</button>
        </div>
      </div>
    </div>
  `;
}

function renderNetHostTab(s) {
  const d = STATE.data;
  const es = STATE.envScan || { os_tz: (d.env_quick || {}).os_tz || {}, tz_check: s ? s.tz_check : null, original_os_tz: d.original_os_tz };
  const osTz = es.os_tz || {};
  const tzCmp = es.tz_check || {};
  const targetTz = (s && ((s.geo && s.geo.timezone) || s.tz)) || "America/Los_Angeles";
  return `
    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h3 class="card-title">本机网络出口与 DNS 缓存</h3>
          <button class="btn sm primary" onclick="flushDnsCache()">🔄 刷新本机 DNS 缓存</button>
        </div>
        <div class="route-line" style="width:100%">
          <span>本机活跃网卡路由 IP：</span><strong>${esc(d.host_route_ip || "检测中")}</strong>
          <span style="margin-left:auto">守护面板：127.0.0.1:18865</span>
        </div>
        <div class="card-sub">切换代理线路或清理旧残留后，建议点一次「刷新本机 DNS 缓存」清除陈旧解析记录。</div>
      </div>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">系统时区对齐（支持一键还原）</h3>
          <span class="badge ${tzCmp.ok ? "jade" : "amber"}">${tzCmp.ok ? "已对齐" : "建议对齐"}</span>
        </div>
        <div class="card-sub" style="margin-bottom:10px">
          当前 OS 时区：<strong class="mono">${esc(osTz.tz || "未知")}</strong> · 槽位目标时区：<strong class="mono">${esc(targetTz)}</strong>
          ${tzCmp.summary ? `<br/>${esc(tzCmp.summary)}` : ""}
        </div>
        <div class="action-bar">
          <button class="btn sm primary" onclick="syncOsTimezone('${esc(targetTz)}')">🕒 一键同步为 ${esc(targetTz)}</button>
          ${es.original_os_tz ? `<button class="btn sm soft" onclick="restoreOsTimezone('${esc(es.original_os_tz)}')">↩️ 恢复原时区 (${esc(es.original_os_tz)})</button>` : ""}
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">安全快捷方式与 claude:// 协议接管</h3>
          <div class="card-sub">防止误点桌面上未受保护的官方裸连图标，所有入口强制路由回 SBClaude 保护台</div>
        </div>
      </div>
      <div class="action-bar">
        <button class="btn sm primary" onclick="createShortcuts(false)">🛡️ 生成安全桌面启动器</button>
        <button class="btn sm soft" onclick="createShortcuts(true)">📦 生成并备份接管旧裸连快捷方式</button>
        ${d.platform === "windows" ? `<button class="btn sm soft" onclick="bindClaudeUri()">🔗 绑定 claude:// 到默认安全槽位</button>` : ""}
      </div>
    </div>
  `;
}

/* ---------- VIEW 5: CLEANUP & DISK ---------- */
function setCleanSubTab(tab) {
  STATE.cleanSubTab = tab;
  renderCurrentView();
}

function renderCleanupHTML() {
  const es = STATE.envScan;
  const dk = STATE.diskData;
  return `
    <div class="callout ok">
      <div><strong>100% 白盒安全归档原则（绝不黑盒、绝不永久删除）：</strong>所有清理操作仅将选中的旧残留移入 <code>cleanup-archive-*</code> 或 <code>reset-archive-*</code> 备份目录，随时可以点「打开目录」查看或恢复。</div>
      <button class="btn sm soft" onclick="copyDiagnosticReport()">📋 复制脱敏诊断</button>
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:4px">
      <div class="subtabs">
        <button class="subtab ${STATE.cleanSubTab === "residue" ? "active" : ""}" onclick="setCleanSubTab('residue')">账号与残留安全归档</button>
        <button class="subtab ${STATE.cleanSubTab === "disk" ? "active" : ""}" onclick="setCleanSubTab('disk')">磁盘空间与归档管理</button>
      </div>
      <button class="btn sm soft" onclick="fetchViewSupplements(false)">🔄 重新扫描</button>
    </div>

    ${STATE.cleanSubTab === "residue" ? renderCleanResidueTab(es) : renderCleanDiskTab(dk)}
  `;
}

function renderCleanResidueTab(es) {
  if (!es) return `<div class="card"><div class="card-sub">正在扫描本机旧 Claude 残留与未受保护快捷方式...</div></div>`;
  const res = es.residue || { items: [], msix_packages: [], unprotected_shortcuts: [] };
  const items = res.items || [];
  const shortcuts = res.unprotected_shortcuts || [];
  const msix = res.msix_packages || [];
  const slots = (STATE.data && STATE.data.slots) || [];

  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">系统旧 Claude 残留检查（${items.length} 处）</h3>
          <div class="card-sub">${esc(res.summary || "")}</div>
        </div>
        ${items.length ? `<button class="btn sm primary" onclick="archiveSelectedResidue()">📦 安全归档选中项</button>` : `<span class="badge jade">纯净无残留</span>`}
      </div>

      ${items.length ? `<details class="check-group" open>
        <summary><span>检测到的旧桌面数据 / CLI 身份 / 全局命令</span><span class="badge amber">待归档 (${items.length})</span></summary>
        <div class="check-group-body">
          ${items.map((it, idx) => `<label class="res-item">
            <input type="checkbox" class="res-chk" value="${esc(it.path)}" checked />
            <div>
              <div><strong>${esc(it.label)}</strong> <span class="badge">${esc(it.kind)}</span></div>
              <div class="mono" style="font-size:11.5px;color:var(--muted)">${esc(it.path)}</div>
            </div>
          </label>`).join("")}
        </div>
      </details>` : ""}

      <details class="check-group" ${shortcuts.length ? "open" : ""}>
        <summary><span>桌面 / 开始菜单未受保护快捷方式</span><span class="badge ${shortcuts.length ? "amber" : "jade"}">${shortcuts.length ? `发现 ${shortcuts.length} 个` : "无裸连快捷方式"}</span></summary>
        <div class="check-group-body">
          ${shortcuts.length ? shortcuts.map(sc => `<div class="res-item"><div><strong>${esc(sc.name)}</strong><div class="mono" style="font-size:11px;color:var(--muted)">${esc(sc.path)}</div></div></div>`).join("") + `<div style="margin-top:8px"><button class="btn sm primary" onclick="createShortcuts(true)">📦 备份并接管为安全入口</button></div>` : `<div class="card-sub">未发现裸奔官方快捷方式。</div>`}
        </div>
      </details>

      ${msix.length ? `<details class="check-group" open>
        <summary><span>Windows Store MSIX 官方包（需手动卸载）</span><span class="badge ruby">${msix.length} 个</span></summary>
        <div class="check-group-body">
          ${msix.map(p => `<div class="mono" style="font-size:11.5px;margin-bottom:4px">${esc(p)}</div>`).join("")}
          <div class="card-sub">请在「Windows 设置 → 应用 → 已安装的应用」中卸载 Store 版 Claude，改用 SBClaude 隔离模板。</div>
        </div>
      </details>` : ""}
    </div>

    ${slots.length ? `<div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">单槽位会话归档重置（换号专用）</h3>
          <div class="card-sub">将指定槽位的登录态、Cookie、会话与 CLI 凭据移入 <code>reset-archive-*</code>，保留代理与端口绑定</div>
        </div>
      </div>
      <div class="grid-3">
        ${slots.map(sl => `<div class="route-card">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong>${esc(sl.name)}</strong>
            <span class="badge ${sl.logged_in.logged_in ? "jade" : ""}">${sl.logged_in.logged_in ? "已登录" : "空会话"}</span>
          </div>
          <div class="card-sub mono">slots/${esc(sl.id)}/ · ${Number(((sl.account || {}).folder || {}).size_mb || 0).toFixed(1)} MB</div>
          <div class="action-bar">
            <button class="btn xs soft" onclick="resetSlotArchive('${esc(sl.id)}')">🔄 归档重置会话</button>
            <button class="btn xs ghost" onclick="openSlotFolder('${esc(sl.id)}', '')">打开目录</button>
          </div>
        </div>`).join("")}
      </div>
    </div>` : ""}
  `;
}

function renderCleanDiskTab(dk) {
  if (!dk) return `<div class="card"><div class="card-sub">正在统计磁盘空间与历史归档目录...</div></div>`;
  const tot = Math.max(0.1, Number(dk.total_mb || 0));
  const pSlots = Math.round((Number(dk.slots_mb || 0) / tot) * 100);
  const pTpl = Math.round((Number(dk.templates_mb || 0) / tot) * 100);
  const pArch = Math.max(0, 100 - pSlots - pTpl);

  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">磁盘总占用：${Number(dk.total_mb || 0).toFixed(1)} MB</h3>
          <div class="card-sub">所有文件均收纳于 SBClaude 独立文件夹内，完全不污染系统盘</div>
        </div>
      </div>
      <div class="storage-bar">
        <div class="storage-seg-slots" style="width:${pSlots}%" title="各账号沙箱 ${dk.slots_mb} MB"></div>
        <div class="storage-seg-tpl" style="width:${pTpl}%" title="共享模板 ${dk.templates_mb} MB"></div>
        <div class="storage-seg-arch" style="width:${pArch}%" title="历史安全归档 ${dk.archives_mb} MB"></div>
      </div>
      <div class="action-bar">
        <span class="badge brand">账号沙箱 ${dk.slots_mb} MB</span>
        <span class="badge jade">官方模板与内核 ${dk.templates_mb} MB</span>
        <span class="badge amber">历史归档备份 ${dk.archives_mb} MB</span>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h3 class="card-title" style="margin-bottom:12px">各账号独立沙箱目录</h3>
        ${!(dk.slots || []).length ? `<div class="card-sub">暂无槽位目录。</div>` : (dk.slots || []).map(sr => `
          <div class="res-item" style="justify-content:space-between">
            <div>
              <strong>${esc(sr.name)}</strong> <span class="badge">${sr.size_mb} MB</span>
              <div class="mono" style="font-size:11px;color:var(--muted)">${esc(sr.path)}</div>
            </div>
            <button class="btn xs soft" onclick="openSlotFolder('${esc(sr.slot_id)}', '')">打开</button>
          </div>
        `).join("")}
      </div>

      <div class="card">
        <h3 class="card-title" style="margin-bottom:12px">历史安全归档目录（用户自主处理）</h3>
        ${!(dk.archives || []).length ? `<div class="card-sub">当前没有任何历史归档备份目录。</div>` : (dk.archives || []).map(ar => `
          <div class="res-item" style="justify-content:space-between">
            <div>
              <strong>${esc(ar.label)}</strong> <span class="badge amber">${ar.size_mb} MB</span>
              <div class="mono" style="font-size:11px;color:var(--muted)">${esc(ar.path)}</div>
            </div>
            <button class="btn xs soft" onclick="openArchiveFolder('${esc(ar.path)}')">打开</button>
          </div>
        `).join("")}
      </div>
    </div>
  `;
}

/* ---------- VIEW 6: BEGINNER GUIDE ---------- */
function renderGuideHTML() {
  return `
    <div class="callout warn">
      <div>
        <strong>重要免责与风险声明（使用前必读）：</strong><br/>
        1. 本项目仅提供一种开源本地网络隔离参考方案，<strong>不保证一定防封</strong>；合规住宅 IP 与加密节点需由你自行准备。<br/>
        2. <strong>硬件指纹上限：</strong>同机多开可隔离 IP、端口、防火墙、目录、Cookie 与会话，但<strong>无法去除本机硬件指纹</strong>（显卡 WebGL / CPU / 系统内核相同），<strong>多开数量太多可能有连坐风险</strong>。<br/>
        3. <strong>账号与支付提示：</strong>可使用 Proton 邮箱注册多个免费账号；<strong>无法保证支付不弹 KYC</strong>，目前网页直付除非使用实体卡否则大概率触发 KYC，请自行寻找合规方式。
      </div>
    </div>

    <div class="card">
      <div class="card-head"><h3 class="card-title">🚀 新手 5 分钟快速上手（4 步完成防护）</h3></div>
      <div class="grid-4">
        <div class="step-card">
          <div class="step-num">1</div>
          <strong>准备干净静态住宅 IP</strong>
          <p class="card-sub">为每个 Claude 账号准备一条独立、固定、位于支持地区（如美国/新加坡/日本）的静态住宅 IP。切勿用公共万人机场节点直连。</p>
        </div>
        <div class="step-card">
          <div class="step-num">2</div>
          <strong>新建账号并实测出口</strong>
          <p class="card-sub">点右上角「新建账号」，按实际环境选「自建直连节点」或「住宅 IP + 订阅中转链」，点「实测出口」自动填入公网 IP 与时区。</p>
        </div>
        <div class="step-card">
          <div class="step-num">3</div>
          <strong>下模板 + 施加死锁</strong>
          <p class="card-sub">在概览台经专属代理下载官方桌面模板，然后点「施加防火墙死锁」（Windows 点允许 UAC），从内核层堵死裸连。</p>
        </div>
        <div class="step-card">
          <div class="step-num">4</div>
          <strong>同出口登录并投递</strong>
          <p class="card-sub">点「隔离浏览器」（或多号推荐 AdsPower 填 <code>127.0.0.1:端口</code>）登录邮箱与网页，复制 <code>claude://</code> 回调链接定向投递即可。</p>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h3 class="card-title" style="margin-bottom:10px">🧭 两种线路模式怎么选？</h3>
        <table class="data-tbl">
          <thead><tr><th>方案</th><th>适用人群</th><th>特点</th></tr></thead>
          <tbody>
            <tr><td><strong>自建直连加密节点</strong></td><td>已有自建 VLESS-Reality / Hysteria2 / Trojan 住宅落地</td><td><strong>无需机场订阅</strong>，单跳低延迟，直接粘贴 YAML 即可</td></tr>
            <tr><td><strong>住宅 IP + 订阅中转链</strong></td><td>手头有 Socks5/HTTP 住宅 IP，但国内直连丢包或被阻断</td><td>在线路池导入中转订阅测速，自动拼装 <code>dialer-proxy</code> 加密链</td></tr>
            <tr><td><strong>内置零依赖桥接</strong></td><td>海外网络环境或未安装 Mihomo 内核</td><td>纯 Python 零依赖转发，同样自带 <code>downloads.claude.ai</code> 拦截</td></tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h3 class="card-title" style="margin-bottom:10px">🌐 内置轻量隔离浏览器 vs AdsPower</h3>
        <table class="data-tbl">
          <thead><tr><th>防护项</th><th>SBClaude 隔离浏览器</th><th>AdsPower 等专业指纹浏览器</th></tr></thead>
          <tbody>
            <tr><td>代理 / 远程 DNS / WebRTC / QUIC 隔离</td><td><span class="badge jade">完整支持</span></td><td><span class="badge jade">完整支持</span></td></tr>
            <tr><td>独立 Cookie 与本地目录</td><td><span class="badge jade">每号独立 browser-data</span></td><td><span class="badge jade">每环境独立</span></td></tr>
            <tr><td>Canvas / WebGL / 硬件指纹伪装</td><td><span class="badge amber">不做底层魔改</span></td><td><span class="badge jade">内核级硬件伪装</span></td></tr>
            <tr><td>推荐场景</td><td>单号或少量轻度多开</td><td><strong>高价值账号 / 严肃多开强烈推荐</strong></td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h3 class="card-title" style="margin-bottom:10px">❓ 高频问题（FAQ）</h3>
      <details class="faq-item" open>
        <summary>为什么必须同时隔离桌面端、终端 CLI 和登录浏览器？</summary>
        <p>非常常见的封号诱因是「浏览器走了美国住宅 IP，但桌面端或终端 Claude Code CLI 走了本地直连或另一条分流节点」，导致同一账号在毫秒级内出现跨区 IP 跳变。SBClaude 通过数学补集防火墙 + 槽位专属本地端口（如 18101/18102）+ 注入 CLI 环境变量，确保桌面端、CLI、登录浏览器和 DNS 解析全部走同一条出口。</p>
      </details>
      <details class="faq-item">
        <summary>每个账号的沙箱文件夹存放在哪里？会污染我的系统盘吗？</summary>
        <p>所有账号数据都收纳在 SBClaude 项目目录下的 <code>slots/&lt;槽位ID&gt;/</code> 中（包含 <code>desktop/</code>、<code>desktop-data/</code>、<code>browser-data/</code>、<code>profile/</code>、<code>bin/</code>），完全不写入系统默认 <code>%APPDATA%\Claude</code> 或 <code>~/.claude</code>，在「账号中心」可一键打开对应目录。</p>
      </details>
      <details class="faq-item">
        <summary>如何安全升级 Claude 桌面端或付费 Claude Code CLI？</summary>
        <p>SBClaude 默认封禁 <code>downloads.claude.ai</code> 防止自动静默更新导致新 exe 绕过防火墙。升级时只需点击顶部「⬆️ 安全升级」，系统会自动走代理拉取官方新版、停机同步副本并自动重新施加防火墙死锁。</p>
      </details>
      <details class="faq-item">
        <summary>「环境清理」会直接删除我的旧文件吗？</summary>
        <p>绝不会永久删除任何文件！SBClaude 坚持 100% 白盒安全归档原则，所有清理项都会先向你展示完整路径并由你勾选，确认后移动至 <code>cleanup-archive-*</code> 备份目录，在「环境清理 → 磁盘与归档」中随时可以打开查看。</p>
      </details>
    </div>
  `;
}

/* ---------- Slot Modal Logic ---------- */
function selectRouteStyle(style) {
  STATE.routeStyle = style;
  document.querySelectorAll("#routeStyleSeg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.style === style));
  document.getElementById("panelSelfHosted").style.display = style === "self_hosted" ? "block" : "none";
  document.getElementById("panelChainRelay").style.display = style === "chain_relay" ? "block" : "none";
  document.getElementById("panelOtherMode").style.display = style === "other" ? "block" : "none";
  if (style === "chain_relay") ensureSubsLoadedForModal();
}

function toggleOtherSubMode() {
  const v = document.getElementById("fOtherSubMode").value;
  document.getElementById("otherBridgeField").style.display = v === "bridge" ? "block" : "none";
}

async function ensureSubsLoadedForModal(preSubId = "", preRelayName = "") {
  try {
    const r = await api("/api/subs/list");
    STATE.subsData = r.subscriptions || [];
  } catch (_e) {}
  const selSub = document.getElementById("fChainSub");
  if (!STATE.subsData.length) {
    selSub.innerHTML = `<option value="">（尚未导入中转订阅，请先到「线路池 → 中转订阅」导入）</option>`;
    document.getElementById("fChainRelay").innerHTML = `<option value="">-- 无可用前置节点 --</option>`;
    return;
  }
  selSub.innerHTML = STATE.subsData.map(sb => `<option value="${esc(sb.id)}">${esc(sb.name)} (${sb.node_count} 节点)</option>`).join("");
  if (preSubId) selSub.value = preSubId;
  populateChainRelays(preRelayName);
}

function populateChainRelays(preRelayName = "") {
  const subId = document.getElementById("fChainSub").value;
  const sub = STATE.subsData.find(x => x.id === subId);
  const selR = document.getElementById("fChainRelay");
  if (!sub || !(sub.nodes_meta || []).length) {
    selR.innerHTML = `<option value="">-- 该订阅无节点 --</option>`;
    return;
  }
  selR.innerHTML = sub.nodes_meta.map(n => {
    const lat = n.latency_ms > 0 ? ` [${n.latency_ms}ms]` : "";
    return `<option value="${esc(n.name)}">${esc(n.name)} (${esc(n.type.toUpperCase())}${lat})</option>`;
  }).join("");
  if (preRelayName) selR.value = preRelayName;
}

function openSlotModal(editSlotId = null, opts = {}) {
  STATE.editingSlotId = editSlotId;
  STATE.bindingPoolId = opts.poolId || null;
  const slots = (STATE.data && STATE.data.slots) || [];
  const nextPort = (STATE.data && STATE.data.next_free_port) || 18101;
  const ex = editSlotId ? slots.find(x => x.id === editSlotId) : null;

  document.getElementById("slotModalTitle").textContent = ex ? `编辑账号槽位 · ${ex.name}` : (opts.poolItem ? "从备用静态住宅 IP 创建账号槽位" : "新建隔离账号槽位");
  document.getElementById("fSlotId").value = ex ? ex.id : `slot-${slots.length + 1}`;
  document.getElementById("fSlotId").disabled = Boolean(ex);
  document.getElementById("fSlotName").value = ex ? ex.name : (opts.poolItem ? opts.poolItem.label : `账号 ${slots.length + 1}`);
  document.getElementById("fSlotEmail").value = ex ? (ex.account_email || (ex.account && ex.account.email) || "") : "";
  document.getElementById("fSlotPort").value = ex ? ex.local_port : nextPort;
  document.getElementById("fSlotExitIp").value = ex ? ex.expected_exit_ip : (opts.poolItem ? opts.poolItem.expected_exit_ip : "");
  document.getElementById("fSlotExitIp").disabled = Boolean(ex);
  document.getElementById("fSlotExpire").value = ex ? (ex.expire_at || "") : (opts.poolItem ? (opts.poolItem.expire_at || "") : "");
  document.getElementById("fSlotTz").value = ex ? (ex.tz || "America/Los_Angeles") : (opts.poolItem ? (opts.poolItem.tz || "America/Los_Angeles") : "America/Los_Angeles");
  document.getElementById("fSlotLang").value = ex ? (ex.lang || "en-US") : "en-US";
  document.getElementById("fSelfUpstream").value = "";
  document.getElementById("fChainRes").value = "";
  document.getElementById("fOtherBridgeRaw").value = "";

  const poolNotice = document.getElementById("poolBindNotice");
  const routeWrap = document.getElementById("routeStylePickerWrap");
  if (opts.poolItem) {
    poolNotice.style.display = "flex";
    poolNotice.innerHTML = `<div><strong>已绑定备用住宅 IP：</strong><span class="mono">${esc(opts.poolItem.expected_exit_ip)}</span>（${esc(opts.poolItem.upstream_display || opts.poolItem.mode)}），将自动沿用其加密代理凭据，无需重新输入密码。</div>`;
    routeWrap.style.display = "none";
  } else {
    poolNotice.style.display = "none";
    routeWrap.style.display = "block";
    const initStyle = opts.preSubId ? "chain_relay"
      : (ex ? (ex.mode === "bridge" || ex.mode === "external" ? "other" : (ex.route_style === "chain_relay" ? "chain_relay" : "self_hosted")) : "self_hosted");
    selectRouteStyle(initStyle);
    if (initStyle === "other" && ex) {
      document.getElementById("fOtherSubMode").value = ex.mode;
      toggleOtherSubMode();
    }
    if (opts.preSubId) ensureSubsLoadedForModal(opts.preSubId, opts.preRelayName || "");
  }
  openModal("slotModal");
}

function buildSlotPayloadFromModal() {
  const payload = {
    id: document.getElementById("fSlotId").value.trim(),
    name: document.getElementById("fSlotName").value.trim(),
    account_email: document.getElementById("fSlotEmail").value.trim(),
    local_port: Number(document.getElementById("fSlotPort").value),
    expected_exit_ip: document.getElementById("fSlotExitIp").value.trim(),
    expire_at: document.getElementById("fSlotExpire").value.trim(),
    tz: document.getElementById("fSlotTz").value.trim() || "America/Los_Angeles",
    lang: document.getElementById("fSlotLang").value.trim() || "en-US",
    keep_existing_secret: Boolean(STATE.editingSlotId),
  };
  if (STATE.bindingPoolId) {
    payload.pool_id = STATE.bindingPoolId;
    return payload;
  }
  if (STATE.routeStyle === "self_hosted") {
    payload.mode = "mihomo";
    payload.route_style = "self_hosted";
    payload.upstream_raw = document.getElementById("fSelfUpstream").value.trim();
  } else if (STATE.routeStyle === "chain_relay") {
    payload.mode = "mihomo";
    payload.route_style = "chain_relay";
    const subId = document.getElementById("fChainSub").value;
    const relayName = document.getElementById("fChainRelay").value;
    const resRaw = document.getElementById("fChainRes").value.trim();
    if (subId && relayName && resRaw) {
      payload.sub_id = subId;
      payload.relay_name = relayName;
      payload.residential_raw = resRaw;
    } else if (!STATE.editingSlotId) {
      throw new Error("链式模式请选好前置中转订阅节点，并填写静态住宅落地代理");
    }
  } else {
    const subM = document.getElementById("fOtherSubMode").value;
    payload.mode = subM;
    payload.route_style = subM;
    if (subM === "bridge") payload.upstream_raw = document.getElementById("fOtherBridgeRaw").value.trim();
  }
  return payload;
}

async function detectSlotExitIp() {
  const btn = document.getElementById("btnDetectSlotIp");
  try {
    const payload = buildSlotPayloadFromModal();
    btn.disabled = true;
    btn.textContent = "探测中...";
    const r = await api("/api/slot/detect_ip", { method: "POST", body: JSON.stringify(payload) });
    document.getElementById("fSlotExitIp").value = r.ip;
    if (r.geo && r.geo.timezone) document.getElementById("fSlotTz").value = r.geo.timezone;
    toast(`实测出口成功：${r.ip} (${(r.geo && r.geo.countryCode) || "OK"}) ✅`);
  } catch (e) {
    toast("出口探测失败：" + e.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "实测出口";
  }
}

async function submitSlotModal() {
  const btn = document.getElementById("btnSaveSlot");
  try {
    const payload = buildSlotPayloadFromModal();
    btn.disabled = true;
    const r = await api("/api/slot/save", { method: "POST", body: JSON.stringify(payload) });
    closeModal("slotModal");
    STATE.selectedSlotId = r.slot.id;
    toast(`账号槽位「${r.slot.name}」已保存 ✅`);
    await refreshAll();
  } catch (e) {
    toast("保存失败：" + e.message, true);
  } finally {
    btn.disabled = false;
  }
}

/* ---------- Standby IP Pool & Subscription Modals ---------- */
function openPoolModal() {
  document.getElementById("pLabel").value = "";
  document.getElementById("pExpire").value = "";
  document.getElementById("pUpstream").value = "";
  document.getElementById("pExitIp").value = "";
  document.getElementById("pTz").value = "America/Los_Angeles";
  openModal("poolModal");
}

async function detectPoolExitIp() {
  try {
    const mode = document.getElementById("pMode").value;
    const upstream_raw = document.getElementById("pUpstream").value.trim();
    const r = await api("/api/slot/detect_ip", { method: "POST", body: JSON.stringify({ mode, upstream_raw }) });
    document.getElementById("pExitIp").value = r.ip;
    if (r.geo && r.geo.timezone) document.getElementById("pTz").value = r.geo.timezone;
    toast(`备用 IP 实测成功：${r.ip} ✅`);
  } catch (e) {
    toast("实测失败：" + e.message, true);
  }
}

async function submitPoolModal() {
  try {
    const body = {
      label: document.getElementById("pLabel").value.trim(),
      expire_at: document.getElementById("pExpire").value.trim(),
      mode: document.getElementById("pMode").value,
      upstream_raw: document.getElementById("pUpstream").value.trim(),
      expected_exit_ip: document.getElementById("pExitIp").value.trim(),
      tz: document.getElementById("pTz").value.trim() || "America/Los_Angeles",
    };
    await api("/api/routes/save", { method: "POST", body: JSON.stringify(body) });
    closeModal("poolModal");
    toast("已加密存入备用静态住宅 IP 池 ✅");
    await refreshAll();
  } catch (e) {
    toast("保存失败：" + e.message, true);
  }
}

function bindPoolToNewSlot(poolId) {
  const item = ((STATE.routesData || {}).standby || []).find(x => x.id === poolId);
  if (!item) return;
  openSlotModal(null, { poolId, poolItem: item });
}

async function probeRoute(kind, id) {
  toast("正在通过独立代理实测出口 IP...");
  try {
    const body = kind === "pool" ? { pool_id: id } : { slot_id: id };
    const r = await api("/api/routes/probe", { method: "POST", body: JSON.stringify(body) });
    if (r.ok && r.matched) toast(`出口正常：${r.ip}（与绑定完全一致）✅`);
    else if (r.ok) toast(`注意：实测出口 ${r.ip} 与预期不一致！`, true);
    else toast(`探测失败：${r.error || "连接超时"}`, true);
    fetchViewSupplements(false);
  } catch (e) {
    toast("探测失败：" + e.message, true);
  }
}

async function removePoolItem(id) {
  if (!confirm("确认从备用静态住宅 IP 池移出该条目？")) return;
  try {
    await api("/api/routes/remove", { method: "POST", body: JSON.stringify({ id }) });
    toast("已移出备用池");
    await refreshAll();
  } catch (e) { toast(e.message, true); }
}

function openSubModal() {
  document.getElementById("sName").value = "";
  document.getElementById("sUrl").value = "";
  document.getElementById("sYaml").value = "";
  switchSubInputMode("url");
  openModal("subModal");
}

function switchSubInputMode(m) {
  STATE.subInputMode = m;
  document.getElementById("subTabUrl").classList.toggle("active", m === "url");
  document.getElementById("subTabYaml").classList.toggle("active", m === "yaml");
  document.getElementById("subUrlField").style.display = m === "url" ? "block" : "none";
  document.getElementById("subYamlField").style.display = m === "yaml" ? "block" : "none";
}

async function submitSubModal() {
  const btn = document.getElementById("btnSaveSub");
  try {
    btn.disabled = true;
    btn.textContent = "解析导入中...";
    const body = {
      name: document.getElementById("sName").value.trim(),
      url: STATE.subInputMode === "url" ? document.getElementById("sUrl").value.trim() : "",
      raw_yaml: STATE.subInputMode === "yaml" ? document.getElementById("sYaml").value.trim() : "",
    };
    const r = await api("/api/subs/add", { method: "POST", body: JSON.stringify(body) });
    closeModal("subModal");
    toast(`已加密导入订阅「${r.subscription.name}」（解析出 ${r.subscription.node_count} 个节点）✅`);
    await refreshAll();
  } catch (e) {
    toast("导入失败：" + e.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "加密导入";
  }
}

async function refreshSub(subId) {
  toast("正在拉取最新订阅节点...");
  try {
    const r = await api("/api/subs/refresh", { method: "POST", body: JSON.stringify({ sub_id: subId }) });
    toast(`已更新订阅（${r.subscription.node_count} 个节点）✅`);
    fetchViewSupplements(false);
  } catch (e) { toast("更新失败：" + e.message, true); }
}

async function testSubLatency(subId) {
  const btn = document.getElementById("btnTestSubLat");
  if (btn) { btn.disabled = true; btn.textContent = "并发测速中..."; }
  try {
    const r = await api("/api/subs/test_latency", { method: "POST", body: JSON.stringify({ sub_id: subId }) });
    toast(`已完成 ${r.tested} 个节点 TCP 延迟测速 ✅`);
    await fetchViewSupplements(false);
  } catch (e) {
    toast("测速失败：" + e.message, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "⚡ 全节点测速"; }
  }
}

async function setActiveSub(subId) {
  try {
    await api("/api/subs/set_active", { method: "POST", body: JSON.stringify({ sub_id: subId }) });
    STATE.nodeRegion = "ALL";
    await fetchViewSupplements(false);
  } catch (e) { toast(e.message, true); }
}

async function removeSub(subId) {
  if (!confirm("确认移除该订阅？（已创建账号的独立配置不受影响）")) return;
  try {
    await api("/api/subs/remove", { method: "POST", body: JSON.stringify({ sub_id: subId }) });
    toast("已移除订阅");
    await refreshAll();
  } catch (e) { toast(e.message, true); }
}

function useRelayForNewSlot(subId, relayName) {
  openSlotModal(null, { preSubId: subId, preRelayName: relayName });
}

async function viewClashTemplate(fn) {
  try {
    const r = await api("/api/routes/clash_template?file=" + encodeURIComponent(fn));
    STATE.clashTplContent = r.content || "";
    document.getElementById("clashTplTitle").textContent = `Clash Verge 参考规则模板 · ${r.filename}`;
    document.getElementById("clashTplCode").textContent = STATE.clashTplContent;
    openModal("clashTplModal");
  } catch (e) { toast(e.message, true); }
}

function copyClashTpl() {
  copyText(STATE.clashTplContent, "已复制 Clash 参考规则模板 ✅");
}

/* ---------- Core Actions ---------- */
async function startDesktop(sid) {
  try {
    const r = await api("/api/slot/start", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast(r.message || "已安全启动 ✅");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function stopSlot(sid) {
  try {
    await api("/api/slot/stop", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast("已安全停止该槽位进程");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function launchCliPrompt(sid) {
  const cwd = prompt("请输入 Claude Code CLI 的项目工作目录（留空则使用用户主目录）：", STATE.inputs.cliCwd || "");
  if (cwd === null) return;
  STATE.inputs.cliCwd = cwd.trim();
  try {
    const r = await api("/api/slot/launch_cli", { method: "POST", body: JSON.stringify({ slot_id: sid, cwd: STATE.inputs.cliCwd }) });
    toast(`已启动受保护 CLI 终端（${r.cli_exe}）✅`);
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function openIsolatedBrowser(sid) {
  toast("正在校验专属出口并启动轻量隔离浏览器...");
  try {
    const r = await api("/api/slot/open_browser", { method: "POST", body: JSON.stringify({ slot_id: sid, url: "https://claude.ai" }) });
    toast(r.message || "已启动隔离浏览器 ✅");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function openAdsPower(sid) {
  try {
    const r = await api("/api/slot/open_adspower", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    if (r.proxy) navigator.clipboard.writeText(r.proxy).catch(() => {});
    toast(r.message || "已触发 AdsPower");
  } catch (e) { toast(e.message, true); }
}

async function checkSlot(sid, unlock = false) {
  toast(unlock ? "正在执行 6 维复检并尝试解锁..." : "正在执行 6 维门禁实测...");
  try {
    const r = await api("/api/slot/check", { method: "POST", body: JSON.stringify({ slot_id: sid, unlock }) });
    const g = r.gate;
    toast(g.ok ? `6 维门禁全绿通过 (${g.passed}/${g.total}) ✅` : `门禁未通过 (${g.passed}/${g.total})，请点击红色卡片查看详情`, !g.ok);
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function runDeepAudit(sid) {
  const target = sid || (activeSlot() && activeSlot().id);
  if (!target) return toast("请先创建账号槽位", true);
  toast("正在运行 11 项深度防泄漏体检...");
  try {
    const r = await api("/api/slot/audit", { method: "POST", body: JSON.stringify({ slot_id: target }) });
    const a = r.audit;
    toast(`11 项深度体检完成：${a.passed}/${a.total}`, !a.ok);
    STATE.netSubTab = "monitor";
    switchView("network");
    await refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function applyFirewall(sid) {
  toast("正在施加内核级数学补集防火墙死锁（Windows 请允许 UAC 弹窗）...");
  try {
    const r = await api("/api/slot/firewall", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    if (r.manual_cmd) {
      copyText(r.manual_cmd, "已复制 macOS PF 启用命令到剪贴板 ✅");
      alert(r.message);
    } else {
      toast("内核级防火墙死锁施加完成 ✅");
    }
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function removeFirewall(sid) {
  if (!confirm("确认移除该槽位的防火墙死锁规则？（移除后启动保护将重新拦截，需再次施加死锁才可启动）")) return;
  try {
    const r = await api("/api/slot/firewall_remove", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    if (r.manual_cmd) {
      copyText(r.manual_cmd, "已复制 macOS PF 移除命令到剪贴板 ✅");
      alert(r.message);
    } else {
      toast("已移除当前槽位的防火墙规则");
    }
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function refreshSlotQuota(sid) {
  STATE.busyQuotaSlots.add(sid);
  renderCurrentView();
  try {
    const r = await api("/api/slot/refresh_quota", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast(r.message || "已刷新额度");
    await refreshAll();
  } catch (e) {
    toast("刷新额度失败：" + e.message, true);
  } finally {
    STATE.busyQuotaSlots.delete(sid);
    renderCurrentView();
  }
}

async function openSlotFolder(sid, subdir = "") {
  try {
    await api("/api/slot/open_folder", { method: "POST", body: JSON.stringify({ slot_id: sid, subdir }) });
    toast("已在系统文件管理器中打开独立沙箱目录 📁");
  } catch (e) { toast(e.message, true); }
}

async function openArchiveFolder(archivePath) {
  try {
    await api("/api/slot/open_folder", { method: "POST", body: JSON.stringify({ archive_path: archivePath }) });
    toast("已打开归档备份目录 📁");
  } catch (e) { toast(e.message, true); }
}

async function setDefaultSlot(sid) {
  try {
    await api("/api/slot/set_default", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast("已设为默认保护槽位 ✅");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function resetSlotArchive(sid) {
  if (!confirm(`确认安全归档重置槽位 ${sid}？\n登录态与会话将移入 reset-archive-* 备份目录（不会永久删除），代理与端口保持不变。`)) return;
  try {
    const r = await api("/api/slot/reset", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast(`已安全归档至 ${r.archived_to || r.archive_dir || "reset-archive"} ✅`);
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function removeSlot(sid) {
  if (!confirm(`确认从列表移出槽位 ${sid}？\n磁盘上的独立文件夹 slots/${sid}/ 会完整保留不会被删除。`)) return;
  try {
    await api("/api/slot/remove", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    if (STATE.selectedSlotId === sid) STATE.selectedSlotId = null;
    toast("已从列表移出（沙箱文件夹已安全保留）");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function deliverClaudeUri(sid) {
  const uri = (STATE.inputs.uriVal || "").trim();
  if (!uri) return toast("请先粘贴 claude:// 登录回调链接", true);
  try {
    await api("/api/slot/deliver_uri", { method: "POST", body: JSON.stringify({ slot_id: sid, uri }) });
    STATE.inputs.uriVal = "";
    toast("已定向投递登录回调至当前槽位 ✅");
    renderCurrentView();
  } catch (e) { toast(e.message, true); }
}

async function toggleAutostart() {
  const cur = Boolean(STATE.data && STATE.data.autostart_enabled);
  try {
    const r = await api("/api/autostart/toggle", { method: "POST", body: JSON.stringify({ enabled: !cur }) });
    toast(r.autostart_enabled ? "已开启开机静默自启 ✅" : "已关闭开机自启");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function toggleStrictMode() {
  const cur = Boolean(STATE.data && STATE.data.strict_mode);
  try {
    const r = await api("/api/strict_mode/toggle", { method: "POST", body: JSON.stringify({ enabled: !cur }) });
    toast(r.strict_mode ? "已开启严格模式：时区或旧残留异常也将硬拦截" : "已关闭严格模式");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function emergencyKillAll() {
  if (!confirm("确认立即触发紧急拉闸？将强杀所有运行中的受保护桌面端/CLI 并锁定全部槽位。")) return;
  try {
    const r = await api("/api/emergency/kill_all", { method: "POST", body: "{}" });
    toast(`紧急拉闸完成，已锁定 ${(r.locked_slots || []).length} 个槽位 🔒`);
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function runSafeUpgrade() {
  if (!confirm("确认执行一键安全升级？将经独立代理检查官方新版、验签下载、停机同步副本并自动重锁防火墙。")) return;
  try {
    await api("/api/upgrade/safe", { method: "POST", body: JSON.stringify({}) });
    toast("安全升级任务已启动...");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function downloadDesktopTemplate() {
  try {
    await api("/api/template/download", { method: "POST", body: JSON.stringify({}) });
    toast("已开始经专属代理安全下载官方桌面模板...");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function downloadCliTemplate() {
  try {
    await api("/api/cli/download", { method: "POST", body: JSON.stringify({}) });
    toast("已开始经专属代理安全下载官方 Claude Code CLI...");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function rebuildSlotDesktop(sid) {
  try {
    await api("/api/slot/rebuild", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast("已同步最新桌面端副本，请重新确认防火墙死锁状态 ✅");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function syncSlotCli(sid) {
  try {
    await api("/api/slot/sync_cli", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast("已同步付费 Claude Code CLI 隔离副本 ✅");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function archiveSelectedResidue() {
  const paths = Array.from(document.querySelectorAll(".res-chk:checked")).map(x => x.value);
  if (!paths.length) return toast("请先勾选要安全归档的残留项", true);
  if (!confirm(`将把选中的 ${paths.length} 处旧残留安全移入 cleanup-archive-* 备份目录（绝不永久删除），确认继续？`)) return;
  try {
    const r = await api("/api/env/archive_residue", { method: "POST", body: JSON.stringify({ paths }) });
    toast(`已安全归档 ${(r.moved || []).length} 处残留 ✅`);
    await refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function createShortcuts(takeover) {
  try {
    await api("/api/env/create_shortcuts", { method: "POST", body: JSON.stringify({ takeover_unprotected: Boolean(takeover) }) });
    toast(takeover ? "已生成安全入口并备份接管旧快捷方式 ✅" : "安全桌面快捷方式已生成 ✅");
    fetchViewSupplements(false);
  } catch (e) { toast(e.message, true); }
}

async function bindClaudeUri() {
  try {
    await api("/api/env/bind_uri", { method: "POST", body: "{}" });
    toast("已安全绑定 claude:// 回调协议 ✅");
    fetchViewSupplements(false);
  } catch (e) { toast(e.message, true); }
}

async function syncOsTimezone(targetTz) {
  if (!confirm(`将把本机系统时区同步为 ${targetTz}（原时区会自动备份，随时可一键恢复），确认继续？`)) return;
  try {
    const r = await api("/api/env/sync_tz", { method: "POST", body: JSON.stringify({ target_tz: targetTz }) });
    toast(`系统时区已同步：${r.before} ➔ ${r.after} ✅`);
    await refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function restoreOsTimezone(origTz) {
  if (!confirm(`确认将系统时区恢复回原时区 ${origTz}？`)) return;
  try {
    const r = await api("/api/env/restore_tz", { method: "POST", body: "{}" });
    toast(`已恢复原系统时区：${r.after} ✅`);
    await refreshAll();
  } catch (e) { toast(e.message, true); }
}

async function flushDnsCache() {
  try {
    const r = await api("/api/env/flush_dns", { method: "POST", body: "{}" });
    toast(r.detail || "已刷新本机 DNS 缓存 ✅");
  } catch (e) { toast(e.message, true); }
}

async function copyDiagnosticReport() {
  const s = activeSlot();
  const q = s ? ("?slot_id=" + encodeURIComponent(s.id)) : "";
  try {
    const r = await api("/api/diagnostic/export" + q);
    copyText(r.markdown, "已复制脱敏诊断报告（已自动打码公网 IP 且不含密码）✅");
  } catch (e) { toast(e.message, true); }
}

/* ---------- Boot ---------- */
refreshAll(false);
setInterval(() => refreshAll(true), 5500);
