/* SBClaude v2.7 — Swiss Precision Light Studio Controller (100% Offline, Zero External Deps) */
"use strict";

const API_TOKEN = (function () {
  const m = document.querySelector('meta[name="sbclaude-token"]');
  const v = m ? String(m.getAttribute("content") || "").trim() : "";
  return v && v !== "__SBCLAUDE_TOKEN__" ? v : "";
})();

const HOST_TUN_BYPASS_SNIPPET = "prepend-rules:\n  - PROCESS-NAME,cg-mihomo.exe,DIRECT\n  - PROCESS-NAME,cg-mihomo,DIRECT";

const STATE = {
  data: null,
  selectedSlotId: null,
  selectedDimKey: null,
  view: "overview",
  routeSubTab: "ips",        // ips | subs | rules
  netSubTab: "monitor",      // monitor | takeover | defense | host
  cleanSubTab: "residue",    // residue | disk
  hitFilter: "all",          // all | claude | blocked
  logFilter: "ALL",          // ALL | OK | WARN | ERROR
  nodeRegion: "ALL",
  nodeQuery: "",
  diagnosis: null,
  fixingNow: false,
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
  inputs: { cliCwd: "", uriVal: "" },
  busyQuotaSlots: new Set(),
  busyOps: {},
  pollTimer: null,
  prevDlRunning: false,
  prevCliDlRunning: false,
  fwAutoPrompted: new Set(),
  autoPrepareSlotId: null,
  autoPrepareRunning: false,
  checkingSlotId: null,
  probingAllPool: false,
  standbyProbeMap: {},
  subDirectProbe: null,
  cleanupHighlightSlotId: null,
  dismissedLoginTipSlots: new Set(),
  dismissedPendingUriModalId: null,
  pendingUriBusy: false,
  sceneBgEnabled: (function () { try { return localStorage.getItem("sbclaude_scene_bg") !== "0"; } catch (_e) { return true; } })(),
};

document.addEventListener("click", (ev) => {
  const inside = ev.target && ev.target.closest ? ev.target.closest("details.more-menu") : null;
  document.querySelectorAll("details.more-menu[open]").forEach(el => {
    if (el !== inside) el.removeAttribute("open");
  });
});

function closeMoreMenus() {
  document.querySelectorAll("details.more-menu[open]").forEach(el => el.removeAttribute("open"));
}

function jumpToSlotCleanup(sid, focusKind = "slot") {
  closeMoreMenus();
  if (sid) STATE.selectedSlotId = sid;
  STATE.cleanupHighlightSlotId = focusKind === "slot" ? (sid || null) : "__host__";
  STATE.cleanSubTab = "residue";
  switchView("cleanup");
  setTimeout(() => {
    const targetId = focusKind === "slot" && sid ? `cleanup-slot-${sid}` : "cleanup-host-residue";
    const el = document.getElementById(targetId);
    if (el && el.scrollIntoView) el.scrollIntoView({ behavior: "smooth", block: "center" });
  }, 220);
}

function dismissLoginResidueTip(sid) {
  if (sid) STATE.dismissedLoginTipSlots.add(sid);
  renderCurrentView();
}

const COUNTRY_LANG_MAP = {
  US: "en-US", GB: "en-GB", UK: "en-GB", CA: "en-CA", AU: "en-AU",
  SG: "en-SG", JP: "ja-JP", KR: "ko-KR", DE: "de-DE", FR: "fr-FR",
  NL: "nl-NL", TW: "zh-TW",
};

const ROUTE_STYLE_LABELS = {
  self_hosted: "自建直连加密节点",
  chain_relay: "住宅 IP + 订阅中转链",
  sub_direct: "机场节点直连（锁IP）",
  bridge: "内置零依赖转发器",
  external: "外部本地端口",
};

const GEAR_ICON_SVG = `<svg class="ic ic-sm" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`;

function applySceneBgState() {
  document.body.classList.toggle("scene-off", !STATE.sceneBgEnabled);
  const btn = document.getElementById("btnSceneBgToggle");
  if (btn) {
    btn.classList.toggle("active-bg", STATE.sceneBgEnabled);
    btn.title = STATE.sceneBgEnabled ? "动态插画背景：开（点击切换纯色）" : "动态插画背景：关（点击恢复插画）";
  }
}

function toggleSceneBg() {
  STATE.sceneBgEnabled = !STATE.sceneBgEnabled;
  try { localStorage.setItem("sbclaude_scene_bg", STATE.sceneBgEnabled ? "1" : "0"); } catch (_e) {}
  applySceneBgState();
  toast(STATE.sceneBgEnabled ? "已开启动态插画场景背景 ✨" : "已切换为极简纯色背景");
}

const BUILTIN_RULES_PREVIEW = [
  { group: "REJECT", kind: "更新防篡改", rule: "DOMAIN-SUFFIX, downloads.claude.ai -> REJECT", desc: "阻断桌面端静默拉取未加墙新版本" },
  { group: "REJECT", kind: "防 QUIC / 全量 UDP 泄露", rule: "UDP / 443, STUN(3478/3479/5349/19302/19305) & NETWORK,UDP -> REJECT", desc: "全量封死 HTTP/3、WebRTC STUN 与一切裸 UDP 逃逸，强制走 TCP 隧道" },
  { group: "REJECT", kind: "防国内 DoH 绕过", rule: "dns.alidns.com, doh.pub, doh.360.cn, dns.pub -> REJECT", desc: "阻断应用内嵌国内 DoH 绕过远端 DNS 解析" },
  { group: "REJECT", kind: "防 IPv6 / CGNAT / 私网穿透", rule: "IP-CIDR6 ::/0, 2607:6bc0::/48, 100.64.0.0/10, RFC1918 -> REJECT", desc: "阻断 IPv6、CGNAT/Tailscale 与局域网私网侧信道回环探测" },
  { group: "CLAUDE", kind: "Claude 专线域名", rule: "45 个 2026 Anthropic/Claude、Stripe 支付与风控遥测域名 -> CLAUDE-DEDICATED", desc: "claude.ai, anthropic.com, stripe.com, stripe.network, browser-intake-us5-datadoghq.com, withpersona.com 等全量走专属落地" },
  { group: "CLAUDE", kind: "Anthropic IP 段", rule: "160.79.104.0/21, 153.61.224.0/22, 153.61.208.0/20, 34.50.145.103/32 -> CLAUDE-DEDICATED", desc: "按目标 IPv4 CIDR 兜底，防止直连 IP 逃逸" },
  { group: "PROXY",  kind: "默认全量出口", rule: "MATCH -> SLOT-PROXY", desc: "其余所有常规域名同样锁定在当前槽位出口，杜绝分流不一致" },
];

/* ---------- Helpers & Crisp Custom Inline SVG Country Flags ---------- */
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
}

function escJs(s) {
  return esc(String(s == null ? "" : s).replace(/\\/g, "\\\\").replace(/'/g, "\\'").replace(/\r/g, "\\r").replace(/\n/g, "\\n"));
}

function trimYamlPreserveIndent(val) {
  const raw = String(val == null ? "" : val).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  if (!raw.includes("\n")) return raw.trim();
  const lines = raw.split("\n");
  while (lines.length && !lines[0].trim()) lines.shift();
  while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
  return lines.join("\n");
}

function sanitizeSlotName(raw, fallback = "账号 1") {
  const cleaned = String(raw == null ? "" : raw)
    .replace(/[^\w\u4e00-\u9fff .\-()\[\]+/@&]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 28)
    .trim();
  return cleaned || fallback;
}

function flagSvg(cc, lg = false) {
  const code = String(cc || "").trim().toUpperCase();
  const cls = lg ? "flag-svg lg" : "flag-svg";
  const wrap = (inner) => `<svg class="${cls}" viewBox="0 0 24 16" aria-label="${esc(code || "GLOBE")}">${inner}</svg>`;
  switch (code) {
    case "US":
      return wrap(
        `<rect width="24" height="16" fill="#FFFFFF"/>` +
        `<rect y="0" width="24" height="2" fill="#DC2626"/><rect y="4" width="24" height="2" fill="#DC2626"/>` +
        `<rect y="8" width="24" height="2" fill="#DC2626"/><rect y="12" width="24" height="2" fill="#DC2626"/>` +
        `<rect width="11" height="9" fill="#1E3A8A"/>` +
        `<g fill="#FFFFFF"><circle cx="2.5" cy="2.5" r="0.8"/><circle cx="5.5" cy="2.5" r="0.8"/><circle cx="8.5" cy="2.5" r="0.8"/>` +
        `<circle cx="4" cy="4.8" r="0.8"/><circle cx="7" cy="4.8" r="0.8"/><circle cx="2.5" cy="7" r="0.8"/><circle cx="5.5" cy="7" r="0.8"/><circle cx="8.5" cy="7" r="0.8"/></g>`
      );
    case "SG":
      return wrap(
        `<rect width="24" height="8" fill="#EF4444"/><rect y="8" width="24" height="8" fill="#FFFFFF"/>` +
        `<circle cx="6.2" cy="4.1" r="2.6" fill="#FFFFFF"/><circle cx="7.2" cy="4.1" r="2.2" fill="#EF4444"/>` +
        `<g fill="#FFFFFF"><circle cx="8.5" cy="3" r="0.55"/><circle cx="9.7" cy="3.9" r="0.55"/><circle cx="9.3" cy="5.2" r="0.55"/><circle cx="7.8" cy="5.2" r="0.55"/><circle cx="7.5" cy="3.9" r="0.55"/></g>`
      );
    case "JP":
      return wrap(`<rect width="24" height="16" fill="#FFFFFF"/><circle cx="12" cy="8" r="4.3" fill="#DC2626"/>`);
    case "HK":
      return wrap(
        `<rect width="24" height="16" fill="#DC2626"/>` +
        `<g fill="#FFFFFF" transform="translate(12,8)"><circle cy="-3.1" r="1.4"/><circle cx="2.9" cy="-1" r="1.4"/><circle cx="1.8" cy="2.5" r="1.4"/><circle cx="-1.8" cy="2.5" r="1.4"/><circle cx="-2.9" cy="-1" r="1.4"/><circle r="1" fill="#DC2626"/></g>`
      );
    case "TW":
      return wrap(
        `<rect width="24" height="16" fill="#DC2626"/><rect width="12" height="8.5" fill="#1D4ED8"/>` +
        `<circle cx="6" cy="4.25" r="2.2" fill="#FFFFFF"/>`
      );
    case "GB":
    case "UK":
      return wrap(
        `<rect width="24" height="16" fill="#1E3A8A"/>` +
        `<path d="M0 0 L24 16 M24 0 L0 16" stroke="#FFFFFF" stroke-width="3"/><path d="M0 0 L24 16 M24 0 L0 16" stroke="#DC2626" stroke-width="1.3"/>` +
        `<path d="M12 0 V16 M0 8 H24" stroke="#FFFFFF" stroke-width="4.4"/><path d="M12 0 V16 M0 8 H24" stroke="#DC2626" stroke-width="2.4"/>`
      );
    case "KR":
      return wrap(
        `<rect width="24" height="16" fill="#FFFFFF"/>` +
        `<path d="M8.5 8 A3.5 3.5 0 0 1 15.5 8 Z" fill="#DC2626"/><path d="M8.5 8 A3.5 3.5 0 0 0 15.5 8 Z" fill="#2563EB"/>` +
        `<g stroke="#0F172A" stroke-width="1.1"><line x1="3" y1="3.5" x2="6" y2="2"/><line x1="18" y1="2" x2="21" y2="3.5"/><line x1="3" y1="12.5" x2="6" y2="14"/><line x1="18" y1="14" x2="21" y2="12.5"/></g>`
      );
    case "DE":
      return wrap(`<rect width="24" height="5.4" fill="#111827"/><rect y="5.3" width="24" height="5.4" fill="#DC2626"/><rect y="10.6" width="24" height="5.4" fill="#FACC15"/>`);
    case "CA":
      return wrap(`<rect width="6" height="16" fill="#DC2626"/><rect x="6" width="12" height="16" fill="#FFFFFF"/><rect x="18" width="6" height="16" fill="#DC2626"/><path d="M12 4 L13.4 7.5 L15.5 7 L13.8 9.8 L14.5 11.8 L12 10.6 L9.5 11.8 L10.2 9.8 L8.5 7 L10.6 7.5 Z" fill="#DC2626"/>`);
    case "AU":
      return wrap(`<rect width="24" height="16" fill="#1E3A8A"/><rect width="11" height="7" fill="#1E3A8A"/><path d="M5.5 0 V7 M0 3.5 H11" stroke="#FFFFFF" stroke-width="2"/><path d="M5.5 0 V7 M0 3.5 H11" stroke="#DC2626" stroke-width="1"/><g fill="#FFFFFF"><circle cx="17.5" cy="4.5" r="1"/><circle cx="20" cy="8" r="0.9"/><circle cx="17" cy="12" r="1.1"/><circle cx="14.5" cy="8.2" r="0.8"/><circle cx="6" cy="11.5" r="1.3"/></g>`);
    case "NL":
      return wrap(`<rect width="24" height="5.4" fill="#DC2626"/><rect y="5.3" width="24" height="5.4" fill="#FFFFFF"/><rect y="10.6" width="24" height="5.4" fill="#1D4ED8"/>`);
    case "FR":
      return wrap(`<rect width="8" height="16" fill="#1D4ED8"/><rect x="8" width="8" height="16" fill="#FFFFFF"/><rect x="16" width="8" height="16" fill="#DC2626"/>`);
    default:
      return wrap(`<rect width="24" height="16" fill="#EFF6FF"/><circle cx="12" cy="8" r="5.5" fill="none" stroke="#2563EB" stroke-width="1.3"/><ellipse cx="12" cy="8" rx="2.5" ry="5.5" fill="none" stroke="#2563EB" stroke-width="1.1"/><line x1="6.6" y1="8" x2="17.4" y2="8" stroke="#2563EB" stroke-width="1.1"/>`);
  }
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
  const mergedHeaders = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (API_TOKEN) mergedHeaders["X-SBClaude-Token"] = API_TOKEN;
  const res = await fetch(url, { ...opts, headers: mergedHeaders });
  const j = await res.json().catch(() => ({}));
  if (res.status === 403) {
    const msg = "安全校验未通过或保护台已重启导致页面令牌失效，请重新加载页面。";
    if (!STATE._reloading403) {
      STATE._reloading403 = true;
      setTimeout(() => {
        if (confirm("保护台安全令牌已过期（可能刚重启过保护台），是否立即重新加载页面恢复连接？")) {
          window.location.reload();
        } else {
          if (STATE.pollTimer) { clearTimeout(STATE.pollTimer); STATE.pollTimer = null; }
          toast("已暂停自动轮询；请按 F5 或重新打开保护台窗口恢复连接", true);
        }
      }, 50);
    }
    throw new Error(msg);
  }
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
  if (document.querySelector("details.more-menu[open]")) return true;
  const el = document.activeElement;
  if (!el) return false;
  return ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) && Boolean(el.closest("#viewMount"));
}

function copyText(text, okMsg = "已复制到剪贴板 ✅") {
  navigator.clipboard.writeText(String(text || ""))
    .then(() => toast(okMsg))
    .catch(() => toast("剪贴板复制失败，请手动复制", true));
}

function openModal(id) { const el = document.getElementById(id); if (el) el.classList.add("open"); }
function closeModal(id) { const el = document.getElementById(id); if (el) el.classList.remove("open"); }

/* ---------- Navigation & Data Sync ---------- */
function switchView(viewName) {
  STATE.view = viewName;
  document.querySelectorAll(".pnav-item").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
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
  STATE.diagnosis = null;
  STATE.liveConns = null;
  STATE.envScan = null;
  renderCurrentView();
  fetchViewSupplements();
}

function getSlotBusy(s) {
  if (!s) return null;
  const local = STATE.busyOps[s.id];
  if (local) {
    if (Date.now() - local.ts > 26000) {
      delete STATE.busyOps[s.id];
    } else if (local.kind === "desktop" && s.runtime && s.runtime.running) {
      delete STATE.busyOps[s.id];
    } else if (local.kind === "stop" && s.runtime && !s.runtime.any_running) {
      delete STATE.busyOps[s.id];
    } else {
      return local;
    }
  }
  if (s.starting && !(s.runtime && s.runtime.running)) {
    return { kind: "desktop", label: "正在校验 6 维门禁并拉起 Claude 桌面端…" };
  }
  return null;
}

function setSlotBusy(sid, kind, label) {
  if (!sid) return;
  if (!kind) delete STATE.busyOps[sid];
  else STATE.busyOps[sid] = { kind, label: label || "处理中…", ts: Date.now() };
  renderCurrentView();
  scheduleNextPoll();
}

function hasFastPollActivity() {
  const d = STATE.data || {};
  const dl = d.download_state || {};
  const cdl = d.cli_download_state || {};
  const upg = d.upgrade_state || {};
  if (dl.running || cdl.running || upg.running || STATE.autoPrepareRunning || STATE.checkingSlotId) return true;
  if (Object.keys(STATE.busyOps).length > 0) return true;
  return Boolean((d.slots || []).some(s => s && s.starting));
}

function scheduleNextPoll() {
  if (STATE.pollTimer) clearTimeout(STATE.pollTimer);
  const ms = hasFastPollActivity() ? 1200 : 5500;
  STATE.pollTimer = setTimeout(async () => {
    await refreshAll(true);
    scheduleNextPoll();
  }, ms);
}

function renderProgressBlock(st, titlePrefix) {
  const pct = Math.max(3, Math.min(100, Number(st.percent || 5)));
  const msg = st.message || "处理中...";
  return `<div class="prog-meta">
    <span style="display:inline-flex;align-items:center;gap:7px"><span class="btn-spin" style="color:var(--blue)"></span><span>${titlePrefix ? esc(titlePrefix) + "：" : ""}${esc(msg)}</span></span>
    <span class="prog-pct">${pct}%</span>
  </div>
  <div class="prog-bar active"><div style="width:${pct}%"></div></div>`;
}

async function refreshAll(silent = false) {
  if (silent && STATE._nonSilentInFlight) return;
  if (!silent) {
    STATE._nonSilentInFlight = true;
    STATE._pendingForceRefresh = true;
  }
  const mySeq = (STATE._pollSeq = (STATE._pollSeq || 0) + 1);
  try {
    const prevDl = STATE.prevDlRunning;
    const prevCliDl = STATE.prevCliDlRunning;
    const freshData = await api("/api/overview");
    if (mySeq < (STATE._pollSeq || 0)) return;
    const effectiveSilent = silent && !STATE._pendingForceRefresh;
    if (!effectiveSilent) STATE._pendingForceRefresh = false;
    STATE.data = freshData;
    if (!STATE.selectedSlotId && STATE.data.slots && STATE.data.slots.length) {
      STATE.selectedSlotId = STATE.data.default_slot_id || STATE.data.slots[0].id;
    }
    const dlSt = (STATE.data && STATE.data.download_state) || {};
    const cliDlSt = (STATE.data && STATE.data.cli_download_state) || {};
    STATE.prevDlRunning = Boolean(dlSt.running);
    STATE.prevCliDlRunning = Boolean(cliDlSt.running);

    updateTopChrome();
    syncPendingUriUI(STATE.data);
    const skipSilentRender = effectiveSilent && (isTypingInView() || STATE.view === "guide" || STATE.view === "cleanup");
    const hasActiveSlot = Boolean(activeSlot());
    const willRenderInSupplements = effectiveSilent && (
      (STATE.view === "overview" && hasActiveSlot)
      || STATE.view === "routes"
      || (STATE.view === "network" && hasActiveSlot && (STATE.netSubTab === "takeover" || STATE.netSubTab === "host"))
    );
    if (!skipSilentRender && !willRenderInSupplements) {
      renderCurrentView();
    }
    await fetchViewSupplements(effectiveSilent);

    // Resume one-click auto-prepare pipeline OR auto-pop firewall confirmation right after template download finishes
    const tplReadyNow = Boolean(STATE.data && STATE.data.template && STATE.data.template.ready);
    const dlJustDone = (
      (prevDl && !dlSt.running && dlSt.ok === true)
      || (prevCliDl && !cliDlSt.running && cliDlSt.ok === true)
      || (Boolean(STATE.autoPrepareSlotId) && !dlSt.running && dlSt.ok === true && tplReadyNow)
    );
    if (prevDl && !dlSt.running && dlSt.ok === false && STATE.autoPrepareSlotId) {
      STATE.autoPrepareSlotId = null;
    }
    if (dlJustDone) {
      if (STATE.autoPrepareSlotId) {
        const targetSid = STATE.autoPrepareSlotId;
        STATE.autoPrepareSlotId = null;
        runAutoPrepareSlot(targetSid);
      } else if (STATE.data.platform === "windows") {
        const s = activeSlot();
        if (s && s.exe_ready && !s.firewall.ok) {
          maybeAutoPromptFirewall(s.id, "官方受保护客户端已下载并同步完毕，请点击确认立即弹出 Windows 管理员授权施加防火墙死锁。", "dl_done");
        }
      }
    }
    if (!effectiveSilent) scheduleNextPoll();
  } catch (e) {
    if (!silent) toast("连接保护台失败：" + e.message, true);
  } finally {
    if (!silent) STATE._nonSilentInFlight = false;
  }
}

async function fetchViewSupplements(silent = false) {
  const s = activeSlot();
  const reqSid = s ? s.id : null;
  try {
    if (STATE.view === "overview" && s) {
      const [rh, dg] = await Promise.all([
        api("/api/slot/route_hits?slot_id=" + encodeURIComponent(reqSid)),
        api("/api/slot/diagnose?slot_id=" + encodeURIComponent(reqSid)),
      ]);
      if (STATE.selectedSlotId !== reqSid) return;
      STATE.routeHits = rh;
      STATE.diagnosis = dg;
      if (!silent || !isTypingInView()) renderCurrentView();
    } else if (STATE.view === "routes") {
      const [rt, sb] = await Promise.all([api("/api/routes/overview"), api("/api/subs/list")]);
      STATE.routesData = rt;
      STATE.subsData = sb.subscriptions || [];
      if (!silent || !isTypingInView()) renderCurrentView();
    } else if (STATE.view === "network" && s) {
      if (STATE.netSubTab === "takeover") {
        const [cn, rh] = await Promise.all([
          api("/api/slot/connections?slot_id=" + encodeURIComponent(reqSid)),
          api("/api/slot/route_hits?slot_id=" + encodeURIComponent(reqSid)),
        ]);
        if (STATE.selectedSlotId !== reqSid) return;
        STATE.liveConns = cn;
        STATE.routeHits = rh;
        if (!silent || !isTypingInView()) renderCurrentView();
      } else if (STATE.netSubTab === "host") {
        const es = await api("/api/env/scan?slot_id=" + encodeURIComponent(reqSid));
        if (STATE.selectedSlotId !== reqSid) return;
        STATE.envScan = es;
        if (!silent || !isTypingInView()) renderCurrentView();
      }
    } else if (STATE.view === "cleanup") {
      if (silent) return;
      const sidQ = reqSid ? ("?slot_id=" + encodeURIComponent(reqSid)) : "";
      const [es, dk] = await Promise.all([api("/api/env/scan" + sidQ), api("/api/disk/overview")]);
      if (reqSid && STATE.selectedSlotId !== reqSid) return;
      STATE.envScan = es;
      STATE.diskData = dk;
      renderCurrentView();
    }
  } catch (_e) {}
}

function updateTopChrome() {
  const d = STATE.data;
  if (!d) return;
  const slots = d.slots || [];
  const runningCnt = slots.filter(x => x.runtime && x.runtime.any_running).length;
  const lockedCnt = slots.filter(x => x.lock_state && x.lock_state.locked).length;
  const resItems = ((d.env_quick || {}).residue || {}).items || [];

  document.getElementById("nbAccounts").textContent = String(slots.length);
  document.getElementById("nbRoutes").textContent = String(slots.length + (d.ip_pool_count || 0));
  document.getElementById("nbNetwork").textContent = lockedCnt > 0 ? "锁" : "";
  document.getElementById("nbCleanup").textContent = resItems.length ? String(resItems.length) : "";
  const verEl = document.getElementById("brandVerBadge");
  if (verEl) {
    verEl.textContent = (d.edition === "app" ? "App " : "Lite ") + "v" + String(d.version || "2.6").split(".").slice(0, 2).join(".");
  }

  const dot = document.getElementById("globalStatusDot");
  const txt = document.getElementById("globalStatusText");
  if (lockedCnt > 0) {
    dot.className = "s-dot err";
    txt.textContent = `${lockedCnt} 个拉闸`;
  } else if (runningCnt > 0) {
    dot.className = "s-dot safe";
    txt.textContent = `${runningCnt} 个守护中`;
  } else {
    dot.className = "s-dot warn";
    txt.textContent = slots.length ? `${slots.length} 个待命` : "未建账号";
  }

  const upg = d.upgrade_state || {};
  const dl = d.download_state || {};
  const cdl = d.cli_download_state || {};
  const upgBtn = document.getElementById("btnSafeUpgTop");
  if (upgBtn) {
    upgBtn.disabled = Boolean(upg.running);
    upgBtn.classList.toggle("is-busy", Boolean(upg.running));
    upgBtn.innerHTML = upg.running
      ? `<span class="btn-spin"></span><span>升级中 ${Math.max(3, Number(upg.percent || 5))}%</span>`
      : `<svg class="ic ic-sm" viewBox="0 0 24 24"><path d="M12 19V5M5 12l7-7 7 7"/></svg><span>安全升级</span>`;
  }
  const upgBanner = document.getElementById("globalUpgradeBanner");
  const banners = [];
  if (upg.running || (upg.stage && upg.stage !== "idle" && upg.message)) {
    const cls = upg.ok === false ? "err" : (upg.ok === true ? "ok" : "info");
    banners.push(`<div class="callout ${cls}">
      <div style="flex:1">
        ${upg.running ? renderProgressBlock(upg, "安全升级") : `<strong>安全升级：${esc(upg.message || "")}</strong>`}
      </div>
    </div>`);
  }
  if (dl.running) {
    banners.push(`<div class="callout info"><div style="flex:1">${renderProgressBlock(dl, "下载官方桌面母版")}</div></div>`);
  }
  if (cdl.running) {
    banners.push(`<div class="callout info"><div style="flex:1">${renderProgressBlock(cdl, "下载官方 Claude Code CLI")}</div></div>`);
  }
  upgBanner.innerHTML = banners.join("");
}

function renderCurrentView() {
  const mount = document.getElementById("viewMount");
  if (!STATE.data) {
    mount.innerHTML = `<div class="empty-state"><p>正在连接 SBClaude 本地保护内核...</p></div>`;
    return;
  }
  const prevLog = document.getElementById("shieldLogBox");
  const savedLogScroll = prevLog ? prevLog.scrollTop : 0;
  const savedHitScrolls = Array.from(mount.querySelectorAll(".hit-list")).map(el => el.scrollTop);
  switch (STATE.view) {
    case "overview": mount.innerHTML = renderOverviewHTML(); break;
    case "accounts": mount.innerHTML = renderAccountsHTML(); break;
    case "routes":   mount.innerHTML = renderRoutesHTML(); break;
    case "network":  mount.innerHTML = renderNetworkHTML(); break;
    case "cleanup":  mount.innerHTML = renderCleanupHTML(); break;
    case "guide":    mount.innerHTML = renderGuideHTML(); break;
    default:         mount.innerHTML = renderOverviewHTML();
  }
  const newLog = document.getElementById("shieldLogBox");
  if (newLog && savedLogScroll > 0) newLog.scrollTop = savedLogScroll;
  if (savedHitScrolls.length) {
    Array.from(mount.querySelectorAll(".hit-list")).forEach((el, idx) => {
      if (savedHitScrolls[idx] > 0) el.scrollTop = savedHitScrolls[idx];
    });
  }
}

/* ---------- VIEW 1: OVERVIEW (Asymmetric 12-Col Light Bento) ---------- */
function renderSlotSelectorBar() {
  const slots = (STATE.data && STATE.data.slots) || [];
  if (!slots.length) return "";
  return `<div class="slot-bar">
    ${slots.map(s => {
      const dotCls = s.lock_state.locked ? "err" : (s.runtime.any_running ? "safe" : "warn");
      return `<button class="slot-pill ${s.id === STATE.selectedSlotId ? "active" : ""}" onclick="selectSlot('${escJs(s.id)}')">
        <span class="s-dot ${dotCls}"></span>
        <span>${esc(s.name)}</span>
        <span class="mono" style="opacity:.65;font-size:11px">:${s.local_port}</span>
        ${s.is_default ? `<span class="badge teal" style="padding:1px 6px;font-size:10px">默认</span>` : ""}
      </button>`;
    }).join("")}
    <button class="btn sm soft" onclick="openSlotModal(null)">+ 新增槽位</button>
  </div>`;
}

function renderShieldRadarSVG(stateKind) {
  const palette = {
    safe:     { ring: "#10B981", tile: "#0B1F1A", rim: "#10B981", ground: "#34D399" },
    checking: { ring: "#2563EB", tile: "#0B192E", rim: "#38BDF8", ground: "#38BDF8" },
    fail:     { ring: "#EF4444", tile: "#260E12", rim: "#EF4444", ground: "#F87171" },
    locked:   { ring: "#DC2626", tile: "#260E12", rim: "#EF4444", ground: "#F87171" },
    standby:  { ring: "#F59E0B", tile: "#141414", rim: "#F59E0B", ground: "#FCD34D" },
  }[stateKind] || { ring: "#F59E0B", tile: "#141414", rim: "#E5E7EB", ground: "#FFFFFF" };

  const isAlert = stateKind === "fail" || stateKind === "locked";
  const eyesSvg = isAlert
    ? `<g fill="${palette.tile}">
         <rect x="44" y="42" width="3" height="3"/><rect x="50" y="42" width="3" height="3"/><rect x="47" y="45" width="3" height="3"/><rect x="44" y="48" width="3" height="3"/><rect x="50" y="48" width="3" height="3"/>
         <rect x="67" y="42" width="3" height="3"/><rect x="73" y="42" width="3" height="3"/><rect x="70" y="45" width="3" height="3"/><rect x="67" y="48" width="3" height="3"/><rect x="73" y="48" width="3" height="3"/>
       </g>`
    : `<g class="px-clawd-eyes" fill="${palette.tile}">
         <rect x="46" y="44" width="6" height="6"/>
         <rect x="68" y="44" width="6" height="6"/>
       </g>`;

  const scanBeamSvg = stateKind === "checking"
    ? `<g class="px-scan-beam">
         <rect x="20" y="57" width="80" height="4" fill="#38BDF8" fill-opacity="0.72"/>
         <rect x="20" y="53" width="80" height="12" fill="#38BDF8" fill-opacity="0.18"/>
       </g>`
    : "";

  let cornerBadge = "";
  if (stateKind === "safe") {
    cornerBadge = `<g class="px-badge-pop" transform="translate(80 76)">
      <rect x="0" y="0" width="22" height="22" rx="5" fill="#10B981" stroke="#FFFFFF" stroke-width="2"/>
      <rect x="5" y="11" width="3" height="3" fill="#FFFFFF"/>
      <rect x="8" y="14" width="3" height="3" fill="#FFFFFF"/>
      <rect x="11" y="11" width="3" height="3" fill="#FFFFFF"/>
      <rect x="14" y="8" width="3" height="3" fill="#FFFFFF"/>
    </g>`;
  } else if (stateKind === "checking") {
    cornerBadge = `<g class="px-badge-pop" transform="translate(80 76)">
      <rect x="0" y="0" width="22" height="22" rx="5" fill="#2563EB" stroke="#FFFFFF" stroke-width="2"/>
      <rect x="5" y="9" width="3" height="4" fill="#FFFFFF"/>
      <rect x="10" y="9" width="3" height="4" fill="#93C5FD"/>
      <rect x="15" y="9" width="3" height="4" fill="#FFFFFF"/>
    </g>`;
  } else if (stateKind === "locked") {
    cornerBadge = `<g class="px-badge-pop" transform="translate(80 76)">
      <rect x="0" y="0" width="22" height="22" rx="5" fill="#DC2626" stroke="#FFFFFF" stroke-width="2"/>
      <rect x="7" y="5" width="8" height="2" fill="#FFFFFF"/>
      <rect x="6" y="7" width="2" height="4" fill="#FFFFFF"/>
      <rect x="14" y="7" width="2" height="4" fill="#FFFFFF"/>
      <rect x="5" y="10" width="12" height="8" fill="#FFFFFF"/>
      <rect x="10" y="13" width="2" height="3" fill="#DC2626"/>
    </g>`;
  } else if (stateKind === "fail") {
    cornerBadge = `<g class="px-badge-pop" transform="translate(80 76)">
      <rect x="0" y="0" width="22" height="22" rx="5" fill="#EF4444" stroke="#FFFFFF" stroke-width="2"/>
      <rect x="9.5" y="4.5" width="3" height="8" fill="#FFFFFF"/>
      <rect x="9.5" y="14.5" width="3" height="3" fill="#FFFFFF"/>
    </g>`;
  }

  return `<div class="shield-radar ${stateKind}">
    <div class="radar-ring"></div>
    <div class="radar-ring r2"></div>
    <svg class="shield-core-svg" viewBox="0 0 120 120" shape-rendering="crispEdges" aria-hidden="true">
      <circle cx="60" cy="60" r="54" fill="none" stroke="${palette.ring}" stroke-opacity="0.42" stroke-width="2" stroke-dasharray="${stateKind === "checking" ? "10 5" : "5 5"}" class="shield-orbit-ring"/>
      <rect class="px-tile-rect" x="16" y="16" width="88" height="88" rx="14" fill="${palette.tile}" stroke="${palette.rim}" stroke-width="3"/>
      <!-- Crisp monochrome B&W pixel Clawd mascot -->
      <g class="px-clawd-stage">
        <rect x="40" y="38" width="40" height="30" fill="#FFFFFF"/>
        <rect x="30" y="48" width="10" height="10" fill="#FFFFFF"/>
        <rect x="80" y="48" width="10" height="10" fill="#FFFFFF"/>
        <g class="px-leg-a" fill="#FFFFFF">
          <rect x="40" y="68" width="5" height="10"/>
          <rect x="65" y="68" width="5" height="10"/>
        </g>
        <g class="px-leg-b" fill="#FFFFFF">
          <rect x="50" y="68" width="5" height="10"/>
          <rect x="75" y="68" width="5" height="10"/>
        </g>
        ${eyesSvg}
      </g>
      ${scanBeamSvg}
      <!-- State-colored pixel horizon line -->
      <rect x="28" y="84" width="64" height="2.5" fill="${palette.ground}" fill-opacity="0.62"/>
      ${cornerBadge}
    </svg>
  </div>`;
}

function buildSixDims(s) {
  const gateDims = (s.last_gate && s.last_gate.dims) || [];
  if (gateDims.length) return gateDims;
  const tzOk = s.tz_check && s.tz_check.ok;
  return [
    { key: "tz", title: "时区与地区", ok: tzOk, status: tzOk ? "ok" : "warn", summary: tzOk ? "与出口一致" : "待对齐", detail: (s.tz_check && s.tz_check.summary) || "点击 6 维复检确认" },
    { key: "traffic", title: "专属端口", ok: s.port_alive, status: s.port_alive ? "ok" : "warn", summary: s.port_alive ? "端口在线" : "未启动", detail: `127.0.0.1:${s.local_port} (${ROUTE_STYLE_LABELS[s.route_style] || s.mode})` },
    { key: "dns", title: "DNS·IPv6·WebRTC", ok: s.firewall.ok, status: s.firewall.ok ? "ok" : "err", summary: s.firewall.ok ? "已全面阻断" : "未上锁", detail: "禁用非代理 UDP、WebRTC STUN、QUIC/443 与全部 IPv6 流量" },
    { key: "fw", title: "防火墙死锁", ok: s.firewall.ok, status: s.firewall.ok ? "ok" : "err", summary: s.firewall.summary, detail: `数学补集封禁除 127.0.0.1:${s.local_port} 外全部 TCP/UDP/IPv6 出站` },
    { key: "ip", title: "绑定出口 IP", ok: !s.lock_state.locked, status: s.lock_state.locked ? "err" : "ok", summary: s.expected_exit_ip, detail: `48h 切换 ${s.cnt_48h} 次；运行中漂移立即强杀拉闸` },
    { key: "cli", title: "Claude Code CLI", ok: s.cli_ready, status: s.cli_ready ? "ok" : "warn", summary: s.cli_ready ? "隔离已就绪" : "按需下载", detail: `独立锁墙副本 ${s.cli_exe_name} 与受控防封环境变量` },
  ];
}

function parseLogEntry(line) {
  const m = String(line || "").match(/^\[(\d{4}-\d{2}-\d{2}\s+(\d{2}:\d{2}:\d{2}))\]\s+\[(OK|WARN|ERROR|INFO)\]\s*(.*)$/);
  if (m) return { ts: m[2], level: m[3], msg: m[4] };
  const lvl = line.includes("[ERROR]") ? "ERROR" : (line.includes("[WARN]") ? "WARN" : (line.includes("[OK]") ? "OK" : "INFO"));
  return { ts: "--:--:--", level: lvl, msg: line };
}

function renderLightLogsHTML(s) {
  const logs = (s && s.logs) || [];
  const parsed = logs.map(parseLogEntry).reverse();
  const filtered = STATE.logFilter === "ALL" ? parsed : parsed.filter(x => x.level === STATE.logFilter);
  if (!filtered.length) return `<div class="card-sub" style="padding:18px 6px">暂无匹配日志记录。</div>`;
  const tagTxt = { OK: "通过", WARN: "提醒", ERROR: "拦截", INFO: "记录" };
  return filtered.slice(0, 60).map(item => `<div class="log-entry ${item.level}">
    <span class="log-bullet"></span>
    <span class="log-ts">${esc(item.ts)}</span>
    <span class="log-tag">${tagTxt[item.level] || "记录"}</span>
    <span class="log-msg">${esc(item.msg)}</span>
  </div>`).join("");
}

function renderOverviewHTML() {
  const d = STATE.data;
  const s = activeSlot();
  if (!s) {
    return `<div class="empty-state">
      <div style="display:flex;justify-content:center">${renderShieldRadarSVG("standby")}</div>
      <h2>欢迎使用 SBClaude v2.7 本地安全网络工作台</h2>
      <p>为每个 Claude 桌面版与付费 CLI 提供独立沙箱、独立本地代理与内核级数学补集防火墙死锁。支持「自建直连」「住宅 IP + 订阅中转」「机场单节点直连锁 IP」，100% 离线安全运行。</p>
      <div class="action-bar" style="justify-content:center">
        <button class="btn primary" onclick="openSlotModal(null)">+ 新建首个隔离账号</button>
        <button class="btn soft" onclick="switchView('guide')">📖 新手使用必读</button>
      </div>
    </div>`;
  }

  const diag = (STATE.diagnosis && STATE.diagnosis.slot_id === s.id) ? STATE.diagnosis : null;
  const busyOp = getSlotBusy(s);
  const isCheckingNow = Boolean(busyOp) || STATE.checkingSlotId === s.id || STATE.fixingNow || (STATE.autoPrepareRunning && STATE.selectedSlotId === s.id);
  const purityRisk = Boolean(s.last_purity && s.last_purity.grade === "risk");
  const gateFailed = Boolean(s.last_gate && s.last_gate.ok === false);
  const gatePassed = Boolean(s.last_gate && s.last_gate.ok === true);

  let stateKind = "standby";
  let stateLabel = "待检测 · 点击 6 维复检";
  if (busyOp) {
    stateKind = "checking";
    stateLabel = busyOp.label;
  } else if (isCheckingNow) {
    stateKind = "checking";
    stateLabel = "检测中 · 扫描链路与防护...";
  } else if (s.lock_state.locked) {
    stateKind = "locked";
    stateLabel = "检测失败 · 已拉闸锁定";
  } else if (s.runtime.any_running) {
    if (purityRisk) {
      stateKind = "fail";
      stateLabel = "检测高危 · 请核查出口纯净度";
    } else {
      stateKind = "safe";
      stateLabel = "检测正常 · 守护运行中";
    }
  } else if (gateFailed || purityRisk) {
    stateKind = "fail";
    stateLabel = gateFailed ? "检测失败 · 门禁未通过" : "检测高危 · 出口疑似受限/风险";
  } else if (!s.exe_ready || !s.firewall.ok) {
    stateKind = "standby";
    stateLabel = "待配齐 · 一键自动准备";
  } else if (gatePassed) {
    stateKind = "safe";
    stateLabel = "检测正常 · 可安全启动";
  }
  const stateDotCls = stateKind === "safe" ? "safe" : (stateKind === "checking" ? "checking" : ((stateKind === "fail" || stateKind === "locked") ? "err" : "warn"));

  const acct = s.account || {};
  const geo = s.geo || {};
  const countryCode = geo.countryCode || "";
  const cityLabel = countryCode ? `${countryCode}${geo.city ? " · " + geo.city : ""}` : "待探测归属地";
  const purity = (s.last_purity && s.last_purity.grade) || geo.purity || "unknown";
  const purityLabel = (s.last_purity && s.last_purity.grade_label) || geo.purity_label || "待测纯净度";
  const purityBadgeCls = purity === "clean" ? "teal" : (purity === "risk" ? "rose" : (purity === "warn" ? "claude" : ""));
  const dims = buildSixDims(s);
  const activeDim = dims.find(x => (x.key || x.title) === STATE.selectedDimKey) || dims[0];
  const tpl = d.template || {};
  const cliTpl = d.cli_template || {};
  const dl = d.download_state || {};
  const cdl = d.cli_download_state || {};

  const diagHealthy = diag ? diag.healthy : (s.firewall.ok && !s.lock_state.locked && s.exe_ready);
  const diagIssues = diag ? diag.issue_count : 0;

  // Expiring static IP banner (<= 7 days across any slot)
  const expiringSlots = (d.slots || [])
    .map(sl => ({ sl, days: daysUntil(sl.expire_at) }))
    .filter(x => x.days !== null && x.days <= 7);

  // Remaining one-click auto-setup steps (auto-hides completely once ready!)
  const autoSteps = [];
  if (!tpl.ready) autoSteps.push("下载官方桌面母版");
  if (!s.exe_ready) autoSteps.push("同步隔离副本与自愈防封配置");
  if (s.lock_state.locked) autoSteps.push("复检解锁");
  if (!s.firewall.ok) autoSteps.push("弹出防火墙死锁确认");
  const needsAutoPrep = !s.runtime.running && autoSteps.length > 0;
  const hostRes = (d.env_quick && d.env_quick.residue) || {};
  const hostResCount = ((hostRes.items || []).length) + ((hostRes.msix_packages || []).length);
  const showSlotLoginTip = Boolean(s.logged_in && s.logged_in.logged_in && !STATE.dismissedLoginTipSlots.has(s.id));

  return `
    ${renderSlotSelectorBar()}
    ${expiringSlots.length ? `<div class="callout warn">
      <div><strong>⏰ 静态住宅 IP 临期提醒：</strong>${expiringSlots.map(x => `「${esc(x.sl.name)}」(${esc(x.sl.expected_exit_ip)}) ${x.days <= 0 ? "已到期" : `仅剩 ${x.days} 天到期`}`).join("；")}，请提前续费或在备用池准备新 IP 防止突然断连。</div>
      <button class="btn xs soft" onclick="switchView('routes')">前往线路池</button>
    </div>` : ""}

    ${hostResCount > 0 ? `<div class="callout warn">
      <div><strong>🧹 检测到本机存在 ${hostResCount} 处旧 Claude 全局登录/配置残留：</strong>如果之前裸连用过或旧号被封，建议先安全归档清理再继续，避免新号被旧记录关联。</div>
      <button class="btn sm primary" onclick="jumpToSlotCleanup('${escJs(s.id)}', 'host')">🧹 前往清理</button>
    </div>` : ""}

    ${d.host_tun_detected ? `<div class="callout warn">
      <div>
        <strong>🛡️ 检测到宿主机已开启 Clash/Mihomo TUN 虚拟网卡（${esc(d.host_route_ip || "198.18.x.x")}）：</strong>
        为防止 SBClaude 独立内核 <code>cg-mihomo</code> 拨号被宿主机 TUN 截胡套娃（触发 TLS EOF 或跨号借道），请在宿主机 Clash Verge 的「全局扩展配置 (Merge)」放行 <code>cg-mihomo</code> 直连。
      </div>
      <div class="action-bar" style="gap:6px">
        <button class="btn sm primary" onclick="copyText(HOST_TUN_BYPASS_SNIPPET, '已复制宿主机 TUN 防套娃放行规则 ✅')">📋 复制防套娃规则</button>
        <button class="btn sm soft" onclick="viewClashTemplate('Merge.yaml')">查看完整 Merge.yaml</button>
      </div>
    </div>` : ""}

    ${(s.external_mcp_warnings && s.external_mcp_warnings.length) ? `<div class="callout info">
      <div>
        <strong>🔌 外部 MCP 程序安全提示：</strong>检测到本槽位配置了指向全局环境的 MCP 服务（<code>${esc(s.external_mcp_warnings.join("、"))}</code>）。SBClaude 已自动为其注入全套 20 项代理变量并开启 4.5 秒进程树抓流监控，但全局程序不受单文件防火墙死锁约束，建议仅启用受信任的 MCP。
      </div>
    </div>` : ""}

    <!-- Top Asymmetric 12-Col Hero Bento -->
    <div class="bento-12">
      <!-- Left 4 cols: Shield + Exit Country SVG Flag & IP DIRECTLY below the shield -->
      <div class="span-4 shield-pillar ${stateKind}">
        ${renderShieldRadarSVG(stateKind)}
        <div class="shield-state-badge ${stateKind}">
          <span class="s-dot ${stateDotCls}"></span>
          <span>${stateLabel}</span>
        </div>

        <div class="shield-exit-card" onclick="copyText('${escJs(s.expected_exit_ip)}','已复制绑定出口 IP')" title="点击复制出口公网 IP">
          <div class="shield-exit-top">
            ${flagSvg(countryCode, true)}
            <span>${esc(cityLabel)}</span>
          </div>
          <div class="shield-exit-ip">${esc(s.expected_exit_ip)}</div>
          <div style="margin:6px 0 4px">
            <span class="badge ${purityBadgeCls}">${esc(purityLabel)}</span>
          </div>
          <div class="shield-exit-meta">127.0.0.1:${s.local_port} · 48h 变更 ${s.cnt_48h} 次</div>
          <div class="shield-exit-meta">${esc(s.tz)}</div>
        </div>
      </div>

      <!-- Right 8 cols: Simplified 3-Button Command Hub + Progressive "More Tools" Menu -->
      <div class="span-8 command-hub">
        <div class="hub-header">
          <div>
            <div class="hub-title-row">
              <h2 class="hub-title">${esc(s.name)}</h2>
              ${s.is_default ? `<span class="badge teal">默认主槽</span>` : ""}
              ${acct.plan_label ? `<span class="badge dark">${esc(acct.plan_label)}</span>` : ""}
              <span class="badge">${esc(ROUTE_STYLE_LABELS[s.route_style] || s.mode)}</span>
              <span class="badge ${s.logged_in.logged_in ? "teal" : "claude"}">${s.logged_in.logged_in ? "已登录" : "待登录"}</span>
            </div>
            <div class="hub-email">
              ${acct.email ? `登录邮箱：${esc(acct.email)}` : "未检测到登录邮箱（登录后自动识别，或从「更多工具」编辑备注）"}
              ${s.expire_at ? ` · 静态 IP 到期 ${esc(s.expire_at)}` : ""}
            </div>
          </div>
        </div>

        <!-- Primary Action Row: Only 3 Clear Plain-Chinese Buttons + "More Tools" Popover -->
        <div class="action-bar">
          ${busyOp && busyOp.kind === "desktop"
            ? `<button class="btn primary is-busy" disabled><span class="btn-spin"></span><span>正在打开桌面端…</span></button>`
            : (s.runtime.running
              ? `<button class="btn teal" onclick="startDesktop('${esc(s.id)}')" ${busyOp ? "disabled" : ""}>切回桌面窗口</button>`
              : (needsAutoPrep && !s.lock_state.locked
                ? `<button class="btn primary ${(STATE.autoPrepareRunning || dl.running) ? "is-busy" : ""}" onclick="runAutoPrepareSlot('${esc(s.id)}')" ${(STATE.autoPrepareRunning || dl.running || Boolean(busyOp)) ? "disabled" : ""} title="自动完成：${esc(autoSteps.join(' -> '))}">${(STATE.autoPrepareRunning || dl.running) ? `<span class="btn-spin"></span><span>自动配齐中…</span>` : "✨ 一键准备并启动"}</button>`
                : `<button class="btn primary" onclick="startDesktop('${esc(s.id)}')" ${(!s.exe_ready || s.lock_state.locked || Boolean(busyOp)) ? "disabled" : ""}>🚀 启动 Claude 桌面端</button>`))}

          ${(s.runtime.any_running || (busyOp && busyOp.kind === "stop"))
            ? `<button class="btn danger-soft ${busyOp && busyOp.kind === "stop" ? "is-busy" : ""}" onclick="stopSlot('${esc(s.id)}')" ${busyOp && busyOp.kind === "stop" ? "disabled" : ""}>${busyOp && busyOp.kind === "stop" ? `<span class="btn-spin"></span><span>停止中…</span>` : "⏹ 停止"}</button>`
            : ""}

          <button class="btn soft ${busyOp && busyOp.kind === "browser" ? "is-busy" : ""}" onclick="openIsolatedBrowser('${esc(s.id)}')" ${busyOp ? "disabled" : ""} title="打开独立指纹浏览器注册或登录网页版 Claude，自动打开 ip.net.coffee 验收网络">${busyOp && busyOp.kind === "browser" ? `<span class="btn-spin"></span><span>正在打开浏览器…</span>` : "🌐 指纹浏览器"}</button>

          <button class="btn ${diagHealthy ? "soft" : "blue"} ${STATE.fixingNow ? "is-busy" : ""}" id="btnAutoFixNow" onclick="runSlotAutoFix('${esc(s.id)}')" ${STATE.fixingNow ? "disabled" : ""} title="自动检查并一键修复防封配置、DNS 缓存、防火墙与时区问题">
            ${STATE.fixingNow ? `<span class="btn-spin"></span><span>检测修复中…</span>` : (diagHealthy ? "⚡ 一键检测修复" : `⚡ 一键修复 (${diagIssues})`)}
          </button>

          <details class="more-menu">
            <summary class="btn ghost">更多工具 ▾</summary>
            <div class="more-panel">
              <button class="more-item" onclick="closeMoreMenus();checkSlot('${esc(s.id)}', false)" ${isCheckingNow ? "disabled" : ""}>
                <strong>🔍 6 维门禁复检</strong>
                <span>重新核验出口 IP、防火墙死锁与系统时区</span>
              </button>
              <button class="more-item" onclick="closeMoreMenus();runSlotPurityCheck('${esc(s.id)}')">
                <strong>🧪 注册前 IP 纯净度排雷</strong>
                <span>检测是否被标记为机房 IP 或 Cloudflare 拦截</span>
              </button>
              <button class="more-item" onclick="closeMoreMenus();runDeepAudit('${esc(s.id)}')">
                <strong>🩺 11 项深度防泄漏体检</strong>
                <span>全面核查实时连接、DNS/WebRTC 与防封规则</span>
              </button>
              <div class="more-sep"></div>
              <button class="more-item" onclick="closeMoreMenus();launchCliPrompt('${esc(s.id)}')" ${(s.lock_state.locked || Boolean(busyOp)) ? "disabled" : ""}>
                <strong>&gt;_ 启动付费 CLI 终端</strong>
                <span>仅 Pro / Max / API 付费用户终端写代码使用</span>
              </button>
              <button class="more-item" onclick="closeMoreMenus();openFingerprintModal('${esc(s.id)}')">
                <strong>⚙️ 指纹档案与失败重来</strong>
                <span>切换浏览器内核，或注册失败一键清空重开</span>
              </button>
              <button class="more-item" onclick="closeMoreMenus();openAdsPower('${esc(s.id)}')">
                <strong>🧭 打开 AdsPower</strong>
                <span>搭配专业商业指纹浏览器多开使用</span>
              </button>
              <div class="more-sep"></div>
              <button class="more-item" onclick="closeMoreMenus();openSlotModal('${esc(s.id)}')">
                <strong>✏️ 编辑槽位与线路</strong>
                <span>修改名称、切换中转节点、住宅 IP 或备注邮箱</span>
              </button>
              <button class="more-item" onclick="closeMoreMenus();openSlotFolder('${esc(s.id)}', '')">
                <strong>📁 打开独立沙箱目录</strong>
                <span>查看本账号隔离数据文件夹 slots/${esc(s.id)}/</span>
              </button>
              <button class="more-item" onclick="jumpToSlotCleanup('${esc(s.id)}', 'slot')">
                <strong>🧹 清理 / 重置本槽登录残留</strong>
                <span>原号被封或换新号时，安全归档旧登录记录</span>
              </button>
              <button class="more-item" onclick="closeMoreMenus();copyDiagnosticReport()">
                <strong>📋 复制脱敏诊断报告</strong>
                <span>自动打码公网 IP，方便排查问题</span>
              </button>
            </div>
          </details>
        </div>

        ${busyOp ? `<div class="launch-banner">
          <div class="launch-banner-row">
            <span class="btn-spin"></span>
            <span>${esc(busyOp.label)}</span>
            <span class="launch-banner-sub">请稍候，无需重复点击</span>
          </div>
          <div class="prog-bar indeterminate"><div></div></div>
        </div>` : ""}

        ${needsAutoPrep && !s.lock_state.locked ? `<div class="card-sub" style="padding:0 2px">✨ 点击上方「一键准备并启动」将自动依次完成：${esc(autoSteps.join(" ➔ "))}${dl.running ? `（正在下载母版 ${Number(dl.percent || 5)}%...）` : ""}</div>` : ""}

        <!-- Compact Health Chips Card (No Duplicate Buttons) -->
        <div class="autofix-box ${diagHealthy ? "healthy" : "issues"}">
          <div class="autofix-head">
            <div>
              <strong style="font-size:13px">${diagHealthy ? "✅ 防护状态健康（全部就绪）" : `⚡ 发现 ${diagIssues} 项待处理项（点上方「一键修复」即可解决）`}</strong>
              <div class="card-sub">${diag ? `上次检测 ${esc(diag.checked_at)}` : "点击上方「一键检测修复」自动检查并修复"}</div>
            </div>
          </div>
          ${diag && diag.checks ? `<div class="autofix-chips">
            ${diag.checks.map(c => `<span class="af-chip ${c.ok ? "ok" : c.severity}" title="${esc(c.detail)}">
              <span>${c.ok ? "✓" : "!"}</span><span>${esc(c.title)}</span>
            </span>`).join("")}
          </div>` : ""}
        </div>

        ${showSlotLoginTip ? `<div class="residue-tip-bar ${s.lock_state.locked ? "" : "soft"}">
          <div style="flex:1;min-width:220px">
            <strong>💡 检测到本槽位已有 Claude 登录记录：</strong>原号正常使用请保留；<strong>若之前该槽位账号已被封或要换新号</strong>，请先归档清理旧登录残留再重登，防关联连坐。
          </div>
          <div class="action-bar" style="gap:6px">
            <button class="btn xs primary" onclick="jumpToSlotCleanup('${esc(s.id)}', 'slot')">🧹 前往清理本槽</button>
            <button class="btn xs ghost" onclick="dismissLoginResidueTip('${esc(s.id)}')" title="原号正常在用，暂时收起提醒">已知晓</button>
          </div>
        </div>` : ""}

        ${!s.logged_in.logged_in ? `<div class="callout info" style="margin-bottom:0">
          <div style="flex:1">
            <strong>🔗 新号登录快速接力</strong>
            <div class="card-sub" style="margin-top:2px">在指纹浏览器网页登录后，右键复制「Open Claude」的 <code>claude://...</code> 链接，点右侧一键完成桌面端登录。</div>
          </div>
          <div class="action-bar">
            <button class="btn xs primary" onclick="pasteAndDeliverClaudeUri('${esc(s.id)}')">📋 读取剪贴板一键登录</button>
          </div>
        </div>` : ""}

        ${s.lock_state.locked ? `<div class="callout err" style="margin-bottom:0"><div><strong>Fail-Closed 拉闸锁定：</strong>${esc(s.lock_state.reason || "")}</div><button class="btn xs primary" onclick="unlockAndRestartSlot('${esc(s.id)}')">🔄 一键复检解锁并重启</button></div>` : ""}
      </div>
    </div>

    <!-- 6-Dim Security Strip -->
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">6 维安全护盾状态</h3>
          <div class="card-sub">点击任意一项查看详细说明（绿=正常、黄=提醒、红=拦截）</div>
        </div>
      </div>
      <div class="dims-6">
        ${dims.map(dm => {
          const dKey = dm.key || dm.title;
          const st = dm.status || (!dm.ok ? "err" : (dm.warn ? "warn" : "ok"));
          const sel = activeDim && (activeDim.key || activeDim.title) === dKey ? "selected" : "";
          return `<div class="dim-tile ${st} ${sel}" onclick="selectDim('${escJs(dKey)}')">
            <div class="dim-k"><span class="dim-dot"></span><span>${esc(dm.title)}</span></div>
            <div class="dim-v">${esc(dm.summary)}</div>
          </div>`;
        }).join("")}
      </div>
      ${activeDim ? `<div class="dim-drawer"><strong>${esc(activeDim.title)}：</strong>${esc(activeDim.detail || activeDim.summary)}</div>` : ""}
    </div>

    <!-- Lower Asymmetric 12-Col Split: Route Hits (7) + Light Editorial Log Timeline (5) -->
    <div class="bento-12">
      <div class="span-7 card" style="margin-bottom:0" id="routeHitsCard">${buildRouteHitsInnerHTML()}</div>
      <div class="span-5 card" style="margin-bottom:0">
        <div class="card-head">
          <h3 class="card-title">护盾事件日志</h3>
          <div class="action-bar">
            ${[["ALL","全部"],["OK","通过"],["WARN","提醒"],["ERROR","拦截"]].map(([lv, lb]) =>
              `<button class="btn xs ${STATE.logFilter === lv ? "primary" : "soft"}" onclick="setLogFilter('${lv}')">${lb}</button>`
            ).join("")}
          </div>
        </div>
        <div class="light-log-feed" id="shieldLogBox">${renderLightLogsHTML(s)}</div>
      </div>
    </div>

    <!-- Official Client Download Center with Mandatory Protection Notice -->
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">官方 Claude 客户端安全下载与更新中心</h3>
          <div class="card-sub">全程经当前槽位独立住宅代理拉取官方包并校验数字签名，绿色解压不污染系统盘</div>
        </div>
        <button class="btn sm primary ${(d.upgrade_state && d.upgrade_state.running) ? "is-busy" : ""}" onclick="runSafeUpgrade()" ${((d.upgrade_state && d.upgrade_state.running) || dl.running) ? "disabled" : ""}>${(d.upgrade_state && d.upgrade_state.running) ? `<span class="btn-spin"></span><span>升级中 ${Math.max(3, Number(d.upgrade_state.percent || 5))}%</span>` : "⬆️ 一键安全升级全部"}</button>
      </div>

      ${(d.upgrade_state && d.upgrade_state.running) ? `<div class="callout info" style="margin-bottom:12px">
        <div style="flex:1">${renderProgressBlock(d.upgrade_state, "一键安全升级进行中")}</div>
      </div>` : ""}

      ${Number(d.upgrade_backups_count || 0) > 0 ? `<div class="callout info" style="margin-bottom:12px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
        <div><strong>📦 发现 ${Number(d.upgrade_backups_count)} 份 Claude 升级旧版备份</strong>：升级时已为您自动保留旧版以便随时回滚；确认新版使用稳定后，可前往释放磁盘空间。</div>
        <button class="btn xs primary" onclick="openCleanupDiskTab()">去管理 / 删除旧版 →</button>
      </div>` : ""}

      <div class="callout warn">
        <div>
          <strong>⚠️ 重要保护说明（必读）：必须通过此处下载和更新官方 Claude 客户端，才能受到 SBClaude 防火墙死锁与防泄露保护！</strong><br/>
          请勿使用官网默认安装包安装或点击客户端内自带更新（自动更新会更换程序路径并绕过防火墙，导致真实 IP 裸连泄露）。每次新版发布时，点击右上角「一键安全升级全部」即可安全停机更新并自动重锁防火墙。
        </div>
      </div>

      <div class="grid-2">
        <div class="client-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <strong>Claude 桌面版程序（绿色母版 · 下载一次多号复用）</strong>
            <span class="badge ${tpl.ready ? "teal" : "claude"}">${tpl.ready ? ("母版就绪 v" + esc(tpl.version || "?")) : "尚未下载母版"}</span>
          </div>
          ${dl.running
            ? renderProgressBlock(dl, "")
            : `<div class="card-sub">${tpl.ready ? (s.exe_ready ? `当前账号已同步专属锁墙副本 ${esc(s.exe_name)}` : "母版已就绪，点右侧同步到当前账号") : "首次使用请先点此下载官方桌面版母版；下载完成后会自动为每个账号复制独立锁墙副本"}</div>`}
          <div class="action-bar">
            <button class="btn sm primary ${dl.running ? "is-busy" : ""}" onclick="downloadDesktopTemplate()" ${dl.running ? "disabled" : ""}>${dl.running ? `<span class="btn-spin"></span><span>下载中 ${Math.max(3, Number(dl.percent || 5))}%</span>` : "⬇️ 下载 / 更新桌面版"}</button>
            <button class="btn sm soft ${busyOp && busyOp.kind === "sync" ? "is-busy" : ""}" onclick="rebuildSlotDesktop('${esc(s.id)}')" ${(!tpl.ready || dl.running || (busyOp && busyOp.kind === "sync")) ? "disabled" : ""}>${busyOp && busyOp.kind === "sync" ? `<span class="btn-spin"></span><span>同步中…</span>` : "同步到当前账号"}</button>
          </div>
        </div>

        <div class="client-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <strong>Claude Code 命令行工具（仅 Pro / Max / API 付费账号按需下载）</strong>
            <span class="badge ${cliTpl.ready ? "teal" : ""}">${cliTpl.ready ? ("母版就绪 v" + esc(cliTpl.version || "?")) : "按需下载"}</span>
          </div>
          ${cdl.running
            ? renderProgressBlock(cdl, "")
            : `<div class="card-sub">${cliTpl.ready ? (s.cli_ready ? `当前账号已锁墙 ${esc(s.cli_exe_name)}` : "母版已就绪，点右侧同步到当前账号") : "免费版用户无需下载；付费用户在终端写代码时必须从此下载，防止普通命令行裸连封号"}</div>`}
          <div class="action-bar">
            <button class="btn sm soft ${cdl.running ? "is-busy" : ""}" onclick="downloadCliTemplate()" ${cdl.running ? "disabled" : ""}>${cdl.running ? `<span class="btn-spin"></span><span>下载中 ${Math.max(3, Number(cdl.percent || 5))}%</span>` : "⬇️ 下载 / 更新命令行"}</button>
            <button class="btn sm ghost" onclick="syncSlotCli('${esc(s.id)}')" ${(!cliTpl.ready || cdl.running) ? "disabled" : ""}>同步到当前账号</button>
          </div>
        </div>
      </div>
    </div>
  `;
}

function buildRouteHitsInnerHTML() {
  const s = activeSlot();
  const rhRaw = STATE.routeHits;
  const rh = (rhRaw && (!s || !rhRaw.slot_id || rhRaw.slot_id === s.id))
    ? rhRaw
    : { claude_hits: [], all_hits: [], blocked_hits: [], counts: { total: 0, claude: 0, blocked: 0, active_conns: 0 } };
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
        <span class="badge claude">Claude ${rh.counts.claude || 0}</span>
        <span class="badge rose">已拦截 ${rh.counts.blocked || 0}</span>
        <button class="btn xs soft" onclick="fetchViewSupplements(false)">刷新</button>
      </div>
    </div>

    <div class="claude-hit-box">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <strong style="color:#047857">✦ Claude 专线独立监控（绿色=安全命中专线 · 红色=已拦截）</strong>
        <span class="badge ${s && s.port_alive ? "teal" : ""}">${s && s.port_alive ? ("活跃连接 " + (rh.counts.active_conns || 0)) : "待启动监听"}</span>
      </div>
      <div class="rule-tags">
        <span class="rule-tag">claude.ai / anthropic.com / stripe.com → CLAUDE-DEDICATED</span>
        <span class="rule-tag reject">downloads.claude.ai → REJECT</span>
        <span class="rule-tag reject">QUIC / WebRTC STUN / IPv6 → REJECT</span>
      </div>
      <div class="hit-list compact">
        ${claudeHits.length
          ? claudeHits.slice(0, 12).map(renderRow).join("")
          : `<div class="card-sub" style="padding:8px 4px">启动本槽位桌面端、CLI 或隔离浏览器访问 claude.ai 后，此处实时呈现每条 Claude 流量命中的节点与拦截记录。</div>`}
      </div>
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;gap:8px;flex-wrap:wrap">
      <strong style="font-size:12.5px">全域名路由命中记录（如 google.com ──► 代理节点）</strong>
      <div class="action-bar">
        <button class="btn xs ${STATE.hitFilter === "all" ? "primary" : "soft"}" onclick="setHitFilter('all')">全部 (${rh.counts.total || 0})</button>
        <button class="btn xs ${STATE.hitFilter === "claude" ? "primary" : "soft"}" onclick="setHitFilter('claude')">仅 Claude</button>
        <button class="btn xs ${STATE.hitFilter === "blocked" ? "primary" : "soft"}" onclick="setHitFilter('blocked')">已拦截</button>
      </div>
    </div>
    <div class="hit-list">
      ${list.length
        ? list.slice(0, 35).map(renderRow).join("")
        : `<div class="card-sub" style="padding:12px 4px">暂无命中记录。内置独立 Mihomo 与转发器会自动记录每个域名的路由去向。</div>`}
    </div>
  `;
}

function setHitFilter(f) { STATE.hitFilter = f; const el = document.getElementById("routeHitsCard"); if (el) el.innerHTML = buildRouteHitsInnerHTML(); }
function setLogFilter(lv) { STATE.logFilter = lv; const box = document.getElementById("shieldLogBox"); if (box) box.innerHTML = renderLightLogsHTML(activeSlot()); renderCurrentView(); }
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
    <div class="section-head">
      <div>
        <h1 class="section-title">账号中心</h1>
        <div class="section-sub">集中管理多账号隔离沙箱、自动识别邮箱、5 小时与每周额度进度及独立目录</div>
      </div>
      <div class="action-bar">
        <span class="badge dark">共 ${slots.length} 个账号</span>
        <span class="badge teal">运行中 ${runningCnt}</span>
        <span class="badge blue">已登录 ${loggedCnt}</span>
        <span class="badge">占用 ${totalMb} MB</span>
        <button class="btn sm primary" onclick="openSlotModal(null)">+ 新建隔离账号</button>
      </div>
    </div>

    ${!slots.length ? `<div class="empty-state">
      <h2>还没有配置隔离账号</h2>
      <p>点击右上角「新建隔离账号」，为每个 Claude 账号绑定独立静态住宅 IP、独立本地端口和独立沙箱目录。</p>
      <button class="btn primary" onclick="openSlotModal(null)">+ 新建首个账号</button>
    </div>` : slots.map(s => renderSingleAccountCard(s)).join("")}
  `;
}

function renderSingleAccountCard(s) {
  const acct = s.account || {};
  const q = acct.quota || {};
  const folder = acct.folder || {};
  const geo = s.geo || {};
  const cc = geo.countryCode || "";
  const expDays = daysUntil(s.expire_at);
  const initial = (s.name || s.id || "C").trim().slice(0, 1).toUpperCase();
  const busyOp = getSlotBusy(s);
  const cardCls = s.lock_state.locked ? "locked" : (busyOp ? "starting" : (s.runtime.any_running ? "running" : ""));
  const fhPct = q.five_hour_pct;
  const sdPct = q.seven_day_pct;
  const isBusyQ = STATE.busyQuotaSlots.has(s.id);

  return `<div class="acct-card ${cardCls}">
    <div class="acct-top">
      <div class="acct-identity">
        <div class="acct-avatar ${busyOp ? "starting" : (s.runtime.any_running ? "running" : "")}">${esc(initial)}</div>
        <div>
          <div class="acct-name-row">
            <span class="acct-name">${esc(s.name)}</span>
            ${s.is_default ? `<span class="badge teal">默认主槽</span>` : ""}
            <span class="badge ${busyOp ? "blue" : (s.runtime.any_running ? "teal" : (s.lock_state.locked ? "rose" : ""))}">
              ${busyOp ? "启动/处理中…" : (s.lock_state.locked ? "已拉闸" : (s.runtime.any_running ? "运行中" : "已隔离待命"))}
            </span>
            <span class="badge ${s.logged_in.logged_in ? "teal" : "claude"}">${s.logged_in.logged_in ? "身份已登录" : "待登录"}</span>
            ${acct.plan_label ? `<span class="badge dark">${esc(acct.plan_label)}</span>` : ""}
            <span class="badge">${flagSvg(cc)} ${esc(cc || "IP")}${geo.city ? " · " + esc(geo.city) : ""}</span>
            ${s.expire_at ? `<span class="badge ${expDays !== null && expDays <= 7 ? "rose" : ""}">到期 ${esc(s.expire_at)}</span>` : ""}
          </div>
          <div class="acct-email">
            ${acct.email ? esc(acct.email) : "未检测到邮箱（CLI 登录自动识别，或点编辑备注）"}
            · 端口 <strong class="mono">127.0.0.1:${s.local_port}</strong>
            · ${esc(ROUTE_STYLE_LABELS[s.route_style] || s.mode)}
          </div>
        </div>
      </div>

      <span class="ip-capsule ${s.firewall.ok ? "" : "warn"}" onclick="copyText('${escJs(s.expected_exit_ip)}','已复制出口 IP')" title="点击复制出口 IP">
        ${flagSvg(cc)}
        <span>${esc(s.expected_exit_ip)}</span>
      </span>
    </div>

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

    <div class="action-bar">
      ${busyOp && busyOp.kind === "desktop"
        ? `<button class="btn sm primary is-busy" disabled><span class="btn-spin"></span><span>打开中…</span></button>`
        : (s.runtime.running
          ? `<button class="btn sm teal" onclick="startDesktop('${esc(s.id)}')" ${busyOp ? "disabled" : ""}>切回桌面窗口</button>`
          : `<button class="btn sm primary" onclick="startDesktop('${esc(s.id)}')" ${(!s.exe_ready || s.lock_state.locked || Boolean(busyOp)) ? "disabled" : ""}>${!s.firewall.ok && s.exe_ready ? "🧱 上锁并启动" : "🚀 启动桌面端"}</button>`)}
      ${(s.runtime.any_running || (busyOp && busyOp.kind === "stop"))
        ? `<button class="btn sm danger-soft ${busyOp && busyOp.kind === "stop" ? "is-busy" : ""}" onclick="stopSlot('${esc(s.id)}')" ${busyOp && busyOp.kind === "stop" ? "disabled" : ""}>${busyOp && busyOp.kind === "stop" ? `<span class="btn-spin"></span><span>停止中…</span>` : "⏹ 停止"}</button>`
        : ""}
      <button class="btn sm soft ${busyOp && busyOp.kind === "browser" ? "is-busy" : ""}" onclick="openIsolatedBrowser('${esc(s.id)}')" ${busyOp ? "disabled" : ""} title="打开本账号系统自适应指纹浏览器，自动打开 ip.net.coffee 验收">${busyOp && busyOp.kind === "browser" ? `<span class="btn-spin"></span><span>打开中…</span>` : "🌐 指纹浏览器"}</button>
      ${!s.firewall.ok ? `<button class="btn sm blue" onclick="applyFirewall('${esc(s.id)}')">🧱 施加防火墙死锁</button>` : ""}
      ${s.logged_in && s.logged_in.logged_in ? `<button class="btn sm ghost" onclick="jumpToSlotCleanup('${esc(s.id)}', 'slot')" title="仅当原号被封或准备换新号时使用，安全归档旧登录残留">🧹 被封/换号清理</button>` : ""}

      <details class="more-menu" style="margin-left:auto">
        <summary class="btn sm ghost">⋯ 更多 ▾</summary>
        <div class="more-panel">
          <button class="more-item" onclick="closeMoreMenus();launchCliPrompt('${esc(s.id)}')" ${(s.lock_state.locked || Boolean(busyOp)) ? "disabled" : ""}>
            <strong>&gt;_ 启动付费 CLI 终端</strong>
            <span>仅 Pro / Max / API 付费账号写代码用</span>
          </button>
          <button class="more-item" onclick="closeMoreMenus();openFingerprintModal('${esc(s.id)}')">
            <strong>⚙️ 指纹档案与失败重来</strong>
            <span>切换浏览器内核或一键清空注册缓存</span>
          </button>
          <button class="more-item" onclick="closeMoreMenus();openAdsPower('${esc(s.id)}')">
            <strong>🧭 打开 AdsPower</strong>
            <span>搭配专业商业指纹浏览器使用</span>
          </button>
          <div class="more-sep"></div>
          ${!s.is_default ? `<button class="more-item" onclick="closeMoreMenus();setDefaultSlot('${esc(s.id)}')">
            <strong>⭐ 设为默认主槽</strong>
            <span>桌面快捷方式默认启动本账号</span>
          </button>` : ""}
          <button class="more-item" onclick="closeMoreMenus();openSlotModal('${esc(s.id)}')">
            <strong>✏️ 编辑槽位与线路</strong>
            <span>修改名称、住宅 IP、中转节点或邮箱备注</span>
          </button>
          <button class="more-item" onclick="closeMoreMenus();openSlotFolder('${esc(s.id)}', '')">
            <strong>📁 打开独立沙箱目录</strong>
            <span>查看磁盘上的 slots/${esc(s.id)}/ 文件夹</span>
          </button>
          <button class="more-item" onclick="closeMoreMenus();resetSlotArchive('${esc(s.id)}')">
            <strong>🧹 归档重置登录态（被封换号）</strong>
            <span>将旧登录 Cookie 移入备份目录，保留 IP 绑定</span>
          </button>
          <div class="more-sep"></div>
          <button class="more-item danger" onclick="closeMoreMenus();removeSlot('${esc(s.id)}')">
            <strong>🗑️ 从列表移出槽位</strong>
            <span>仅移出列表，不删除磁盘上的数据文件夹</span>
          </button>
        </div>
      </details>
    </div>
    ${busyOp ? `<div class="launch-banner" style="margin-top:10px">
      <div class="launch-banner-row"><span class="btn-spin"></span><span>${esc(busyOp.label)}</span><span class="launch-banner-sub">请稍候，无需重复点击</span></div>
      <div class="prog-bar indeterminate"><div></div></div>
    </div>` : ""}
  </div>`;
}

/* ---------- VIEW 3: ROUTES & SUBSCRIPTIONS ---------- */
function setRouteSubTab(tab) { STATE.routeSubTab = tab; renderCurrentView(); }

function renderRoutesHTML() {
  const rt = STATE.routesData || { bound: [], standby: [] };
  const subs = STATE.subsData || [];
  const totalIps = (rt.bound || []).length + (rt.standby || []).length;

  return `
    <div class="section-head">
      <div>
        <h1 class="section-title">线路池</h1>
        <div class="section-sub">支持「自建加密节点直连」与「静态住宅 IP + 订阅中转链」，内置槽位级防泄露分流规则</div>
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

    <div class="subtabs">
      <button class="subtab ${STATE.routeSubTab === "ips" ? "active" : ""}" onclick="setRouteSubTab('ips')">静态住宅 IP 池 (${totalIps})</button>
      <button class="subtab ${STATE.routeSubTab === "subs" ? "active" : ""}" onclick="setRouteSubTab('subs')">中转订阅与节点 (${subs.length})</button>
      <button class="subtab ${STATE.routeSubTab === "rules" ? "active" : ""}" onclick="setRouteSubTab('rules')">内置防护分流规则</button>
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
      <div><strong>双架构自由选择：</strong>如果你自己搭建了 VLESS-Reality / Hysteria2 / Trojan 住宅落地节点，<strong>无需导入任何机场订阅</strong>，直接在此添加 IP 或新建账号即可；如需「机场中转 + 住宅 IP 落地链式」，请先切到「中转订阅与节点」导入订阅。</div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">已绑定账号的静态住宅 IP（${bound.length}）</h3>
          <div class="card-sub">严格一槽一 IP 强绑定，内核层杜绝多号共用同一出口</div>
        </div>
      </div>
      ${!bound.length ? `<div class="card-sub">暂无已绑定账号的线路，点击右上角「新建账号」开始配置。</div>` : `
        <div class="grid-2">
          ${bound.map(b => {
            const g = b.geo || {};
            const cc = g.countryCode || "";
            const expD = daysUntil(b.expire_at);
            return `<div class="route-card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
                <strong class="mono" style="font-size:15px;display:flex;align-items:center;gap:8px">${flagSvg(cc, true)} ${esc(b.expected_exit_ip)}</strong>
                <span class="badge teal">已绑定 ${esc(b.slot_name)}</span>
              </div>
              <div class="action-bar">
                <span class="badge">${esc(cc || "未知")}${g.city ? " · " + esc(g.city) : ""}</span>
                <span class="badge">${esc(ROUTE_STYLE_LABELS[b.route_style] || b.mode)}</span>
                <span class="badge mono">127.0.0.1:${b.local_port}</span>
                ${b.expire_at ? `<span class="badge ${expD !== null && expD <= 7 ? "rose" : ""}">到期 ${esc(b.expire_at)}</span>` : ""}
              </div>
              <div class="route-card-foot">
                <span class="card-sub mono route-card-up" title="${esc(b.upstream_display || "")}">${esc(b.upstream_display || "")}</span>
                <button class="btn xs soft" onclick="probeRoute('slot','${escJs(b.slot_id)}')">🔍 实测在线</button>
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
        <div class="action-bar">
          ${standby.length ? `<button class="btn sm blue" onclick="probeAllStandbyIps()" ${STATE.probingAllPool ? "disabled" : ""}>${STATE.probingAllPool ? "批量测活中..." : "⚡ 一键测活全部"}</button>` : ""}
          <button class="btn sm soft" onclick="openPoolModal()">+ 添加备用 IP</button>
        </div>
      </div>
      ${!standby.length ? `<div class="card-sub">备用池暂无静态住宅 IP。点击「+ 添加备用 IP」预先囤入干净家宽节点。</div>` : `
        <div class="grid-2">
          ${standby.map(it => {
            const g = it.geo || {};
            const cc = g.countryCode || "";
            const expD = daysUntil(it.expire_at);
            const pr = STATE.standbyProbeMap[it.id] || null;
            return `<div class="route-card standby">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
                <div>
                  <strong class="mono" style="font-size:15px;display:flex;align-items:center;gap:8px">${flagSvg(cc, true)} ${esc(it.expected_exit_ip)}</strong>
                  <div class="card-sub" style="margin-top:2px">${esc(it.label)}</div>
                </div>
                ${pr
                  ? `<span class="badge ${pr.matched ? "teal" : "rose"}">${pr.matched ? `在线 ${pr.ms}ms` : (pr.probe_ok ? `出口漂移 ${esc(pr.ip)}` : "测活超时")}</span>`
                  : `<span class="badge claude">备用未使用</span>`}
              </div>
              <div class="action-bar">
                <span class="badge">${esc(cc || "待测")}${g.city ? " · " + esc(g.city) : ""}</span>
                <span class="badge">${esc(it.mode)}</span>
                ${it.expire_at ? `<span class="badge ${expD !== null && expD <= 7 ? "rose" : ""}">到期 ${esc(it.expire_at)}</span>` : ""}
              </div>
              <div class="action-bar" style="margin-top:4px">
                <button class="btn xs primary" onclick="bindPoolToNewSlot('${escJs(it.id)}')">⚡ 一键绑定到新账号</button>
                <button class="btn xs soft" onclick="probeRoute('pool','${escJs(it.id)}')">探针测试</button>
                <button class="btn xs danger-soft" style="margin-left:auto" onclick="removePoolItem('${escJs(it.id)}')">移出</button>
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
  allNodes.forEach(n => { const k = n.region_label || "其他"; regionCounts[k] = (regionCounts[k] || 0) + 1; });
  const q = (STATE.nodeQuery || "").trim().toLowerCase();
  const visibleNodes = allNodes.filter(n => {
    if (STATE.nodeRegion !== "ALL" && (n.region_label || "其他") !== STATE.nodeRegion) return false;
    if (q && !String(n.name || "").toLowerCase().includes(q) && !String(n.type || "").toLowerCase().includes(q)) return false;
    return true;
  });

  return `
    <div class="callout info">
      <div><strong>关于订阅节点：</strong>既可作为静态住宅 IP 的前置中转跳板（<code>dialer-proxy</code>），也可在<strong>没有住宅 IP 时直接点「直连建号 ➔」</strong>（系统会强制检测地区、纯净度与 CF 拦截，经你确认后硬锁定该节点出口 IP）。自建直连节点用户无需导入订阅。</div>
    </div>

    <div class="grid-3" style="margin-bottom:18px">
      ${subs.map(sb => {
        const ui = sb.userinfo || {};
        const hasTraffic = ui.total_gb > 0;
        return `<div class="sub-card ${sb.active ? "active" : ""}">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <strong>${esc(sb.name)}</strong>
            ${sb.active ? `<span class="badge teal">当前选中</span>` : `<span class="badge">${sb.source_type === "url" ? "URL 订阅" : "YAML 节点"}</span>`}
          </div>
          <div class="card-sub">节点数 <strong>${sb.node_count}</strong> · 更新于 ${esc(sb.updated_at || "-")}${ui.expire_str ? " · 到期 " + esc(ui.expire_str) : ""}</div>
          ${hasTraffic ? `<div>
            <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted)">
              <span>已用流量</span><span class="mono">${ui.used_gb} GB / ${ui.total_gb} GB</span>
            </div>
            <div class="prog-bar"><div style="width:${Math.min(100, Number(ui.used_pct || 0))}%"></div></div>
          </div>` : ""}
          <div class="action-bar" style="margin-top:auto">
            ${sb.source_type === "url" ? `<button class="btn xs soft" onclick="refreshSub('${escJs(sb.id)}')">🔄 更新</button>` : ""}
            ${!sb.active ? `<button class="btn xs soft" onclick="setActiveSub('${escJs(sb.id)}')">设为当前</button>` : ""}
            <button class="btn xs danger-soft" style="margin-left:auto" onclick="removeSub('${escJs(sb.id)}')">移除</button>
          </div>
        </div>`;
      }).join("")}
      <div class="sub-card" style="border-style:dashed;justify-content:center;align-items:center;cursor:pointer;min-height:142px" onclick="openSubModal()">
        <strong style="color:var(--blue)">+ 导入新中转订阅</strong>
        <span class="card-sub">支持 Clash URL 或直接粘贴 YAML</span>
      </div>
    </div>

    ${activeSub ? `<div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">订阅节点列表 · ${esc(activeSub.name)}（${visibleNodes.length}/${allNodes.length}）</h3>
          <div class="card-sub">可选作「住宅 IP 前置跳板」，或点击「直连建号」免住宅 IP 检测锁出口使用</div>
        </div>
        <div class="action-bar">
          <input id="subNodeSearchInput" style="padding:6px 10px;border:1px solid var(--border-strong);border-radius:9px;font-size:12px;width:168px" placeholder="搜索节点名/协议..." value="${esc(STATE.nodeQuery)}" oninput="onSubNodeQueryInput(this.value)" />
          <button class="btn sm blue" id="btnTestSubLat" onclick="testSubLatency('${escJs(activeSub.id)}')">⚡ 全节点测速</button>
        </div>
      </div>

      <div class="action-bar" style="margin-bottom:12px">
        <button class="btn xs ${STATE.nodeRegion === "ALL" ? "primary" : "soft"}" onclick="STATE.nodeRegion='ALL';renderCurrentView()">全部 (${allNodes.length})</button>
        ${Object.keys(regionCounts).map(rk => `<button class="btn xs ${STATE.nodeRegion === rk ? "primary" : "soft"}" onclick="STATE.nodeRegion='${escJs(rk)}';renderCurrentView()">${esc(rk)} (${regionCounts[rk]})</button>`).join("")}
      </div>

      <div class="grid-3" id="subNodeGrid">${buildSubNodeTilesHTML(activeSub, visibleNodes)}</div>
    </div>` : ""}
  `;
}

function buildSubNodeTilesHTML(activeSub, visibleNodes) {
  if (!visibleNodes.length) return `<div class="card-sub" style="grid-column:1/-1;padding:12px 4px">没有匹配当前筛选条件的节点。</div>`;
  return visibleNodes.map(n => {
    const ms = n.latency_ms;
    const latCls = ms == null ? "idle" : (ms < 0 ? "bad" : (ms <= 140 ? "fast" : "mid"));
    const latTxt = ms == null ? "未测" : (ms < 0 ? "超时" : `${ms}ms`);
    return `<div class="node-tile">
      <div class="node-top">
        <span class="node-name">${flagSvg(n.region_code)} <span>${esc(n.name)}</span></span>
        <span class="lat-pill ${latCls}">${latTxt}</span>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap">
        <span class="badge" style="font-size:10px">${esc((n.type || "").toUpperCase())} :${n.port}</span>
        <div class="node-actions-row">
          <button type="button" class="node-act-link direct" onclick="useDirectSubNodeForNewSlot('${escJs(activeSub.id)}', '${escJs(n.name)}')" title="免住宅 IP，检测风险确认后直接锁定该节点出口 IP 建号">直连建号 ➔</button>
          <button type="button" class="node-act-link" onclick="useRelayForNewSlot('${escJs(activeSub.id)}', '${escJs(n.name)}')" title="设为链式前置中转节点配对住宅 IP">选作前置 ➔</button>
        </div>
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
          <div class="card-sub">每启动一个隔离槽位，内置轻量 Mihomo 均自动注入以下防护规则，不修改宿主机 Clash 配置</div>
        </div>
        <span class="badge teal">已内置启用</span>
      </div>
      <div class="table-wrap"><table class="data-tbl">
        <thead><tr><th>策略组</th><th>防护类别</th><th>核心规则</th><th>作用说明</th></tr></thead>
        <tbody>
          ${BUILTIN_RULES_PREVIEW.map(r => `<tr>
            <td><span class="badge ${r.group === "REJECT" ? "rose" : (r.group === "CLAUDE" ? "claude" : "teal")}">${esc(r.group)}</span></td>
            <td><strong>${esc(r.kind)}</strong></td>
            <td class="mono" style="font-size:11.5px">${esc(r.rule)}</td>
            <td style="color:var(--muted)">${esc(r.desc)}</td>
          </tr>`).join("")}
        </tbody>
      </table></div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">宿主机 Clash Verge 分流参考模板（可选）</h3>
          <div class="card-sub">如需宿主机常规浏览器共享同样的防泄露分流思路，可一键复制本仓库内置的脱敏模板（仅供参考，需按自身实际需求完善）</div>
        </div>
        <div class="action-bar">
          <button class="btn sm primary" onclick="viewClashTemplate('Script.js')">预览 / 复制 Script.js</button>
          <button class="btn sm soft" onclick="viewClashTemplate('Merge.yaml')">预览 / 复制 Merge.yaml</button>
        </div>
      </div>
    </div>
  `;
}

/* ---------- VIEW 4: NETWORK DEFENSE (4 Reference-Aligned Icon Tabs) ---------- */
function setNetSubTab(tab) {
  STATE.netSubTab = tab;
  renderCurrentView();
  fetchViewSupplements();
}

function renderNetworkHTML() {
  const s = activeSlot();
  return `
    <div class="section-head">
      <div>
        <h1 class="section-title">网络防御</h1>
        <div class="section-sub">防泄漏监控、流量接管审计、全域防御拦截死锁与本机网络/DNS 对齐</div>
      </div>
      <div class="action-bar">
        <button class="btn sm danger-soft" onclick="emergencyKillAll()">🔒 全局紧急拉闸</button>
      </div>
    </div>

    ${renderSlotSelectorBar()}

    <!-- 4 Crisp Icon-Labeled Segmented Tabs -->
    <div class="subtabs">
      <button class="subtab ${STATE.netSubTab === "monitor" ? "active" : ""}" onclick="setNetSubTab('monitor')">
        <svg class="ic ic-sm" viewBox="0 0 24 24"><path d="M12 3 5 6v5.5c0 4.6 3 8.4 7 9.5 4-1.1 7-4.9 7-9.5V6Z"/></svg>
        <span>防泄漏监控</span>
      </button>
      <button class="subtab ${STATE.netSubTab === "takeover" ? "active" : ""}" onclick="setNetSubTab('takeover')">
        <svg class="ic ic-sm" viewBox="0 0 24 24"><circle cx="12" cy="5" r="2.2"/><circle cx="6" cy="18" r="2.2"/><circle cx="18" cy="18" r="2.2"/><path d="M11 7 7 16M13 7l4 9"/></svg>
        <span>流量接管</span>
      </button>
      <button class="subtab ${STATE.netSubTab === "defense" ? "active" : ""}" onclick="setNetSubTab('defense')">
        <svg class="ic ic-sm" viewBox="0 0 24 24"><path d="M12 3 5 6v5.5c0 4.6 3 8.4 7 9.5 4-1.1 7-4.9 7-9.5V6Z"/><path d="M13 8.5 9.8 13h2.7l-.5 3.5 3.2-4.5h-2.7Z"/></svg>
        <span>全域防御拦截</span>
      </button>
      <button class="subtab ${STATE.netSubTab === "host" ? "active" : ""}" onclick="setNetSubTab('host')">
        <svg class="ic ic-sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18"/></svg>
        <span>本机网络</span>
      </button>
    </div>

    ${!s && STATE.netSubTab !== "host"
      ? `<div class="empty-state"><p>请先创建一个账号槽位，再执行网络防御监控与流量接管。</p><button class="btn primary" onclick="openSlotModal(null)">+ 新建账号槽位</button></div>`
      : (STATE.netSubTab === "monitor" ? renderNetMonitorTab(s)
        : (STATE.netSubTab === "takeover" ? renderNetTakeoverTab(s)
          : (STATE.netSubTab === "defense" ? renderNetDefenseTab(s) : renderNetHostTab(s))))}
  `;
}

function renderNetMonitorTab(s) {
  const audit = s.last_audit;
  const passed = audit ? audit.passed : 0;
  const total = audit ? audit.total : 11;
  const pct = total ? Math.round((passed / total) * 100) : 0;
  const circ = 2 * Math.PI * 38;
  const offset = circ * (1 - pct / 100);
  const ringColor = !audit ? "#CBD5E1" : (audit.ok ? "#0D9488" : "#DC2626");

  return `<div class="card">
    <div class="audit-hero">
      <div class="ring-wrap">
        <svg viewBox="0 0 92 92" width="94" height="94">
          <circle cx="46" cy="46" r="38" fill="none" stroke="#E2E8F0" stroke-width="8"/>
          <circle cx="46" cy="46" r="38" fill="none" stroke="${ringColor}" stroke-width="8" stroke-linecap="round"
            stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 46 46)" style="transition:stroke-dashoffset .55s ease"/>
        </svg>
        <div class="ring-label">${audit ? `${passed}/${total}` : "--"}<span>防漏评分</span></div>
      </div>
      <div style="flex:1">
        <h3 style="margin:0 0 4px">11 项全链路防泄漏监控 · ${esc(s.name)}</h3>
        <div class="card-sub">${audit ? `上次巡检：${esc(audit.checked_at || "")} · 覆盖本地端口、实测出口、DNS/IPv6/WebRTC、防火墙补集、更新阻断与活跃外连` : "尚未运行深度体检。运行中系统每 30 分钟会自动后台巡检一次。"}</div>
        <div class="action-bar" style="margin-top:12px">
          <button class="btn primary" onclick="runDeepAudit('${esc(s.id)}')">🩺 立即执行 11 项体检</button>
          <button class="btn blue" onclick="runSlotAutoFix('${esc(s.id)}')">⚡ 一键修复异常</button>
          <button class="btn soft" onclick="copyDiagnosticReport()">📋 复制脱敏诊断报告</button>
        </div>
      </div>
    </div>
    ${audit && audit.items ? `<div class="audit-grid" style="margin-top:18px">
      ${audit.items.map(it => `<div class="audit-row ${it.ok ? "ok" : "err"}">
        <div style="font-weight:800;margin-bottom:3px">${it.ok ? "✓" : "✕"} ${esc(it.name || it.title || "")}</div>
        <div class="mono" style="font-size:11.5px;color:var(--ink-2)">${esc(it.detail)}</div>
      </div>`).join("")}
    </div>` : ""}
  </div>`;
}

function renderNetTakeoverTab(s) {
  const cn = STATE.liveConns || { connections: [], safe_count: 0, unsafe_count: 0, udp_count: 0, running: false };
  const conns = cn.connections || [];
  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">实时流量接管与 OS 套接字审计 · ${esc(s.name)}</h3>
          <div class="card-sub">校验当前槽位全部进程流量严格经由 127.0.0.1:${s.local_port} 接管，零非专属外连、零裸 UDP</div>
        </div>
        <div class="action-bar">
          <span class="badge teal">安全接管 ${cn.safe_count || 0}</span>
          <span class="badge ${(cn.unsafe_count || 0) > 0 ? "rose" : ""}">异常外连 ${cn.unsafe_count || 0}</span>
          <span class="badge ${(cn.udp_count || 0) > 0 ? "rose" : ""}">裸 UDP ${cn.udp_count || 0}</span>
          <button class="btn sm soft" onclick="fetchViewSupplements(false)">刷新抓流</button>
          ${s.runtime.any_running ? `<button class="btn sm danger-soft" onclick="stopSlot('${esc(s.id)}')">⏹ 暂停/停止流量</button>` : ""}
        </div>
      </div>
      ${!conns.length ? `<div class="card-sub">当前槽位暂无活跃 OS 套接字连接（启动桌面端或 CLI 后将实时列出每条连接）。</div>` : `
        <div class="table-wrap"><table class="data-tbl">
          <thead><tr><th>进程</th><th>PID</th><th>协议</th><th>远端目标</th><th>接管判定</th></tr></thead>
          <tbody>
            ${conns.slice(0, 40).map(c => `<tr>
              <td class="mono">${esc(c.process || s.exe_name)}</td>
              <td class="mono">${esc(c.pid)}</td>
              <td class="mono">${esc(c.proto || "TCP")}</td>
              <td class="mono">${esc(c.remote)}</td>
              <td><span class="badge ${c.safe ? "teal" : "rose"}">${c.safe ? "安全接管通道" : "异常外连"}</span></td>
            </tr>`).join("")}
          </tbody>
        </table></div>`}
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

function renderNetDefenseTab(s) {
  const d = STATE.data;
  const fw = s.firewall || {};
  const isWin = d.platform === "windows";
  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">全域防御拦截 · ${esc(s.name)}</h3>
          <div class="card-sub">${isWin ? "Windows Defender 数学补集出站死锁：仅放行当前槽位专属端口，阻断全部公网直连/IPv6/回环 UDP 与其他端口" : "macOS 进程强锁 + 系统级 PF 锚点 + 实时 lsof 防漏看门狗"}</div>
        </div>
        <span class="badge ${fw.ok ? "teal" : "rose"}" style="font-size:12px;padding:4px 12px">${fw.ok ? "✓ 拦截保护生效中" : "✕ 尚未施加死锁"} (${fw.covered || 0}/${fw.total || 0})</span>
      </div>

      <div class="action-bar" style="margin-bottom:16px">
        <button class="btn primary" onclick="applyFirewall('${esc(s.id)}')">🧱 重新加载 / 施加死锁</button>
        <button class="btn soft" onclick="removeFirewall('${esc(s.id)}')">🔓 移除当前槽位规则</button>
        ${s.runtime.any_running ? `<button class="btn soft" onclick="stopSlot('${esc(s.id)}')">⏹ 暂停槽位流量</button>` : ""}
        <button class="btn danger-soft" style="margin-left:auto" onclick="emergencyKillAll()">🚨 关闭并拉闸锁定全部槽位</button>
      </div>

      <!-- Apple-Settings-style Protection Switches -->
      <div class="setting-list" style="margin-bottom:16px">
        <div class="setting-row">
          <div>
            <div class="setting-label">默认禁用 Cowork 虚拟机与宿主机浏览器桥接（推荐开启）</div>
            <div class="setting-desc">防止 Claude 桌面版内置 Cowork/VM/Chrome 扩展绕过代理直连宿主机；桌面内置 Code 已占位锁死，付费写代码请使用本槽位受保护 CLI 终端</div>
          </div>
          <button class="switch-btn ${d.disable_cowork !== false ? "on" : ""}" onclick="toggleDisableCowork()" aria-label="切换默认禁用 Cowork"></button>
        </div>
        <div class="setting-row">
          <div>
            <div class="setting-label">严格拦截模式（Strict Fail-Closed）</div>
            <div class="setting-desc">开启后，宿主机系统时区不匹配、出口归属地不明或存在旧 Claude 残留时，启动门禁将直接硬拦截</div>
          </div>
          <button class="switch-btn ${d.strict_mode ? "on" : ""}" onclick="toggleStrictMode()" aria-label="切换严格模式"></button>
        </div>
        <div class="setting-row">
          <div>
            <div class="setting-label">常驻后台防护（开机静默自启）</div>
            <div class="setting-desc">登录系统后无黑框静默拉起保护台与游离进程猎手，持续守护所有槽位</div>
          </div>
          <button class="switch-btn ${d.autostart_enabled ? "on" : ""}" onclick="toggleAutostart()" aria-label="切换开机自启"></button>
        </div>
        <div class="setting-row">
          <div>
            <div class="setting-label">内置自动更新拦截（downloads.claude.ai → REJECT）</div>
            <div class="setting-desc">代理内核默认硬拒官方更新域名并移除 Squirrel.exe，防止未加墙新版本绕过防火墙</div>
          </div>
          <span class="badge teal">✓ 强制开启</span>
        </div>
        <div class="setting-row">
          <div>
            <div class="setting-label">防 WebRTC / QUIC / IPv6 全域阻断</div>
            <div class="setting-desc">内核级封禁 UDP/443 QUIC、STUN/TURN 端口及全部 IPv6 地址，杜绝真实宽带 IP 侧漏</div>
          </div>
          <span class="badge teal">✓ 强制开启</span>
        </div>
      </div>

      <!-- Structured Status Grid -->
      <div class="grid-4">
        <div class="route-card"><span class="card-sub">防火墙规则</span><strong>${fw.ok ? "✓ 规则已加载" : "✕ 未完整加载"}</strong></div>
        <div class="route-card"><span class="card-sub">专属放行通道</span><strong class="mono">127.0.0.1:${s.local_port}</strong></div>
        <div class="route-card"><span class="card-sub">补集封禁范围</span><strong class="mono">1..${s.local_port - 1}, ${s.local_port + 1}..65535</strong></div>
        <div class="route-card"><span class="card-sub">绑定住宅出口</span><strong class="mono">${esc(s.expected_exit_ip)}</strong></div>
      </div>
    </div>
  `;
}

function renderNetHostTab(s) {
  const d = STATE.data;
  const es = STATE.envScan || { os_tz: (d.env_quick || {}).os_tz || {}, tz_check: s ? s.tz_check : null, original_os_tz: d.original_os_tz };
  const osTz = es.os_tz || {};
  const tzCmp = es.tz_check || {};
  const geo = (s && s.geo) || {};
  const targetTz = (geo.timezone || (s && s.tz)) || "America/Los_Angeles";

  return `
    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h3 class="card-title">本机网卡与 DNS 解析缓存</h3>
          <button class="btn sm primary" onclick="flushDnsCache()">🔄 一键刷新本机 DNS</button>
        </div>
        <div class="setting-list">
          <div class="setting-row"><span class="card-sub">本机活跃网卡路由 IP</span><strong class="mono">${esc(d.host_route_ip || "检测中")} ${d.host_tun_detected ? `<span class="badge claude" style="margin-left:6px">检测到 TUN</span>` : ""}</strong></div>
          <div class="setting-row"><span class="card-sub">本地保护台监听地址</span><strong class="mono">${esc(String(d.panel_url || "http://127.0.0.1:18865/").replace(/^https?:\/\//, "").replace(/\/$/, ""))}</strong></div>
          <div class="setting-row"><span class="card-sub">内置 Mihomo 引擎</span><span class="badge ${d.mihomo_ready ? "teal" : "claude"}">${d.mihomo_ready ? "✓ 已就绪" : "未检测到 Mihomo（可用桥接/外部端口）"}</span></div>
        </div>
        ${d.host_tun_detected ? `<div class="callout warn" style="margin-top:12px;margin-bottom:0">
          <div><strong>宿主机 TUN 防套娃提示：</strong>建议在宿主机 Clash Verge 的 Merge 覆写中放行 <code>cg-mihomo</code> 直连。</div>
          <button class="btn xs primary" onclick="copyText(HOST_TUN_BYPASS_SNIPPET, '已复制宿主机 TUN 防套娃放行规则 ✅')">📋 复制规则</button>
        </div>` : ""}
      </div>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">系统时区对齐（自动备份可还原）</h3>
          <span class="badge ${tzCmp.ok ? "teal" : "claude"}">${tzCmp.ok ? "✓ 已对齐" : "建议对齐"}</span>
        </div>
        <div class="card-sub" style="margin-bottom:12px">
          当前系统时区：<strong class="mono">${esc(osTz.tz || "未知")}</strong><br/>
          槽位出口目标：${flagSvg(geo.countryCode)} <strong class="mono">${esc(targetTz)}</strong>
          ${tzCmp.summary ? `<br/>${esc(tzCmp.summary)}` : ""}
        </div>
        <div class="action-bar">
          <button class="btn sm primary" onclick="syncOsTimezone('${escJs(targetTz)}')">🕒 一键同步为 ${esc(targetTz)}</button>
          ${es.original_os_tz ? `<button class="btn sm soft" onclick="restoreOsTimezone('${escJs(es.original_os_tz)}')">↩️ 恢复原时区 (${esc(es.original_os_tz)})</button>` : ""}
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">桌面安全快捷方式与 claude:// 智能协议路由</h3>
          <div class="card-sub">防止误点桌面上未受保护的官方裸连图标；绑定 <code>claude://</code> 后自动按前台隔离指纹浏览器与在运槽位精准路由，多开歧义时弹窗确认防串号</div>
        </div>
      </div>
      ${es && es.claude_uri_binding ? `<div class="callout info" style="margin-bottom:10px;font-size:12px">当前系统 <code>claude://</code> 绑定：<span class="mono">${esc(es.claude_uri_binding)}</span></div>` : ""}
      <div class="action-bar">
        <button class="btn sm primary" onclick="createShortcuts(false)">🛡️ 生成安全桌面启动器</button>
        <button class="btn sm soft" onclick="createShortcuts(true)">📦 生成并备份接管旧裸连快捷方式</button>
        <button class="btn sm soft" onclick="bindClaudeUri()">🔗 绑定 claude:// 智能路由</button>
      </div>
    </div>
  `;
}

/* ---------- VIEW 5: CLEANUP & DISK ---------- */
function setCleanSubTab(tab) { STATE.cleanSubTab = tab; renderCurrentView(); }

function renderCleanupHTML() {
  const es = STATE.envScan;
  const dk = STATE.diskData;
  return `
    <div class="section-head">
      <div>
        <h1 class="section-title">环境清理</h1>
        <div class="section-sub">100% 白盒透明安全归档，绝不静默永久删除任何用户数据</div>
      </div>
      <div class="action-bar">
        <button class="btn sm soft" onclick="copyDiagnosticReport()">📋 复制脱敏诊断</button>
        <button class="btn sm primary" onclick="fetchViewSupplements(false)">🔄 重新扫描</button>
      </div>
    </div>

    <div class="callout ok">
      <div><strong>100% 白盒安全归档承诺：</strong>所有旧 Claude 残留清理与换号重置操作，均仅移入可见的 <code>cleanup-archive-*</code> / <code>reset-archive-*</code> 备份目录，随时可点「打开目录」查看或手工恢复。</div>
    </div>

    <div class="subtabs">
      <button class="subtab ${STATE.cleanSubTab === "residue" ? "active" : ""}" onclick="setCleanSubTab('residue')">账号与残留安全归档</button>
      <button class="subtab ${STATE.cleanSubTab === "disk" ? "active" : ""}" onclick="setCleanSubTab('disk')">磁盘空间与归档管理</button>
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
    <div class="card" id="cleanup-host-residue">
      <div class="card-head">
        <div>
          <h3 class="card-title">系统旧 Claude 残留检查（${items.length} 处）</h3>
          <div class="card-sub">${esc(res.summary || "")}</div>
        </div>
        ${items.length ? `<button class="btn sm primary" onclick="archiveSelectedResidue()">📦 安全归档选中项</button>` : `<span class="badge teal">纯净无残留</span>`}
      </div>

      ${items.length ? `<details class="check-group" open>
        <summary><span>检测到的旧桌面数据 / CLI 身份 / 全局命令</span><span class="badge claude">待归档 (${items.length})</span></summary>
        <div class="check-group-body">
          ${items.map(it => `<label class="res-item">
            <input type="checkbox" class="res-chk" value="${esc(it.path)}" checked />
            <div>
              <div><strong>${esc(it.label)}</strong> <span class="badge">${esc(it.kind)}</span></div>
              <div class="mono" style="font-size:11.5px;color:var(--muted)">${esc(it.path)}</div>
            </div>
          </label>`).join("")}
        </div>
      </details>` : ""}

      <details class="check-group" ${shortcuts.length ? "open" : ""}>
        <summary><span>桌面 / 开始菜单未受保护快捷方式</span><span class="badge ${shortcuts.length ? "claude" : "teal"}">${shortcuts.length ? `发现 ${shortcuts.length} 个` : "无裸连快捷方式"}</span></summary>
        <div class="check-group-body">
          ${shortcuts.length ? shortcuts.map(sc => `<div class="res-item"><div><strong>${esc(sc.name)}</strong><div class="mono" style="font-size:11px;color:var(--muted)">${esc(sc.path)}</div></div></div>`).join("") + `<div style="margin-top:8px"><button class="btn sm primary" onclick="createShortcuts(true)">📦 备份并接管为安全入口</button></div>` : `<div class="card-sub">未发现未受保护的旧 Claude 快捷方式。</div>`}
        </div>
      </details>

      ${msix.length ? `<details class="check-group" open>
        <summary><span>Windows Store MSIX 官方包（需手动卸载）</span><span class="badge rose">${msix.length} 个</span></summary>
        <div class="check-group-body">
          ${msix.map(p => `<div class="mono" style="font-size:11.5px;margin-bottom:4px">${esc(p)}</div>`).join("")}
          <div class="card-sub">请在「Windows 设置 → 应用 → 已安装的应用」中卸载 Store 版 Claude，改用 SBClaude 隔离版本。</div>
        </div>
      </details>` : ""}
    </div>

    ${slots.length ? `<div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">单槽位登录残留归档重置（被封 / 换号专用）</h3>
          <div class="card-sub">原号正常使用无需清理；<strong>若该槽位原号被封或准备换新号</strong>，点下方按钮把旧登录 Cookie、会话与 CLI 凭据移入 <code>reset-archive-*</code> 备份目录（保留代理与端口绑定）</div>
        </div>
      </div>
      <div class="grid-3">
        ${slots.map(sl => `<div class="route-card ${STATE.cleanupHighlightSlotId === sl.id ? "cleanup-focus" : ""}" id="cleanup-slot-${esc(sl.id)}">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong>${esc(sl.name)}</strong>
            <span class="badge ${sl.logged_in.logged_in ? "claude" : "teal"}">${sl.logged_in.logged_in ? "有登录残留" : "干净空会话"}</span>
          </div>
          <div class="card-sub mono">slots/${esc(sl.id)}/ · ${Number(((sl.account || {}).folder || {}).size_mb || 0).toFixed(1)} MB</div>
          <div class="action-bar">
            <button class="btn xs ${sl.logged_in.logged_in ? "primary" : "soft"}" onclick="resetSlotArchive('${esc(sl.id)}')">🧹 归档清理旧登录</button>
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
  const upgList = dk.upgrade_backups || [];
  const otherList = dk.other_archives || (dk.archives || []).filter(ar => ar.category !== "upgrade_backup");
  const upgMb = Number(dk.upgrade_backups_mb || 0);

  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">磁盘总占用：${Number(dk.total_mb || 0).toFixed(1)} MB</h3>
          <div class="card-sub">数据根目录：<span class="mono">${esc((STATE.data && STATE.data.data_root) || "")}</span></div>
        </div>
        <button class="btn sm soft" onclick="openDataRootDir()">📁 打开数据总目录</button>
      </div>
      <div class="storage-bar">
        <div class="storage-seg-slots" style="width:${pSlots}%"></div>
        <div class="storage-seg-tpl" style="width:${pTpl}%"></div>
        <div class="storage-seg-arch" style="width:${pArch}%"></div>
      </div>
      <div class="action-bar">
        <span class="badge blue">账号沙箱 ${dk.slots_mb} MB</span>
        <span class="badge teal">官方母版与内核 ${dk.templates_mb} MB</span>
        <span class="badge claude">升级旧版备份 ${upgMb.toFixed(1)} MB</span>
        <span class="badge">其他安全归档 ${Number(dk.other_archives_mb || 0).toFixed(1)} MB</span>
      </div>
    </div>

    <!-- Dedicated Claude Upgrade Old-Version Backup Manager -->
    <div class="card" id="cleanup-upgrade-backups">
      <div class="card-head">
        <div>
          <h3 class="card-title">Claude 升级旧版备份（确认新版正常后可删除释放空间 · 支持一键回滚）</h3>
          <div class="card-sub">每次安全升级会自动保留旧版桌面端/CLI 母版与槽位旧副本；<strong>此处仅管理升级旧版备份，绝不触碰活跃账号数据、登录会话或换号归档</strong></div>
        </div>
        <div class="action-bar">
          <span class="badge claude">${upgList.length} 份 · ${upgMb.toFixed(1)} MB</span>
          ${upgList.length ? `<button class="btn sm danger-soft" onclick="deleteAllUpgradeBackups()">🗑️ 新版正常，一键清理全部旧版（释放 ${upgMb.toFixed(1)} MB）</button>` : ""}
        </div>
      </div>
      ${!upgList.length
        ? `<div class="card-sub">当前没有升级产生的旧版备份目录。下次使用「一键安全升级」后，旧版本会自动保留在此处供你验证或回滚。</div>`
        : upgList.map(ar => `
          <div class="res-item" style="justify-content:space-between;gap:10px;flex-wrap:wrap">
            <div style="min-width:240px;flex:1">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <strong>${esc(ar.kind_label || ar.label)}</strong>
                ${ar.version ? `<span class="badge blue">v${esc(ar.version)}</span>` : ""}
                <span class="badge claude">${ar.size_mb} MB</span>
              </div>
              <div class="mono" style="font-size:11px;color:var(--muted);margin-top:2px;word-break:break-all">${esc(ar.path)}</div>
            </div>
            <div class="action-bar">
              <button class="btn xs soft" onclick="openArchiveFolder('${escJs(ar.path)}')">打开</button>
              <button class="btn xs blue" onclick="restoreUpgradeBackup('${escJs(ar.path)}','${escJs(ar.kind_label || ar.label)}','${escJs(ar.version || "")}')">⏪ 回滚此旧版</button>
              <button class="btn xs danger-soft" onclick="deleteUpgradeBackup('${escJs(ar.path)}','${escJs(ar.kind_label || ar.label)}',${Number(ar.size_mb || 0)})">🗑️ 删除旧版</button>
            </div>
          </div>
        `).join("")}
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
        <h3 class="card-title" style="margin-bottom:12px">其他历史安全归档目录（仅白盒查看，不自动删除）</h3>
        ${!otherList.length ? `<div class="card-sub">当前没有任何账号重置或旧残留归档目录。</div>` : otherList.map(ar => `
          <div class="res-item" style="justify-content:space-between">
            <div>
              <strong>${esc(ar.label)}</strong> <span class="badge">${ar.size_mb} MB</span>
              <div class="mono" style="font-size:11px;color:var(--muted)">${esc(ar.path)}</div>
            </div>
            <button class="btn xs soft" onclick="openArchiveFolder('${escJs(ar.path)}')">打开</button>
          </div>
        `).join("")}
      </div>
    </div>
  `;
}

/* ---------- VIEW 6: BEGINNER GUIDE ---------- */
function renderGuideHTML() {
  return `
    <div class="section-head">
      <div>
        <h1 class="section-title">使用必读</h1>
        <div class="section-sub">新手 5 分钟上手清单、防封红线声明、自建直连 vs 链式中转与常见问题</div>
      </div>
    </div>

    <div class="callout warn">
      <div>
        <strong>重要免责与风险声明（使用前必读）：</strong><br/>
        1. 本项目仅提供一种开源本地网络隔离参考方案，<strong>不保证一定防封</strong>；合规住宅 IP 与加密节点需由你自行准备。<br/>
        2. <strong>必须通过 SBClaude 概览台下载和更新官方 Claude 客户端</strong>才能受到防火墙死锁保护，切勿用官网默认安装程序或客户端内自动更新。<br/>
        3. <strong>硬件指纹上限：</strong>同机多开可隔离 IP、端口、防火墙、目录与会话，但<strong>无法去除本机硬件指纹</strong>（显卡 WebGL / CPU / 系统内核相同），<strong>多开数量太多可能有连坐风险</strong>。<br/>
        4. <strong>账号与支付提示：</strong>可使用 Proton 邮箱注册多个免费账号；<strong>无法保证支付不弹 KYC</strong>，目前网页直付除非有实体卡否则大概率触发 KYC，请自行寻找合规方式。
      </div>
    </div>

    <div class="card">
      <div class="card-head"><h3 class="card-title">🚀 新手 5 分钟快速上手（4 步完成防护）</h3></div>
      <div class="grid-4">
        <div class="step-card">
          <div class="step-num">1</div>
          <strong>准备干净静态住宅 IP</strong>
          <p class="card-sub">为每个 Claude 账号准备一条独立、固定、位于支持地区（如美国/新加坡/日本）的静态住宅 IP。切勿用公共万人机场直连。</p>
        </div>
        <div class="step-card">
          <div class="step-num">2</div>
          <strong>新建账号并实测出口</strong>
          <p class="card-sub">点右上角「新建账号」，按实际环境选「自建直连节点」或「住宅 IP + 订阅中转链」，点「实测出口」自动识别公网 IP 与时区。</p>
        </div>
        <div class="step-card">
          <div class="step-num">3</div>
          <strong>在概览台下客户端 + 修复死锁</strong>
          <p class="card-sub">在概览台底部安全下载官方桌面版母版（必须从此下载才能保护），然后点「⚡ 一键检测并修复」自动同步副本并施加防火墙死锁。</p>
        </div>
        <div class="step-card">
          <div class="step-num">4</div>
          <strong>同出口验 IP 并登录</strong>
          <p class="card-sub">点「🛡️ 指纹浏览器」（仅自动打开 <code>ip.net.coffee</code> 验纯度/指纹，不自动打开 claude.ai），注册失败可点 ⚙️ 一键清空换新指纹重来；严肃多号仍建议搭配 AdsPower。</p>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h3 class="card-title" style="margin-bottom:10px">🧭 四种线路模式怎么选？</h3>
        <div class="table-wrap"><table class="data-tbl">
          <thead><tr><th>方案</th><th>适用人群</th><th>特点</th></tr></thead>
          <tbody>
            <tr><td><strong>自建直连加密节点</strong></td><td>已有自建 VLESS-Reality / Hysteria2 / Trojan 住宅落地</td><td><strong>无需机场订阅</strong>，单跳低延迟，支持粘贴 YAML 或单行分享链接</td></tr>
            <tr><td><strong>住宅 IP + 订阅中转链</strong></td><td>手头有 Socks5/HTTP 住宅 IP，但国内直连丢包或受限</td><td>在线路池导入中转订阅测速，自动拼装 <code>dialer-proxy</code> 链</td></tr>
            <tr><td><strong>机场节点直连（免住宅 IP）</strong></td><td>暂无静态住宅 IP，仅有机场订阅（如家宽/独享/优质专线节点）</td><td><strong>强制检测地区、纯净度与 CF 拦截</strong>，确认放行后硬锁单节点与出口 IP</td></tr>
            <tr><td><strong>内置零依赖桥接</strong></td><td>海外网络环境或未安装 Mihomo 内核</td><td>纯 Python 零依赖转发，自带 <code>downloads.claude.ai</code> 拦截</td></tr>
          </tbody>
        </table></div>
      </div>

      <div class="card">
        <h3 class="card-title" style="margin-bottom:10px">🛡️ 内置系统自适应指纹浏览器 vs AdsPower</h3>
        <div class="table-wrap"><table class="data-tbl">
          <thead><tr><th>防护项</th><th>SBClaude 内置 (v2.7)</th><th>AdsPower 等专业浏览器</th></tr></thead>
          <tbody>
            <tr><td>代理 / 远程 DNS / WebRTC / QUIC 隔离</td><td><span class="badge teal">完整支持（启动自动验 ip.net.coffee）</span></td><td><span class="badge teal">完整支持</span></td></tr>
            <tr><td>独立 Cookie 与注册失败一键清零重来</td><td><span class="badge teal">独立 browser-data + 一键清空换新指纹</span></td><td><span class="badge teal">每环境独立</span></td></tr>
            <tr><td>时区 / 语言 / 坐标与出口 IP 对齐</td><td><span class="badge teal">Blink 原生 Emulation 覆盖（免改系统时区）</span></td><td><span class="badge teal">完整支持</span></td></tr>
            <tr><td>系统自适应 WebGL / Canvas / Audio / 屏幕</td><td><span class="badge teal">Win配真Win · Mac配真Mac（持久种子）</span></td><td><span class="badge teal">C++ 内核级深度编译</span></td></tr>
            <tr><td>推荐场景</td><td>单号、注册测验与轻中度多开（开箱即用）</td><td><strong>极高价值主力号 / 大规模严肃多开仍推荐</strong></td></tr>
          </tbody>
        </table></div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">🖥️ 坦诚对照：SBClaude v2.7 vs 独立虚拟机 (VM)</h3>
          <div class="card-sub">在不装高危内核驱动的前提下把用户态隔离做到极限，同时如实标注硬件边界</div>
        </div>
      </div>
      <div class="table-wrap"><table class="data-tbl">
        <thead><tr><th>隔离维度</th><th>SBClaude v2.7（当前）</th><th>独立虚拟机 (VM)</th></tr></thead>
        <tbody>
          <tr><td>网络出口 / 防火墙补集死锁 / IPv6·UDP·QUIC·国内 DoH 拦截</td><td><span class="badge teal">与 VM 同级</span>（仅放行专属端口，异常即强杀）</td><td><span class="badge teal">独立虚拟网卡</span></td></tr>
          <tr><td>桌面端 + 付费 CLI + 指纹浏览器全链路实时抓流监控</td><td><span class="badge teal">已覆盖全部 3 类进程</span>（异常秒杀拉闸）</td><td><span class="badge teal">整机隔离</span></td></tr>
          <tr><td>Git 全局邮箱 / XDG / npm / 代理环境变量沙箱</td><td><span class="badge teal">每号独立 gitconfig 与缓存目录</span></td><td><span class="badge teal">独立系统用户</span></td></tr>
          <tr><td>浏览器主线程 vs WebWorker 一致性 &amp; IP 纯净度预检</td><td><span class="badge teal">默认真机零穿帮 + 注册前 CF/机房排雷</span></td><td><span class="badge teal">独立系统环境</span></td></tr>
          <tr><td>Stripe 升级付款 / 账单防跨 IP 串流</td><td><span class="badge teal">指纹浏览器内全走同出口 + 专线绿灯监控</span>（勿从桌面端直点跳转）</td><td><span class="badge teal">整机同出口</span></td></tr>
          <tr><td>OS 底层硬件 ID（MachineGuid / MAC / 硬盘序列号 / 物理显卡）</td><td><span class="badge claude">共享物理宿主机</span>（单号无影响，多开过多有风险）</td><td><span class="badge teal">完全独立虚拟硬件</span></td></tr>
        </tbody>
      </table></div>
    </div>

    <div class="card">
      <h3 class="card-title" style="margin-bottom:10px">❓ 高频问题（FAQ）</h3>
      <details class="faq-item" open>
        <summary>为什么必须从 SBClaude 概览台下载和更新 Claude 客户端？</summary>
        <p>官方默认安装程序装在系统盘并自带 Squirrel 自动更新器，每次更新后程序路径都会变，原防火墙规则会瞬间失效导致裸连。通过 SBClaude 概览台下载的绿色母版会校验官方数字签名、剥离自动更新器，并为每个账号生成独立固定路径的锁墙程序，升级时使用顶部「安全升级」即可自动停机同步并重锁防火墙。</p>
      </details>
      <details class="faq-item">
        <summary>为什么必须同时隔离桌面端、终端 CLI 和登录浏览器？</summary>
        <p>常见封号诱因是「浏览器走了美国住宅 IP，但桌面端或终端 CLI 走了本地直连或另一条节点」，导致毫秒级跨区跳变。SBClaude 通过数学补集防火墙 + 槽位专属本地端口（18101/18102…）+ 注入 CLI 环境变量，确保桌面端、CLI、浏览器与 DNS 走同一条一致路线。</p>
      </details>
      <details class="faq-item">
        <summary>「环境清理」会直接删除我的旧文件吗？升级旧版备份怎么释放？</summary>
        <p>所有旧残留清理与换号重置均<strong>绝不会自动删除</strong>，仅移入可见的 <code>cleanup-archive-*</code> / <code>reset-archive-*</code> 目录；每次升级 Claude 桌面端或 CLI 时也会自动保留旧版备份。确认新版稳定运行后，可在「环境清理 → 磁盘与归档」中查看旧版本号并手动二次确认删除释放空间，新版异常时也可一键回滚旧版。</p>
      </details>
      <details class="faq-item">
        <summary>升级 Pro / Max 或绑定 Stripe 付款时，怎么防止跨 IP 串流？</summary>
        <p><strong>切勿在 Claude 桌面端内直接点「Upgrade / 升级」按钮</strong>——Electron 桌面端调用系统默认浏览器打开外链，可能跳进宿主机挂国内网或另一条机场的常规浏览器，导致 Stripe 付款 IP 与账号 IP 割裂！正确做法是打开当前槽位的<strong>「自适应指纹浏览器」</strong>（高敏或大额多号更推荐绑定同一槽位本地端口的 AdsPower），手动访问 <code>claude.ai</code> 完成付款；全程可在概览台「Claude 专线独立监控」里看到 <code>stripe.com</code> / <code>m.stripe.network</code> 绿色命中当前槽位住宅 IP。</p>
      </details>
      <details class="faq-item">
        <summary>SBClaude 的隔离边界是什么？（与虚拟机/硬件级设备 ID 的区别）</summary>
        <p>SBClaude 实现进程级网络、DNS、WebRTC、Cookie、OAuth 凭据、会话目录与 <code>coworkUserFilesPath</code> 的全隔离，同时拦截自动更新与本地 VM/Chrome 桥接。但桌面端仍运行在同一宿主机操作系统上（例如 Windows 内核注册表 <code>MachineGuid</code> 与系统时区无法被进程级伪装），因此：日常多号建议将系统时区与出口对齐（或开启严格模式）；注册/付款等高敏操作仍建议搭配 AdsPower 等内核级指纹浏览器；若遇同卡/同设备硬件级连坐封号，需更换独立虚拟机/设备与新付款方式。</p>
      </details>
    </div>
  `;
}

/* ---------- Diagnose & One-Click Auto-Fix Actions ---------- */
async function runDiagnoseNow(sid) {
  STATE.checkingSlotId = sid;
  renderCurrentView();
  try {
    STATE.diagnosis = await api("/api/slot/diagnose?slot_id=" + encodeURIComponent(sid));
    toast(STATE.diagnosis.healthy ? "检测完成：全部 6 项健康绿灯 ✅" : `检测完成：发现 ${STATE.diagnosis.issue_count} 项可处理问题`, !STATE.diagnosis.healthy);
  } catch (e) { toast("检测失败：" + e.message, true); }
  finally {
    if (STATE.checkingSlotId === sid) STATE.checkingSlotId = null;
    renderCurrentView();
  }
}

async function runSlotAutoFix(sid) {
  if (STATE.fixingNow) return;
  const diag = (STATE.diagnosis && STATE.diagnosis.slot_id === sid)
    ? STATE.diagnosis
    : await api("/api/slot/diagnose?slot_id=" + encodeURIComponent(sid)).catch(() => null);
  const needFw = Boolean(diag && (diag.checks || []).some(c => c.key === "firewall" && !c.ok && c.auto_fixable));
  const needTz = Boolean(diag && (diag.checks || []).some(c => c.key === "timezone" && !c.ok));
  let doFw = false;
  let doTz = false;
  if (needFw) doFw = confirm("检测到当前槽位尚未完整施加内核防火墙死锁，是否一并触发管理员授权自动施加？");
  if (needTz) doTz = confirm("检测到本机系统时区与当前槽位出口地区不一致，是否一并同步系统时区？（原时区会自动备份，随时可一键还原）");

  STATE.fixingNow = true;
  renderCurrentView();
  try {
    const r = await api("/api/slot/auto_fix", {
      method: "POST",
      body: JSON.stringify({ slot_id: sid, fix_firewall: doFw, fix_tz: doTz, flush_dns: true }),
    });
    STATE.diagnosis = r.diagnosis;
    const summary = (r.fixed || []).length ? `一键修复完成（已修复 ${r.fixed.length} 项）✅` : "所有可自动修复项均已处于健康状态 ✅";
    toast(r.errors && r.errors.length ? `${summary}；注意：${r.errors[0]}` : summary, Boolean(r.errors && r.errors.length));
    await refreshAll();
  } catch (e) {
    toast("一键修复失败：" + e.message, true);
  } finally {
    STATE.fixingNow = false;
    renderCurrentView();
  }
}

/* ---------- Modals & Actions (Preserved 100% Parity) ---------- */
function resetSubDirectGateUI() {
  STATE.subDirectProbe = null;
  const box = document.getElementById("subDirectGateBox");
  const wrap = document.getElementById("subDirectConfirmWrap");
  const chk = document.getElementById("chkSubDirectConfirm");
  if (box) box.innerHTML = "";
  if (wrap) wrap.style.display = "none";
  if (chk) chk.checked = false;
}

function selectRouteStyle(style, opts = {}) {
  STATE.routeStyle = style;
  document.querySelectorAll("#routeStyleSeg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.style === style));
  document.getElementById("panelSelfHosted").style.display = style === "self_hosted" ? "block" : "none";
  document.getElementById("panelChainRelay").style.display = style === "chain_relay" ? "block" : "none";
  document.getElementById("panelSubDirect").style.display = style === "sub_direct" ? "block" : "none";
  document.getElementById("panelOtherMode").style.display = style === "other" ? "block" : "none";
  const ipInput = document.getElementById("fSlotExitIp");
  if (ipInput && !STATE.editingSlotId) {
    ipInput.readOnly = (style === "sub_direct");
    if (style === "sub_direct") {
      ipInput.placeholder = "点上方检测自动锁定";
      resetSubDirectGateUI();
    } else {
      ipInput.placeholder = "点击右侧自动实测填入";
    }
  }
  const mhNotice = document.getElementById("mihomoMissingNotice");
  if (mhNotice) {
    const needMh = Boolean(STATE.data && !STATE.data.mihomo_ready && style !== "other");
    mhNotice.style.display = needMh ? "flex" : "none";
    if (needMh) {
      mhNotice.innerHTML = `<div><strong>⚠️ 未检测到 Mihomo 内核：</strong>当前所选模式需要本机安装 Clash Verge / Mihomo Party / Clash Nyanpasu（或将 mihomo 放入 <code>runtime/</code>）；如只有四段式静态住宅 IP，可直接选右侧「零依赖桥接 / 外部端口」。</div>`;
    }
  }
  if (!opts.skipSubLoad && (style === "chain_relay" || style === "sub_direct")) ensureSubsLoadedForModal();
}

function toggleOtherSubMode() {
  const v = document.getElementById("fOtherSubMode").value;
  document.getElementById("otherBridgeField").style.display = v === "bridge" ? "block" : "none";
}

let _subModalLoadSeq = 0;

async function ensureSubsLoadedForModal(preSubId = "", preRelayName = "", targetStyle = "") {
  const seq = ++_subModalLoadSeq;
  try { const r = await api("/api/subs/list"); STATE.subsData = r.subscriptions || []; } catch (_e) {}
  if (seq !== _subModalLoadSeq) return;
  const sty = targetStyle || STATE.routeStyle;
  const isEditing = Boolean(STATE.editingSlotId);
  const pairs = [
    ["fChainSub", "fChainRelay"],
    ["fDirectSub", "fDirectNode"],
  ];
  pairs.forEach(([subElId, nodeElId]) => {
    const selSub = document.getElementById(subElId);
    const selNode = document.getElementById(nodeElId);
    if (!selSub || !selNode) return;
    if (!STATE.subsData.length) {
      selSub.innerHTML = isEditing
        ? `<option value="">（保持当前已加密节点不变）</option>`
        : `<option value="">（尚未导入订阅，请先到「线路池 → 中转订阅与节点」导入）</option>`;
      selNode.innerHTML = isEditing
        ? `<option value="">（保持当前已加密节点不变）</option>`
        : `<option value="">-- 无可用节点 --</option>`;
      return;
    }
    const keepOpt = isEditing ? `<option value="">（保持当前已加密节点不变）</option>` : "";
    selSub.innerHTML = keepOpt + STATE.subsData.map(sb => `<option value="${esc(sb.id)}">${esc(sb.name)} (${sb.node_count} 节点)</option>`).join("");
    if (preSubId) selSub.value = preSubId;
    else if (isEditing) selSub.value = "";
  });
  populateChainRelays(sty === "chain_relay" ? preRelayName : "");
  populateDirectNodes(sty === "sub_direct" ? preRelayName : "");
}

function populateChainRelays(preRelayName = "") {
  const selSub = document.getElementById("fChainSub");
  const selR = document.getElementById("fChainRelay");
  if (!selSub || !selR) return;
  if (!selSub.value && STATE.editingSlotId) {
    selR.innerHTML = `<option value="">（保持当前已加密节点不变）</option>`;
    return;
  }
  const sub = STATE.subsData.find(x => x.id === selSub.value);
  if (!sub || !(sub.nodes_meta || []).length) { selR.innerHTML = `<option value="">-- 该订阅无节点 --</option>`; return; }
  selR.innerHTML = sub.nodes_meta.map(n => `<option value="${esc(n.name)}">${esc(n.name)} (${esc(n.type.toUpperCase())}${n.latency_ms > 0 ? ` [${n.latency_ms}ms]` : ""})</option>`).join("");
  if (preRelayName) selR.value = preRelayName;
}

function populateDirectNodes(preNodeName = "") {
  const selSub = document.getElementById("fDirectSub");
  const selN = document.getElementById("fDirectNode");
  if (!selSub || !selN) return;
  if (!selSub.value && STATE.editingSlotId) {
    selN.innerHTML = `<option value="">（保持当前已加密节点不变）</option>`;
    resetSubDirectGateUI();
    return;
  }
  const sub = STATE.subsData.find(x => x.id === selSub.value);
  if (!sub || !(sub.nodes_meta || []).length) { selN.innerHTML = `<option value="">-- 该订阅无节点 --</option>`; resetSubDirectGateUI(); return; }
  selN.innerHTML = sub.nodes_meta.map(n => `<option value="${esc(n.name)}">${esc(n.name)} (${esc(n.type.toUpperCase())}${n.latency_ms > 0 ? ` [${n.latency_ms}ms]` : ""})</option>`).join("");
  if (preNodeName) selN.value = preNodeName;
  onDirectNodeChange();
}

function onDirectNodeChange() {
  resetSubDirectGateUI();
  if (!STATE.editingSlotId && STATE.routeStyle === "sub_direct") {
    const ipEl = document.getElementById("fSlotExitIp");
    if (ipEl) ipEl.value = "";
  }
}

function renderSubDirectGateBox(res) {
  const box = document.getElementById("subDirectGateBox");
  const wrap = document.getElementById("subDirectConfirmWrap");
  const txt = document.getElementById("subDirectConfirmText");
  const chk = document.getElementById("chkSubDirectConfirm");
  if (!box) return;
  if (!res) { box.innerHTML = ""; if (wrap) wrap.style.display = "none"; return; }
  const gate = res.sub_direct_gate || {};
  const g = res.geo || {};
  const cc = String(g.countryCode || g.country || "").toUpperCase();
  const cls = !gate.allow_release ? "err" : (gate.verdict === "warn" ? "warn" : "ok");
  const cfBadge = res.anthropic_ok === true
    ? `<span class="badge teal">Anthropic 网关正常</span>`
    : (res.anthropic_ok === false ? `<span class="badge rose">CF 拦截/异常</span>` : `<span class="badge">CF 未测</span>`);
  const purBadge = `<span class="badge ${g.purity === "clean" ? "teal" : (g.purity === "risk" ? "rose" : "claude")}">${esc(g.purity_label || "机房/共享节点")}</span>`;
  box.innerHTML = `<div class="callout ${cls}" style="margin-bottom:10px;flex-direction:column;gap:6px">
    <div style="display:flex;align-items:center;justify-content:space-between;width:100%;gap:8px;flex-wrap:wrap">
      <strong>${!gate.allow_release ? "⛔ 禁止放行（Fail-Closed 硬拦截）" : "✅ 检测完成 · 可确认后锁定出口 IP"}</strong>
      <div class="action-bar">${flagSvg(cc)} <span class="badge mono">${esc(res.ip || "-")}</span> ${purBadge} ${cfBadge}</div>
    </div>
    <div style="font-size:12px"><strong>地区与运营商：</strong>${esc(cc || "未知")}${g.city ? " · " + esc(g.city) : ""}${g.isp ? " · " + esc(g.isp) : ""}（${Number(res.ms || 0)}ms）</div>
    ${(gate.warnings || []).length ? `<ul style="margin:2px 0 0 16px;padding:0;font-size:11.5px;line-height:1.55">${gate.warnings.map(w => `<li>${esc(w)}</li>`).join("")}</ul>` : ""}
  </div>`;
  if (wrap) {
    wrap.style.display = gate.allow_release ? "flex" : "none";
    if (chk) chk.checked = false;
    if (txt && res.ip) {
      txt.textContent = `我已知晓该机场节点可能为共享/机房 IP（存在风控或运营方换 IP 风险），确认放行并硬锁定出口 IP：${res.ip}`;
    }
  }
}

async function detectSubDirectNode() {
  const btn = document.getElementById("btnCheckDirectNode");
  const subId = (document.getElementById("fDirectSub") || {}).value || "";
  const nodeName = (document.getElementById("fDirectNode") || {}).value || "";
  if (!subId || !nodeName) { toast("请先选择已导入的订阅与具体节点", true); return null; }
  if (btn) { btn.disabled = true; btn.textContent = "全链路检测中..."; }
  resetSubDirectGateUI();
  try {
    const r = await api("/api/slot/detect_ip", {
      method: "POST",
      body: JSON.stringify({ route_style: "sub_direct", sub_id: subId, relay_name: nodeName, check_anthropic: true }),
    });
    STATE.subDirectProbe = { subId, nodeName, res: r };
    renderSubDirectGateBox(r);
    const gate = r.sub_direct_gate || {};
    const ipEl = document.getElementById("fSlotExitIp");
    if (gate.allow_release && r.ip) {
      if (!STATE.editingSlotId && ipEl) ipEl.value = r.ip;
      if (r.geo && r.geo.timezone) document.getElementById("fSlotTz").value = r.geo.timezone;
      const cc = String((r.geo && (r.geo.countryCode || r.geo.country)) || "").toUpperCase();
      if (cc && COUNTRY_LANG_MAP[cc]) document.getElementById("fSlotLang").value = COUNTRY_LANG_MAP[cc];
      if (STATE.editingSlotId && ipEl && ipEl.value && ipEl.value.trim() !== r.ip) {
        toast(`⚠️ 该节点实测出口为 ${r.ip}，与当前槽位已锁定的 ${ipEl.value.trim()} 不一致，无法切换`, true);
      } else {
        toast(`节点出口 ${r.ip} (${cc || "OK"}) 已检出，请勾选下方确认框后保存锁死 ✅`);
      }
    } else {
      if (!STATE.editingSlotId && ipEl) ipEl.value = "";
      toast(gate.summary || "该节点未通过安全检测，禁止放行", true);
    }
    return r;
  } catch (e) {
    renderSubDirectGateBox({ ok: false, error: e.message, sub_direct_gate: { allow_release: false, verdict: "blocked", warnings: [e.message] } });
    toast("机场节点检测失败：" + e.message, true);
    return null;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "🔍 检测节点风险并锁定出口 IP"; }
  }
}

function openSlotModal(editSlotId = null, opts = {}) {
  STATE.editingSlotId = editSlotId;
  STATE.bindingPoolId = opts.poolId || null;
  resetSubDirectGateUI();
  const slots = (STATE.data && STATE.data.slots) || [];
  const nextPort = (STATE.data && STATE.data.next_free_port) || 18101;
  const ex = editSlotId ? slots.find(x => x.id === editSlotId) : null;
  let nextNum = 1;
  while (slots.some(x => x.id === `slot-${nextNum}`)) nextNum++;

  document.getElementById("slotModalTitle").textContent = ex ? `编辑账号槽位 · ${ex.name}` : (opts.poolItem ? "从备用静态住宅 IP 创建账号槽位" : (opts.directSub ? "机场节点直连建号（检测锁出口 IP）" : "新建隔离账号槽位"));
  document.getElementById("fSlotId").value = ex ? ex.id : `slot-${nextNum}`;
  document.getElementById("fSlotId").disabled = Boolean(ex);
  const autoName = opts.poolItem
    ? sanitizeSlotName(opts.poolItem.label, `账号 ${nextNum}`)
    : (opts.preRelayName && opts.directSub ? sanitizeSlotName(opts.preRelayName.slice(0, 22), `账号 ${nextNum}`) : `账号 ${nextNum}`);
  document.getElementById("fSlotName").value = ex ? ex.name : autoName;
  document.getElementById("fSlotEmail").value = ex ? (ex.account_email || (ex.account && ex.account.email) || "") : "";
  document.getElementById("fSlotPort").value = ex ? ex.local_port : nextPort;
  document.getElementById("fSlotExitIp").value = ex ? ex.expected_exit_ip : (opts.poolItem ? opts.poolItem.expected_exit_ip : "");
  document.getElementById("fSlotExitIp").disabled = Boolean(ex);
  document.getElementById("fSlotExitIp").readOnly = false;
  const detBtn = document.getElementById("btnDetectSlotIp");
  if (detBtn) {
    detBtn.disabled = Boolean(ex);
    detBtn.title = ex ? "已有槽位出口 IP 已硬锁防串号，不可通过探测覆盖" : "经代理自动实测出口公网 IP 与时区";
  }
  document.getElementById("fSlotExpire").value = ex ? (ex.expire_at || "") : (opts.poolItem ? (opts.poolItem.expire_at || "") : "");
  document.getElementById("fSlotTz").value = ex ? (ex.tz || "America/Los_Angeles") : (opts.poolItem ? (opts.poolItem.tz || "America/Los_Angeles") : "America/Los_Angeles");
  document.getElementById("fSlotLang").value = ex ? (ex.lang || "en-US") : "en-US";
  const elSelf = document.getElementById("fSelfUpstream");
  const elChain = document.getElementById("fChainRes");
  const elBr = document.getElementById("fOtherBridgeRaw");
  elSelf.value = "";
  elChain.value = "";
  elBr.value = "";
  elSelf.placeholder = ex ? "（编辑模式：留空则保持原已加密代理不变）" : "示例 1（Clash YAML 节点）：\n- {name: US-Home, type: hysteria2, server: 1.2.3.4, port: 443, password: your-password, sni: example.com}\n\n示例 2（单行协议分享链接或四段式住宅 IP）：\n1.2.3.4:12345:username:password";
  elChain.placeholder = ex ? "（编辑模式：留空则保持原已加密落地代理不变）" : "示例：1.2.3.5:10800:user:pass\n或：socks5://user:pass@1.2.3.5:10800";
  elBr.placeholder = ex ? "（编辑模式：留空则保持原已加密代理不变）" : "1.2.3.4:10800:user:pass 或 socks5://user:pass@1.2.3.4:10800";

  const poolNotice = document.getElementById("poolBindNotice");
  const routeWrap = document.getElementById("routeStylePickerWrap");
  if (opts.poolItem) {
    STATE.routeStyle = "self_hosted";
    poolNotice.style.display = "flex";
    poolNotice.innerHTML = `<div><strong>已绑定备用住宅 IP：</strong><span class="mono">${esc(opts.poolItem.expected_exit_ip)}</span>（${esc(opts.poolItem.upstream_display || opts.poolItem.mode)}），将自动沿用其加密代理凭据。</div>`;
    routeWrap.style.display = "none";
  } else {
    poolNotice.style.display = "none";
    routeWrap.style.display = "block";
    const initStyle = opts.preSubId ? (opts.directSub ? "sub_direct" : "chain_relay")
      : (ex ? (ex.mode === "bridge" || ex.mode === "external" ? "other" : (["chain_relay", "sub_direct"].includes(ex.route_style) ? ex.route_style : "self_hosted")) : "self_hosted");
    selectRouteStyle(initStyle, { skipSubLoad: Boolean(opts.preSubId) });
    if (initStyle === "other" && ex) { document.getElementById("fOtherSubMode").value = ex.mode; toggleOtherSubMode(); }
    if (opts.preSubId) ensureSubsLoadedForModal(opts.preSubId, opts.preRelayName || "", initStyle);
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
  if (STATE.bindingPoolId) { payload.pool_id = STATE.bindingPoolId; return payload; }
  if (STATE.routeStyle === "self_hosted") {
    payload.mode = "mihomo"; payload.route_style = "self_hosted";
    payload.upstream_raw = trimYamlPreserveIndent(document.getElementById("fSelfUpstream").value);
  } else if (STATE.routeStyle === "chain_relay") {
    payload.mode = "mihomo"; payload.route_style = "chain_relay";
    const subId = document.getElementById("fChainSub").value;
    const relayName = document.getElementById("fChainRelay").value;
    const resRaw = trimYamlPreserveIndent(document.getElementById("fChainRes").value);
    if (subId && relayName && resRaw) { payload.sub_id = subId; payload.relay_name = relayName; payload.residential_raw = resRaw; }
    else if (!STATE.editingSlotId) throw new Error("链式模式请选好前置中转订阅节点，并填写静态住宅落地代理");
  } else if (STATE.routeStyle === "sub_direct") {
    payload.mode = "mihomo"; payload.route_style = "sub_direct";
    const subId = (document.getElementById("fDirectSub") || {}).value || "";
    const nodeName = (document.getElementById("fDirectNode") || {}).value || "";
    const confirmed = Boolean((document.getElementById("chkSubDirectConfirm") || {}).checked);
    if (subId && nodeName) {
      payload.sub_id = subId;
      payload.relay_name = nodeName;
      payload.sub_direct_confirmed = confirmed;
    } else if (!STATE.editingSlotId) {
      throw new Error("机场节点直连请先选择已导入的订阅和具体单节点");
    }
  } else {
    const subM = document.getElementById("fOtherSubMode").value;
    payload.mode = subM; payload.route_style = subM;
    if (subM === "bridge") payload.upstream_raw = document.getElementById("fOtherBridgeRaw").value.trim();
  }
  return payload;
}

async function detectSlotExitIp() {
  if (STATE.routeStyle === "sub_direct") { await detectSubDirectNode(); return; }
  const btn = document.getElementById("btnDetectSlotIp");
  try {
    const payload = buildSlotPayloadFromModal();
    btn.disabled = true; btn.textContent = "探测中...";
    const r = await api("/api/slot/detect_ip", { method: "POST", body: JSON.stringify(payload) });
    document.getElementById("fSlotExitIp").value = r.ip;
    if (r.geo && r.geo.timezone) document.getElementById("fSlotTz").value = r.geo.timezone;
    const cc = String((r.geo && (r.geo.countryCode || r.geo.country)) || "").toUpperCase();
    if (cc && COUNTRY_LANG_MAP[cc]) document.getElementById("fSlotLang").value = COUNTRY_LANG_MAP[cc];
    if (r.blocked_region) {
      toast(`⚠️ 警告：实测出口 ${r.ip} 位于 Claude 受限地区 (${cc || "受限"})，切勿用于注册/登录！`, true);
    } else {
      toast(`实测出口成功：${r.ip} (${cc || "OK"}) ✅`);
    }
  } catch (e) { toast("出口探测失败：" + e.message, true); }
  finally { btn.disabled = false; btn.textContent = "实测出口"; }
}

async function submitSlotModal() {
  const btn = document.getElementById("btnSaveSlot");
  const prevTxt = btn ? btn.textContent : "保存隔离槽位";
  try {
    let payload = buildSlotPayloadFromModal();
    btn.disabled = true;
    // Airport direct mode MUST pass probe + explicit user risk confirmation whenever creating OR switching node!
    if (STATE.routeStyle === "sub_direct" && !STATE.bindingPoolId && payload.sub_id && payload.relay_name) {
      const pr = STATE.subDirectProbe;
      if (!pr || pr.subId !== payload.sub_id || pr.nodeName !== payload.relay_name || !pr.res || !(pr.res.sub_direct_gate || {}).allow_release) {
        btn.disabled = false;
        btn.textContent = prevTxt;
        await detectSubDirectNode();
        return;
      }
      if (!payload.sub_direct_confirmed) {
        throw new Error("请先阅读上方节点检测结果并勾选「确认放行并锁定此出口 IP」后再保存");
      }
    }
    // Effortless automation: if user pasted proxy but left exit IP blank, auto-probe exit IP, timezone & locale first!
    if (!payload.expected_exit_ip && !STATE.editingSlotId && !STATE.bindingPoolId) {
      btn.textContent = "自动实测出口中...";
      toast("未填写出口 IP，正在自动实测出口与时区...");
      const det = await api("/api/slot/detect_ip", { method: "POST", body: JSON.stringify(payload) });
      document.getElementById("fSlotExitIp").value = det.ip;
      if (det.geo && det.geo.timezone) document.getElementById("fSlotTz").value = det.geo.timezone;
      const cc = String((det.geo && (det.geo.countryCode || det.geo.country)) || "").toUpperCase();
      if (cc && COUNTRY_LANG_MAP[cc]) document.getElementById("fSlotLang").value = COUNTRY_LANG_MAP[cc];
      if (det.blocked_region) {
        throw new Error(`实测出口 ${det.ip} 位于 Claude 受限地区 (${cc || "受限"})，已拒绝自动保存`);
      }
      payload = buildSlotPayloadFromModal();
    }
    btn.textContent = "正在保存...";
    const r = await api("/api/slot/save", { method: "POST", body: JSON.stringify(payload) });
    closeModal("slotModal");
    STATE.selectedSlotId = r.slot.id;
    toast(`账号槽位「${r.slot.name}」已保存 ✅`);
    await refreshAll();
    const savedSlot = ((STATE.data && STATE.data.slots) || []).find(x => x.id === r.slot.id);
    if (STATE.data && STATE.data.platform === "windows" && savedSlot && savedSlot.exe_ready && !savedSlot.firewall.ok) {
      maybeAutoPromptFirewall(savedSlot.id, `账号「${savedSlot.name}」隔离副本已就绪，点击确认即可弹出 Windows 管理员授权施加防火墙死锁。`, "save_slot");
    }
  } catch (e) { toast("保存失败：" + e.message, true); }
  finally { if (btn) { btn.disabled = false; btn.textContent = prevTxt; } }
}

function openPoolModal() {
  ["pLabel","pExpire","pUpstream","pExitIp"].forEach(id => { document.getElementById(id).value = ""; });
  document.getElementById("pTz").value = "America/Los_Angeles";
  openModal("poolModal");
}

async function detectPoolExitIp() {
  const btn = document.getElementById("btnDetectPoolIp");
  try {
    if (btn) { btn.disabled = true; btn.textContent = "探测中..."; }
    const mode = document.getElementById("pMode").value;
    const upstream_raw = trimYamlPreserveIndent(document.getElementById("pUpstream").value);
    const r = await api("/api/slot/detect_ip", { method: "POST", body: JSON.stringify({ mode, upstream_raw }) });
    document.getElementById("pExitIp").value = r.ip;
    if (r.geo && r.geo.timezone) document.getElementById("pTz").value = r.geo.timezone;
    const cc = String((r.geo && (r.geo.countryCode || r.geo.country)) || "").toUpperCase();
    if (r.blocked_region) {
      toast(`⚠️ 警告：实测出口 ${r.ip} 位于 Claude 受限地区 (${cc || "受限"})，切勿用于注册/登录！`, true);
    } else {
      toast(`备用 IP 实测成功：${r.ip} (${cc || "OK"}) ✅`);
    }
  } catch (e) { toast("实测失败：" + e.message, true); }
  finally { if (btn) { btn.disabled = false; btn.textContent = "实测出口"; } }
}

async function submitPoolModal() {
  const btn = document.getElementById("btnSavePool");
  const prevTxt = btn ? btn.textContent : "存入备用 IP 池";
  try {
    if (btn) { btn.disabled = true; btn.textContent = "处理中..."; }
    const body = {
      label: document.getElementById("pLabel").value.trim(),
      expire_at: document.getElementById("pExpire").value.trim(),
      mode: document.getElementById("pMode").value,
      upstream_raw: trimYamlPreserveIndent(document.getElementById("pUpstream").value),
      expected_exit_ip: document.getElementById("pExitIp").value.trim(),
      tz: document.getElementById("pTz").value.trim() || "America/Los_Angeles",
    };
    if (!body.expected_exit_ip && body.upstream_raw) {
      if (btn) btn.textContent = "自动实测出口中...";
      toast("未填写出口 IP，正在自动实测备用 IP...");
      const det = await api("/api/slot/detect_ip", { method: "POST", body: JSON.stringify({ mode: body.mode, upstream_raw: body.upstream_raw }) });
      body.expected_exit_ip = det.ip;
      document.getElementById("pExitIp").value = det.ip;
      if (det.geo && det.geo.timezone) {
        body.tz = det.geo.timezone;
        document.getElementById("pTz").value = det.geo.timezone;
      }
      if (det.blocked_region) {
        const cc = String((det.geo && (det.geo.countryCode || det.geo.country)) || "").toUpperCase();
        throw new Error(`实测出口 ${det.ip} 位于受限地区 (${cc || "受限"})，已拒绝自动存入`);
      }
    }
    if (btn) btn.textContent = "加密保存中...";
    await api("/api/routes/save", { method: "POST", body: JSON.stringify(body) });
    closeModal("poolModal");
    toast("已加密存入备用静态住宅 IP 池 ✅");
    await refreshAll();
  } catch (e) { toast("保存失败：" + e.message, true); }
  finally { if (btn) { btn.disabled = false; btn.textContent = prevTxt; } }
}

async function probeAllStandbyIps() {
  if (STATE.probingAllPool) return;
  STATE.probingAllPool = true;
  renderCurrentView();
  toast("正在并发实测全部备用静态住宅 IP 连通性与纯净度...");
  try {
    const r = await api("/api/routes/probe_all", { method: "POST", body: "{}" });
    (r.results || []).forEach(it => { STATE.standbyProbeMap[it.id] = it; });
    toast(`备用 IP 批量测活完成：${r.passed}/${r.total} 在线匹配 ✅`, r.failed > 0);
    await fetchViewSupplements(false);
  } catch (e) { toast("批量测活失败：" + e.message, true); }
  finally { STATE.probingAllPool = false; renderCurrentView(); }
}

function bindPoolToNewSlot(poolId) {
  const item = ((STATE.routesData || {}).standby || []).find(x => x.id === poolId);
  if (item) openSlotModal(null, { poolId, poolItem: item });
}

async function probeRoute(kind, id) {
  toast("正在通过独立代理实测出口 IP...");
  try {
    const r = await api("/api/routes/probe", { method: "POST", body: JSON.stringify(kind === "pool" ? { pool_id: id } : { slot_id: id }) });
    if (kind === "pool") {
      STATE.standbyProbeMap[id] = { id, probe_ok: Boolean(r.ok), matched: Boolean(r.matched), ip: r.ip || "", ms: r.ms || 0, error: r.error || "" };
      renderCurrentView();
    }
    if (r.ok && r.matched) toast(`出口正常：${r.ip}（与绑定完全一致）✅`);
    else if (r.ok) toast(`注意：实测出口 ${r.ip} 与预期不一致！`, true);
    else toast(`探测失败：${r.error || "连接超时"}`, true);
    fetchViewSupplements(false);
  } catch (e) { toast("探测失败：" + e.message, true); }
}

async function removePoolItem(id) {
  if (!confirm("确认从备用静态住宅 IP 池移出该条目？")) return;
  try { await api("/api/routes/remove", { method: "POST", body: JSON.stringify({ id }) }); toast("已移出备用池"); await refreshAll(); }
  catch (e) { toast(e.message, true); }
}

function openSubModal() {
  ["sName","sUrl","sYaml"].forEach(id => { document.getElementById(id).value = ""; });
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
    btn.disabled = true; btn.textContent = "解析导入中...";
    const body = {
      name: document.getElementById("sName").value.trim(),
      url: STATE.subInputMode === "url" ? document.getElementById("sUrl").value.trim() : "",
      raw_yaml: STATE.subInputMode === "yaml" ? trimYamlPreserveIndent(document.getElementById("sYaml").value) : "",
    };
    const r = await api("/api/subs/add", { method: "POST", body: JSON.stringify(body) });
    closeModal("subModal");
    toast(`已加密导入订阅「${r.subscription.name}」（解析出 ${r.subscription.node_count} 个节点）✅`);
    await refreshAll();
  } catch (e) { toast("导入失败：" + e.message, true); }
  finally { btn.disabled = false; btn.textContent = "加密导入"; }
}

async function refreshSub(subId) {
  toast("正在拉取最新订阅节点...");
  try { const r = await api("/api/subs/refresh", { method: "POST", body: JSON.stringify({ sub_id: subId }) }); toast(`已更新订阅（${r.subscription.node_count} 个节点）✅`); fetchViewSupplements(false); }
  catch (e) { toast("更新失败：" + e.message, true); }
}

async function testSubLatency(subId) {
  const btn = document.getElementById("btnTestSubLat");
  if (btn) { btn.disabled = true; btn.textContent = "并发测速中..."; }
  try { const r = await api("/api/subs/test_latency", { method: "POST", body: JSON.stringify({ sub_id: subId }) }); toast(`已完成 ${r.tested} 个节点 TCP 延迟测速 ✅`); await fetchViewSupplements(false); }
  catch (e) { toast("测速失败：" + e.message, true); }
  finally { if (btn) { btn.disabled = false; btn.textContent = "⚡ 全节点测速"; } }
}

async function setActiveSub(subId) {
  try { await api("/api/subs/set_active", { method: "POST", body: JSON.stringify({ sub_id: subId }) }); STATE.nodeRegion = "ALL"; await fetchViewSupplements(false); }
  catch (e) { toast(e.message, true); }
}

async function removeSub(subId) {
  if (!confirm("确认移除该订阅？（已创建账号的独立配置不受影响）")) return;
  try { await api("/api/subs/remove", { method: "POST", body: JSON.stringify({ sub_id: subId }) }); toast("已移除订阅"); await refreshAll(); }
  catch (e) { toast(e.message, true); }
}

function useRelayForNewSlot(subId, relayName) { openSlotModal(null, { preSubId: subId, preRelayName: relayName, directSub: false }); }
function useDirectSubNodeForNewSlot(subId, nodeName) { openSlotModal(null, { preSubId: subId, preRelayName: nodeName, directSub: true }); }

async function viewClashTemplate(fn) {
  try {
    const r = await api("/api/routes/clash_template?file=" + encodeURIComponent(fn));
    STATE.clashTplContent = r.content || "";
    document.getElementById("clashTplTitle").textContent = `Clash Verge 参考规则模板 · ${r.filename}`;
    document.getElementById("clashTplCode").textContent = STATE.clashTplContent;
    openModal("clashTplModal");
  } catch (e) { toast(e.message, true); }
}
function copyClashTpl() { copyText(STATE.clashTplContent, "已复制 Clash 参考规则模板 ✅"); }

let _fwPromptState = { slotId: "", nextAction: "" };

function findSlotById(sid) {
  return ((STATE.data && STATE.data.slots) || []).find(x => x.id === sid) || null;
}

function openFirewallPrompt(sid, opts = {}) {
  const s = findSlotById(sid);
  if (!s) return;
  const nextAction = opts.nextAction || "";
  _fwPromptState = { slotId: sid, nextAction };
  const titleEl = document.getElementById("fwPromptTitle");
  const subEl = document.getElementById("fwPromptSub");
  const reasonEl = document.getElementById("fwPromptReason");
  const portEl = document.getElementById("fwPromptPort");
  const btnEl = document.getElementById("btnConfirmFwPrompt");
  const scWrap = document.getElementById("fwShortcutOptWrap");
  const scChk = document.getElementById("chkFwCreateShortcuts");
  const isMac = Boolean(STATE.data && STATE.data.platform === "macos");
  const defaultFwReason = isMac
    ? "当前槽位尚未完成系统级 PF 拦截配置，确认后将为你复制 sudo 终端启用命令，请在 macOS 终端运行后重试。"
    : "当前槽位尚未完成防火墙死锁，确认后将立即触发 Windows 管理员授权（UAC）施加规则。";
  if (titleEl) titleEl.textContent = nextAction ? `🧱 施加防火墙死锁并继续启动 · ${s.name}` : `🧱 施加内核级防火墙死锁 · ${s.name}`;
  if (subEl) subEl.textContent = `槽位 ${s.id} · 当前状态：${(s.firewall && s.firewall.summary) || "未上锁"}`;
  if (reasonEl) reasonEl.innerHTML = `<div><strong>${esc(opts.reason || defaultFwReason)}</strong></div>`;
  if (portEl) portEl.textContent = String(s.local_port);
  if (scWrap) {
    const needShortcut = Boolean(STATE.data && !STATE.data.shortcuts_ready);
    scWrap.style.display = needShortcut ? "flex" : "none";
    if (scChk) scChk.checked = needShortcut;
  }
  if (btnEl) {
    btnEl.disabled = false;
    btnEl.textContent = isMac
      ? "📋 复制 macOS PF 启用命令"
      : (nextAction === "start_desktop"
        ? "🧱 确认施加死锁并启动桌面端"
        : (nextAction === "launch_cli" ? "🧱 确认施加死锁并启动 CLI" : "🧱 确认并弹出管理员授权"));
  }
  openModal("fwPromptModal");
}

function maybeAutoPromptFirewall(sid, reason, tag) {
  const key = `${sid}:${tag}`;
  if (STATE.fwAutoPrompted.has(key)) return;
  if (document.querySelector(".modal-backdrop.open")) return;
  STATE.fwAutoPrompted.add(key);
  openFirewallPrompt(sid, { reason, nextAction: "" });
}

async function confirmFirewallPrompt() {
  const { slotId, nextAction } = _fwPromptState;
  if (!slotId) return;
  const btn = document.getElementById("btnConfirmFwPrompt");
  const scWrap = document.getElementById("fwShortcutOptWrap");
  const scChk = document.getElementById("chkFwCreateShortcuts");
  const wantShortcuts = Boolean(scWrap && scWrap.style.display !== "none" && scChk && scChk.checked);
  const isMac = Boolean(STATE.data && STATE.data.platform === "macos");
  const prevTxt = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = isMac ? "正在生成 macOS PF 命令..." : "等待 Windows 管理员授权..."; }
  try {
    const r = await api("/api/slot/firewall", { method: "POST", body: JSON.stringify({ slot_id: slotId }) });
    closeModal("fwPromptModal");
    if (r.manual_cmd) {
      copyText(r.manual_cmd, "已复制 macOS PF 启用命令 ✅");
      alert(r.message + "\n\n请先在终端中粘贴执行上述 sudo 命令完成 PF 加固，完成后再点击启动桌面端/CLI。");
      await refreshAll();
      return;
    } else {
      toast("内核级防火墙死锁施加完成 ✅");
    }
    if (wantShortcuts) {
      try {
        await api("/api/env/create_shortcuts", { method: "POST", body: JSON.stringify({ takeover_unprotected: false }) });
        toast("已顺便在桌面生成无黑框安全图标 ✅");
      } catch (_e) {}
    }
    await refreshAll();
    if (nextAction === "start_desktop") {
      await startDesktop(slotId, true);
    } else if (nextAction === "launch_cli") {
      launchCliPrompt(slotId, true);
    }
  } catch (e) {
    toast(e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = prevTxt || "🧱 重试弹出管理员授权"; }
  }
}

async function runAutoPrepareSlot(sid) {
  if (STATE.autoPrepareRunning) return;
  const d = STATE.data;
  const s = findSlotById(sid);
  if (!d || !s) return;
  STATE.autoPrepareRunning = true;
  renderCurrentView();
  try {
    // 1. Download official Desktop template if missing (and auto-resume once download completes!)
    if (!(d.template && d.template.ready)) {
      STATE.autoPrepareSlotId = sid;
      if (!(d.download_state && d.download_state.running)) {
        await api("/api/template/download", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
        toast("已自动开始经专属代理下载官方桌面母版，下完将自动进入上锁与启动...");
      }
      await refreshAll();
      return;
    }

    // 2. Sync desktop copy, self-heal anti-leak env vars, unlock if locked, and flush DNS
    if (!s.exe_ready || s.lock_state.locked) {
      toast("正在自动同步隔离副本、自愈防封配置并刷新 DNS...");
      const afRes = await api("/api/slot/auto_fix", {
        method: "POST",
        body: JSON.stringify({ slot_id: sid, fix_firewall: false, fix_tz: false, flush_dns: true }),
      });
      await refreshAll();
      const postAf = findSlotById(sid);
      if (postAf && postAf.lock_state && postAf.lock_state.locked) {
        const errHint = (afRes && afRes.errors && afRes.errors[0]) || "槽位仍处于紧急拉闸锁定，请点击「一键复检解锁并重启」";
        toast(errHint, true);
        return;
      }
    }

    // 3. Prompt firewall dead-lock if still unlocked, then auto-start Desktop!
    const refreshed = findSlotById(sid);
    if (refreshed && refreshed.firewall && !refreshed.firewall.ok) {
      const isMac = Boolean(STATE.data && STATE.data.platform === "macos");
      openFirewallPrompt(sid, {
        reason: `「${refreshed.name}」的隔离客户端与防封配置已全部备齐！点下方确认允许 ${isMac ? "macOS 管理员授权" : "Windows UAC"} 后，将自动完成防火墙死锁并启动桌面端。`,
        nextAction: "start_desktop",
      });
      return;
    }

    // 4. Everything ready -> launch Desktop directly!
    await startDesktop(sid, true);
  } catch (e) {
    STATE.autoPrepareSlotId = null;
    toast("自动配齐中止：" + e.message, true);
  } finally {
    STATE.autoPrepareRunning = false;
    renderCurrentView();
  }
}

async function pasteAndDeliverClaudeUri(sid) {
  const s = findSlotById(sid);
  if (s && !s.runtime.running) {
    toast("检测到桌面端尚未运行，请先点「安全启动桌面端」后再投递链接", true);
    return;
  }
  let clip = "";
  try {
    clip = (await navigator.clipboard.readText()).trim();
  } catch (_e) {
    toast("剪贴板读取受限，已为你切换到「网络防御 → 流量接管」手动粘贴框", true);
    STATE.netSubTab = "takeover";
    switchView("network");
    setTimeout(() => { const el = document.getElementById("uriInputBox"); if (el) el.focus(); }, 120);
    return;
  }
  if (!clip || !clip.toLowerCase().startsWith("claude://")) {
    toast("剪贴板中未检测到 claude:// 开头链接（请先在指纹浏览器右键复制 Open Claude 链接）", true);
    return;
  }
  try {
    await api("/api/slot/deliver_uri", { method: "POST", body: JSON.stringify({ slot_id: sid, uri: clip }) });
    toast("已从剪贴板自动读取并定向投递 claude:// 登录回调 ✅");
    refreshAll();
  } catch (e) {
    toast("定向投递失败：" + e.message, true);
  }
}

async function unlockAndRestartSlot(sid) {
  STATE.checkingSlotId = sid;
  renderCurrentView();
  toast("正在自动复检 6 维门禁并尝试解锁重启...");
  try {
    const r = await api("/api/slot/check", { method: "POST", body: JSON.stringify({ slot_id: sid, unlock: true }) });
    const g = r.gate;
    await refreshAll();
    if (g && g.ok) {
      toast("复检全绿已解锁，正在自动重启桌面端 ✅");
      await startDesktop(sid, false);
    } else {
      toast(`复检未完全通过 (${g ? `${g.passed}/${g.total}` : "异常"})，请检查代理或防火墙`, true);
    }
  } catch (e) { toast("复检解锁失败：" + e.message, true); }
  finally {
    if (STATE.checkingSlotId === sid) STATE.checkingSlotId = null;
    renderCurrentView();
  }
}

let _launchFailCtx = { slotId: "", actionKind: "desktop", fixAction: "auto_fix", helperAction: "" };

function diagnoseLaunchFailure(rawMsg, slot, actionKind) {
  const m = String(rawMsg || "未知启动异常").trim();
  const low = m.toLowerCase();
  const sName = slot ? slot.name : "当前槽位";
  const actionLabel = actionKind === "browser" ? "指纹浏览器" : (actionKind === "cli" ? "付费 CLI 终端" : "Claude 桌面端");

  if (/尚未下载|桌面模板|官方桌面模板|cli 模板|副本尚未|exe_ready/i.test(m)) {
    return {
      title: `⚠️ ${actionLabel}启动失败：客户端模板尚未就绪`,
      reason: `「${sName}」还未准备好官方受保护客户端副本，为防直接运行系统未隔离版本，保护台已拦截本次启动。`,
      solution: "通过当前槽位代理安全下载官方母版并自动同步隔离副本（仅需首次执行一次）。",
      fixAction: actionKind === "cli" ? "download_cli" : "auto_prepare",
      fixPlan: actionKind === "cli"
        ? "经专属代理下载官方 Claude Code CLI 母版并同步到当前槽位"
        : "自动下载/同步官方桌面端隔离副本、自愈防封配置并衔接防火墙死锁",
      helperLabel: "",
      helperAction: "",
    };
  }
  if (/防火墙|死锁|firewall/i.test(m)) {
    return {
      title: `⚠️ ${actionLabel}启动被拦截：防火墙死锁未就绪`,
      reason: `「${sName}」的内核级数学补集防火墙规则尚未施加完整，Fail-Closed 安全机制禁止在无锁墙状态下放行客户端。`,
      solution: "点击「一键修复 → 确认」将弹出系统管理员授权（Windows UAC / macOS 密码）施加专属防火墙规则，仅锁定本槽位程序。",
      fixAction: "apply_firewall",
      fixPlan: "弹出系统管理员授权施加当前槽位独立防火墙死锁规则，完成后自动续跑启动",
      helperLabel: "",
      helperAction: "",
    };
  }
  if (/拉闸|锁定|locked/i.test(m)) {
    return {
      title: `⚠️ ${actionLabel}启动被拦截：槽位处于 Fail-Closed 拉闸锁定`,
      reason: `「${sName}」此前因出口 IP 漂移、代理中断或异常退出触发了紧急拉闸，在复检全绿前禁止直接启动。`,
      solution: "执行「一键复检解锁并重启」：自动通过当前代理实测 6 维门禁，确认出口 IP 一致且无泄露后自动解锁并拉起。",
      fixAction: "unlock_restart",
      fixPlan: "对本槽位执行 6 维门禁实测，全部通过后自动解除拉闸锁定并重试启动",
      helperLabel: "✏️ 更换节点/编辑线路",
      helperAction: "edit_slot",
    };
  }
  if (/端口.*占用|address already in use|端口.*被占用/i.test(m)) {
    return {
      title: `⚠️ ${actionLabel}启动失败：本地专属端口被占用`,
      reason: `「${sName}」专属本地端口（127.0.0.1:${slot ? slot.local_port : "?"}）正被残留进程或其他程序占用，独立代理无法监听。`,
      solution: "先安全清理本槽位残留进程并释放端口，然后重新拉起；若仍被其他软件占用，可在编辑中更换本地端口。",
      fixAction: "stop_and_retry",
      fixPlan: "停止本槽位全部残留进程、释放本地监听端口，然后自动重新尝试启动",
      helperLabel: "✏️ 修改槽位端口",
      helperAction: "edit_slot",
    };
  }
  if (/unexpected_eof|deadline exceeded|超时|timeout|探测失败|漂移|出口|proxy|mihomo|connection|代理|节点/i.test(low)) {
    return {
      title: `⚠️ ${actionLabel}启动失败：代理链路不通或出口校验未通过`,
      reason: "通过本槽位专属代理访问测速/出口接口时连接中断、超过 5 秒超时，或实测出口 IP 与绑定 IP 不一致。",
      solution: "建议先点击「一键修复」刷新本机 DNS 缓存、自愈防封配置并重新复检；若仍超时，通常是当前中转节点抖动或住宅代理离线，请在「编辑槽位」换一个亚太近端低延迟节点（如日本/香港中转）。",
      fixAction: "auto_fix_recheck",
      fixPlan: "刷新本机 DNS 缓存、清理本槽位残留代理、自愈防封配置并重新执行 6 维出口复检",
      helperLabel: "✏️ 更换中转节点/线路",
      helperAction: "edit_slot",
    };
  }
  if (/残留|时区|严格/i.test(m)) {
    return {
      title: `⚠️ ${actionLabel}启动被严格模式拦截：环境残留或时区不一致`,
      reason: "当前开启了严格拦截模式，检测到本机存在历史 Claude 残留或系统时区与出口归属地不一致。",
      solution: "点击「一键修复」自动自愈配置并刷新 DNS，或点击「前往环境清理」将本机旧残留安全归档。",
      fixAction: "auto_fix_recheck",
      fixPlan: "自愈本槽位防封配置、刷新本机 DNS 缓存并重新检查防护状态",
      helperLabel: "🧹 前往环境清理",
      helperAction: "goto_cleanup",
    };
  }
  if (/未找到.*浏览器|chromium|chrome|edge|brave/i.test(low)) {
    return {
      title: "⚠️ 指纹浏览器启动失败：未检测到 Chromium 浏览器内核",
      reason: "本机未找到 Chrome / Edge / Brave 内核，内置指纹浏览器需要依托上述任一 Chromium 内核运行。",
      solution: "请先安装 Chrome / Edge / Brave，或在「指纹档案设置」中手动切换可用内核。",
      fixAction: "open_fp_settings",
      fixPlan: "打开本槽位指纹档案配置窗口查看并切换可用浏览器内核",
      helperLabel: "",
      helperAction: "",
    };
  }
  return {
    title: `⚠️ ${actionLabel}启动失败`,
    reason: `「${sName}」未能通过启动前检查或守护进程异常退出，详情可展开下方原始报错。`,
    solution: "建议先执行「一键修复」自动清理残留进程、自愈防封配置、刷新 DNS 并重新检查，必要时可检查线路配置。",
    fixAction: "auto_fix_recheck",
    fixPlan: "安全停止残留进程、自愈防封配置、刷新本机 DNS 缓存并重新检测本槽位",
    helperLabel: "✏️ 编辑槽位配置",
    helperAction: "edit_slot",
  };
}

function openLaunchFailureModal(sid, actionKind, rawError) {
  const slot = findSlotById(sid);
  const diag = diagnoseLaunchFailure(rawError, slot, actionKind);
  _launchFailCtx = {
    slotId: sid,
    actionKind: actionKind || "desktop",
    fixAction: diag.fixAction,
    helperAction: diag.helperAction || "",
    fixPlan: diag.fixPlan,
  };
  document.getElementById("launchFailTitle").textContent = diag.title;
  document.getElementById("launchFailSub").textContent = slot
    ? `槽位：${slot.name}（127.0.0.1:${slot.local_port} · 绑定出口 ${slot.expected_exit_ip}）`
    : "已自动定位失败原因并匹配一键修复方案";
  document.getElementById("launchFailReason").textContent = diag.reason;
  document.getElementById("launchFailRaw").textContent = String(rawError || "");
  document.getElementById("launchFailSolution").textContent = diag.solution;
  document.getElementById("launchFailConfirmMsg").innerHTML = `<strong>确认执行一键修复？</strong><br/>即将执行：${esc(diag.fixPlan)}（安全无破坏，不会删除你的个人数据或账号目录）。`;

  const helperBtn = document.getElementById("btnLaunchFailHelper");
  if (diag.helperLabel && diag.helperAction) {
    helperBtn.style.display = "";
    helperBtn.textContent = diag.helperLabel;
  } else {
    helperBtn.style.display = "none";
  }

  toggleLaunchFixConfirm(false);
  openModal("launchFailModal");
}

function toggleLaunchFixConfirm(show) {
  const box = document.getElementById("launchFailConfirmBox");
  const foot = document.getElementById("launchFailFoot");
  const execBtn = document.getElementById("btnExecLaunchFix");
  if (execBtn) {
    execBtn.disabled = false;
    execBtn.classList.remove("is-busy");
    execBtn.textContent = "确认";
  }
  if (box) box.style.display = show ? "block" : "none";
  if (foot) foot.style.display = show ? "none" : "flex";
}

function runLaunchFailHelper() {
  const sid = _launchFailCtx.slotId;
  const h = _launchFailCtx.helperAction;
  closeModal("launchFailModal");
  if (h === "edit_slot" && sid) openSlotModal(sid);
  else if (h === "goto_cleanup") jumpToSlotCleanup(sid, "host");
}

async function execLaunchFailureFix() {
  const { slotId: sid, actionKind, fixAction } = _launchFailCtx;
  if (!sid) return;
  const execBtn = document.getElementById("btnExecLaunchFix");
  const cancelBtn = document.getElementById("btnCancelLaunchFix");
  if (execBtn) {
    execBtn.disabled = true;
    execBtn.classList.add("is-busy");
    execBtn.innerHTML = `<span class="btn-spin"></span><span>修复中…</span>`;
  }
  if (cancelBtn) cancelBtn.disabled = true;

  try {
    if (fixAction === "apply_firewall") {
      closeModal("launchFailModal");
      const slot = findSlotById(sid);
      const isMac = Boolean(STATE.data && STATE.data.platform === "macos");
      openFirewallPrompt(sid, {
        reason: `「${slot ? slot.name : sid}」需要先施加独立防火墙死锁。确认允许 ${isMac ? "macOS 管理员授权" : "Windows UAC"} 后将自动续跑启动。`,
        nextAction: actionKind === "cli" ? "launch_cli" : "start_desktop",
      });
      return;
    }
    if (fixAction === "auto_prepare") {
      closeModal("launchFailModal");
      await runAutoPrepareSlot(sid);
      return;
    }
    if (fixAction === "download_cli") {
      closeModal("launchFailModal");
      await downloadCliTemplate();
      return;
    }
    if (fixAction === "unlock_restart") {
      closeModal("launchFailModal");
      await unlockAndRestartSlot(sid);
      return;
    }
    if (fixAction === "open_fp_settings") {
      closeModal("launchFailModal");
      await openFingerprintModal(sid);
      return;
    }
    if (fixAction === "stop_and_retry") {
      await api("/api/slot/stop", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
      await refreshAll();
      closeModal("launchFailModal");
      toast("已释放残留端口，正在重新尝试启动…");
      if (actionKind === "browser") await openIsolatedBrowser(sid);
      else if (actionKind === "desktop") await startDesktop(sid, false);
      else if (actionKind === "cli") launchCliPrompt(sid, false);
      return;
    }

    // Default safe repair: stop stale slot procs -> auto_fix (heal settings + flush DNS + unlock non-leak lock) -> 6-dim check
    await api("/api/slot/stop", { method: "POST", body: JSON.stringify({ slot_id: sid }) }).catch(() => {});
    const af = await api("/api/slot/auto_fix", {
      method: "POST",
      body: JSON.stringify({ slot_id: sid, fix_firewall: false, fix_tz: false, flush_dns: true }),
    });
    const chk = await api("/api/slot/check", { method: "POST", body: JSON.stringify({ slot_id: sid, unlock: false }) }).catch(() => null);
    await refreshAll();
    const g = chk && chk.gate;
    if (g && g.ok) {
      closeModal("launchFailModal");
      toast(`一键修复完成且 6 维门禁已全绿 (${g.passed}/${g.total}) ✅，正在重新启动…`);
      if (actionKind === "browser") await openIsolatedBrowser(sid);
      else if (actionKind === "desktop") await startDesktop(sid, false);
      else if (actionKind === "cli") launchCliPrompt(sid, false);
    } else {
      const fixedCnt = (af && af.fixed ? af.fixed.length : 0);
      const failSummary = g && g.dims ? g.dims.filter(d => !d.ok).map(d => `${d.title}: ${d.summary}`).join("；") : ((af && af.errors && af.errors[0]) || "请检查节点是否连通");
      toast(`已修复 ${fixedCnt} 项，但仍有未通过项：${failSummary}`, true);
      document.getElementById("launchFailRaw").textContent = failSummary;
      toggleLaunchFixConfirm(false);
    }
  } catch (e) {
    toast("一键修复执行失败：" + e.message, true);
    toggleLaunchFixConfirm(false);
  } finally {
    if (cancelBtn) cancelBtn.disabled = false;
  }
}

async function startDesktop(sid, skipFwPrompt = false) {
  const s = findSlotById(sid);
  if (getSlotBusy(s)) return;
  const isMac = Boolean(STATE.data && STATE.data.platform === "macos");
  if (!skipFwPrompt && s && !s.runtime.running && s.exe_ready && s.firewall && !s.firewall.ok) {
    openFirewallPrompt(sid, {
      reason: `启动「${s.name}」桌面端前需要先施加防火墙死锁。确认并允许 ${isMac ? "macOS 管理员授权" : "Windows UAC 弹窗"} 后，SBClaude 将自动为你启动桌面端。`,
      nextAction: "start_desktop",
    });
    return;
  }
  const alreadyRunning = Boolean(s && s.runtime && s.runtime.running);
  if (!alreadyRunning) setSlotBusy(sid, "desktop", "正在校验 6 维门禁并打开 Claude 桌面端…");
  try {
    const r = await api("/api/slot/start", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast(r.message || "已安全启动 ✅");
    if (!r.starting) setSlotBusy(sid, null);
    await refreshAll();
  } catch (e) {
    setSlotBusy(sid, null);
    toast(e.message, true);
    openLaunchFailureModal(sid, "desktop", e.message);
  }
}
async function stopSlot(sid) {
  setSlotBusy(sid, "stop", "正在安全停止本槽位全部受保护进程…");
  try {
    await api("/api/slot/stop", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast("已安全停止该槽位进程");
    await refreshAll();
  } catch (e) { toast(e.message, true); }
  finally { setSlotBusy(sid, null); }
}
let _cliTargetSlotId = "";
function launchCliPrompt(sid, skipFwPrompt = false) {
  const s = findSlotById(sid);
  const isMac = Boolean(STATE.data && STATE.data.platform === "macos");
  if (s && !s.cli_ready && !(STATE.data && STATE.data.cli_template && STATE.data.cli_template.ready)) {
    toast("尚未下载官方 Claude Code CLI 母版，请先在「概览台」底部下载/更新命令行（仅付费账号按需使用）", true);
    return;
  }
  if (!skipFwPrompt && s && s.firewall && !s.firewall.ok) {
    openFirewallPrompt(sid, {
      reason: `启动「${s.name}」付费 Claude Code CLI 前需要先施加防火墙死锁。确认并允许 ${isMac ? "macOS 管理员授权" : "Windows UAC 弹窗"} 后，将自动打开终端启动窗。`,
      nextAction: "launch_cli",
    });
    return;
  }
  _cliTargetSlotId = sid;
  const inp = document.getElementById("fCliCwd");
  if (inp) inp.value = STATE.inputs.cliCwd || "";
  openModal("cliModal");
  setTimeout(() => { if (inp) inp.focus(); }, 60);
}
async function submitCliLaunchModal() {
  const sid = _cliTargetSlotId;
  if (!sid) return;
  const btn = document.getElementById("btnConfirmCli");
  const cwd = (document.getElementById("fCliCwd").value || "").trim();
  STATE.inputs.cliCwd = cwd;
  const prevBtnHtml = btn.innerHTML;
  try {
    btn.disabled = true;
    btn.classList.add("is-busy");
    btn.innerHTML = `<span class="btn-spin"></span><span>正在启动终端…</span>`;
    setSlotBusy(sid, "cli", "正在拉起隔离代理并打开付费 CLI 终端…");
    const r = await api("/api/slot/launch_cli", { method: "POST", body: JSON.stringify({ slot_id: sid, cwd }) });
    closeModal("cliModal");
    toast(`已启动受保护 CLI 终端（${r.cli_exe}）✅`);
    await refreshAll();
  } catch (e) {
    closeModal("cliModal");
    toast(e.message, true);
    openLaunchFailureModal(sid, "cli", e.message);
  }
  finally {
    btn.disabled = false;
    btn.classList.remove("is-busy");
    btn.innerHTML = prevBtnHtml;
    setSlotBusy(sid, null);
  }
}
async function openDataRootDir() {
  try { await api("/api/env/open_data_dir", { method: "POST", body: "{}" }); toast("已打开 SBClaude 数据根目录 📁"); }
  catch (e) { toast(e.message, true); }
}
let _fpModalState = { slotId: "", info: null, pendingResetMode: "", showSwapBox: false, busyPurity: false };

async function openIsolatedBrowser(sid) {
  if (getSlotBusy(findSlotById(sid))) return;
  setSlotBusy(sid, "browser", "正在校验出口、注入系统自适应指纹并打开浏览器…");
  toast("正在校验专属出口、配置系统自适应指纹并打开 ip.net.coffee...");
  try {
    const r = await api("/api/slot/open_browser", {
      method: "POST",
      body: JSON.stringify({ slot_id: sid, url: "https://ip.net.coffee" }),
    });
    toast(r.message || "已启动指纹浏览器并打开 ip.net.coffee ✅");
    await refreshAll();
  } catch (e) {
    toast(e.message, true);
    openLaunchFailureModal(sid, "browser", e.message);
  }
  finally { setSlotBusy(sid, null); }
}

async function runSlotPurityCheck(sid, fromModal = false) {
  const target = sid || _fpModalState.slotId || (activeSlot() && activeSlot().id);
  if (!target) return;
  STATE.checkingSlotId = target;
  if (fromModal) { _fpModalState.busyPurity = true; renderFingerprintModal(); }
  else { renderCurrentView(); }
  toast("正在经专属代理检测 IP 机房/代理纯净度与 claude.ai Cloudflare 拦截状态...");
  try {
    const r = await api("/api/slot/purity_check", {
      method: "POST",
      body: JSON.stringify({ slot_id: target }),
    });
    toast(`${r.grade_label}（${r.measured_ip} · ${r.ms}ms）`, r.grade !== "clean");
    if (fromModal) {
      _fpModalState.busyPurity = false;
      await reloadFingerprintModal();
    }
    await refreshAll(true);
  } catch (e) {
    toast("纯净度排雷失败：" + e.message, true);
    if (fromModal) { _fpModalState.busyPurity = false; renderFingerprintModal(); }
  } finally {
    if (STATE.checkingSlotId === target) STATE.checkingSlotId = null;
    renderCurrentView();
  }
}

async function openFingerprintModal(sid) {
  _fpModalState = { slotId: sid, info: null, pendingResetMode: "", showSwapBox: false, busyPurity: false };
  const body = document.getElementById("fpProfileBody");
  if (body) body.innerHTML = `<div class="card-sub" style="padding:18px 0">正在读取本账号指纹档案...</div>`;
  openModal("fpModal");
  await reloadFingerprintModal();
}

async function reloadFingerprintModal() {
  const sid = _fpModalState.slotId;
  if (!sid) return;
  try {
    const info = await api("/api/slot/fingerprint?slot_id=" + encodeURIComponent(sid));
    _fpModalState.info = info;
    renderFingerprintModal();
  } catch (e) {
    const body = document.getElementById("fpProfileBody");
    if (body) body.innerHTML = `<div class="callout err">读取指纹档案失败：${esc(e.message)}</div>`;
  }
}

function renderFingerprintModal() {
  const info = _fpModalState.info;
  const body = document.getElementById("fpProfileBody");
  if (!info || !body) return;
  const fp = info.fingerprint || {};
  const geo = info.geo || {};
  const lp = info.last_purity || null;
  const browsers = info.available_browsers || [];
  const standby = info.standby_ips || [];
  const curPref = fp.browser_pref || "auto";
  const curMode = fp.fp_mode || "stealth_native";
  const pending = _fpModalState.pendingResetMode;

  const pGrade = (lp && lp.grade) || geo.purity || "unknown";
  const pLabel = (lp && lp.grade_label) || geo.purity_label || "尚未做机房/CF 排雷";
  const pIsp = (lp && lp.geo && lp.geo.isp) || geo.isp || "";
  const pSub = lp
    ? `${lp.anthropic_detail || ""} · 检于 ${lp.checked_at || ""}`
    : (pIsp ? `ISP：${pIsp} · 点击右侧在注册前自动检测机房/代理标记与 claude.ai CF 拦截` : "点击右侧一键排雷：自动检查机房/代理标记及 claude.ai 是否弹 CF 盾");

  document.getElementById("fpModalTitle").textContent = `🛡️ 指纹浏览器与注册排雷 · ${info.slot_name || info.slot_id}`;
  document.getElementById("fpModalSub").textContent = `绑定出口 ${info.expected_exit_ip} · 启动仅打开 ip.net.coffee 验收，不自动打开 claude.ai（浏览器流量已纳入实时防漏抓流）`;

  const browserOpts = [
    `<option value="auto" ${curPref === "auto" ? "selected" : ""}>自动推荐（优先 Chrome / Edge）</option>`,
    ...browsers.map(b => `<option value="${esc(b.id)}" ${curPref === b.id ? "selected" : ""}>${esc(b.label)}（独立沙箱，不串日常配置）</option>`),
  ].join("");

  const poolOpts = standby.length
    ? `<option value="">-- 从备用静态住宅 IP 池快速选择 (${standby.length} 条可用) --</option>` +
      standby.map(it => `<option value="${esc(it.id)}">${esc(it.label)} (${esc(it.expected_exit_ip)} · ${esc(it.tz)})</option>`).join("")
    : `<option value="">（备用池暂无可用 IP，请在下方直接粘贴新代理）</option>`;

  body.innerHTML = `
    <div class="purity-bar ${pGrade === "clean" || pGrade === "warn" || pGrade === "risk" ? pGrade : ""}">
      <div style="flex:1;min-width:220px">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <strong style="font-size:13px">出口纯净度：${esc(pLabel)}</strong>
          ${pIsp ? `<span class="badge">${esc(pIsp)}</span>` : ""}
          ${(lp && lp.geo && lp.geo.hosting) || geo.hosting ? `<span class="badge rose">机房 Hosting</span>` : ""}
          ${(lp && lp.geo && lp.geo.proxy) || geo.proxy ? `<span class="badge rose">Proxy 标记</span>` : ""}
        </div>
        <div class="card-sub" style="margin-top:3px">${esc(pSub)}</div>
        ${lp && lp.warnings && lp.warnings.length ? `<div style="margin-top:4px;font-size:11.5px;color:#B91C1C">${lp.warnings.map(w => "• " + esc(w)).join("<br/>")}</div>` : ""}
      </div>
      <button type="button" class="btn sm ${pGrade === "clean" ? "teal" : "blue"}" onclick="runSlotPurityCheck('${esc(info.slot_id)}', true)" ${_fpModalState.busyPurity ? "disabled" : ""}>
        ${_fpModalState.busyPurity ? "排雷检测中..." : "🧪 注册前排雷检测"}
      </button>
    </div>

    <div class="callout warn" style="margin-bottom:12px">
      <div><strong>💳 升级订阅 / Stripe 付款红线：</strong>切勿在 Claude 桌面端内直接点「Upgrade / 升级」（会跳宿主机默认浏览器导致跨 IP 串流）；请务必在本指纹浏览器（或绑定本槽位本地端口的 AdsPower）内手动打开 <code>claude.ai</code> 完成付费，全程可在概览台看到 <code>stripe.com</code> 绿色命中当前住宅 IP。</div>
    </div>

    <div class="field" style="margin-bottom:12px">
      <label>指纹防护模式（推荐默认「真机零穿帮」，杜绝主线程与 WebWorker 参数矛盾）</label>
      <div class="seg-2">
        <button type="button" class="seg-btn ${curMode === "stealth_native" ? "active" : ""}" onclick="setFpMode('stealth_native')">
          <strong>真机零穿帮（推荐默认）</strong>
          <span>主线程=Worker 零矛盾 · 屏蔽电池/网络/设备枚举 + Blink 时区坐标对齐</span>
        </button>
        <button type="button" class="seg-btn ${curMode === "multi_spoof" ? "active" : ""}" onclick="setFpMode('multi_spoof')">
          <strong>多号差异化（含 Worker 同步）</strong>
          <span>叠加同系统显卡/屏幕/Canvas/Audio 差异并同步 Blob Worker</span>
        </button>
      </div>
    </div>

    <div class="fp-grid">
      <div class="fp-kv">
        <div class="fp-k">宿主机自适应平台 / 当前模式</div>
        <div class="fp-v">${esc(fp.os_label || "")} <span class="mono" style="color:var(--muted)">(${esc(fp.platform || "")})</span></div>
      </div>
      <div class="fp-kv">
        <div class="fp-k">持久化指纹种子 / 浏览器数据占用</div>
        <div class="fp-v mono">#${esc(fp.seed_hex || "")} · browser-data ${Number(info.browser_data_mb || 0).toFixed(1)} MB ${info.browser_running ? `<span class="badge teal">运行中</span>` : ""}</div>
      </div>
      <div class="fp-kv wide">
        <div class="fp-k">${curMode === "stealth_native" ? "硬件指纹策略（真机一致，零穿帮）" : "独立 WebGL 渲染显卡（同系统真实显卡池）"}</div>
        <div class="fp-v mono" style="font-size:11.5px">${curMode === "stealth_native" ? "沿用宿主机真实 WebGL / CPU / 屏幕参数（主线程与 WebWorker 100% 一致），仅隔离 IP/DNS/WebRTC/时区/语言/坐标/Cookie/设备枚举" : esc(fp.webgl_renderer || "")}</div>
      </div>
      <div class="fp-kv">
        <div class="fp-k">窗口尺寸 · ${curMode === "stealth_native" ? "硬件策略" : "逻辑屏幕 / CPU·内存"}</div>
        <div class="fp-v mono">${curMode === "stealth_native" ? `${fp.window_width}×${fp.window_height} · 原生真机` : `${fp.screen_width}×${fp.screen_height} @${fp.device_pixel_ratio}x · ${fp.hardware_concurrency}核/${fp.device_memory}GB`}</div>
      </div>
      <div class="fp-kv">
        <div class="fp-k">Blink 原生对齐时区 · 语言 · 坐标</div>
        <div class="fp-v mono" style="font-size:11.5px">${esc(fp.timezone || "")} · ${esc(fp.locale || "")} (${fp.latitude}, ${fp.longitude})</div>
      </div>
    </div>

    <div class="form-grid-2" style="align-items:end">
      <div class="field" style="margin-bottom:0">
        <label>本槽位选用的本机浏览器内核（平时用 Chrome 可选 Edge 方便区分窗口）</label>
        <select id="fFpBrowserPref" onchange="saveFpBrowserPref(this.value)">${browserOpts}</select>
      </div>
      <div class="action-bar" style="justify-content:flex-end">
        <button type="button" class="btn sm soft" onclick="regenerateFpSeedOnly()">🎲 仅重摇新指纹种子</button>
      </div>
    </div>

    <div class="fp-reset-box">
      <div>
        <strong style="font-size:13px;color:var(--claude-deep)">🧹 注册失败一键清空重来</strong>
        <div class="card-sub">精准关闭本槽位浏览器、清空全部 Cookie/缓存/LocalStorage 并重摇新指纹（绝不碰你的日常浏览器和其他账号）。</div>
      </div>
      <div class="action-bar" style="margin-top:10px">
        <button type="button" class="btn sm danger-soft" onclick="askFpResetConfirm('wipe')">🧹 一键清空数据并换新指纹</button>
        <button type="button" class="btn sm blue" onclick="askFpResetConfirm('relaunch')">🔄 清空换新并立即打开 ip.net.coffee</button>
        ${!info.logged_in
          ? `<button type="button" class="btn sm soft" onclick="toggleSwapIpPanel()">🌐 怀疑脏 IP？换新 IP 清零重试</button>`
          : `<span class="badge teal" title="已登录老号锁定出口 IP，杜绝串号风险">🔒 已登录 · 出口 IP 已硬锁</span>`}
      </div>
      ${pending ? `<div class="fp-reset-confirm">
        <div><strong>二次确认：</strong>将精准关闭本槽位指纹浏览器，彻底清空 <code>slots/${esc(info.slot_id)}/browser-data/</code> 并重新生成新指纹${pending === "relaunch" ? "，随后立即启动并打开 ip.net.coffee" : ""}。不会触碰你的日常 Chrome/Edge 或其他槽位。</div>
        <div class="action-bar">
          <button type="button" class="btn xs danger-soft" id="btnConfirmFpReset" onclick="executeFpReset(${pending === "relaunch" ? "true" : "false"})">确认${pending === "relaunch" ? "清空并重启" : "清空并换新指纹"}</button>
          <button type="button" class="btn xs ghost" onclick="cancelFpResetConfirm()">取消</button>
        </div>
      </div>` : ""}
    </div>

    ${(!info.logged_in && _fpModalState.showSwapBox) ? `<div class="fp-swap-box">
      <strong style="font-size:13px;display:block;margin-bottom:6px">🔄 未登录槽位 · 一键换新 IP + 清空浏览器重试</strong>
      <div class="card-sub" style="margin-bottom:10px">仅对从未登录过的槽位开放（已登录老号一律锁死防串号）。换绑后自动清空旧 Cookie、对齐新时区坐标并重摇指纹。</div>
      <div class="field">
        <label>方式 1：直接从备用静态住宅 IP 池选取（选后可直接点击下方执行）</label>
        <select id="fSwapPoolId">${poolOpts}</select>
      </div>
      <div class="form-grid-2">
        <div class="field">
          <label>方式 2：或粘贴新代理（IP/域名:端口:用户:密码、协议链接或节点 YAML）</label>
          <textarea id="fSwapUpstream" rows="3" placeholder="1.2.3.5:10800:user:pass、单行协议链接或 Clash 节点 YAML"></textarea>
        </div>
        <div class="field">
          <label>接入模式</label>
          <select id="fSwapMode">
            <option value="mihomo">独立轻量 Mihomo</option>
            <option value="bridge">内置零依赖桥接</option>
          </select>
        </div>
      </div>
      <div class="form-grid-2">
        <div class="field">
          <label>新出口公网 IP（使用方式 2 时先点实测）</label>
          <div class="input-with-btn">
            <input id="fSwapExitIp" placeholder="点右侧自动实测填入" />
            <button type="button" class="btn sm soft" id="btnSwapDetect" onclick="detectSwapExitIp()">实测新出口</button>
          </div>
        </div>
        <div class="field">
          <label>新出口时区（自动识别）</label>
          <input id="fSwapTz" placeholder="America/Los_Angeles" />
        </div>
      </div>
      <div class="action-bar">
        <button type="button" class="btn sm primary" id="btnSwapGo" onclick="executeSwapIpRetry(true)">🔄 换新 IP + 清零并打开 ip.net.coffee</button>
        <button type="button" class="btn sm soft" id="btnSwapGoOnly" onclick="executeSwapIpRetry(false)">仅换新 IP 并清零</button>
        <button type="button" class="btn sm ghost" onclick="toggleSwapIpPanel()">收起</button>
      </div>
    </div>` : ""}
  `;
}

function askFpResetConfirm(mode) { _fpModalState.pendingResetMode = mode; renderFingerprintModal(); }
function cancelFpResetConfirm() { _fpModalState.pendingResetMode = ""; renderFingerprintModal(); }
function toggleSwapIpPanel() { _fpModalState.showSwapBox = !_fpModalState.showSwapBox; renderFingerprintModal(); }

async function setFpMode(mode) {
  if (!_fpModalState.slotId) return;
  try {
    const r = await api("/api/slot/fingerprint/update", {
      method: "POST",
      body: JSON.stringify({ slot_id: _fpModalState.slotId, fp_mode: mode }),
    });
    toast(r.message || "已切换指纹模式 ✅");
    await reloadFingerprintModal();
    refreshAll(true);
  } catch (e) { toast(e.message, true); }
}

async function detectSwapExitIp() {
  const btn = document.getElementById("btnSwapDetect");
  const mode = (document.getElementById("fSwapMode") || {}).value || "mihomo";
  const upstream_raw = trimYamlPreserveIndent((document.getElementById("fSwapUpstream") || {}).value);
  if (!upstream_raw) return toast("请先粘贴新代理配置", true);
  try {
    if (btn) { btn.disabled = true; btn.textContent = "探测中..."; }
    const r = await api("/api/slot/detect_ip", { method: "POST", body: JSON.stringify({ mode, upstream_raw }) });
    document.getElementById("fSwapExitIp").value = r.ip || "";
    if (r.geo && r.geo.timezone) document.getElementById("fSwapTz").value = r.geo.timezone;
    const cc = String((r.geo && (r.geo.countryCode || r.geo.country)) || "").toUpperCase();
    const pLbl = (r.geo && r.geo.purity_label) ? ` · ${r.geo.purity_label}` : "";
    if (r.blocked_region) {
      toast(`⚠️ 警告：实测新出口 ${r.ip} 位于 Claude 受限地区 (${cc || "受限"})，切勿换用！`, true);
    } else {
      toast(`新出口实测成功：${r.ip} (${cc || "OK"}${pLbl}) ✅`, Boolean(r.geo && r.geo.purity !== "clean"));
    }
  } catch (e) { toast("新出口探测失败：" + e.message, true); }
  finally { if (btn) { btn.disabled = false; btn.textContent = "实测新出口"; } }
}

async function executeSwapIpRetry(relaunch) {
  const sid = _fpModalState.slotId;
  if (!sid) return;
  const pool_id = ((document.getElementById("fSwapPoolId") || {}).value || "").trim();
  const payload = { slot_id: sid, relaunch: Boolean(relaunch) };
  if (pool_id) {
    payload.pool_id = pool_id;
  } else {
    payload.mode = (document.getElementById("fSwapMode") || {}).value || "mihomo";
    payload.upstream_raw = trimYamlPreserveIndent((document.getElementById("fSwapUpstream") || {}).value);
    payload.expected_exit_ip = ((document.getElementById("fSwapExitIp") || {}).value || "").trim();
    payload.tz = ((document.getElementById("fSwapTz") || {}).value || "").trim();
    if (!payload.upstream_raw || !payload.expected_exit_ip) {
      return toast("请选择备用池 IP，或粘贴新代理并先点「实测新出口」", true);
    }
  }
  const btn = document.getElementById("btnSwapGo");
  const btnOnly = document.getElementById("btnSwapGoOnly");
  if (btn) btn.disabled = true;
  if (btnOnly) btnOnly.disabled = true;
  try {
    const r = await api("/api/slot/swap_ip_retry", { method: "POST", body: JSON.stringify(payload) });
    _fpModalState.showSwapBox = false;
    toast(r.message || "已换新 IP 并清零重试 ✅");
    await reloadFingerprintModal();
    await refreshAll(true);
  } catch (e) { toast("换 IP 重试失败：" + e.message, true); }
  finally { if (btn) btn.disabled = false; if (btnOnly) btnOnly.disabled = false; }
}

async function saveFpBrowserPref(pref) {
  if (!_fpModalState.slotId) return;
  try {
    const r = await api("/api/slot/fingerprint/update", {
      method: "POST",
      body: JSON.stringify({ slot_id: _fpModalState.slotId, browser_pref: pref }),
    });
    toast(r.message || "已保存浏览器内核偏好 ✅");
    await reloadFingerprintModal();
  } catch (e) { toast(e.message, true); }
}

async function regenerateFpSeedOnly() {
  if (!_fpModalState.slotId) return;
  try {
    const r = await api("/api/slot/fingerprint/update", {
      method: "POST",
      body: JSON.stringify({ slot_id: _fpModalState.slotId, regenerate: true }),
    });
    toast(r.message || "已生成全新同系统指纹 ✅");
    await reloadFingerprintModal();
    refreshAll(true);
  } catch (e) { toast(e.message, true); }
}

async function executeFpReset(relaunch) {
  const sid = _fpModalState.slotId;
  if (!sid) return;
  const btn = document.getElementById("btnConfirmFpReset");
  if (btn) { btn.disabled = true; btn.textContent = relaunch ? "清空中并启动..." : "正在清空..."; }
  try {
    const r = await api("/api/slot/fingerprint/reset", {
      method: "POST",
      body: JSON.stringify({ slot_id: sid, relaunch: Boolean(relaunch) }),
    });
    _fpModalState.pendingResetMode = "";
    toast(r.message || "已清空并换新指纹 ✅");
    await reloadFingerprintModal();
    refreshAll(true);
  } catch (e) {
    toast("清空重来失败：" + e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = "重试确认"; }
  }
}

async function launchFpFromModal() {
  const sid = _fpModalState.slotId;
  if (!sid) return;
  const btn = document.getElementById("btnFpLaunch");
  if (btn) btn.disabled = true;
  try {
    await openIsolatedBrowser(sid);
    await reloadFingerprintModal();
  } finally {
    if (btn) btn.disabled = false;
  }
}
async function openAdsPower(sid) {
  try { const r = await api("/api/slot/open_adspower", { method: "POST", body: JSON.stringify({ slot_id: sid }) }); if (r.proxy) navigator.clipboard.writeText(r.proxy).catch(() => {}); toast(r.message || "已触发 AdsPower"); }
  catch (e) { toast(e.message, true); }
}
async function checkSlot(sid, unlock = false) {
  STATE.checkingSlotId = sid;
  renderCurrentView();
  toast(unlock ? "正在执行 6 维复检并尝试解锁..." : "正在执行 6 维门禁实测...");
  try { const r = await api("/api/slot/check", { method: "POST", body: JSON.stringify({ slot_id: sid, unlock }) }); const g = r.gate; toast(g.ok ? `6 维门禁全绿通过 (${g.passed}/${g.total}) ✅` : `门禁未通过 (${g.passed}/${g.total})`, !g.ok); await refreshAll(); }
  catch (e) { toast(e.message, true); }
  finally { if (STATE.checkingSlotId === sid) STATE.checkingSlotId = null; renderCurrentView(); }
}
async function runDeepAudit(sid) {
  const target = sid || (activeSlot() && activeSlot().id);
  if (!target) return toast("请先创建账号槽位", true);
  STATE.checkingSlotId = target;
  renderCurrentView();
  toast("正在运行 11 项深度防泄漏体检...");
  try { const r = await api("/api/slot/audit", { method: "POST", body: JSON.stringify({ slot_id: target }) }); const a = r.audit; toast(`11 项深度体检完成：${a.passed}/${a.total}`, !a.ok); STATE.netSubTab = "monitor"; switchView("network"); await refreshAll(); }
  catch (e) { toast(e.message, true); }
  finally { if (STATE.checkingSlotId === target) STATE.checkingSlotId = null; renderCurrentView(); }
}
async function applyFirewall(sid) {
  const isMac = Boolean(STATE.data && STATE.data.platform === "macos");
  toast(isMac ? "正在生成 macOS PF 终端启用命令..." : "正在施加内核级数学补集防火墙死锁（Windows 请允许 UAC 弹窗）...");
  try { const r = await api("/api/slot/firewall", { method: "POST", body: JSON.stringify({ slot_id: sid }) }); if (r.manual_cmd) { copyText(r.manual_cmd, "已复制 macOS PF 启用命令 ✅"); alert(r.message); } else { toast("内核级防火墙死锁施加完成 ✅"); } refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function removeFirewall(sid) {
  if (!confirm("确认移除该槽位的防火墙死锁规则？（移除后启动将被拦截，需重新施加才可启动）")) return;
  try { const r = await api("/api/slot/firewall_remove", { method: "POST", body: JSON.stringify({ slot_id: sid }) }); if (r.manual_cmd) { copyText(r.manual_cmd, "已复制 macOS PF 移除命令 ✅"); alert(r.message); } else { toast("已移除当前槽位的防火墙规则"); } refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function refreshSlotQuota(sid) {
  STATE.busyQuotaSlots.add(sid); renderCurrentView();
  try { const r = await api("/api/slot/refresh_quota", { method: "POST", body: JSON.stringify({ slot_id: sid }) }); toast(r.message || "已刷新额度"); await refreshAll(); }
  catch (e) { toast("刷新额度失败：" + e.message, true); }
  finally { STATE.busyQuotaSlots.delete(sid); renderCurrentView(); }
}
async function openSlotFolder(sid, subdir = "") {
  try { await api("/api/slot/open_folder", { method: "POST", body: JSON.stringify({ slot_id: sid, subdir }) }); toast("已在系统文件管理器中打开独立沙箱目录 📁"); }
  catch (e) { toast(e.message, true); }
}
async function openArchiveFolder(archivePath) {
  try { await api("/api/slot/open_folder", { method: "POST", body: JSON.stringify({ archive_path: archivePath }) }); toast("已打开归档备份目录 📁"); }
  catch (e) { toast(e.message, true); }
}

function openCleanupDiskTab() {
  STATE.cleanSubTab = "disk";
  switchView("cleanup");
  setTimeout(() => {
    const el = document.getElementById("cleanup-upgrade-backups");
    if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
  }, 180);
}

async function deleteUpgradeBackup(backupPath, label, sizeMb) {
  const msg = `确认永久删除以下 Claude 升级旧版备份？\n\n项目：${label}\n释放空间：约 ${Number(sizeMb || 0).toFixed(1)} MB\n路径：${backupPath}\n\n（仅删除该旧版备份，不影响当前已安装的 Claude 与账号登录数据）`;
  if (!confirm(msg)) return;
  try {
    const r = await api("/api/disk/delete_upgrade_backups", { method: "POST", body: JSON.stringify({ paths: [backupPath] }) });
    toast(`已删除旧版备份，释放 ${Number(r.freed_mb || 0).toFixed(1)} MB ✅`);
    await fetchViewSupplements(false);
    await refreshAll(true);
  } catch (e) {
    toast("删除失败：" + e.message, true);
  }
}

async function deleteAllUpgradeBackups() {
  const dk = STATE.diskData || {};
  const list = dk.upgrade_backups || [];
  if (!list.length) return;
  const preview = list.slice(0, 8).map(it => `• ${it.kind_label || it.label}${it.version ? " (v" + it.version + ")" : ""} — ${it.size_mb} MB`).join("\n");
  const extra = list.length > 8 ? `\n... 另有 ${list.length - 8} 项` : "";
  const msg = `确认新版已使用稳定，永久清理全部 ${list.length} 份升级旧版备份（预计释放 ${Number(dk.upgrade_backups_mb || 0).toFixed(1)} MB）？\n\n${preview}${extra}\n\n（仅清理升级旧版，绝不触碰活跃账号及换号重置/残留归档）`;
  if (!confirm(msg)) return;
  try {
    const r = await api("/api/disk/delete_upgrade_backups", { method: "POST", body: JSON.stringify({ delete_all: true }) });
    toast(`已清理 ${r.count || 0} 份升级旧版备份，共释放 ${Number(r.freed_mb || 0).toFixed(1)} MB ✅`);
    await fetchViewSupplements(false);
    await refreshAll(true);
  } catch (e) {
    toast("批量清理失败：" + e.message, true);
  }
}

async function restoreUpgradeBackup(backupPath, label, ver) {
  const verTxt = ver ? ` (v${ver})` : "";
  const msg = `确认回滚至旧版备份：${label}${verTxt}？\n\n路径：${backupPath}\n\n当前版本会自动转存为新备份（不会丢失）；如回滚的是槽位副本，将先停止该槽位运行，Windows 上回滚后会自动提示刷新防火墙死锁。`;
  if (!confirm(msg)) return;
  try {
    const r = await api("/api/disk/restore_upgrade_backup", { method: "POST", body: JSON.stringify({ path: backupPath, apply_firewall: false }) });
    toast(`已成功回滚至 ${label}${verTxt} ✅`);
    await fetchViewSupplements(false);
    await refreshAll();
    if (r.needs_firewall_refresh && r.slot_id) {
      openFirewallPrompt(r.slot_id, { reason: `槽位 ${r.slot_id} 已回滚至旧版程序，请确认重新施加 Windows 防火墙死锁以确保新路径完全上锁。`, nextAction: "" });
    }
  } catch (e) {
    toast("回滚失败：" + e.message, true);
  }
}
async function setDefaultSlot(sid) {
  try { await api("/api/slot/set_default", { method: "POST", body: JSON.stringify({ slot_id: sid }) }); toast("已设为默认保护槽位 ✅"); refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function resetSlotArchive(sid) {
  if (!confirm(`确认安全归档重置槽位 ${sid}？\n登录态与会话将移入 reset-archive-* 备份目录（不会永久删除），代理与端口保持不变。`)) return;
  try { const r = await api("/api/slot/reset", { method: "POST", body: JSON.stringify({ slot_id: sid }) }); toast(`已安全归档至 ${r.archived_to || r.archive_dir || "reset-archive"} ✅`); refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function removeSlot(sid) {
  if (!confirm(`确认从列表移出槽位 ${sid}？\n磁盘上的独立文件夹 slots/${sid}/ 会完整保留不会被删除。`)) return;
  try { await api("/api/slot/remove", { method: "POST", body: JSON.stringify({ slot_id: sid }) }); if (STATE.selectedSlotId === sid) STATE.selectedSlotId = null; toast("已从列表移出（沙箱目录已安全保留）"); refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function deliverClaudeUri(sid) {
  const uri = (STATE.inputs.uriVal || "").trim();
  if (!uri) return toast("请先粘贴 claude:// 登录回调链接", true);
  try { await api("/api/slot/deliver_uri", { method: "POST", body: JSON.stringify({ slot_id: sid, uri }) }); STATE.inputs.uriVal = ""; toast("已定向投递登录回调至当前槽位 ✅"); renderCurrentView(); }
  catch (e) { toast(e.message, true); }
}
async function toggleAutostart() {
  const cur = Boolean(STATE.data && STATE.data.autostart_enabled);
  try { const r = await api("/api/autostart/toggle", { method: "POST", body: JSON.stringify({ enabled: !cur }) }); toast(r.autostart_enabled ? "已开启开机静默自启 ✅" : "已关闭开机自启"); refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function toggleStrictMode() {
  const cur = Boolean(STATE.data && STATE.data.strict_mode);
  try { const r = await api("/api/strict_mode/toggle", { method: "POST", body: JSON.stringify({ enabled: !cur }) }); toast(r.strict_mode ? "已开启严格拦截模式" : "已关闭严格拦截模式"); refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function toggleDisableCowork() {
  const cur = STATE.data ? (STATE.data.disable_cowork !== false) : true;
  if (cur && !confirm("确认关闭「默认禁用 Cowork 与宿主机浏览器桥接」？\nCowork 会启动独立虚拟机或调用宿主机浏览器，可能绕过隔离代理并增加风控风险；若仅需写代码请使用本槽位受保护 CLI 终端。")) return;
  try {
    const r = await api("/api/cowork/toggle", { method: "POST", body: JSON.stringify({ enabled: !cur }) });
    toast(r.disable_cowork ? `已开启默认禁用 Cowork 并同步 ${r.updated_slots || 0} 个槽位 ✅` : "已允许 Cowork（已生成的只读占位目录需手动移除方可使用）");
    refreshAll();
  } catch (e) { toast(e.message, true); }
}
async function emergencyKillAll() {
  if (!confirm("确认立即触发紧急拉闸？将强杀所有运行中的受保护桌面端/CLI 并锁定全部槽位。")) return;
  try { const r = await api("/api/emergency/kill_all", { method: "POST", body: "{}" }); toast(`紧急拉闸完成，已锁定 ${(r.locked_slots || []).length} 个槽位 🔒`); refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function runSafeUpgrade() {
  if (!confirm("确认执行一键安全升级全部槽位？将经当前槽位独立代理检查官方新版、验签下载、停机同步全部槽位副本并自动重锁防火墙。")) return;
  const cur = activeSlot();
  try {
    await api("/api/upgrade/safe", { method: "POST", body: JSON.stringify({ proxy_slot_id: cur ? cur.id : "", sync_all: true }) });
    toast("安全升级任务已启动，正在实时同步进度...");
    await refreshAll();
    scheduleNextPoll();
  } catch (e) { toast(e.message, true); }
}
async function downloadDesktopTemplate() {
  const cur = activeSlot();
  try {
    await api("/api/template/download", { method: "POST", body: JSON.stringify(cur ? { slot_id: cur.id } : {}) });
    toast("已开始经专属代理安全下载官方桌面版母版...");
    await refreshAll();
    scheduleNextPoll();
  } catch (e) { toast(e.message, true); }
}
async function downloadCliTemplate() {
  const cur = activeSlot();
  try {
    await api("/api/cli/download", { method: "POST", body: JSON.stringify(cur ? { slot_id: cur.id } : {}) });
    toast("已开始经专属代理安全下载官方 Claude Code CLI...");
    await refreshAll();
    scheduleNextPoll();
  } catch (e) { toast(e.message, true); }
}
async function rebuildSlotDesktop(sid) {
  setSlotBusy(sid, "sync", "正在同步桌面版独立锁墙副本…");
  try {
    await api("/api/slot/rebuild", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast("已同步最新桌面版副本 ✅");
    await refreshAll();
    const s = findSlotById(sid);
    if (STATE.data && STATE.data.platform === "windows" && s && !s.firewall.ok) {
      openFirewallPrompt(sid, { reason: `桌面端副本已同步到「${s.name}」，请点击确认立即弹出 Windows 管理员授权施加防火墙死锁。` });
    }
  } catch (e) { toast(e.message, true); }
  finally { setSlotBusy(sid, null); }
}
async function syncSlotCli(sid) {
  try {
    await api("/api/slot/sync_cli", { method: "POST", body: JSON.stringify({ slot_id: sid }) });
    toast("已同步付费 Claude Code CLI 隔离副本 ✅");
    await refreshAll();
    const s = findSlotById(sid);
    if (STATE.data && STATE.data.platform === "windows" && s && !s.firewall.ok) {
      openFirewallPrompt(sid, { reason: `付费 CLI 隔离副本已同步到「${s.name}」，请点击确认重新施加防火墙死锁以覆盖新的 CLI 程序。` });
    }
  } catch (e) { toast(e.message, true); }
}
async function archiveSelectedResidue() {
  const paths = Array.from(document.querySelectorAll(".res-chk:checked")).map(x => x.value);
  if (!paths.length) return toast("请先勾选要安全归档的残留项", true);
  if (!confirm(`将把选中的 ${paths.length} 处旧残留安全移入 cleanup-archive-* 备份目录（绝不永久删除），确认继续？`)) return;
  try {
    const r = await api("/api/env/archive_residue", { method: "POST", body: JSON.stringify({ paths }) });
    const moved = (r.moved || []).length;
    const errs = r.errors || [];
    toast(errs.length ? `已归档 ${moved} 处，另有 ${errs.length} 处失败（${errs[0]}）` : `已安全归档 ${moved} 处残留 ✅`, errs.length > 0);
    await refreshAll();
  } catch (e) { toast(e.message, true); }
}
async function createShortcuts(takeover) {
  try { await api("/api/env/create_shortcuts", { method: "POST", body: JSON.stringify({ takeover_unprotected: Boolean(takeover) }) }); toast(takeover ? "已生成安全入口并备份接管旧快捷方式 ✅" : "安全桌面快捷方式已生成 ✅"); fetchViewSupplements(false); }
  catch (e) { toast(e.message, true); }
}
async function bindClaudeUri() {
  try { await api("/api/env/bind_uri", { method: "POST", body: "{}" }); toast("已安全绑定 claude:// 智能路由协议 ✅"); fetchViewSupplements(false); }
  catch (e) { toast(e.message, true); }
}

function syncPendingUriUI(d) {
  const bar = document.getElementById("pendingUriBar");
  const modal = document.getElementById("pendingUriModal");
  const p = d && d.pending_uri;
  if (!p || !p.id) {
    if (bar) { bar.style.display = "none"; bar.innerHTML = ""; }
    if (modal && modal.classList.contains("open")) closeModal("pendingUriModal");
    STATE.dismissedPendingUriModalId = null;
    return;
  }
  const recSlot = p.recommended_slot_id ? findSlotById(p.recommended_slot_id) : null;
  if (bar) {
    bar.style.display = "flex";
    bar.innerHTML = `
      <div class="pending-uri-bar-text">
        <strong>🔗 收到待确认的 <code>claude://</code> 登录回调</strong>
        <span class="mono" style="opacity:.85">${esc(p.uri_preview || "claude://[已脱敏]")}</span>
        ${recSlot ? `<span class="tag ok">推荐：${esc(recSlot.name)}</span>` : ""}
        <span class="tag neutral">剩余 ${esc(String(p.expires_in_sec || 0))}s</span>
      </div>
      <div class="action-bar">
        <button type="button" class="btn sm primary" onclick="openPendingUriModal()">选择目标槽位投递</button>
        <button type="button" class="btn sm ghost" onclick="dismissPendingUri()">放弃</button>
      </div>
    `;
  }
  if (modal && modal.classList.contains("open")) {
    renderPendingUriModal();
  } else if (STATE.dismissedPendingUriModalId !== p.id) {
    openPendingUriModal();
  }
}

function openPendingUriModal() {
  renderPendingUriModal();
  openModal("pendingUriModal");
}

function minimizePendingUriModal() {
  const p = STATE.data && STATE.data.pending_uri;
  if (p && p.id) STATE.dismissedPendingUriModalId = p.id;
  closeModal("pendingUriModal");
}

function renderPendingUriModal() {
  const body = document.getElementById("pendingUriBody");
  const d = STATE.data;
  const p = d && d.pending_uri;
  if (!body || !p) return;
  const slots = (d && d.slots) || [];
  const recId = p.recommended_slot_id || "";
  const sorted = [...slots].sort((a, b) => {
    const sa = (a.id === recId ? 4 : 0) + (a.runtime && a.runtime.running ? 2 : 0) + (a.runtime && a.runtime.browser_running ? 1 : 0);
    const sb = (b.id === recId ? 4 : 0) + (b.runtime && b.runtime.running ? 2 : 0) + (b.runtime && b.runtime.browser_running ? 1 : 0);
    return sb - sa;
  });
  const busyDis = STATE.pendingUriBusy ? "disabled" : "";
  body.innerHTML = `
    <div class="callout warn" style="margin-bottom:12px">
      <div>
        <strong>防串号拦截原因：</strong>${esc(p.recommended_reason || p.reason || "检测到多槽位歧义，请手动核对目标账号后投递。")}<br/>
        <span class="mono" style="font-size:12px">${esc(p.uri_preview || "claude://[已脱敏]")}</span>
        <span class="tag neutral" style="margin-left:6px">内存暂存 · ${esc(String(p.expires_in_sec || 0))}s 后自动销毁</span>
      </div>
    </div>
    <div class="pending-slot-list">
      ${sorted.length ? sorted.map(s => {
        const isRec = s.id === recId;
        const isRun = Boolean(s.runtime && s.runtime.running);
        const isBr = Boolean(s.runtime && s.runtime.browser_running);
        const email = (s.account && s.account.email) || s.account_email || "未记录邮箱";
        return `
          <div class="pending-slot-row ${isRec ? "is-rec" : ""}">
            <div class="pending-slot-meta">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <strong>${esc(s.name)}</strong>
                <span class="mono" style="font-size:11.5px;color:var(--ink-3)">${esc(s.id)}</span>
                ${isRec ? `<span class="tag ok">⭐ 智能推荐</span>` : ""}
                ${isRun ? `<span class="tag ok">桌面端运行中</span>` : `<span class="tag neutral">桌面端未启动</span>`}
                ${isBr ? `<span class="tag blue">指纹浏览器运行中</span>` : ""}
              </div>
              <div class="card-sub" style="margin-top:3px">
                出口 IP：<span class="mono">${esc(s.expected_exit_ip || "-")}</span> · 账号：${esc(email)}
              </div>
            </div>
            <div class="action-bar">
              ${isRun
                ? `<button type="button" class="btn sm primary" ${busyDis} onclick="dispatchPendingUri('${escJs(s.id)}', false)">⚡ 立即投递到此槽位</button>`
                : `<button type="button" class="btn sm blue" ${busyDis} onclick="dispatchPendingUri('${escJs(s.id)}', true)">🛡️ 过门禁启动并投递</button>`
              }
            </div>
          </div>
        `;
      }).join("") : `<div class="card-sub">当前尚未创建任何隔离槽位，请先点击右上角「新建账号」。</div>`}
    </div>
  `;
}

async function dispatchPendingUri(sid, autoStart) {
  const p = STATE.data && STATE.data.pending_uri;
  if (!p || !p.id) return toast("待路由回调已过期，请回到浏览器重新点击登录链接", true);
  STATE.pendingUriBusy = true;
  renderPendingUriModal();
  try {
    const r = await api("/api/uri/pending_dispatch", {
      method: "POST",
      body: JSON.stringify({ slot_id: sid, pending_id: p.id, auto_start: Boolean(autoStart) }),
    });
    STATE.dismissedPendingUriModalId = null;
    closeModal("pendingUriModal");
    toast(r.message || "已精准投递 claude:// 登录回调 ✅");
    await refreshAll(false);
  } catch (e) {
    toast(e.message, true);
  } finally {
    STATE.pendingUriBusy = false;
    renderPendingUriModal();
  }
}

async function dismissPendingUri() {
  const p = STATE.data && STATE.data.pending_uri;
  try {
    await api("/api/uri/pending_dismiss", {
      method: "POST",
      body: JSON.stringify({ pending_id: p ? p.id : "" }),
    });
    STATE.dismissedPendingUriModalId = null;
    closeModal("pendingUriModal");
    toast("已销毁本次待路由 claude:// 回调");
    await refreshAll(false);
  } catch (e) {
    toast(e.message, true);
  }
}
async function syncOsTimezone(targetTz) {
  if (!confirm(`将把本机系统时区同步为 ${targetTz}（原时区会自动备份，随时可一键恢复），确认继续？`)) return;
  try { const r = await api("/api/env/sync_tz", { method: "POST", body: JSON.stringify({ target_tz: targetTz }) }); toast(`系统时区已同步：${r.before} ➔ ${r.after} ✅`); await refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function restoreOsTimezone(origTz) {
  if (!confirm(`确认将系统时区恢复回原时区 ${origTz}？`)) return;
  try { const r = await api("/api/env/restore_tz", { method: "POST", body: "{}" }); toast(`已恢复原系统时区：${r.after} ✅`); await refreshAll(); }
  catch (e) { toast(e.message, true); }
}
async function flushDnsCache() {
  try { const r = await api("/api/env/flush_dns", { method: "POST", body: "{}" }); toast(r.detail || "已刷新本机 DNS 缓存 ✅"); }
  catch (e) { toast(e.message, true); }
}
async function copyDiagnosticReport() {
  const s = activeSlot();
  const q = s ? ("?slot_id=" + encodeURIComponent(s.id)) : "";
  try { const r = await api("/api/diagnostic/export" + q); copyText(r.markdown, "已复制脱敏诊断报告（已自动打码公网 IP 且不含密码）✅"); }
  catch (e) { toast(e.message, true); }
}

applySceneBgState();
refreshAll(false).finally(() => scheduleNextPoll());
