"""OS-Adaptive Per-Slot Fingerprint Browser Engine & Zero-Dep Stealth CDP Guardian.

Key design invariants:
  - Strictly OS-adaptive (NEVER cross-OS spoof): Windows host -> real Win32 + D3D11 ANGLE GPU
    + Windows desktop screen pool; macOS host -> real MacIntel + Apple Silicon Metal GPU
    + Retina 2x screen pool.
  - Persistent per-slot profile in `slots/<id>/browser_fingerprint.json`: same account stays
    stable across launches; different accounts get distinct deterministic seeds & hardware specs.
  - Auto-aligns browser timezone, locale, and geolocation to the slot's measured exit IP via
    Blink native Emulation overrides (so a Beijing-time PC can safely run US + SG accounts in parallel).
  - Pure Python stdlib RFC6455 WebSocket CDP client:
      * Connects to loopback `127.0.0.1:<port>` only.
      * NEVER sends `--enable-automation` (`navigator.webdriver` remains `false`).
      * NEVER calls `Runtime.enable` (avoids Cloudflare Turnstile CDP detection traps).
      * Auto-attaches to all existing & future tabs/popups (`Target.setAutoAttach`).
      * Launches initially on `about:blank`, applies all overrides + `Page.addScriptToEvaluateOnNewDocument`,
        and ONLY THEN navigates to the verification URL (`https://ip.net.coffee` by default, NEVER `claude.ai`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import random
import secrets
import socket
import struct
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import platform_util

DEFAULT_CHECK_URL = "https://ip.net.coffee"
PROFILE_SCHEMA_VERSION = 2
DEFAULT_FP_MODE = "stealth_native"
ALLOWED_FP_MODES = frozenset({"stealth_native", "multi_spoof"})
FP_MODE_LABELS = {
    "stealth_native": "真机零穿帮模式 (推荐)",
    "multi_spoof": "多号差异化模式 (含 Worker 同步)",
}

# Realistic Windows Direct3D11 ANGLE WebGL hardware profiles
WIN_GPU_POOL: list[tuple[str, str]] = [
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 770 (0x00004680) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 7600 (0x00007480) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
]

WIN_SCREEN_POOL: list[tuple[int, int, int, float]] = [
    (1920, 1080, 1040, 1.0),
    (1920, 1080, 1040, 1.25),
    (2560, 1440, 1400, 1.0),
    (2560, 1440, 1400, 1.25),
    (1920, 1200, 1160, 1.0),
    (1536, 864, 824, 1.25),
]

# Realistic macOS Apple Silicon Metal ANGLE WebGL profiles
MAC_GPU_POOL: list[tuple[str, str]] = [
    ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)"),
]

MAC_SCREEN_POOL: list[tuple[int, int, int, float]] = [
    (1440, 900, 822, 2.0),
    (1512, 982, 904, 2.0),
    (1680, 1050, 972, 2.0),
    (1728, 1117, 1039, 2.0),
    (1470, 956, 878, 2.0),
]

LINUX_GPU_POOL: list[tuple[str, str]] = [
    ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 770 (ADL-S GT1), OpenGL 4.6)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5)"),
]

LINUX_SCREEN_POOL: list[tuple[int, int, int, float]] = [
    (1920, 1080, 1044, 1.0),
    (2560, 1440, 1404, 1.0),
]

COUNTRY_LOCALE_MAP: dict[str, tuple[str, list[str]]] = {
    "US": ("en-US", ["en-US", "en"]),
    "GB": ("en-GB", ["en-GB", "en"]),
    "UK": ("en-GB", ["en-GB", "en"]),
    "CA": ("en-CA", ["en-CA", "en"]),
    "AU": ("en-AU", ["en-AU", "en"]),
    "SG": ("en-SG", ["en-SG", "en"]),
    "JP": ("ja-JP", ["ja-JP", "ja", "en-US", "en"]),
    "KR": ("ko-KR", ["ko-KR", "ko", "en-US", "en"]),
    "DE": ("de-DE", ["de-DE", "de", "en-US", "en"]),
    "FR": ("fr-FR", ["fr-FR", "fr", "en-US", "en"]),
    "NL": ("nl-NL", ["nl-NL", "nl", "en-US", "en"]),
    "TW": ("zh-TW", ["zh-TW", "zh", "en-US", "en"]),
}

# Fallback coordinates when cached geo lacks lat/lon
TZ_FALLBACK_COORDS: dict[str, tuple[float, float]] = {
    "America/Los_Angeles": (34.0522, -118.2437),
    "America/New_York": (40.7128, -74.0060),
    "America/Chicago": (41.8781, -87.6298),
    "America/Denver": (39.7392, -104.9903),
    "America/Phoenix": (33.4484, -112.0740),
    "America/Toronto": (43.6532, -79.3832),
    "America/Vancouver": (49.2827, -123.1207),
    "Europe/London": (51.5074, -0.1278),
    "Europe/Berlin": (52.5200, 13.4050),
    "Europe/Paris": (48.8566, 2.3522),
    "Europe/Amsterdam": (52.3676, 4.9041),
    "Asia/Tokyo": (35.6762, 139.6503),
    "Asia/Singapore": (1.3521, 103.8198),
    "Asia/Seoul": (37.5665, 126.9780),
    "Asia/Taipei": (25.0330, 121.5654),
    "Australia/Sydney": (-33.8688, 151.2093),
}

ALLOWED_BROWSER_PREFS = frozenset({"auto", "edge", "chrome", "brave", "chromium"})


def current_host_os_kind() -> str:
    if platform_util.IS_WINDOWS:
        return "windows"
    if platform_util.IS_MACOS:
        return "macos"
    return "linux"


def _resolve_locale(slot: dict, geo: dict | None) -> tuple[str, list[str]]:
    cc = str((geo or {}).get("countryCode") or (geo or {}).get("country") or "").strip().upper()
    if cc in COUNTRY_LOCALE_MAP:
        return COUNTRY_LOCALE_MAP[cc]
    lang = str(slot.get("lang") or "en-US").strip() or "en-US"
    base = lang.split("-")[0].lower()
    langs = [lang]
    if base and base != lang.lower():
        langs.append(base)
    if "en" not in [x.lower() for x in langs]:
        langs.append("en")
    return lang, langs


def _resolve_coords(tz: str, geo: dict | None, seed: int) -> tuple[float, float]:
    lat = (geo or {}).get("lat")
    lon = (geo or {}).get("lon")
    try:
        if lat is not None and lon is not None and -90.0 <= float(lat) <= 90.0 and -180.0 <= float(lon) <= 180.0:
            base_lat, base_lon = float(lat), float(lon)
        else:
            base_lat, base_lon = TZ_FALLBACK_COORDS.get(tz, (34.0522, -118.2437))
    except (TypeError, ValueError):
        base_lat, base_lon = TZ_FALLBACK_COORDS.get(tz, (34.0522, -118.2437))

    # Deterministic small neighborhood offset (±0.008 deg ≈ ±800m) so sibling slots never share identical coords
    rng = random.Random(seed ^ 0x5A17C0DE)
    return round(base_lat + rng.uniform(-0.008, 0.008), 5), round(base_lon + rng.uniform(-0.008, 0.008), 5)


def generate_slot_fingerprint(
    slot: dict,
    geo: dict | None = None,
    *,
    os_kind: str | None = None,
    browser_pref: str = "auto",
    fp_mode: str = DEFAULT_FP_MODE,
    seed: int | None = None,
) -> dict:
    """Create a realistic, strictly host-OS-adaptive fingerprint profile aligned to the slot's exit IP."""
    kind = (os_kind or current_host_os_kind()).strip().lower()
    if kind not in ("windows", "macos", "linux"):
        kind = "windows"

    pref = str(browser_pref or "auto").strip().lower()
    if pref not in ALLOWED_BROWSER_PREFS:
        pref = "auto"

    mode = str(fp_mode or DEFAULT_FP_MODE).strip().lower()
    if mode not in ALLOWED_FP_MODES:
        mode = DEFAULT_FP_MODE

    fp_seed = int(seed) if seed is not None else (secrets.randbelow(0x7FFFFFFE) + 1)
    rng = random.Random(fp_seed)

    if kind == "windows":
        platform_str = "Win32"
        os_label = "Windows 10/11"
        vendor, renderer = rng.choice(WIN_GPU_POOL)
        sw, sh, sah, dpr = rng.choice(WIN_SCREEN_POOL)
        cores = rng.choice([4, 8, 12, 16])
        mem_gb = rng.choice([4, 8])
        win_w = min(sw - 120, rng.choice([1280, 1366, 1440]))
        win_h = min(sah - 60, rng.choice([820, 860, 900]))
    elif kind == "macos":
        platform_str = "MacIntel"
        os_label = "macOS (Apple Silicon)"
        vendor, renderer = rng.choice(MAC_GPU_POOL)
        sw, sh, sah, dpr = rng.choice(MAC_SCREEN_POOL)
        cores = rng.choice([8, 10, 12])
        mem_gb = 8
        win_w = min(sw - 80, rng.choice([1260, 1340, 1400]))
        win_h = min(sah - 40, rng.choice([800, 840, 880]))
    else:
        platform_str = "Linux x86_64"
        os_label = "Linux x86_64"
        vendor, renderer = rng.choice(LINUX_GPU_POOL)
        sw, sh, sah, dpr = rng.choice(LINUX_SCREEN_POOL)
        cores = rng.choice([4, 8, 12])
        mem_gb = 8
        win_w, win_h = 1340, 860

    tz = str((geo or {}).get("timezone") or slot.get("tz") or "America/Los_Angeles").strip() or "America/Los_Angeles"
    locale, languages = _resolve_locale(slot, geo)
    lat, lon = _resolve_coords(tz, geo, fp_seed)
    cc = str((geo or {}).get("countryCode") or (geo or {}).get("country") or "").strip().upper()
    city = str((geo or {}).get("city") or "").strip()

    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    return {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "slot_id": str(slot.get("id") or ""),
        "seed": fp_seed,
        "seed_hex": f"{fp_seed:08x}",
        "os_kind": kind,
        "os_label": os_label,
        "platform": platform_str,
        "fp_mode": mode,
        "fp_mode_label": FP_MODE_LABELS[mode],
        "browser_pref": pref,
        "webgl_vendor": vendor,
        "webgl_renderer": renderer,
        "screen_width": sw,
        "screen_height": sh,
        "avail_width": sw,
        "avail_height": sah,
        "window_width": max(1080, win_w),
        "window_height": max(720, win_h),
        "device_pixel_ratio": dpr,
        "hardware_concurrency": cores,
        "device_memory": mem_gb,
        "timezone": tz,
        "locale": locale,
        "languages": languages,
        "country_code": cc,
        "city": city,
        "latitude": lat,
        "longitude": lon,
        "accuracy": rng.choice([25, 35, 48, 65]),
        "created_at": now_str,
        "updated_at": now_str,
    }


def _save_fp_atomic(path: str, fp: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(3)}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(fp, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def ensure_slot_fingerprint(
    slot: dict,
    slots_dir: str = config.SLOTS_DIR,
    geo: dict | None = None,
    *,
    force_new: bool = False,
    browser_pref: str | None = None,
    fp_mode: str | None = None,
    os_kind: str | None = None,
) -> dict:
    """Load persistent fingerprint profile for a slot, or create/sync it to host OS + exit IP geo."""
    paths = config.slot_paths(slot["id"], slots_dir)
    fp_path = paths["fingerprint_path"]
    target_os = (os_kind or current_host_os_kind()).strip().lower()

    existing: dict | None = None
    if not force_new and os.path.isfile(fp_path):
        try:
            with open(fp_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict) and loaded.get("seed") and loaded.get("os_kind") == target_os:
                existing = loaded
        except Exception:
            existing = None

    if existing is None:
        keep_pref = browser_pref or "auto"
        keep_mode = fp_mode or DEFAULT_FP_MODE
        if force_new and os.path.isfile(fp_path):
            try:
                with open(fp_path, "r", encoding="utf-8") as f:
                    prev = json.load(f)
                if isinstance(prev, dict):
                    if browser_pref is None and prev.get("browser_pref") in ALLOWED_BROWSER_PREFS:
                        keep_pref = prev["browser_pref"]
                    if fp_mode is None and prev.get("fp_mode") in ALLOWED_FP_MODES:
                        keep_mode = prev["fp_mode"]
            except Exception:
                pass
        fp = generate_slot_fingerprint(slot, geo=geo, os_kind=target_os, browser_pref=keep_pref, fp_mode=keep_mode)
        _save_fp_atomic(fp_path, fp)
        return fp

    # Keep hardware seed stable across launches, but sync dynamic geo/timezone/browser preference/fp_mode
    changed = False
    if existing.get("fp_mode") not in ALLOWED_FP_MODES:
        existing["fp_mode"] = DEFAULT_FP_MODE
        existing["fp_mode_label"] = FP_MODE_LABELS[DEFAULT_FP_MODE]
        changed = True
    if fp_mode is not None:
        clean_mode = str(fp_mode).strip().lower()
        if clean_mode not in ALLOWED_FP_MODES:
            raise ValueError(f"不支持的指纹模式: {fp_mode}")
        if existing.get("fp_mode") != clean_mode:
            existing["fp_mode"] = clean_mode
            existing["fp_mode_label"] = FP_MODE_LABELS[clean_mode]
            changed = True
    if browser_pref is not None:
        clean_pref = str(browser_pref).strip().lower()
        if clean_pref not in ALLOWED_BROWSER_PREFS:
            raise ValueError(f"不支持的浏览器内核选项: {browser_pref}")
        if existing.get("browser_pref") != clean_pref:
            existing["browser_pref"] = clean_pref
            changed = True

    tz = str((geo or {}).get("timezone") or slot.get("tz") or existing.get("timezone") or "America/Los_Angeles").strip()
    if tz and existing.get("timezone") != tz:
        existing["timezone"] = tz
        changed = True

    if geo:
        locale, languages = _resolve_locale(slot, geo)
        lat, lon = _resolve_coords(tz, geo, int(existing["seed"]))
        cc = str(geo.get("countryCode") or geo.get("country") or "").strip().upper()
        city = str(geo.get("city") or "").strip()
        for k, v in (("locale", locale), ("languages", languages), ("latitude", lat), ("longitude", lon), ("country_code", cc), ("city", city)):
            if existing.get(k) != v:
                existing[k] = v
                changed = True

    if changed:
        existing["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        _save_fp_atomic(fp_path, existing)
    return existing


def build_stealth_init_js(fp: dict) -> str:
    """Build deterministic, zero-global-leak stealth JS injected via Page.addScriptToEvaluateOnNewDocument.

    - `stealth_native` (DEFAULT): Zero main-thread vs WebWorker contradiction! Keeps native CPU/RAM/screen/WebGL
      untouched while scrubbing WebRTC host/LAN ICE leaks, Battery API, Network Info hints, and MediaDevice IDs.
    - `multi_spoof`: Adds OS-adaptive hardware/Canvas/Audio/ClientRects differentiation + Blob Worker sync.
    """
    mode = str(fp.get("fp_mode") or DEFAULT_FP_MODE).strip().lower()
    if mode not in ALLOWED_FP_MODES:
        mode = DEFAULT_FP_MODE
    cfg = {
        "mode": mode,
        "seed": int(fp.get("seed") or 1337),
        "platform": str(fp.get("platform") or ("Win32" if platform_util.IS_WINDOWS else "MacIntel")),
        "vendor": str(fp.get("webgl_vendor") or ""),
        "renderer": str(fp.get("webgl_renderer") or ""),
        "sw": int(fp.get("screen_width") or 1920),
        "sh": int(fp.get("screen_height") or 1080),
        "aw": int(fp.get("avail_width") or 1920),
        "ah": int(fp.get("avail_height") or 1040),
        "dpr": float(fp.get("device_pixel_ratio") or 1.0),
        "cores": int(fp.get("hardware_concurrency") or 8),
        "mem": int(fp.get("device_memory") or 8),
        "locale": str(fp.get("locale") or "en-US"),
        "languages": list(fp.get("languages") or ["en-US", "en"]),
    }
    cfg_json = json.dumps(cfg, ensure_ascii=True)
    return f"""(() => {{
  "use strict";
  const C = {cfg_json};
  const nativeMap = new WeakMap();
  const origToString = Function.prototype.toString;
  const maskFn = (fn, name) => {{
    try {{
      nativeMap.set(fn, `function ${{name || fn.name || ""}}() {{ [native code] }}`);
    }} catch (_e) {{}}
    return fn;
  }};
  try {{
    const patchedToString = function toString() {{
      if (nativeMap.has(this)) return nativeMap.get(this);
      return origToString.call(this);
    }};
    nativeMap.set(patchedToString, "function toString() {{ [native code] }}");
    Object.defineProperty(Function.prototype, "toString", {{
      value: patchedToString,
      configurable: true,
      writable: true,
    }});
  }} catch (_e) {{}}

  const defGetter = (obj, prop, val) => {{
    if (!obj) return;
    try {{
      const g = maskFn(function () {{ return val; }}, "get " + prop);
      Object.defineProperty(obj, prop, {{ get: g, configurable: true }});
    }} catch (_e) {{}}
  }};

  // Always align Navigator locale with Blink Emulation.setLocaleOverride
  const navProto = Object.getPrototypeOf(navigator);
  defGetter(navProto, "language", C.locale);
  defGetter(navProto, "languages", Object.freeze(C.languages.slice()));

  // Always neutralize host Battery Status, Network Info, and MediaDevice UUID cross-account leaks
  if (typeof navigator.getBattery === "function") {{
    const fakeBattery = Object.freeze({{
      charging: true,
      chargingTime: 0,
      dischargingTime: Infinity,
      level: 1.0,
      onchargingchange: null,
      onchargingtimechange: null,
      ondischargingtimechange: null,
      onlevelchange: null,
      addEventListener() {{}},
      removeEventListener() {{}},
      dispatchEvent() {{ return true; }},
    }});
    try {{
      Object.defineProperty(navProto, "getBattery", {{
        value: maskFn(function getBattery() {{ return Promise.resolve(fakeBattery); }}, "getBattery"),
        configurable: true,
        writable: true,
      }});
    }} catch (_e) {{}}
  }}

  if (navigator.connection) {{
    const connProto = Object.getPrototypeOf(navigator.connection);
    defGetter(connProto, "effectiveType", "4g");
    defGetter(connProto, "rtt", 50);
    defGetter(connProto, "downlink", 10);
    defGetter(connProto, "saveData", false);
  }}

  if (navigator.mediaDevices && typeof navigator.mediaDevices.enumerateDevices === "function") {{
    const origEnum = navigator.mediaDevices.enumerateDevices.bind(navigator.mediaDevices);
    try {{
      Object.defineProperty(Object.getPrototypeOf(navigator.mediaDevices), "enumerateDevices", {{
        value: maskFn(function enumerateDevices() {{
          return origEnum().then(list => (list || []).map(d => ({{
            deviceId: "",
            groupId: "",
            kind: d.kind,
            label: "",
            toJSON() {{ return {{ deviceId: "", groupId: "", kind: d.kind, label: "" }}; }},
          }})));
        }}, "enumerateDevices"),
        configurable: true,
        writable: true,
      }});
    }} catch (_e) {{}}
  }}

  // Always run defense-in-depth WebRTC host/LAN/mDNS/IPv6 ICE candidate scrubber
  const isLeakyCandidate = (candStr) => {{
    if (!candStr || typeof candStr !== "string") return false;
    if (/\\btyp\\s+host\\b/i.test(candStr)) return true;
    if (/\\.local\\b/i.test(candStr)) return true;
    if (/(?:^|\\s)(?:10\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|169\\.254\\.|100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.|fe80:|fc00:|fd00:)/i.test(candStr)) return true;
    return false;
  }};
  const scrubSdp = (sdp) => {{
    if (!sdp || typeof sdp !== "string") return sdp;
    return sdp.split(/\\r?\\n/).filter(ln => !/^a=candidate:/i.test(ln) || !isLeakyCandidate(ln)).join("\\r\\n");
  }};
  const scrubDesc = (desc) => {{
    if (!desc || !desc.sdp) return desc;
    const cleaned = scrubSdp(desc.sdp);
    if (cleaned === desc.sdp) return desc;
    try {{
      return new RTCSessionDescription({{ type: desc.type, sdp: cleaned }});
    }} catch (_e) {{
      return {{ type: desc.type, sdp: cleaned }};
    }}
  }};
  const OrigRTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
  if (typeof OrigRTC === "function") {{
    const WrappedRTC = maskFn(function RTCPeerConnection(cfg, constraints) {{
      const pc = new OrigRTC(cfg, constraints);
      const origAddEv = pc.addEventListener.bind(pc);
      pc.addEventListener = maskFn(function addEventListener(type, listener, opts) {{
        if (type === "icecandidate" && typeof listener === "function") {{
          return origAddEv(type, function (ev) {{
            if (ev && ev.candidate && isLeakyCandidate(ev.candidate.candidate)) return;
            return listener.call(this, ev);
          }}, opts);
        }}
        return origAddEv(type, listener, opts);
      }}, "addEventListener");
      for (const m of ["createOffer", "createAnswer"]) {{
        if (typeof pc[m] === "function") {{
          const origM = pc[m].bind(pc);
          pc[m] = maskFn(function () {{
            return Promise.resolve(origM.apply(pc, arguments)).then(scrubDesc);
          }}, m);
        }}
      }}
      for (const prop of ["localDescription", "currentLocalDescription", "pendingLocalDescription"]) {{
        try {{
          const origD = Object.getOwnPropertyDescriptor(OrigRTC.prototype, prop);
          if (origD && typeof origD.get === "function") {{
            Object.defineProperty(pc, prop, {{
              get: maskFn(function () {{ return scrubDesc(origD.get.call(pc)); }}, "get " + prop),
              configurable: true,
            }});
          }}
        }} catch (_e) {{}}
      }}
      try {{
        let userHandler = null;
        let bound = false;
        Object.defineProperty(pc, "onicecandidate", {{
          get() {{ return userHandler; }},
          set(fn) {{
            userHandler = fn;
            if (!bound) {{
              bound = true;
              origAddEv("icecandidate", function (ev) {{
                if (typeof userHandler !== "function") return;
                if (ev && ev.candidate && isLeakyCandidate(ev.candidate.candidate)) return;
                userHandler.call(this, ev);
              }});
            }}
          }},
          configurable: true,
        }});
      }} catch (_e) {{}}
      return pc;
    }}, "RTCPeerConnection");
    WrappedRTC.prototype = OrigRTC.prototype;
    try {{
      window.RTCPeerConnection = WrappedRTC;
      if ("webkitRTCPeerConnection" in window) window.webkitRTCPeerConnection = WrappedRTC;
    }} catch (_e) {{}}
  }}

  // stealth_native stops here: main-thread === WebWorker === native OS with 0% hardware contradiction!
  if (C.mode !== "multi_spoof") return;

  // --- multi_spoof hardware differentiation + Blob Worker sync ---
  defGetter(navProto, "platform", C.platform);
  defGetter(navProto, "hardwareConcurrency", C.cores);
  defGetter(navProto, "deviceMemory", C.mem);

  const scrProto = Object.getPrototypeOf(screen);
  defGetter(scrProto, "width", C.sw);
  defGetter(scrProto, "height", C.sh);
  defGetter(scrProto, "availWidth", C.aw);
  defGetter(scrProto, "availHeight", C.ah);
  defGetter(scrProto, "colorDepth", 24);
  defGetter(scrProto, "pixelDepth", 24);
  try {{
    defGetter(window, "devicePixelRatio", C.dpr);
  }} catch (_e) {{}}

  // Sync hardwareConcurrency/deviceMemory/platform into Blob Workers so Worker checks match main thread
  if (typeof window.Worker === "function") {{
    const OrigWorker = window.Worker;
    const workerShim =
      "(() => {{" +
      "const p = Object.getPrototypeOf(self.navigator);" +
      "const def = (k, v) => {{ try {{ Object.defineProperty(p, k, {{ get: () => v, configurable: true }}); }} catch (_e) {{}} }};" +
      "def('platform', " + JSON.stringify(C.platform) + ");" +
      "def('hardwareConcurrency', " + Number(C.cores) + ");" +
      "def('deviceMemory', " + Number(C.mem) + ");" +
      "def('language', " + JSON.stringify(C.locale) + ");" +
      "def('languages', Object.freeze(" + JSON.stringify(C.languages) + "));" +
      "}})();\\n";
    const WrappedWorker = maskFn(function Worker(scriptURL, options) {{
      try {{
        const sUrl = String(scriptURL || "");
        const isMod = options && options.type === "module";
        if (!isMod && sUrl.startsWith("blob:")) {{
          const wrapperCode = workerShim + "importScripts(" + JSON.stringify(sUrl) + ");";
          const wrappedBlob = new Blob([wrapperCode], {{ type: "application/javascript" }});
          return new OrigWorker(URL.createObjectURL(wrappedBlob), options);
        }}
      }} catch (_e) {{}}
      return new OrigWorker(scriptURL, options);
    }}, "Worker");
    WrappedWorker.prototype = OrigWorker.prototype;
    try {{
      window.Worker = WrappedWorker;
    }} catch (_e) {{}}
  }}

  const makeRng = (seed) => {{
    let a = seed >>> 0;
    return () => {{
      a |= 0;
      a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }};
  }};

  const patchWebGL = (proto) => {{
    if (!proto || !proto.getParameter) return;
    const origGet = proto.getParameter;
    const wrapped = maskFn(function getParameter(param) {{
      if (param === 37445 && C.vendor) return C.vendor;
      if (param === 37446 && C.renderer) return C.renderer;
      return origGet.apply(this, arguments);
    }}, "getParameter");
    try {{
      Object.defineProperty(proto, "getParameter", {{ value: wrapped, configurable: true, writable: true }});
    }} catch (_e) {{}}
  }};
  if (typeof WebGLRenderingContext !== "undefined") patchWebGL(WebGLRenderingContext.prototype);
  if (typeof WebGL2RenderingContext !== "undefined") patchWebGL(WebGL2RenderingContext.prototype);

  const perturbImageData = (imgData) => {{
    const d = imgData && imgData.data;
    if (!d || d.length < 16) return;
    const rng = makeRng(C.seed ^ (imgData.width * 73856093) ^ (imgData.height * 19349663));
    const count = Math.min(12, Math.max(2, Math.floor(d.length / 4096) + 2));
    for (let i = 0; i < count; i++) {{
      const px = Math.floor(rng() * (d.length / 4)) * 4;
      const ch = px + Math.floor(rng() * 3);
      const delta = rng() > 0.5 ? 1 : -1;
      const cur = d[ch];
      d[ch] = cur === 255 ? 254 : (cur === 0 ? 1 : cur + delta);
    }}
  }};

  if (typeof CanvasRenderingContext2D !== "undefined") {{
    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    if (origGetImageData) {{
      const wGet = maskFn(function getImageData() {{
        const data = origGetImageData.apply(this, arguments);
        try {{ perturbImageData(data); }} catch (_e) {{}}
        return data;
      }}, "getImageData");
      try {{
        Object.defineProperty(CanvasRenderingContext2D.prototype, "getImageData", {{ value: wGet, configurable: true, writable: true }});
      }} catch (_e) {{}}
    }}
  }}

  if (typeof HTMLCanvasElement !== "undefined") {{
    const clonePerturbedCanvas = (src) => {{
      if (!src || !src.width || !src.height || src.width * src.height > 4194304) return null;
      const ctx = src.getContext("2d");
      if (!ctx) return null;
      const c = document.createElement("canvas");
      c.width = src.width;
      c.height = src.height;
      const c2 = c.getContext("2d");
      if (!c2) return null;
      c2.drawImage(src, 0, 0);
      const id = CanvasRenderingContext2D.prototype.getImageData.call(c2, 0, 0, c.width, c.height);
      c2.putImageData(id, 0, 0);
      return c;
    }};
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    if (origToDataURL) {{
      const wUrl = maskFn(function toDataURL() {{
        try {{
          const c = clonePerturbedCanvas(this);
          if (c) return origToDataURL.apply(c, arguments);
        }} catch (_e) {{}}
        return origToDataURL.apply(this, arguments);
      }}, "toDataURL");
      try {{
        Object.defineProperty(HTMLCanvasElement.prototype, "toDataURL", {{ value: wUrl, configurable: true, writable: true }});
      }} catch (_e) {{}}
    }}
    const origToBlob = HTMLCanvasElement.prototype.toBlob;
    if (origToBlob) {{
      const wBlob = maskFn(function toBlob() {{
        try {{
          const c = clonePerturbedCanvas(this);
          if (c) return origToBlob.apply(c, arguments);
        }} catch (_e) {{}}
        return origToBlob.apply(this, arguments);
      }}, "toBlob");
      try {{
        Object.defineProperty(HTMLCanvasElement.prototype, "toBlob", {{ value: wBlob, configurable: true, writable: true }});
      }} catch (_e) {{}}
    }}
  }}

  if (typeof AudioBuffer !== "undefined" && AudioBuffer.prototype.getChannelData) {{
    const origCh = AudioBuffer.prototype.getChannelData;
    const touched = new WeakSet();
    const wCh = maskFn(function getChannelData() {{
      const arr = origCh.apply(this, arguments);
      if (arr && arr.length > 0 && !touched.has(arr)) {{
        touched.add(arr);
        const rng = makeRng(C.seed ^ 0xA0D10);
        const step = Math.max(1, Math.floor(arr.length / 32));
        for (let i = 0; i < arr.length; i += step) {{
          arr[i] = arr[i] + (rng() - 0.5) * 1e-7;
        }}
      }}
      return arr;
    }}, "getChannelData");
    try {{
      Object.defineProperty(AudioBuffer.prototype, "getChannelData", {{ value: wCh, configurable: true, writable: true }});
    }} catch (_e) {{}}
  }}

  const rectJitter = ((makeRng(C.seed ^ 0x2EC7)()) - 0.5) * 0.0002;
  if (typeof Element !== "undefined" && Element.prototype.getBoundingClientRect) {{
    const origRect = Element.prototype.getBoundingClientRect;
    const wRect = maskFn(function getBoundingClientRect() {{
      const r = origRect.apply(this, arguments);
      if (!r || (!r.width && !r.height)) return r;
      try {{
        return new DOMRect(r.x + rectJitter, r.y + rectJitter, r.width, r.height);
      }} catch (_e) {{
        return r;
      }}
    }}, "getBoundingClientRect");
    try {{
      Object.defineProperty(Element.prototype, "getBoundingClientRect", {{ value: wRect, configurable: true, writable: true }});
    }} catch (_e) {{}}
  }}
}})();"""


# ---------------- Pure Stdlib RFC6455 Client WebSocket ----------------

WS_MAGIC_GUID = "-".join(("258EAFA5", "E914", "47DA", "95CA", "C5AB0DC85B11"))


def encode_ws_client_frame(payload: bytes, opcode: int = 0x1, mask_key: bytes | None = None) -> bytes:
    """Encode a masked RFC6455 client frame (FIN=1)."""
    mk = mask_key if (mask_key is not None and len(mask_key) == 4) else os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mk)
    masked = bytes(b ^ mk[i & 3] for i, b in enumerate(payload))
    return bytes(header) + masked


def _decode_ws_frame_full(buf: bytes) -> tuple[bool, int, bytes, bytes] | None:
    """Decode one RFC6455 frame from `buf`. Returns (fin, opcode, payload, remaining) or None if incomplete."""
    if len(buf) < 2:
        return None
    b0, b1 = buf[0], buf[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    idx = 2
    if length == 126:
        if len(buf) < idx + 2:
            return None
        length = struct.unpack("!H", buf[idx:idx + 2])[0]
        idx += 2
    elif length == 127:
        if len(buf) < idx + 8:
            return None
        length = struct.unpack("!Q", buf[idx:idx + 8])[0]
        idx += 8
    mask_key = b""
    if masked:
        if len(buf) < idx + 4:
            return None
        mask_key = buf[idx:idx + 4]
        idx += 4
    if len(buf) < idx + length:
        return None
    raw = buf[idx:idx + length]
    if masked:
        raw = bytes(b ^ mask_key[i & 3] for i, b in enumerate(raw))
    return fin, opcode, raw, buf[idx + length:]


def decode_ws_frame_from_bytes(buf: bytes) -> tuple[int, bytes, bytes] | None:
    """Decode one RFC6455 frame from `buf`. Returns (opcode, payload, remaining) or None if incomplete."""
    res = _decode_ws_frame_full(buf)
    if res is None:
        return None
    _fin, opcode, raw, rest = res
    return opcode, raw, rest


class SimpleWebSocketClient:
    """Minimal RFC6455 WebSocket client over loopback TCP using only Python stdlib."""

    def __init__(self, ws_url: str, timeout: float = 5.0):
        parsed = urllib.parse.urlsplit(ws_url)
        if parsed.scheme != "ws" or parsed.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError(f"仅允许连接本机回环 CDP WebSocket: {ws_url}")
        self.host = parsed.hostname
        self.port = int(parsed.port or 80)
        self.path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.sock: socket.socket | None = None
        self._buf = b""
        self._connect(timeout)

    def _connect(self, timeout: float) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((key + WS_MAGIC_GUID).encode("ascii")).digest()).decode("ascii")
        sock = socket.create_connection((self.host, self.port), timeout=timeout)
        sock.settimeout(timeout)
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("CDP WebSocket 握手意外断开")
            resp += chunk
            if len(resp) > 32768:
                sock.close()
                raise ConnectionError("CDP WebSocket 握手响应过大")
        head, extra = resp.split(b"\r\n\r\n", 1)
        head_text = head.decode("latin1", errors="replace")
        if " 101 " not in head_text.splitlines()[0] or expected_accept not in head_text:
            sock.close()
            raise ConnectionError(f"CDP WebSocket 握手被拒绝: {head_text.splitlines()[0]}")
        self.sock = sock
        self._buf = extra
        self._fragments: list[bytes] = []

    def send_text(self, text: str) -> None:
        if not self.sock:
            raise ConnectionError("WebSocket 未连接")
        self.sock.sendall(encode_ws_client_frame(text.encode("utf-8"), opcode=0x1))

    def recv_text(self, timeout: float = 0.5) -> str | None:
        if not self.sock:
            return None
        if not hasattr(self, "_fragments"):
            self._fragments = []
        self.sock.settimeout(timeout)
        while True:
            parsed = _decode_ws_frame_full(self._buf)
            if parsed is not None:
                fin, opcode, payload, rest = parsed
                self._buf = rest
                if opcode == 0x8:  # Close
                    self._fragments.clear()
                    self.close()
                    return None
                if opcode == 0x9:  # Ping -> Pong
                    try:
                        self.sock.sendall(encode_ws_client_frame(payload, opcode=0xA))
                    except OSError:
                        pass
                    continue
                if opcode in (0x1, 0x0):
                    if opcode == 0x1 and self._fragments:
                        self._fragments.clear()
                    self._fragments.append(payload)
                    if fin:
                        msg = b"".join(self._fragments).decode("utf-8", errors="replace")
                        self._fragments.clear()
                        return msg
                    continue
                continue
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                return ""
            if not chunk:
                self._fragments.clear()
                self.close()
                return None
            self._buf += chunk

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def build_target_cdp_commands(fp: dict, init_js: str, *, navigate_url: str = "") -> list[tuple[str, dict]]:
    """Build the ordered list of stealth CDP commands applied to each attached page target.

    IMPORTANT: Intentionally NEVER includes `Runtime.enable` to avoid Cloudflare Turnstile
    and anti-bot CDP runtime traps.
    """
    cmds: list[tuple[str, dict]] = [
        ("Page.enable", {}),
        ("Page.addScriptToEvaluateOnNewDocument", {"source": init_js}),
        ("Emulation.setTimezoneOverride", {"timezoneId": str(fp.get("timezone") or "America/Los_Angeles")}),
        ("Emulation.setLocaleOverride", {"locale": str(fp.get("locale") or "en-US")}),
        (
            "Emulation.setGeolocationOverride",
            {
                "latitude": float(fp.get("latitude") or 34.0522),
                "longitude": float(fp.get("longitude") or -118.2437),
                "accuracy": float(fp.get("accuracy") or 35),
            },
        ),
    ]
    if navigate_url:
        cmds.append(("Page.navigate", {"url": navigate_url}))
    return cmds


def _fetch_browser_ws_url(cdp_port: int, timeout: float = 8.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", int(cdp_port), timeout=1.5)
            conn.request("GET", "/json/version")
            resp = conn.getresponse()
            body = resp.read(16384)
            if resp.status == 200:
                info = json.loads(body.decode("utf-8", errors="replace"))
                ws = str(info.get("webSocketDebuggerUrl") or "").strip()
                if ws.startswith("ws://127.0.0.1:") or ws.startswith("ws://localhost:"):
                    return ws
        except Exception:
            pass
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(0.2)
    return ""


def _is_pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if platform_util.IS_WINDOWS:
        try:
            import ctypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            k32.GetExitCodeProcess.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            h = k32.OpenProcess(0x1000, 0, int(pid))
            if not h:
                return ctypes.get_last_error() == 5
            try:
                code = ctypes.c_uint32(0)
                if k32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return code.value == 259  # STILL_ACTIVE
                return False
            finally:
                k32.CloseHandle(h)
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def read_active_browser_cdp_port(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> int:
    """Return active loopback CDP port for this slot's fingerprint browser if recorded and valid."""
    p = config.slot_paths(slot_id, slots_dir)["browser_cdp_path"]
    if not os.path.isfile(p):
        return 0
    try:
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        port = int(d.get("cdp_port") or 0)
        return port if 1024 <= port <= 65535 else 0
    except Exception:
        return 0


def run_cdp_guardian(
    slot_id: str,
    cdp_port: int,
    *,
    slots_dir: str = config.SLOTS_DIR,
    browser_pid: int = 0,
    initial_url: str = DEFAULT_CHECK_URL,
    ready_file: str = "",
) -> int:
    """Attach to Chromium's loopback CDP port, inject stealth fingerprint overrides on all tabs/workers, and exit when browser closes."""
    paths = config.slot_paths(slot_id, slots_dir)
    if not os.path.isfile(paths["fingerprint_path"]):
        return 2
    with open(paths["fingerprint_path"], "r", encoding="utf-8") as f:
        fp = json.load(f)
    init_js = build_stealth_init_js(fp)

    # Record active loopback CDP port so slot_audit.py allows ONLY this loopback debug port for browser_pids
    cdp_state_path = paths["browser_cdp_path"]
    try:
        os.makedirs(os.path.dirname(cdp_state_path), exist_ok=True)
        with open(cdp_state_path, "w", encoding="utf-8") as cf:
            json.dump({"cdp_port": int(cdp_port), "browser_pid": int(browser_pid), "ts": time.time()}, cf)
    except OSError:
        pass

    ws_url = _fetch_browser_ws_url(cdp_port, timeout=10.0)
    if not ws_url:
        try:
            if os.path.isfile(cdp_state_path):
                os.remove(cdp_state_path)
        except OSError:
            pass
        return 3

    ws = SimpleWebSocketClient(ws_url, timeout=5.0)
    msg_id = 0
    configured_sessions: set[str] = set()
    navigated_first = False

    def _send(method: str, params: dict, session_id: str = "") -> int:
        nonlocal msg_id
        msg_id += 1
        payload: dict = {"id": msg_id, "method": method, "params": params}
        if session_id:
            payload["sessionId"] = session_id
        ws.send_text(json.dumps(payload, ensure_ascii=True))
        return msg_id

    def _apply_to_session(session_id: str, target_type: str = "page", target_url: str = "", waiting_for_debugger: bool = False) -> None:
        nonlocal navigated_first
        if not session_id:
            return
        if session_id not in configured_sessions:
            configured_sessions.add(session_id)
            if target_type in ("worker", "shared_worker", "service_worker"):
                _send("Emulation.setTimezoneOverride", {"timezoneId": str(fp.get("timezone") or "America/Los_Angeles")}, session_id=session_id)
                _send("Emulation.setLocaleOverride", {"locale": str(fp.get("locale") or "en-US")}, session_id=session_id)
            elif target_type in ("page", "iframe", ""):
                nav = ""
                if (not navigated_first) and initial_url and target_url in ("", "about:blank", "chrome://newtab/", "edge://newtab/"):
                    nav = initial_url
                    navigated_first = True
                for m, p in build_target_cdp_commands(fp, init_js, navigate_url=nav):
                    _send(m, p, session_id=session_id)
        if waiting_for_debugger:
            # Resume target paused by waitForDebuggerOnStart WITHOUT calling Runtime.enable!
            _send("Runtime.runIfWaitingForDebugger", {}, session_id=session_id)

    try:
        # Pause new tabs/popups/workers at creation until stealth overrides are installed (zero first-frame race!)
        # Do NOT also manually attach on Target.targetCreated (would double-attach & double-inject every target).
        _send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True})

        # Also query existing page targets in case initial about:blank tab already existed
        get_targets_id = _send("Target.getTargets", {})

        ready_written = False
        start_mono = time.monotonic()
        last_tree_check = start_mono

        while True:
            raw = ws.recv_text(timeout=0.8)
            if raw is None:
                break
            if raw:
                try:
                    ev = json.loads(raw)
                except Exception:
                    ev = {}
                method = ev.get("method")
                params = ev.get("params") if isinstance(ev.get("params"), dict) else {}

                if ev.get("id") == get_targets_id:
                    infos = (ev.get("result") or {}).get("targetInfos") or []
                    for info in infos:
                        if info.get("type") in ("page", "worker", "shared_worker", "service_worker") and info.get("targetId"):
                            _send("Target.attachToTarget", {"targetId": info["targetId"], "flatten": True})

                elif method == "Target.attachedToTarget":
                    sess = str(params.get("sessionId") or "")
                    tinfo = params.get("targetInfo") or {}
                    ttype = str(tinfo.get("type") or "page")
                    waiting = bool(params.get("waitingForDebugger"))
                    _apply_to_session(sess, ttype, str(tinfo.get("url") or ""), waiting_for_debugger=waiting)
                    if not ready_written and ready_file and ttype in ("page", ""):
                        try:
                            with open(ready_file, "w", encoding="utf-8") as rf:
                                json.dump({"ok": True, "cdp_port": cdp_port, "session_id": sess, "ts": time.time()}, rf)
                            ready_written = True
                        except OSError:
                            pass

            # Only write fallback ready marker when at least one CDP session has actually been configured
            if (not ready_written) and ready_file and configured_sessions and (time.monotonic() - start_mono > 2.5):
                try:
                    with open(ready_file, "w", encoding="utf-8") as rf:
                        json.dump({"ok": True, "cdp_port": cdp_port, "ts": time.time()}, rf)
                    ready_written = True
                except OSError:
                    pass

            now_m = time.monotonic()
            if browser_pid > 0 and (now_m - last_tree_check >= 3.0):
                last_tree_check = now_m
                if not _is_pid_alive(browser_pid):
                    try:
                        import slot_watchdog
                        if not slot_watchdog._list_slot_pids(slot_id, slots_dir).get("browser"):
                            break
                    except Exception:
                        break
    except Exception:
        return 0
    finally:
        ws.close()
        try:
            if os.path.isfile(cdp_state_path):
                os.remove(cdp_state_path)
        except OSError:
            pass
    return 0


def find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main() -> int:
    parser = argparse.ArgumentParser(description="SBClaude Stealth Fingerprint CDP Guardian")
    parser.add_argument("--slot", required=True)
    parser.add_argument("--cdp-port", type=int, required=True)
    parser.add_argument("--slots-dir", default=config.SLOTS_DIR)
    parser.add_argument("--browser-pid", type=int, default=0)
    parser.add_argument("--url", default=DEFAULT_CHECK_URL)
    parser.add_argument("--ready-file", default="")
    args = parser.parse_args()
    return run_cdp_guardian(
        args.slot,
        args.cdp_port,
        slots_dir=args.slots_dir,
        browser_pid=args.browser_pid,
        initial_url=args.url,
        ready_file=args.ready_file,
    )


if __name__ == "__main__":
    sys.exit(main())
