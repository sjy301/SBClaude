# Clash Verge 全局分流参考模板（可选搭配）

> [!NOTE]
> **注：本目录下配置仅供参考，需根据自身实际需求、订阅结构与网络环境自行完善。**  
> 本项目不保证一定防封号，也不提供任何代理服务、住宅 IP 或节点，所有节点与住宅 IP 均需自行合规准备。

---

## 适用场景

- **不使用本模板也能运行 SBClaude**：SBClaude 内置「独立轻量 Mihomo」和「内置转发器」两种模式，默认不改动你的 Clash Verge 任何配置。
- **什么时候需要本模板？**
  1. 你想在 **Clash Verge 全局层** 就把所有 Claude / Anthropic 域名、IP 段与 DNS 强制钉死到独享住宅专线，同时日常上网继续走普通机场订阅；
  2. 你想在 Clash Verge 内开一个专属本地端口（如 `127.0.0.1:18101`）并在 SBClaude 保护台选择 **「外部本地端口 (external)」** 模式直接复用。

---

## 核心安全设计说明

1. **防 DNS 泄露（内外分离加密 DoH）**：
   - 顶层与 DNS 层双重关闭 `ipv6: false`，关闭 `fallback` 与 `prefer-h3`；
   - 国内 `geosite:cn` 走国内加密 DoH（`223.5.5.5` / `119.29.29.29#DIRECT`）；
   - 常规海外域名走日常代理组的 `1.1.1.1` / `8.8.8.8` 加密 DoH；
   - **全部 Claude 生态域名在 `nameserver-policy` 中强制走 `1.1.1.1/8.8.8.8#Claude-Dedicated`**，确保连 DNS 出口也和业务出口保持同一住宅 IP；
   - 将你的中转域名填入 `relayDomains` 自动加入 `fake-ip-filter`，防止解析环路。
2. **防 WebRTC / QUIC / IPv6 泄露**：
   - `Claude-Dedicated` 代理组启用 `disable-udp: true`，本地专属监听器 `127.0.0.1:18101` 启用 `udp: false`；
   - 硬拒绝 `downloads.claude.ai`（禁静默更新）、Anthropic IPv6 `2607:6bc0::/48`、Claude 核心域与 Anthropic IPv4 段的 UDP/QUIC；
   - 默认开启 `blockWebRtcUdp: true`，阻断标准 WebRTC STUN/TURN UDP 端口（`3478/3479/5349/19302/19305`）。
   - **重要提示**：网络层规则可拦公网 UDP STUN 探测，但浏览器本机内网/mDNS IP 仍需配合浏览器层禁用 WebRTC（SBClaude 启动桌面端已内置 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 与 `--disable-quic`，指纹浏览器中请同步关闭或替换 WebRTC）。
3. **防日常流量污染住宅 IP（`routeSharedAuthAndPay` 开关）**：
   - 默认设为 `false`：只把 Claude / Anthropic 核心域与遥测域锁到专线，避免你日常浏览器里的 Google/Apple 登录或 Stripe 支付误走你的 Claude 住宅 IP；
   - 若你只用单号且直接在宿主机浏览器通过 Clash TUN 登 Claude，可按需改为 `true`。

---

## 使用步骤

1. 打开 [`Script.js`](Script.js)，将 `USER_CONFIG.proxies` 与 `USER_CONFIG.relayDomains` 替换为你自己的节点信息（主/备隧道须指向同一个固定住宅出口 IP）。
2. 在 **Clash Verge → 订阅** 页面：
   - 打开 **全局扩展脚本（Script）**，粘贴修改后的 `Script.js` 并保存；
   - （可选）打开 **全局扩展覆写配置（Merge）**，粘贴 [`Merge.yaml`](Merge.yaml) 并保存。
3. 刷新订阅或重启 Clash Verge 内核，验证 `127.0.0.1:18101`（或你自定义的端口）可连通且出口 IP 正确，再按需在 SBClaude 中选用「外部本地端口」模式或独立 Mihomo 模式即可。
