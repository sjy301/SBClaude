// SBClaude - Clash Verge 全局扩展脚本参考模板（Claude 专线分流 + 防 DNS / IPv6 / WebRTC 泄露）
//
// ⚠️ 注：本配置仅供参考，需根据自身实际需求、订阅结构与网络环境自行调整完善。
// ⚠️ 免责声明：仅提供技术参考方法，不保证一定防封号；本项目不提供任何 IP 或节点，所有节点与住宅 IP 均需自行合规准备。
//
// 使用方法：
//   1. 将下方 USER_CONFIG 中的节点信息替换为你自己的独享住宅代理 / 中转节点（确保同一组内的主/备隧道指向同一个固定出口 IP）。
//   2. 在 Clash Verge -> 订阅 -> 全局扩展脚本（Script）中粘贴本文件并保存生效。
//   3. 可选配合同目录 Merge.yaml 开启 tcp-concurrent 与 store-selected。

const USER_CONFIG = {
  // Claude 专线代理组名称
  groupName: "Claude-Dedicated",
  // 供 SBClaude「外部本地端口」模式或指纹浏览器直连的本地专属端口（UDP 强制禁用）
  dedicatedPort: 18101,
  // 阻断常见 WebRTC STUN/TURN UDP 端口（3478/3479/5349/19302/19305）防公网 UDP 泄露
  // 注意：浏览器内网/mDNS IP 仍需配合浏览器参数（SBClaude 桌面端已内置）或指纹浏览器关闭 WebRTC！
  blockWebRtcUdp: true,
  // 是否将 Google/Apple 登录、Stripe 支付、Cloudflare 验证码等共享域名也全局分流到 Claude 专线
  // - true：适合单号直接在宿主机配合 Clash TUN 使用；
  // - false（推荐给多号/已用 SBClaude 专属端口+指纹浏览器用户）：避免日常浏览器的 Google/Stripe 流量混入 Claude 住宅 IP
  routeSharedAuthAndPay: false,
  // 是否放行 VirtualBox 虚拟机进程直连（避免宿主机劫持虚拟机内的独立代理）
  bypassVirtualBox: true,
  // 是否将 Outlook / Hotmail 邮箱与登录页分流到日常海外代理组（方便稳定收验证码）
  proxyOutlookViaDaily: true,
  // 你的中转服务器域名（加入 fake-ip-filter 防止解析环路；若直接填 IP 可留空数组 []）
  relayDomains: [
    "relay-primary.example.com",
    "relay-backup.example.com"
  ],
  // 请替换为你的真实节点配置（推荐：主/备隧道指向同一个固定住宅出口 IP，仅在主节点断线时 fallback 切换）
  proxies: [
    {
      name: "Claude-Relay-Primary",
      type: "vless",
      server: "relay-primary.example.com",
      port: 443,
      uuid: "<YOUR_UUID>",
      network: "tcp",
      tls: true,
      udp: false,
      servername: "www.icloud.com",
      "client-fingerprint": "chrome",
      "reality-opts": {
        "public-key": "<YOUR_REALITY_PUBLIC_KEY>",
        "short-id": "<YOUR_SHORT_ID>"
      }
    },
    {
      name: "Claude-Relay-Backup",
      type: "hysteria2",
      server: "relay-backup.example.com",
      port: 443,
      password: "<YOUR_HY2_PASSWORD>",
      obfs: "salamander",
      "obfs-password": "<YOUR_OBFS_PASSWORD>",
      sni: "relay-backup.example.com",
      alpn: ["h3"],
      "skip-cert-verify": false,
      udp: false
    }
    // 普通静态住宅 SOCKS5 / HTTP 示例（如只需单节点，可直接删掉上面两个改用下面一行）：
    // { name: "Claude-Res-Home", type: "socks5", server: "<RESIDENTIAL_IP>", port: 12345, username: "<USER>", password: "<PASS>", udp: false }
  ]
};

function main(config) {
  const out = config || {};
  const G = USER_CONFIG.groupName;

  // 0. 顶层禁用 IPv6 + 记忆手动选择
  out.ipv6 = false;
  out.profile = Object.assign({}, out.profile || {}, { "store-selected": true });

  // 自动识别订阅中的日常代理主选择组（供常规海外 DoH 与 Outlook 分流使用）
  const origGroups = Array.isArray(out["proxy-groups"]) ? out["proxy-groups"] : [];
  const origProxies = Array.isArray(out.proxies) ? out.proxies : [];
  const isRealProxy = p => p && p.name && !/^(direct|reject|reject-drop|pass|dns)$/i.test(p.type || "");
  const realNames = new Set(origProxies.filter(isRealProxy).map(p => p.name));
  const dailyGroupObj =
    origGroups.find(g => g && g.type === "select" && g.name !== G && (g.proxies || []).some(n => realNames.has(n))) ||
    origGroups.find(g => g && g.name !== G && (g.proxies || []).some(n => realNames.has(n)));
  const dailyGroup = dailyGroupObj ? dailyGroupObj.name : G;

  // 1. 注入用户自定义的 Claude 专线节点（同名覆盖，不污染订阅原有节点）
  const managedNames = new Set(USER_CONFIG.proxies.map(p => p.name));
  out.proxies = origProxies.filter(p => !(p && managedNames.has(p.name))).concat(USER_CONFIG.proxies);

  // 2. 创建 fallback 固定主出口代理组（平时死守第一节点不跳 IP，仅主节点彻底不可达才切换同出口备用隧道）
  out["proxy-groups"] = origGroups.filter(g => !(g && g.name === G));
  out["proxy-groups"].push({
    name: G,
    type: "fallback",
    url: "https://cp.cloudflare.com/generate_204",
    interval: 30,
    lazy: false,
    "disable-udp": true,
    proxies: USER_CONFIG.proxies.map(p => p.name)
  });

  // 3. 绑定 127.0.0.1:<dedicatedPort> 专属本地监听器（UDP 禁用，强制直通 Claude 专线组）
  const existingListeners = Array.isArray(out.listeners) ? out.listeners : [];
  out.listeners = existingListeners.filter(l => l && l.port !== USER_CONFIG.dedicatedPort && l.name !== "sbclaude-dedicated-lock");
  out.listeners.push({
    name: "sbclaude-dedicated-lock",
    type: "mixed",
    port: USER_CONFIG.dedicatedPort,
    listen: "127.0.0.1",
    udp: false,
    proxy: G
  });

  // 4. Claude 生态分流规则（核心域始终走专线；共享登录/支付/验证码域可按需开关）
  const claudeCoreSuffixes = [
    "claude.ai", "anthropic.com", "claude-staging.ai", "claude.com", "clau.de",
    "claudeusercontent.com", "ant.dev", "anthropic.dev", "anthropic.team", "antspace.dev",
    "claude.app", "claude.dev", "claude.new", "claude.site", "claudemcpclient.com",
    "claudemcpcontent.com", "claudestudio.com", "claudepages.dev", "claudeacademy.com", "chatbotclaude.com",
    "statsigapi.net", "statsig.com", "sentry.io", "datadoghq.com"
  ];
  const claudeCoreExact = [
    "servd-anthropic-website.b-cdn.net",
    "anthropic.com.cdn.cloudflare.net",
    "anthropic.auth0.com",
    "cdn.usefathom.com",
    "o1158394.ingest.us.sentry.io",
    "browser-intake-us5-datadoghq.com",
    "http-intake.logs.us5-datadoghq.com"
  ];

  const sharedAuthPaySuffixes = [
    "auth0.com", "workos.com", "workoscdn.com", "withpersona.com", "persona.com",
    "yoti.com", "veriff.com", "onfido.com", "jumio.com", "plaid.com", "twilio.com",
    "datadome.co", "fingerprint.com", "fpjs.io", "perimeterx.net",
    "hcaptcha.com", "recaptcha.net", "arkoselabs.com", "funcaptcha.com", "cloudflareinsights.com",
    "fcmtoken.googleapis.com", "stripe.com", "stripecdn.com", "stripe.network",
    "siftscience.com", "sift.com", "intercom.io", "intercomcdn.com", "intercomassets.com", "intercom-messenger.com"
  ];
  const sharedAuthPayExact = [
    "challenges.cloudflare.com",
    "accounts.google.com",
    "appleid.apple.com", "idmsa.apple.com", "gsa.apple.com", "appleid.cdn-apple.com", "auth.apple.com"
  ];

  const activeSuffixes = USER_CONFIG.routeSharedAuthAndPay
    ? claudeCoreSuffixes.concat(sharedAuthPaySuffixes)
    : claudeCoreSuffixes;
  const activeExact = USER_CONFIG.routeSharedAuthAndPay
    ? claudeCoreExact.concat(sharedAuthPayExact)
    : claudeCoreExact;

  const topRules = [];
  if (USER_CONFIG.bypassVirtualBox) {
    topRules.push("PROCESS-NAME,VirtualBoxVM.exe,DIRECT", "PROCESS-NAME,VBoxHeadless.exe,DIRECT");
  }

  // 阻断桌面端静默自动更新
  topRules.push("DOMAIN,downloads.claude.ai,REJECT");

  // 阻断 Claude 核心域与 Anthropic IP 段的 UDP/QUIC，及 Anthropic IPv6
  ["claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com", "claude-staging.ai"]
    .forEach(d => topRules.push(`AND,((NETWORK,UDP),(DOMAIN-SUFFIX,${d})),REJECT`));
  topRules.push(
    "AND,((NETWORK,UDP),(IP-CIDR,160.79.104.0/21,no-resolve)),REJECT",
    "AND,((NETWORK,UDP),(IP-CIDR,153.61.224.0/22,no-resolve)),REJECT",
    "IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve"
  );

  // 可选：阻断常见 WebRTC STUN/TURN UDP 端口，防止公网 UDP 探测暴露真实 IP
  if (USER_CONFIG.blockWebRtcUdp) {
    ["3478", "3479", "5349", "19302", "19305"]
      .forEach(p => topRules.push(`AND,((NETWORK,UDP),(DST-PORT,${p})),REJECT`));
  }

  // Anthropic IPv4 官方段 + Claude 全域名锁定到专线组
  topRules.push(
    `IP-CIDR,160.79.104.0/21,${G},no-resolve`,
    `IP-CIDR,153.61.224.0/22,${G},no-resolve`
  );
  activeSuffixes.forEach(d => topRules.push(`DOMAIN-SUFFIX,${d},${G}`));
  activeExact.forEach(d => topRules.push(`DOMAIN,${d},${G}`));

  // 可选：Outlook / Hotmail 邮箱走日常代理组
  const outlookSuffixes = ["outlook.com", "outlook.office.com", "outlook.office365.com", "outlook.office.net", "hotmail.com", "outlookmobile.com", "outlook.live.com", "attachments.office.net"];
  const outlookExact = ["login.live.com", "account.live.com", "login.microsoftonline.com", "login.microsoft.com", "aadcdn.msauth.net", "aadcdn.msftauth.net", "logincdn.msauth.net", "logincdn.msftauth.net"];
  if (USER_CONFIG.proxyOutlookViaDaily && dailyGroup !== G) {
    outlookSuffixes.forEach(d => topRules.push(`DOMAIN-SUFFIX,${d},${dailyGroup}`));
    outlookExact.forEach(d => topRules.push(`DOMAIN,${d},${dailyGroup}`));
  }

  out.rules = Array.isArray(out.rules) ? out.rules.filter(r => !topRules.includes(r)) : [];
  out.rules.unshift(...topRules);

  // 5. 内外分离加密 DoH DNS（防 DNS 泄露：禁用 IPv6、禁用 fallback、禁用 HTTP/3；Claude 全域强制经专线 DoH 解析）
  const oldDns = out.dns || {};
  const localDoh = ["https://223.5.5.5/dns-query#DIRECT", "https://119.29.29.29/dns-query#DIRECT"];
  const dailyDoh = [`https://1.1.1.1/dns-query#${dailyGroup}`, `https://8.8.8.8/dns-query#${dailyGroup}`];
  const claudeDoh = [`https://1.1.1.1/dns-query#${G}`, `https://8.8.8.8/dns-query#${G}`];

  const policy = Object.assign({}, oldDns["nameserver-policy"] || {});
  policy["geosite:cn"] = localDoh;
  activeSuffixes.forEach(d => { policy[`+.${d}`] = claudeDoh; });
  activeExact.forEach(d => { policy[d] = claudeDoh; });
  if (USER_CONFIG.proxyOutlookViaDaily && dailyGroup !== G) {
    outlookSuffixes.forEach(d => { policy[`+.${d}`] = dailyDoh; });
    outlookExact.forEach(d => { policy[d] = dailyDoh; });
  }

  const fakeFilter = Array.from(new Set(
    (Array.isArray(oldDns["fake-ip-filter"]) ? oldDns["fake-ip-filter"] : [])
      .concat(USER_CONFIG.relayDomains || [])
  ));

  out.dns = Object.assign({}, oldDns, {
    enable: true,
    ipv6: false,
    listen: oldDns.listen || "0.0.0.0:7874",
    "enhanced-mode": oldDns["enhanced-mode"] || "fake-ip",
    "fake-ip-range": oldDns["fake-ip-range"] || "198.18.0.1/16",
    "fake-ip-filter": fakeFilter,
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": ["https://223.5.5.5/dns-query", "https://119.29.29.29/dns-query", "223.5.5.5", "119.29.29.29"],
    "direct-nameserver": localDoh,
    "direct-nameserver-follow-policy": false,
    nameserver: dailyDoh,
    "nameserver-policy": policy,
    fallback: [],
    "respect-rules": false,
    "prefer-h3": false
  });

  return out;
}
