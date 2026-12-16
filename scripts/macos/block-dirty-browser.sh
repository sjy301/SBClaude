#!/usr/bin/env bash
URL="${1:-}"
MSG="SBClaude 已拦截未隔离的系统默认浏览器打开登录链接，防止真实 IP 或账号关联。

请复制以下链接到已绑定本槽位 127.0.0.1:端口 的指纹浏览器中完成登录：
${URL}"
if command -v osascript >/dev/null 2>&1; then
  osascript -e 'on run argv' -e 'display dialog (item 1 of argv) buttons {"我知道了"} default button 1 with icon caution with title "SBClaude OAuth 隔离提醒"' -e 'end run' -- "$MSG" >/dev/null 2>&1 || true
else
  printf "%s\n" "$MSG"
fi
exit 0
