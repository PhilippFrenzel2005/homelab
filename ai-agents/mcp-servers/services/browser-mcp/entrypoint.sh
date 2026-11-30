#!/usr/bin/env bash
set -euo pipefail

export DISPLAY=:99
export BROWSER=/usr/local/bin/open-in-chromium

mkdir -p /data/browser-profile /var/log/browser-mcp /tmp/playwright-output /tmp/.X11-unix
chmod 0700 /data/browser-profile || true

rm -f \
  /data/browser-profile/SingletonLock \
  /data/browser-profile/SingletonCookie \
  /data/browser-profile/SingletonSocket \
  /tmp/.X99-lock \
  /tmp/.X11-unix/X99

# Mark previous Chromium exit clean so crash-restore bubbles do not block automation
if [ -f /data/browser-profile/Default/Preferences ]; then
  python3 -c '
import json, pathlib
p = pathlib.Path("/data/browser-profile/Default/Preferences")
try:
    data = json.loads(p.read_text(encoding="utf-8"))
    prof = data.setdefault("profile", {})
    prof["exit_type"] = "Normal"
    prof["exited_cleanly"] = True
    p.write_text(json.dumps(data), encoding="utf-8")
except Exception:
    pass
' || true
fi

Xvfb :99 -screen 0 1440x900x24 -ac +extension GLX +render -noreset >/var/log/browser-mcp/xvfb.log 2>&1 &
for _ in $(seq 1 40); do
  [ -S /tmp/.X11-unix/X99 ] && break
  sleep 0.1
done

openbox >/var/log/browser-mcp/openbox.log 2>&1 &

if [ -n "${BROWSER_VNC_PASSWORD:-}" ]; then
  x11vnc -storepasswd "${BROWSER_VNC_PASSWORD}" /tmp/vncpass >/dev/null 2>&1
  x11vnc -display :99 -forever -shared -rfbauth /tmp/vncpass -rfbport 5900 -localhost >/var/log/browser-mcp/x11vnc.log 2>&1 &
else
  x11vnc -display :99 -forever -shared -nopw -rfbport 5900 -localhost >/var/log/browser-mcp/x11vnc.log 2>&1 &
fi

websockify --web=/usr/share/novnc/ 6080 127.0.0.1:5900 >/var/log/browser-mcp/novnc.log 2>&1 &

(
  while true; do
    rm -f /data/browser-profile/SingletonLock /data/browser-profile/SingletonCookie /data/browser-profile/SingletonSocket
    chromium \
      --no-sandbox \
      --disable-dev-shm-usage \
      --disable-gpu \
      --no-first-run \
      --no-default-browser-check \
      --disable-session-crashed-bubble \
      --password-store=basic \
      --ignore-certificate-errors \
      --test-type \
      --disable-blink-features=AutomationControlled \
      --remote-debugging-address=127.0.0.1 \
      --remote-debugging-port=9222 \
      --user-data-dir=/data/browser-profile \
      --window-position=0,0 \
      --window-size=1440,900 \
      "about:blank" >>/var/log/browser-mcp/chromium.log 2>&1 || true
    sleep 2
  done
) &

for _ in $(seq 1 60); do
  if curl -sf http://127.0.0.1:9222/json/version >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

echo "[browser-mcp] CDP ready on 127.0.0.1:9222; noVNC ready on :6080; starting @playwright/mcp on :8000"

exec playwright-mcp \
  --host 0.0.0.0 \
  --port 8000 \
  --allowed-hosts '*' \
  --cdp-endpoint http://127.0.0.1:9222 \
  --shared-browser-context \
  --ignore-https-errors \
  --output-dir /tmp/playwright-output
