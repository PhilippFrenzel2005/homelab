#!/usr/bin/env bash
set -euo pipefail

export DISPLAY=:99
export BROWSER=/usr/local/bin/open-in-chromium

mkdir -p /data/chrome-profile /data/logs /tmp/.X11-unix
rm -f /data/chrome-profile/SingletonLock /data/chrome-profile/SingletonCookie /data/chrome-profile/SingletonSocket /tmp/.X99-lock

Xvfb :99 -screen 0 1440x900x24 -ac +extension GLX +render -noreset >/data/logs/xvfb.log 2>&1 &
sleep 1

openbox >/data/logs/openbox.log 2>&1 &

if [ -n "${COLAB_VNC_PASSWORD:-}" ]; then
  x11vnc -storepasswd "${COLAB_VNC_PASSWORD}" /tmp/vncpass >/dev/null 2>&1
  x11vnc -display :99 -forever -shared -rfbauth /tmp/vncpass -rfbport 5900 -localhost >/data/logs/x11vnc.log 2>&1 &
else
  x11vnc -display :99 -forever -shared -nopw -rfbport 5900 -localhost >/data/logs/x11vnc.log 2>&1 &
fi

websockify --web=/usr/share/novnc/ 6080 127.0.0.1:5900 >/data/logs/novnc.log 2>&1 &

chromium \
  --no-sandbox \
  --disable-dev-shm-usage \
  --disable-gpu \
  --no-first-run \
  --no-default-browser-check \
  --password-store=basic \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9222 \
  --user-data-dir=/data/chrome-profile \
  --window-position=0,0 \
  --window-size=1440,900 \
  "https://colab.research.google.com/" >/data/logs/chromium.log 2>&1 &

exec /opt/colab-mcp/.venv/bin/python -u /app/server.py
