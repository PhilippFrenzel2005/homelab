FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    chromium \
    curl \
    fonts-liberation \
    fonts-noto-color-emoji \
    novnc \
    openbox \
    procps \
    python3 \
    python3-websockify \
    x11-utils \
    x11vnc \
    xvfb \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g @playwright/mcp@latest \
    && npm cache clean --force

RUN if [ ! -f /usr/share/novnc/index.html ]; then \
      printf '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0; url=vnc.html?autoconnect=1&resize=scale"></head><body><a href="vnc.html?autoconnect=1&resize=scale">Open Live Browser Session (noVNC)</a></body></html>\n' > /usr/share/novnc/index.html; \
    fi

COPY open-in-chromium /usr/local/bin/open-in-chromium
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod 0755 /usr/local/bin/open-in-chromium /app/entrypoint.sh

WORKDIR /app
EXPOSE 8000 6080
ENTRYPOINT ["/app/entrypoint.sh"]
