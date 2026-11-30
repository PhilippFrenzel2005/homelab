FROM python:3.13-slim-bookworm
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends \
    git ca-certificates curl procps \
    chromium xvfb openbox x11vnc novnc python3-websockify fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/googlecolab/colab-mcp /opt/colab-mcp \
    && uv sync --frozen --no-dev --project /opt/colab-mcp

ENV PATH=/opt/colab-mcp/.venv/bin:${PATH}

COPY open-in-chromium /usr/local/bin/open-in-chromium
COPY entrypoint.sh /app/entrypoint.sh
COPY server.py /app/server.py
RUN chmod 755 /usr/local/bin/open-in-chromium /app/entrypoint.sh

WORKDIR /app
EXPOSE 8000 6080
ENTRYPOINT ["/app/entrypoint.sh"]
