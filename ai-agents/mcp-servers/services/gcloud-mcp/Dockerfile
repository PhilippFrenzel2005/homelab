FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    CLOUDSDK_CONFIG=/data/gcloud \
    CLOUDSDK_CORE_DISABLE_PROMPTS=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg procps \
    && install -m 0755 -d /usr/share/keyrings \
    && curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg | gpg --dearmor --yes -o /usr/share/keyrings/cloud.google.gpg \
    && chmod a+r /usr/share/keyrings/cloud.google.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" > /etc/apt/sources.list.d/google-cloud-sdk.list \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/nodesource.gpg \
    && chmod a+r /usr/share/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends google-cloud-cli nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir "fastmcp>=2.14,<3.0" \
    && npm install -g \
        @google-cloud/gcloud-mcp \
        @google-cloud/observability-mcp \
        @google-cloud/storage-mcp \
        @google-cloud/cloud-run-mcp \
    && npm cache clean --force

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 8000
CMD ["python3", "-u", "/app/server.py"]
