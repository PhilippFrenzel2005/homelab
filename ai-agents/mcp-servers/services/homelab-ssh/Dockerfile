FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client rsync ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir "fastmcp>=2.14,<3.0"

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 8000
CMD ["python3", "-u", "/app/server.py"]
