FROM python:3.12-slim-bookworm

RUN pip install --no-cache-dir "mcp>=2.0,<3.0" "uvicorn>=0.30" "starlette>=0.27"

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 8807
CMD ["python3", "-u", "/app/server.py"]
