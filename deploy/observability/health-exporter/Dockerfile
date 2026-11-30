# AI Mesh Firewall health-field exporter (Component C3 / Decision D7).
# Runs as a docker-compose service alongside the stack; the Ops Agent
# Prometheus receiver scrapes its /metrics (task 3.2 wires the scrape).
FROM python:3.12-slim

# Non-root, no byte-code writes, unbuffered logs for container stdout capture.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install the single pinned dependency first for layer caching.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY health_exporter.py /app/health_exporter.py

# Run unprivileged.
RUN useradd --no-create-home --uid 10001 exporter
USER exporter

# Default metrics port (override with EXPORTER_PORT). Documented in README.
EXPOSE 9315

# Config is entirely via env (GATEWAY_HEALTH_URL, SCRAPE_INTERVAL, SCRAPE_TIMEOUT,
# EXPORTER_PORT, EXPORTER_ADDR, LOG_LEVEL) — see README.md.
ENTRYPOINT ["python", "/app/health_exporter.py"]
