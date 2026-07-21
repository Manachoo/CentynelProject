# ── FastAPI + Celery Worker ──────────────────────────────────────
# Both the API server and Celery worker use this image.
# The worker needs the Docker socket to spawn ephemeral audit containers.

FROM python:3.12-slim

# Pull the Docker CLI binary from the official docker:cli image so the
# Celery worker can talk to the host Docker daemon (mounted socket) to
# spawn ephemeral audit containers. CLI-only — no daemon, no privileges.
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps
COPY api/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy API source
COPY api/ ./api/

# Copy ia_forense (needed by worker to build audit context, even though
# actual audit runs in ephemeral container)
COPY ia_forense/ ./ia_forense/
COPY pyproject.toml Readme.md ./

RUN pip install --no-cache-dir -e .

# Default: run the API server
# Override command for worker: celery -A api.tasks.celery_app worker
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
