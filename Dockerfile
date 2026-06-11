# ── ia-forense audit image ──────────────────────────────────────
# Used by ephemeral containers: clone repo → audit → output JSON → destroy
# Never stores user code — container is destroyed after each audit (--rm)

FROM python:3.12-slim

# System deps for git clone + SAST tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install ia-forense from the local package
COPY pyproject.toml README.md ./
COPY ia_forense/ ./ia_forense/

RUN pip install --no-cache-dir -e .

# The container is invoked as:
#   docker run --rm ia-forense audit {repo_url} --format json
# It clones to /tmp, runs the pipeline, prints JSON to stdout, then exits.
# The --rm flag ensures the container (and cloned repo) is destroyed.

ENTRYPOINT ["ia-forense"]
