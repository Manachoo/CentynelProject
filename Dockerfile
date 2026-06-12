# ── ia-forense audit image ──────────────────────────────────────
# Used by ephemeral containers: clone repo → audit → output JSON → destroy
# Never stores user code — container is destroyed after each audit (--rm)
#
# Includes Node.js 22 + gitnexus@1.6.5 for MCP-based code navigation.
# Single universal image — no tier variants.

FROM python:3.12-slim

# System deps for git clone + SAST tools + Node.js setup
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    curl \
    gnupg \
    && rm -rf /var/lib/apt/lists/*

# Node.js 22 (required for gitnexus MCP subprocess at runtime)
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/*

# GitNexus — global npm install, available in PATH
RUN npm install -g gitnexus@1.6.5

WORKDIR /app

# Install ia-forense from the local package (all LLM providers + docker)
COPY pyproject.toml Readme.md ./
COPY ia_forense/ ./ia_forense/

RUN pip install --no-cache-dir -e ".[all]"

# The container is invoked as:
#   docker run --rm ia-forense audit {repo_url} --format json
# It clones to /tmp, runs the pipeline, prints JSON to stdout, then exits.
# The --rm flag ensures the container (and cloned repo) is destroyed.

ENTRYPOINT ["ia-forense"]
