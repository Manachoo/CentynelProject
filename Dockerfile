# ── ia-forense audit image ──────────────────────────────────────
# Used by ephemeral containers: clone repo → audit → output JSON → destroy
# Never stores user code — container is destroyed after each audit (--rm)
#
# Includes Graphify for AI-powered code graph analysis.
# Single universal image — no tier variants.

FROM python:3.12-slim

# System deps for git clone + SAST tools + curl for binary downloads
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

# -- SAST tools: gitleaks + trivy (pinned, downloaded from GitHub releases) --
# Layer order: stable binary downloads before the volatile Python source COPY,
# so edits to ia_forense/ reuse the cached download layer.
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.72.0
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o /tmp/gitleaks.tar.gz \
    && mkdir -p /tmp/gitleaks \
    && tar -xzf /tmp/gitleaks.tar.gz -C /tmp/gitleaks \
    && mv /tmp/gitleaks/gitleaks /usr/local/bin/gitleaks \
    && chmod +x /usr/local/bin/gitleaks \
    && curl -sSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -o /tmp/trivy.tar.gz \
    && mkdir -p /tmp/trivy \
    && tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy \
    && mv /tmp/trivy/trivy /usr/local/bin/trivy \
    && chmod +x /usr/local/bin/trivy \
    && rm -rf /tmp/gitleaks /tmp/gitleaks.tar.gz /tmp/trivy /tmp/trivy.tar.gz

# Build-time smoke check: fail the build if either binary is non-functional.
RUN gitleaks version && trivy --version

RUN trivy image --download-db-only --no-progress 2>&1 || true

WORKDIR /app

# Graphify — AI-powered code graph analysis (pip package)
RUN pip install --no-cache-dir graphifyy

# Install ia-forense from the local package (all LLM providers + docker)
COPY pyproject.toml Readme.md ./
COPY ia_forense/ ./ia_forense/

RUN pip install --no-cache-dir -e ".[all]"

# The container is invoked as:
#   docker run --rm ia-forense audit {repo_url} --format json
# It clones to /tmp, runs the pipeline, prints JSON to stdout, then exits.
# The --rm flag ensures the container (and cloned repo) is destroyed.

ENTRYPOINT ["centynel"]
