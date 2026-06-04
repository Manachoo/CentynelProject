# syntax=docker/dockerfile:1
# Multi-stage Dockerfile for ia-forense CLI.
# Stage 1 (builder): installs SAST tools (semgrep, gitleaks, trivy).
# Stage 2 (runtime): slim image with git, SAST binaries, and ia-forense package.

# ---------------------------------------------------------------------------
# Stage 1: Builder — install SAST tools
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS builder

# -- semgrep (pip install into a prefix directory) --
RUN pip install --no-cache-dir --prefix=/install semgrep

# -- gitleaks (download binary from GitHub releases) --
ARG GITLEAKS_VERSION=8.21.2
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
       -o /tmp/gitleaks.tar.gz \
    && mkdir -p /tmp/gitleaks \
    && tar -xzf /tmp/gitleaks.tar.gz -C /tmp/gitleaks \
    && mv /tmp/gitleaks/gitleaks /usr/local/bin/gitleaks \
    && chmod +x /usr/local/bin/gitleaks \
    && rm -rf /tmp/gitleaks /tmp/gitleaks.tar.gz

# -- trivy (download binary from GitHub releases) --
ARG TRIVY_VERSION=0.57.1
RUN curl -sSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
       -o /tmp/trivy.tar.gz \
    && mkdir -p /tmp/trivy \
    && tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy \
    && mv /tmp/trivy/trivy /usr/local/bin/trivy \
    && chmod +x /usr/local/bin/trivy \
    && rm -rf /tmp/trivy /tmp/trivy.tar.gz

# ---------------------------------------------------------------------------
# Stage 2: Runtime — slim image with ia-forense + SAST tools
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS runtime

# Install git (needed for cloning repos) and ca-certificates.
RUN apt-get update && apt-get install -y --no-install-recommends \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy semgrep Python package from builder.
COPY --from=builder /install /usr/local

# Copy gitleaks and trivy binaries from builder.
COPY --from=builder /usr/local/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=builder /usr/local/bin/trivy /usr/local/bin/trivy

# Install ia-forense CLI package.
COPY pyproject.toml /app/pyproject.toml
COPY ia_forense/ /app/ia_forense/
RUN pip install --no-cache-dir "/app[openai]"

# Create non-root user (uid 1000) and set working directory.
RUN useradd --create-home --uid 1000 auditor \
    && chown -R auditor:auditor /app
USER auditor
WORKDIR /home/auditor

ENTRYPOINT ["ia-forense"]
