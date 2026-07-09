"""GitHub public-repo URL validation and parsing.

Used by the scan submission flow to guarantee only clean public GitHub URLs reach
the audit container. Returns a ``GitHubRepo`` with the parsed ``owner`` and
``repo``; raises ``HTTPException(400)`` with a user-facing message otherwise.

The validator is intentionally strict about the host (github.com only) and the
scheme (https only), then normalizes a trailing slash and a ``.git`` suffix so
users can paste URLs in either form.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from fastapi import HTTPException

# https://github.com/{owner}/{repo} — owner/repo allow dots, dashes, underscores.
# No trailing slash, no extra path segments. .git suffix is stripped before match.
_GITHUB_URL_RE = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9_.\-]+)/(?P<repo>[A-Za-z0-9_.\-]+)/?$"
)


class GitHubRepo(NamedTuple):
    owner: str
    repo: str


def validate_github_url(url: str) -> GitHubRepo:
    """Validate a public GitHub repository URL and return (owner, repo).

    Raises HTTPException(400) when the URL is not a clean ``https://github.com``
    repository URL.
    """
    if not url or not isinstance(url, str):
        raise HTTPException(status_code=400, detail="URL inválida. Formato esperado: https://github.com/owner/repo")

    raw = url.strip()

    # Scheme guard — fast, specific error before regex.
    if not raw.startswith("https://"):
        if raw.startswith("http://") or raw.startswith("git@") or raw.startswith("ssh://"):
            raise HTTPException(
                status_code=400,
                detail="URL inválida. Solo se permiten URLs https:// de GitHub.",
            )
        raise HTTPException(
            status_code=400,
            detail="URL inválida. Formato esperado: https://github.com/owner/repo",
        )

    # Host guard — must be github.com.
    host = raw[len("https://"):].split("/", 1)[0].lower()
    if host != "github.com":
        raise HTTPException(
            status_code=400,
            detail="Solo se permiten repositorios públicos de GitHub.",
        )

    # Normalize a single trailing slash and a .git suffix before matching.
    candidate = raw
    if candidate.endswith("/"):
        candidate = candidate[:-1]
    if candidate.endswith(".git"):
        candidate = candidate[: -len(".git")]

    match = _GITHUB_URL_RE.match(candidate)
    if not match:
        # Distinguish empty repo part (https://github.com/owner/) formats.
        owner_repo = raw[len("https://github.com/"):]
        segments = [s for s in owner_repo.split("/") if s not in ("", ".git")]
        if len(segments) < 2:
            raise HTTPException(
                status_code=400,
                detail="URL inválida. Formato esperado: https://github.com/owner/repo",
            )
        raise HTTPException(
            status_code=400,
            detail="URL inválida. Formato esperado: https://github.com/owner/repo",
        )

    return GitHubRepo(owner=match.group("owner"), repo=match.group("repo"))