"""Tests for api.services.url_validator — public GitHub URL parsing."""

import pytest
from fastapi import HTTPException

from api.services.url_validator import validate_github_url


class TestValidUrls:
    @pytest.mark.parametrize(
        "url,owner,repo",
        [
            ("https://github.com/owner/repo", "owner", "repo"),
            ("https://github.com/Ow_-n3r/repo.name", "Ow_-n3r", "repo.name"),
            ("https://github.com/juice-shop/juice-shop", "juice-shop", "juice-shop"),
        ],
    )
    def test_returns_owner_repo(self, url, owner, repo):
        result = validate_github_url(url)
        assert result == (owner, repo)

    def test_strips_trailing_slash(self):
        assert validate_github_url("https://github.com/o/r/") == ("o", "r")

    def test_strips_git_suffix(self):
        assert validate_github_url("https://github.com/o/r.git") == ("o", "r")

    def test_returns_named_fields(self):
        from api.services.url_validator import validate_github_url

        res = validate_github_url("https://github.com/owner/repo")
        # result should expose owner and repo access
        assert res.owner == "owner" or res[0] == "owner"


class TestInvalidUrls:
    def test_missing_protocol_raises_400(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("github.com/owner/repo")
        assert exc.value.status_code == 400
        assert "Formato esperado" in exc.value.detail or "invalid" in exc.value.detail.lower()

    def test_non_github_host_rejected(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("https://gitlab.com/owner/repo")
        assert exc.value.status_code == 400
        assert "GitHub" in exc.value.detail

    def test_bitbucket_rejected(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("https://bitbucket.org/owner/repo")
        assert exc.value.status_code == 400

    def test_ssh_url_rejected(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("git@github.com:owner/repo")
        assert exc.value.status_code == 400

    def test_http_rejected(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("http://github.com/owner/repo")
        assert exc.value.status_code == 400

    def test_extra_path_rejected(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("https://github.com/owner/repo/extra")
        assert exc.value.status_code == 400

    def test_missing_repo_rejected(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("https://github.com/owner/")
        assert exc.value.status_code == 400

    def test_empty_string_rejected(self):
        with pytest.raises(HTTPException) as exc:
            validate_github_url("")
        assert exc.value.status_code == 400

    def test_dot_git_with_trailing_path_rejected(self):
        # repo.git/extra is not a clean owner/repo form
        with pytest.raises(HTTPException):
            validate_github_url("https://github.com/owner/repo.git/extra")