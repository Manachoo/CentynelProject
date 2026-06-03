import pytest
import typer
from typer.testing import CliRunner
from unittest.mock import patch

from cli.client import app

runner = CliRunner()

@patch("cli.client.submit_scan")
@patch("cli.client.poll_status")
@patch("cli.client.render_report")
@patch("cli.client.typer.prompt")
def test_scan_interactive_valid_url(mock_prompt, mock_render, mock_poll, mock_submit):
    mock_prompt.return_value = "https://github.com/repo/test"
    mock_submit.return_value = "task-123"
    mock_poll.return_value = {"status": "COMPLETED", "ai_verdict": {}}

    result = runner.invoke(app, [])

    mock_prompt.assert_called_once_with("Enter GitHub URL")
    assert result.exit_code == 0
    assert "Scan submitted successfully." in result.stdout

@patch("cli.client.submit_scan")
@patch("cli.client.poll_status")
@patch("cli.client.render_report")
@patch("cli.client.typer.prompt")
def test_scan_interactive_invalid_then_valid(mock_prompt, mock_render, mock_poll, mock_submit):
    mock_prompt.side_effect = ["invalid_url", "https://github.com/repo/test"]
    mock_submit.return_value = "task-123"
    mock_poll.return_value = {"status": "COMPLETED", "ai_verdict": {}}

    result = runner.invoke(app, [])

    assert mock_prompt.call_count == 2
    assert result.exit_code == 0
    assert "Invalid URL format." in result.stdout

@patch("cli.client.typer.prompt")
def test_scan_interactive_abort(mock_prompt):
    mock_prompt.side_effect = typer.Abort()

    result = runner.invoke(app, [])

    assert result.exit_code == 1
    assert "An unexpected error occurred:" not in result.stdout

@patch("cli.client.submit_scan")
@patch("cli.client.poll_status")
@patch("cli.client.render_report")
@patch("cli.client.typer.prompt")
def test_scan_argument_provided(mock_prompt, mock_render, mock_poll, mock_submit):
    mock_submit.return_value = "task-123"
    mock_poll.return_value = {"status": "COMPLETED", "ai_verdict": {}}

    result = runner.invoke(app, ["https://github.com/repo/test"])

    mock_prompt.assert_not_called()
    assert result.exit_code == 0
    assert "Scan submitted successfully." in result.stdout
