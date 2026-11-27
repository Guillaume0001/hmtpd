"""Unit tests for the hmtpd CLI entrypoint."""

from pathlib import Path

from hmtpd.cli import main


def test_cli_check_config_succeeds(capsys) -> None:
    """--check-config should validate the example config and exit with 0."""
    example_path = Path(__file__).resolve().parent.parent / "hmtpd.example.toml"
    exit_code = main(["--config", str(example_path), "--check-config"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Configuration OK" in captured.out


def test_cli_missing_config_returns_nonzero(tmp_path: Path, capsys) -> None:
    """A missing config file should print an error to stderr and exit with 1."""
    exit_code = main(["--config", str(tmp_path / "nope.toml")])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Configuration error:" in captured.err
