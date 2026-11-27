"""Unit tests for hmtpd configuration loading and validation."""

from pathlib import Path

import pytest

from hmtpd.config import ConfigError, load_config


def test_load_example_config() -> None:
    """The repository's example configuration file should load cleanly."""
    example_path = Path(__file__).resolve().parent.parent / "hmtpd.example.toml"
    config = load_config(example_path)

    assert config.server.listen == "0.0.0.0:443"
    assert config.storage.data_dir == "/var/lib/hmtpd"
    assert config.dns.resolver == "127.0.0.1"
    assert len(config.domains) == 1
    assert config.domains[0].name == "example.com"
    assert config.domains[0].enabled is True


def test_missing_file_raises_config_error(tmp_path: Path) -> None:
    """Loading a non-existent file should raise ConfigError."""
    with pytest.raises(ConfigError, match="Configuration file not found"):
        load_config(tmp_path / "missing.toml")


def test_missing_server_section_raises_config_error(tmp_path: Path) -> None:
    """Omitting [server] should raise ConfigError."""
    cfg = tmp_path / "bad.toml"
    cfg.write_text('[storage]\ndata_dir = "/tmp/d"\nmaildir_root = "/tmp/m"\n', encoding="utf-8")

    with pytest.raises(ConfigError, match=r"\[server\]"):
        load_config(cfg)
