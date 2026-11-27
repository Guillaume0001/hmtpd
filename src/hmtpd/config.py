"""Configuration loader and validator for hmtpd."""

from dataclasses import dataclass, field
from pathlib import Path
import tomllib


class ConfigError(ValueError):
    """Raised when the daemon configuration is missing or invalid."""


@dataclass(frozen=True)
class ServerConfig:
    """HTTPS server binding and TLS certificate settings."""

    listen: str
    tls_cert: str
    tls_key: str


@dataclass(frozen=True)
class StorageConfig:
    """Local persistent storage and Maildir delivery paths."""

    data_dir: str
    maildir_root: str


@dataclass(frozen=True)
class DnsConfig:
    """DNS resolver settings."""

    resolver: str = "127.0.0.1"


@dataclass(frozen=True)
class DomainConfig:
    """Per-domain HMTP configuration."""

    name: str
    target_host: str
    key_selector: str
    enabled: bool = True


@dataclass(frozen=True)
class DaemonConfig:
    """Top-level configuration for hmtpd."""

    server: ServerConfig
    storage: StorageConfig
    dns: DnsConfig = field(default_factory=DnsConfig)
    domains: tuple[DomainConfig, ...] = ()


def _require_non_empty_str(section: dict, key: str, section_name: str) -> str:
    """Return a required non-empty string from a TOML section or raise ConfigError."""
    value = section.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"Missing or empty '{section_name}.{key}' in configuration.")
    return value.strip()


def load_config(path: str | Path) -> DaemonConfig:
    """Load and validate a TOML configuration file from disk."""
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}")

    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML syntax in {config_path}: {exc}") from exc

    server_raw = raw.get("server")
    if not isinstance(server_raw, dict):
        raise ConfigError("Missing '[server]' section in configuration.")
    server = ServerConfig(
        listen=_require_non_empty_str(server_raw, "listen", "server"),
        tls_cert=_require_non_empty_str(server_raw, "tls_cert", "server"),
        tls_key=_require_non_empty_str(server_raw, "tls_key", "server"),
    )

    storage_raw = raw.get("storage")
    if not isinstance(storage_raw, dict):
        raise ConfigError("Missing '[storage]' section in configuration.")
    storage = StorageConfig(
        data_dir=_require_non_empty_str(storage_raw, "data_dir", "storage"),
        maildir_root=_require_non_empty_str(storage_raw, "maildir_root", "storage"),
    )

    dns_raw = raw.get("dns", {})
    if not isinstance(dns_raw, dict):
        raise ConfigError("Invalid '[dns]' section in configuration.")
    resolver = dns_raw.get("resolver", "127.0.0.1")
    if not isinstance(resolver, str) or not resolver.strip():
        raise ConfigError("Invalid 'dns.resolver' in configuration.")
    dns = DnsConfig(resolver=resolver.strip())

    domains_raw = raw.get("domains", [])
    if not isinstance(domains_raw, list):
        raise ConfigError("Invalid '[[domains]]' section in configuration.")
    domains: list[DomainConfig] = []
    for idx, entry in enumerate(domains_raw):
        if not isinstance(entry, dict):
            raise ConfigError(f"Invalid domain entry at index {idx}.")
        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigError(f"Invalid 'domains[{idx}].enabled': expected boolean.")
        domains.append(
            DomainConfig(
                name=_require_non_empty_str(entry, "name", f"domains[{idx}]"),
                target_host=_require_non_empty_str(entry, "target_host", f"domains[{idx}]"),
                key_selector=_require_non_empty_str(entry, "key_selector", f"domains[{idx}]"),
                enabled=enabled,
            )
        )

    return DaemonConfig(
        server=server,
        storage=storage,
        dns=dns,
        domains=tuple(domains),
    )
