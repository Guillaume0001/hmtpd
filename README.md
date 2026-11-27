# HMTPd

An autonomous **HMTP (HTTP Mail Transfer Protocol)** daemon implementing `draft-tishkin-hmtp`.

## Status

Currently in **Milestone J0** (project scaffolding, configuration loader, and CI).

## Quick Start

```bash
# Install in editable mode
pip install -e ".[dev]"

# Run with the example configuration
hmtpd --config hmtpd.example.toml --check-config

# Run tests
pytest
```

## License

Apache-2.0
