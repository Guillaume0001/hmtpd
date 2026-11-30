# HMTPd

An autonomous **HMTP (HTTP Mail Transfer Protocol)** daemon implementing `draft-tishkin-hmtp`.

## Status

Under development.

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
