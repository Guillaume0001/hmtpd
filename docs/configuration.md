# hmtpd Configuration

`hmtpd` is configured using a declarative TOML file passed via `--config` (or `-c`).

## Sections

### `[server]`

HTTPS server binding and TLS certificate settings. TLS is mandatory.

- `listen` (string, required): Address and port to bind, e.g. `"0.0.0.0:443"`.
- `tls_cert` (string, required): Path to the PEM-encoded TLS certificate.
- `tls_key` (string, required): Path to the PEM-encoded TLS private key.

### `[storage]`

Local persistent storage and mailbox delivery paths.

- `data_dir` (string, required): Directory for the persistent queue, idempotency store, and state databases.
- `maildir_root` (string, required): Root directory for Maildir local delivery.

### `[dns]`

DNS resolution settings.

- `resolver` (string, optional, default `"127.0.0.1"`): IP address of a validating DNSSEC resolver.

### `[[domains]]`

List of domains served by this daemon.

- `name` (string, required): Domain name, e.g. `"example.com"`.
- `target_host` (string, required): Target hostname advertised in SVCB records.
- `key_selector` (string, required): DKIM selector used for `<keyid>._domainkey.<domain>`.
- `enabled` (boolean, optional, default `true`): Whether HMTP is enabled for this domain.

## CLI Usage

```bash
# Validate configuration and exit
hmtpd --config /etc/hmtpd/hmtpd.toml --check-config

# Print version
hmtpd --version
```
