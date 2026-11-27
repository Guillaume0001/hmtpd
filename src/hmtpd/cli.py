"""Command-line entrypoint for hmtpd."""

import argparse
import sys
from typing import Sequence

from hmtpd import __version__
from hmtpd.config import ConfigError, load_config


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for hmtpd."""
    parser = argparse.ArgumentParser(
        prog="hmtpd",
        description="Autonomous HMTP (HTTP Mail Transfer Protocol) daemon.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "-c",
        "--config",
        required=True,
        help="Path to the TOML configuration file.",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate the configuration file and exit.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the hmtpd CLI entrypoint and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    if args.check_config:
        print(
            f"Configuration OK: listening on {config.server.listen} "
            f"with {len(config.domains)} domain(s)."
        )
        return 0

    # Daemon runtime loop will be wired in Milestone J1+.
    print(
        f"hmtpd {__version__} initialized (listen={config.server.listen}, "
        f"domains={len(config.domains)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
