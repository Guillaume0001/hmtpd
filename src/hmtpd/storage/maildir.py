"""Local mailbox delivery backends (Maildir in MVP, LMTP-ready interface)."""

import mailbox
from pathlib import Path
from typing import Protocol


class DeliveryBackend(Protocol):
    """Interface for local message delivery backends (EF-12.5)."""

    def deliver(self, recipient: str, raw_message: bytes) -> None:
        """Deliver a raw RFC 5322 message to a local recipient."""


class MaildirDeliveryBackend:
    """Deliver messages into standard Maildir directories (EF-12.5)."""

    def __init__(self, maildir_root: str | Path) -> None:
        self._root = Path(maildir_root)
        self._root.mkdir(parents=True, exist_ok=True)

    def mailbox_path(self, recipient: str) -> Path:
        """Compute the Maildir path for a recipient address (<root>/<domain>/<localpart>)."""
        if "@" not in recipient:
            raise ValueError(f"Invalid recipient address: {recipient}")
        local_part, domain = recipient.rsplit("@", 1)
        # Prevent path traversal in local_part or domain.
        safe_domain = domain.lower().replace("/", "_").replace("..", "_")
        safe_local = local_part.lower().replace("/", "_").replace("..", "_")
        return self._root / safe_domain / safe_local

    def deliver(self, recipient: str, raw_message: bytes) -> None:
        """Write a raw RFC 5322 message into the recipient's Maildir."""
        mdir_path = self.mailbox_path(recipient)
        for sub in ("tmp", "new", "cur"):
            (mdir_path / sub).mkdir(parents=True, exist_ok=True)
        mdir = mailbox.Maildir(str(mdir_path), create=True)
        try:
            mdir.add(raw_message)
            mdir.flush()
        finally:
            mdir.close()
