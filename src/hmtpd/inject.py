"""Local message injection (CLI / sendmail-style) for hmtpd (EF-13.1, EF-13.2)."""

from hmtpd.config import DaemonConfig
from hmtpd.storage.queue import PersistentQueue


class InjectionError(ValueError):
    """Raised when a locally injected message fails validation."""


def inject_local_message(
    config: DaemonConfig,
    queue: PersistentQueue,
    sender: str,
    recipients: list[str],
    raw_message: bytes,
) -> str:
    """Validate a locally injected message and enqueue it for delivery."""
    if not recipients:
        raise InjectionError("At least one recipient is required.")

    if "@" not in sender:
        raise InjectionError(f"Invalid sender address: {sender}")

    sender_domain = sender.rsplit("@", 1)[1].lower()
    hosted_domains = {d.name.lower() for d in config.domains if d.enabled}
    if sender_domain not in hosted_domains:
        raise InjectionError(
            f"Sender domain '{sender_domain}' is not hosted by this daemon."
        )

    return queue.enqueue(
        sender=sender,
        recipients=recipients,
        raw_message=raw_message,
    )
