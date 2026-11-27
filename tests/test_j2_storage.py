"""Milestone J2 tests: persistent queue, crash recovery, idempotency, Maildir, and injection."""

import mailbox
from pathlib import Path

import pytest

from hmtpd.config import DaemonConfig, DomainConfig, ServerConfig, StorageConfig
from hmtpd.inject import InjectionError, inject_local_message
from hmtpd.protocol.errors import HmtpProtocolError
from hmtpd.storage.idempotency import IdempotencyStore, hash_transfer_content
from hmtpd.storage.maildir import MaildirDeliveryBackend
from hmtpd.storage.queue import PersistentQueue


def test_queue_enqueue_claim_deliver_and_crash_recovery(tmp_path: Path) -> None:
    """Queue should persist messages and recover in-flight items after a crash."""
    db_path = tmp_path / "queue.db"
    q = PersistentQueue(db_path)

    qid = q.enqueue("alice@example.com", ["bob@remote.test"], b"Subject: Hi\r\n\r\nHello")
    item = q.claim_next()
    assert item is not None
    assert item.queue_id == qid
    assert item.status == "processing"
    q.close()

    # Simulate restart after unclean shutdown while item was 'processing'.
    q2 = PersistentQueue(db_path)
    recovered = q2.recover_in_flight()
    assert recovered == 1

    item2 = q2.claim_next()
    assert item2 is not None
    assert item2.queue_id == qid
    q2.mark_delivered(qid)
    assert q2.get_status(qid)["status"] == "delivered"
    assert q2.claim_next() is None
    q2.close()


def test_idempotency_store_lifecycle(tmp_path: Path) -> None:
    """IdempotencyStore should handle new, in-progress, completed, and conflicting transfers."""
    store = IdempotencyStore(tmp_path / "idempotency.db")
    h1 = hash_transfer_content(b"payload-1")
    h2 = hash_transfer_content(b"payload-2")

    res = store.begin_transfer("sender.example", "tid-1", h1)
    assert res.is_duplicate is False

    # Same ID while still in progress -> request-in-progress (409)
    with pytest.raises(HmtpProtocolError) as exc_in_prog:
        store.begin_transfer("sender.example", "tid-1", h1)
    assert exc_in_prog.value.error_def.name == "request-in-progress"

    # Same ID with different content -> id-conflict (409)
    with pytest.raises(HmtpProtocolError) as exc_conflict:
        store.begin_transfer("sender.example", "tid-1", h2)
    assert exc_conflict.value.error_def.name == "id-conflict"

    # Complete and replay -> returns stored response
    store.complete_transfer("sender.example", "tid-1", {"queueId": "q-123"})
    replay = store.begin_transfer("sender.example", "tid-1", h1)
    assert replay.is_duplicate is True
    assert replay.stored_response == {"queueId": "q-123"}
    store.close()


def test_maildir_delivery_and_local_injection(tmp_path: Path) -> None:
    """Injected message should be enqueued and delivered to a readable Maildir."""
    cfg = DaemonConfig(
        server=ServerConfig("127.0.0.1:8443", "cert.pem", "key.pem"),
        storage=StorageConfig(str(tmp_path / "data"), str(tmp_path / "maildir")),
        domains=(DomainConfig("example.com", "mail.example.com", "k1", enabled=True),),
    )
    q = PersistentQueue(tmp_path / "data" / "queue.db")
    raw_msg = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Test\r\n\r\nBody"

    # Reject unhosted sender domain
    with pytest.raises(InjectionError, match="not hosted"):
        inject_local_message(cfg, q, "eve@unhosted.com", ["bob@example.com"], raw_msg)

    # Accept hosted sender domain
    qid = inject_local_message(cfg, q, "alice@example.com", ["bob@example.com"], raw_msg)
    item = q.claim_next()
    assert item is not None
    assert item.queue_id == qid

    backend = MaildirDeliveryBackend(cfg.storage.maildir_root)
    for rcpt in item.recipients:
        backend.deliver(rcpt, item.raw_message)
    q.mark_delivered(qid)
    q.close()

    # Verify readable by standard mailbox.Maildir
    mdir = mailbox.Maildir(str(backend.mailbox_path("bob@example.com")), create=False)
    assert len(mdir) == 1
    mdir.close()
