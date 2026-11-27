"""Milestone J1 tests: error catalog, capabilities, DNS DKIM parsing, signatures, and server."""

import base64
import json
import time

from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from hmtpd.dns_resolver import parse_dkim_txt
from hmtpd.protocol.capabilities import CapabilitiesDocument
from hmtpd.protocol.errors import ERROR_CATALOG, HmtpProtocolError
from hmtpd.protocol.signatures import sign_request
from hmtpd.server import create_app


def test_error_catalog_problem_details() -> None:
    """Cataloged errors should serialize to RFC 9457 Problem Details."""
    err = HmtpProtocolError("signature-invalid", "Bad signature")
    problem = err.to_problem_details()

    assert problem["type"] == "urn:ietf:params:hmtp:error:signature-invalid"
    assert problem["status"] == 401
    assert problem["smtpStatus"] == "5.7.26"
    assert problem["smtpReply"] == 550
    assert problem["detail"] == "Bad signature"
    assert "unknown-recipient" in ERROR_CATALOG


def test_capabilities_ignores_unknown_members() -> None:
    """CapabilitiesDocument.from_dict should ignore unknown JSON members (EF-1.5)."""
    raw = {
        "versions": {"1": {"transfer": "/hmtp/v1/transfer"}},
        "limits": {"maxMessageSize": 1024, "unknownLimit": 999},
        "policy": {"mode": "enforce", "maxAge": 86400},
        "extraField": "ignored",
    }
    caps = CapabilitiesDocument.from_dict(raw)
    assert caps.limits.max_message_size == 1024
    assert caps.policy.mode == "enforce"
    assert caps.policy.max_age == 86400


def test_parse_dkim_txt_ed25519_and_reject_weak_rsa() -> None:
    """DKIM parser should accept Ed25519 and reject RSA keys < 2048 bits."""
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")

    rec = parse_dkim_txt(f"v=DKIM1; k=ed25519; s=hmtp; p={pub_b64}")
    assert rec.key_type == "ed25519"
    assert rec.service_type == "hmtp"

    weak_rsa = generate_private_key(public_exponent=65537, key_size=1024)
    weak_der = weak_rsa.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    weak_b64 = base64.b64encode(weak_der).decode("ascii")
    with pytest.raises(ValueError, match="below 2048-bit"):
        parse_dkim_txt(f"v=DKIM1; k=rsa; p={weak_b64}")


@pytest.mark.asyncio
async def test_server_capabilities_and_signed_transfer() -> None:
    """Server should serve capabilities and accept/reject signed transfer requests."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    async def key_lookup(domain: str, keyid: str):
        if domain == "sender.example" and keyid == "k1":
            return pub
        raise KeyError("Unknown key")

    app = create_app(CapabilitiesDocument(), key_lookup=key_lookup)
    async with TestClient(TestServer(app)) as client:
        # 1. Capabilities endpoint
        resp = await client.get("/.well-known/hmtp")
        assert resp.status == 200
        caps = await resp.json()
        assert caps["versions"]["1"]["transfer"] == "/hmtp/v1/transfer"

        # 2. Valid signed transfer
        target_uri = str(client.make_url("/hmtp/v1/transfer"))
        body = json.dumps({"envelope": {"from": "alice@sender.example", "to": []}}).encode("utf-8")
        headers = sign_request(
            method="POST",
            target_uri=target_uri,
            content_type="application/json",
            body=body,
            private_key=priv,
            keyid="k1",
            domain="sender.example",
        )
        headers["Content-Type"] = "application/json"
        resp = await client.post("/hmtp/v1/transfer", data=body, headers=headers)
        assert resp.status == 200

        # 3. Invalid signature
        bad_headers = dict(headers)
        bad_headers["Signature"] = "sig1=:AAAA:"
        resp = await client.post("/hmtp/v1/transfer", data=body, headers=bad_headers)
        assert resp.status == 401
        err = await resp.json()
        assert err["type"] == "urn:ietf:params:hmtp:error:signature-invalid"

        # 4. Expired signature
        expired_headers = sign_request(
            method="POST",
            target_uri=target_uri,
            content_type="application/json",
            body=body,
            private_key=priv,
            keyid="k1",
            domain="sender.example",
            now=int(time.time()) - 400,
            ttl=300,
        )
        expired_headers["Content-Type"] = "application/json"
        resp = await client.post("/hmtp/v1/transfer", data=body, headers=expired_headers)
        assert resp.status == 401
        err = await resp.json()
        assert err["type"] == "urn:ietf:params:hmtp:error:signature-expired"

        # 5. Digest mismatch
        tampered_body = json.dumps({"envelope": {"from": "alice@sender.example", "to": ["x"]}}).encode("utf-8")
        resp = await client.post("/hmtp/v1/transfer", data=tampered_body, headers=headers)
        assert resp.status == 400
        err = await client.json() if hasattr(client, "json") else await resp.json()
        assert err["type"] == "urn:ietf:params:hmtp:error:digest-mismatch"

        # 6. Sender not aligned
        unaligned_body = json.dumps({"envelope": {"from": "bob@other.example", "to": []}}).encode("utf-8")
        unaligned_headers = sign_request(
            method="POST",
            target_uri=target_uri,
            content_type="application/json",
            body=unaligned_body,
            private_key=priv,
            keyid="k1",
            domain="sender.example",
        )
        unaligned_headers["Content-Type"] = "application/json"
        resp = await client.post("/hmtp/v1/transfer", data=unaligned_body, headers=unaligned_headers)
        assert resp.status == 403
        err = await resp.json()
        assert err["type"] == "urn:ietf:params:hmtp:error:sender-not-aligned"
