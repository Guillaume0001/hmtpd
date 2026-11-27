"""HTTPS server for hmtpd (capabilities and HMTP transfer endpoint)."""

import json
import logging
import ssl
from typing import Awaitable, Callable

from aiohttp import web
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from hmtpd.protocol.capabilities import CapabilitiesDocument
from hmtpd.protocol.errors import HmtpProtocolError
from hmtpd.protocol.signatures import (
    check_sender_alignment,
    verify_content_digest,
    verify_request_signature,
)


def create_tls_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    """Create a strict TLS server context (TLS 1.2+ with ALPN h2/http1.1)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    return ctx


def create_app(
    capabilities: CapabilitiesDocument,
    key_lookup: Callable[[str, str], Awaitable[Ed25519PublicKey]],
    logger: logging.Logger | None = None,
) -> web.Application:
    """Build the aiohttp Application for hmtpd."""
    log = logger or logging.getLogger("hmtpd.server")

    async def handle_capabilities(_request: web.Request) -> web.Response:
        return web.json_response(
            capabilities.to_dict(),
            headers={"Cache-Control": "max-age=3600"},
        )

    async def handle_transfer(request: web.Request) -> web.Response:
        try:
            # Verify signature before reading/processing the full payload (EF-3.6).
            verified = await verify_request_signature(
                method=request.method,
                target_uri=str(request.url),
                headers=dict(request.headers),
                key_lookup=key_lookup,
            )
            body = await request.read()
            verify_content_digest(body, request.headers.get("Content-Digest"))

            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HmtpProtocolError("invalid-request", "Request body must be valid JSON.") from exc

            envelope = payload.get("envelope")
            if not isinstance(envelope, dict):
                raise HmtpProtocolError("invalid-request", "Missing 'envelope' object.")

            envelope_from = envelope.get("from", "")
            check_sender_alignment(str(envelope_from), verified.domain)

            log.info(
                "Accepted HMTP transfer request",
                extra={"extra_fields": {"domain": verified.domain, "keyid": verified.keyid}},
            )
            return web.json_response({"status": "accepted", "domain": verified.domain}, status=200)

        except HmtpProtocolError as exc:
            log.warning(
                "Rejected HMTP transfer request",
                extra={"extra_fields": {"error": exc.error_def.name, "detail": exc.detail}},
            )
            return web.json_response(
                exc.to_problem_details(),
                status=exc.error_def.http_status,
                content_type="application/problem+json",
            )

    app = web.Application()
    app.router.add_get("/.well-known/hmtp", handle_capabilities)
    app.router.add_post("/hmtp/v1/transfer", handle_transfer)
    return app
