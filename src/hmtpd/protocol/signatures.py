"""RFC 9421 HTTP Message Signatures and RFC 9530 Content-Digest for HMTP."""

import base64
import hashlib
import re
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from hmtpd.protocol.errors import HmtpProtocolError

MAX_SIGNATURE_VALIDITY_SECONDS = 300
REQUIRED_COMPONENTS = ("@method", "@target-uri", "content-type", "content-digest")

_SIG_INPUT_RE = re.compile(
    r'^([a-z0-9_-]+)=\(([^)]+)\);(.+)$'
)
_SIG_VALUE_RE = re.compile(
    r'^([a-z0-9_-]+)=:([A-Za-z0-9+/=]+):$'
)


@dataclass(frozen=True)
class VerifiedSignature:
    """Metadata extracted from a verified HMTP request signature."""

    keyid: str
    domain: str
    alg: str
    created: int
    expires: int


def compute_content_digest(body: bytes) -> str:
    """Compute an RFC 9530 SHA-256 Content-Digest header value."""
    digest_b64 = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
    return f"sha-256=:{digest_b64}:"


def verify_content_digest(body: bytes, header_value: str | None) -> None:
    """Verify the Content-Digest header against the request body."""
    if not header_value:
        raise HmtpProtocolError("digest-mismatch", "Missing Content-Digest header.")
    expected = compute_content_digest(body)
    if header_value.strip() != expected:
        raise HmtpProtocolError("digest-mismatch", "Content-Digest does not match body.")


def _build_signature_base(
    method: str,
    target_uri: str,
    content_type: str,
    content_digest: str,
    params_raw: str,
) -> bytes:
    """Construct the RFC 9421 signature base string."""
    lines = [
        f'"@method": {method.upper()}',
        f'"@target-uri": {target_uri}',
        f'"content-type": {content_type}',
        f'"content-digest": {content_digest}',
        f'"@signature-params": ("@method" "@target-uri" "content-type" "content-digest");{params_raw}',
    ]
    return "\n".join(lines).encode("utf-8")


def sign_request(
    method: str,
    target_uri: str,
    content_type: str,
    body: bytes,
    private_key: Ed25519PrivateKey,
    keyid: str,
    domain: str,
    now: int | None = None,
    ttl: int = 300,
    label: str = "sig1",
) -> dict[str, str]:
    """Sign an HMTP HTTP request and return the required headers."""
    if ttl <= 0 or ttl > MAX_SIGNATURE_VALIDITY_SECONDS:
        raise ValueError(f"ttl must be between 1 and {MAX_SIGNATURE_VALIDITY_SECONDS} seconds.")

    created = int(time.time()) if now is None else now
    expires = created + ttl
    content_digest = compute_content_digest(body)
    params_raw = (
        f'created={created};expires={expires};'
        f'keyid="{keyid}";domain="{domain}";alg="ed25519";tag="hmtp"'
    )
    sig_base = _build_signature_base(
        method=method,
        target_uri=target_uri,
        content_type=content_type,
        content_digest=content_digest,
        params_raw=params_raw,
    )
    sig_b64 = base64.b64encode(private_key.sign(sig_base)).decode("ascii")
    return {
        "Content-Digest": content_digest,
        "Signature-Input": f'{label}=("@method" "@target-uri" "content-type" "content-digest");{params_raw}',
        "Signature": f"{label}=:{sig_b64}:",
    }


def _parse_params(params_raw: str) -> dict[str, str | int]:
    """Parse semicolon-separated RFC 9421 signature parameters."""
    params: dict[str, str | int] = {}
    for part in params_raw.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        v = v.strip()
        if v.startswith('"') and v.endswith('"'):
            params[k] = v[1:-1]
        else:
            params[k] = int(v)
    return params


async def verify_request_signature(
    method: str,
    target_uri: str,
    headers: dict[str, str],
    key_lookup: Callable[[str, str], Awaitable[Ed25519PublicKey]],
    now: int | None = None,
) -> VerifiedSignature:
    """Verify RFC 9421 Signature-Input and Signature headers for an HMTP request."""
    sig_input = headers.get("Signature-Input")
    sig_header = headers.get("Signature")
    content_type = headers.get("Content-Type", "")
    content_digest = headers.get("Content-Digest", "")

    if not sig_input or not sig_header:
        raise HmtpProtocolError("signature-invalid", "Missing Signature-Input or Signature header.")

    m_in = _SIG_INPUT_RE.match(sig_input.strip())
    m_sig = _SIG_VALUE_RE.match(sig_header.strip())
    if not m_in or not m_sig or m_in.group(1) != m_sig.group(1):
        raise HmtpProtocolError("signature-invalid", "Malformed Signature-Input or Signature header.")

    components = tuple(c.strip().strip('"') for c in m_in.group(2).split())
    if components != REQUIRED_COMPONENTS:
        raise HmtpProtocolError("signature-invalid", "Missing required signed components.")

    params_raw = m_in.group(3)
    try:
        params = _parse_params(params_raw)
    except ValueError as exc:
        raise HmtpProtocolError("signature-invalid", "Invalid signature parameters.") from exc

    if params.get("tag") != "hmtp":
        raise HmtpProtocolError("signature-invalid", "Signature tag must be 'hmtp'.")
    if params.get("alg") != "ed25519":
        raise HmtpProtocolError("signature-invalid", "Unsupported signature algorithm.")

    created = params.get("created")
    expires = params.get("expires")
    keyid = params.get("keyid")
    domain = params.get("domain")
    if not isinstance(created, int) or not isinstance(expires, int):
        raise HmtpProtocolError("signature-invalid", "Missing created or expires parameter.")
    if not isinstance(keyid, str) or not keyid or not isinstance(domain, str) or not domain:
        raise HmtpProtocolError("signature-invalid", "Missing keyid or domain parameter.")

    if expires <= created or (expires - created) > MAX_SIGNATURE_VALIDITY_SECONDS:
        raise HmtpProtocolError("signature-invalid", "Signature validity window exceeds 300s.")

    current_time = int(time.time()) if now is None else now
    if current_time > expires or current_time < created - 5:
        raise HmtpProtocolError("signature-expired", "Signature is expired or not yet valid.")

    try:
        public_key = await key_lookup(domain, keyid)
    except Exception as exc:
        raise HmtpProtocolError("signature-invalid", f"Failed to resolve public key: {exc}") from exc

    sig_base = _build_signature_base(
        method=method,
        target_uri=target_uri,
        content_type=content_type,
        content_digest=content_digest,
        params_raw=params_raw,
    )
    try:
        raw_sig = base64.b64decode(m_sig.group(2))
        public_key.verify(raw_sig, sig_base)
    except (InvalidSignature, ValueError) as exc:
        raise HmtpProtocolError("signature-invalid", "Cryptographic signature verification failed.") from exc

    return VerifiedSignature(
        keyid=keyid,
        domain=domain,
        alg="ed25519",
        created=created,
        expires=expires,
    )


def check_sender_alignment(envelope_from: str, signing_domain: str) -> None:
    """Verify that the envelope sender domain aligns with the signing domain (EF-3.4).

    An empty envelope sender (bounce/DSN) is allowed from any signing domain.
    """
    if not envelope_from:
        return
    if "@" not in envelope_from:
        raise HmtpProtocolError("sender-not-aligned", "Invalid envelope sender address.")
    sender_domain = envelope_from.rsplit("@", 1)[1].lower()
    if sender_domain != signing_domain.lower():
        raise HmtpProtocolError(
            "sender-not-aligned",
            f"Sender domain '{sender_domain}' does not align with '{signing_domain}'.",
        )
