"""DNS discovery (SVCB) and DKIM public key lookup for HMTP."""

import base64
from dataclasses import dataclass
import dns.asyncresolver
import dns.exception
import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key


@dataclass(frozen=True)
class SvcbTarget:
    """Resolved SVCB target for _hmtp.<domain>."""

    target_name: str
    port: int
    alpn: tuple[str, ...]


@dataclass(frozen=True)
class DkimKeyRecord:
    """Parsed DKIM public key record from <keyid>._domainkey.<domain>."""

    key_type: str
    public_key: Ed25519PublicKey | RSAPublicKey
    service_type: str | None = None


def parse_dkim_txt(txt_value: str) -> DkimKeyRecord:
    """Parse a DKIM TXT record string into a DkimKeyRecord.

    Rejects RSA keys smaller than 2048 bits (EF-3.3).
    """
    tags: dict[str, str] = {}
    for part in txt_value.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip()] = v.strip()

    key_type = tags.get("k", "rsa").lower()
    p_b64 = tags.get("p", "")
    if not p_b64:
        raise ValueError("Revoked or empty DKIM public key (missing 'p=').")

    raw_key = base64.b64decode(p_b64)
    service_type = tags.get("s")

    if key_type == "ed25519":
        if len(raw_key) != 32:
            raise ValueError(f"Invalid Ed25519 key length: {len(raw_key)} bytes.")
        return DkimKeyRecord(
            key_type="ed25519",
            public_key=Ed25519PublicKey.from_public_bytes(raw_key),
            service_type=service_type,
        )

    if key_type == "rsa":
        pub = load_der_public_key(raw_key)
        if not isinstance(pub, RSAPublicKey):
            raise ValueError("Expected RSA public key.")
        if pub.key_size < 2048:
            raise ValueError(f"RSA key size {pub.key_size} is below 2048-bit minimum.")
        return DkimKeyRecord(
            key_type="rsa",
            public_key=pub,
            service_type=service_type,
        )

    raise ValueError(f"Unsupported DKIM key type: {key_type}")


class DnsResolver:
    """Async DNS resolver for HMTP SVCB discovery and DKIM key retrieval."""

    def __init__(self, nameservers: list[str] | None = None) -> None:
        self._resolver = dns.asyncresolver.Resolver()
        if nameservers:
            self._resolver.nameservers = nameservers

    async def lookup_svcb(self, domain: str) -> list[SvcbTarget]:
        """Query _hmtp.<domain> SVCB records. Returns empty list if not published."""
        qname = f"_hmtp.{domain.rstrip('.')}"
        try:
            answer = await self._resolver.resolve(qname, dns.rdatatype.SVCB)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            return []

        targets: list[SvcbTarget] = []
        for rdata in answer:
            target = str(rdata.target).rstrip(".")
            port = 443
            alpn: tuple[str, ...] = ("h2",)
            if hasattr(rdata, "params"):
                if 3 in rdata.params:  # port param
                    port = rdata.params[3].port
                if 1 in rdata.params:  # alpn param
                    alpn = tuple(a.decode("ascii") for a in rdata.params[1].ids)
            targets.append(SvcbTarget(target_name=target, port=port, alpn=alpn))
        return targets

    async def lookup_dkim_key(self, domain: str, keyid: str) -> DkimKeyRecord:
        """Query <keyid>._domainkey.<domain> TXT record and parse the public key."""
        qname = f"{keyid}._domainkey.{domain.rstrip('.')}"
        answer = await self._resolver.resolve(qname, dns.rdatatype.TXT)
        for rdata in answer:
            txt = "".join(s.decode("utf-8") for s in rdata.strings)
            return parse_dkim_txt(txt)
        raise ValueError(f"No TXT record found at {qname}")
