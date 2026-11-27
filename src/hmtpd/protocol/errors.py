"""Data-driven HMTP error catalog (RFC 9457 Problem Details)."""

from dataclasses import dataclass
from typing import Any, Literal

ErrorScope = Literal["request", "recipient", "both"]

ERROR_TYPE_PREFIX = "urn:ietf:params:hmtp:error:"


@dataclass(frozen=True)
class HmtpErrorDef:
    """Definition of a standard HMTP error type."""

    name: str
    title: str
    http_status: int
    smtp_status: str
    smtp_reply: int
    scope: ErrorScope

    @property
    def type_uri(self) -> str:
        """Return the full URN for this HMTP error."""
        return f"{ERROR_TYPE_PREFIX}{self.name}"

    def to_problem_details(self, detail: str | None = None) -> dict[str, Any]:
        """Build an RFC 9457 Problem Details object."""
        problem: dict[str, Any] = {
            "type": self.type_uri,
            "title": self.title,
            "status": self.http_status,
            "smtpStatus": self.smtp_status,
            "smtpReply": self.smtp_reply,
        }
        if detail:
            problem["detail"] = detail
        return problem


# Data-driven catalog of HMTP error types (EF-5.2).
ERROR_CATALOG: dict[str, HmtpErrorDef] = {
    def_.name: def_
    for def_ in (
        HmtpErrorDef("invalid-request", "Invalid Request", 400, "5.5.2", 501, "request"),
        HmtpErrorDef("signature-invalid", "Signature Invalid", 401, "5.7.26", 550, "request"),
        HmtpErrorDef("signature-expired", "Signature Expired", 401, "5.7.26", 550, "request"),
        HmtpErrorDef("digest-mismatch", "Content-Digest Mismatch", 400, "5.6.0", 550, "request"),
        HmtpErrorDef("sender-not-aligned", "Sender Not Aligned", 403, "5.7.1", 550, "request"),
        HmtpErrorDef("rate-limited", "Rate Limited", 429, "4.7.0", 451, "request"),
        HmtpErrorDef("policy-rejected", "Policy Rejected", 403, "5.7.1", 550, "both"),
        HmtpErrorDef("unknown-recipient", "Unknown Recipient", 404, "5.1.1", 550, "recipient"),
        HmtpErrorDef("mailbox-full", "Mailbox Full", 507, "5.2.2", 552, "recipient"),
        HmtpErrorDef("conversion-required", "Conversion Required", 422, "5.6.3", 554, "both"),
        HmtpErrorDef("tls-required", "TLS Required", 422, "5.7.10", 554, "both"),
        HmtpErrorDef("too-many-recipients", "Too Many Recipients", 400, "4.5.3", 452, "request"),
        HmtpErrorDef("request-too-large", "Request Too Large", 413, "5.3.4", 552, "request"),
        HmtpErrorDef("message-too-large", "Message Too Large", 413, "5.3.4", 552, "both"),
        HmtpErrorDef("id-conflict", "Transfer ID Conflict", 409, "5.5.0", 550, "request"),
        HmtpErrorDef("request-in-progress", "Request In Progress", 409, "4.5.0", 451, "request"),
        HmtpErrorDef("internal-error", "Internal Server Error", 500, "4.3.0", 451, "request"),
    )
}


class HmtpProtocolError(Exception):
    """Exception carrying a cataloged HMTP error and optional detail."""

    def __init__(self, error_name: str, detail: str | None = None) -> None:
        if error_name not in ERROR_CATALOG:
            raise KeyError(f"Unknown HMTP error name: {error_name}")
        self.error_def = ERROR_CATALOG[error_name]
        self.detail = detail
        super().__init__(detail or self.error_def.title)

    def to_problem_details(self) -> dict[str, Any]:
        """Serialize this exception as an RFC 9457 Problem Details dict."""
        return self.error_def.to_problem_details(self.detail)
