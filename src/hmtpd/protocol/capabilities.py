"""HMTP capabilities document (/.well-known/hmtp) builder and parser."""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CapabilitiesLimits:
    """Server transfer limits advertised in the capabilities document."""

    max_message_size: int = 26_214_400  # 25 MiB
    max_request_size: int = 33_554_432  # 32 MiB
    max_recipients: int = 100


@dataclass(frozen=True)
class CapabilitiesPolicy:
    """Downgrade policy advertised by the domain."""

    mode: str = "none"
    max_age: int = 0


@dataclass(frozen=True)
class CapabilitiesDocument:
    """Representation of /.well-known/hmtp."""

    versions: dict[str, dict[str, str]] = field(
        default_factory=lambda: {"1": {"transfer": "/hmtp/v1/transfer"}}
    )
    limits: CapabilitiesLimits = field(default_factory=CapabilitiesLimits)
    policy: CapabilitiesPolicy = field(default_factory=CapabilitiesPolicy)

    def to_dict(self) -> dict[str, Any]:
        """Serialize capabilities to JSON-compatible dictionary."""
        return {
            "versions": self.versions,
            "limits": {
                "maxMessageSize": self.limits.max_message_size,
                "maxRequestSize": self.limits.max_request_size,
                "maxRecipients": self.limits.max_recipients,
            },
            "policy": {
                "mode": self.policy.mode,
                "maxAge": self.policy.max_age,
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CapabilitiesDocument":
        """Parse a capabilities JSON object, ignoring unknown members (EF-1.5)."""
        versions_raw = data.get("versions", {})
        versions: dict[str, dict[str, str]] = {}
        if isinstance(versions_raw, dict):
            for ver, endpoints in versions_raw.items():
                if isinstance(endpoints, dict) and "transfer" in endpoints:
                    entry = {"transfer": str(endpoints["transfer"])}
                    if "reports" in endpoints:
                        entry["reports"] = str(endpoints["reports"])
                    versions[str(ver)] = entry

        limits_raw = data.get("limits", {})
        limits = CapabilitiesLimits(
            max_message_size=int(limits_raw.get("maxMessageSize", 26_214_400)),
            max_request_size=int(limits_raw.get("maxRequestSize", 33_554_432)),
            max_recipients=int(limits_raw.get("maxRecipients", 100)),
        )

        policy_raw = data.get("policy", {})
        policy = CapabilitiesPolicy(
            mode=str(policy_raw.get("mode", "none")),
            max_age=int(policy_raw.get("maxAge", 0)),
        )

        return cls(versions=versions, limits=limits, policy=policy)
