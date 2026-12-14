from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

VerdictValue = Literal["allow", "challenge", "block"]
FallbackReason = Literal[
    "missing_token",
    "timeout",
    "network_error",
    "server_error",
    "invalid_secret_key",
    "invalid_request",
    "rate_limited",
    "bad_response",
]
OutcomeStatus = Literal["passed", "failed", "abandoned"]
EventName = Literal["login_failed", "code_wrong", "card_tried", "card_declined", "signup_completed"]


@dataclass(frozen=True)
class Verdict:
    """What Ogbon decided about a request.

    ``verdict`` is ``allow`` (go ahead), ``challenge`` (ask for a one-time code or passkey first) or ``block`` (stop).
    ``fallback`` is set when :meth:`Ogbon.check` couldn't ask Ogbon and chose ``challenge`` as the safe default.
    """

    verdict: VerdictValue
    session_id: Optional[str] = None
    device_id: Optional[str] = None
    who: Optional[str] = None
    action: Optional[str] = None
    platform: Optional[str] = None
    trust_tier: Optional[str] = None
    rule: Optional[Dict[str, Any]] = None
    signals: List[Dict[str, Any]] = field(default_factory=list)
    email_domain: Any = None
    challenge: Optional[Dict[str, Any]] = None
    uv_verified: Optional[bool] = None
    provenance: Optional[str] = None
    hardware_key_id: Optional[str] = None
    intent_receipt: Optional[str] = None
    intent_chain: Any = None
    quota_exceeded: Optional[bool] = None
    fallback: Optional[FallbackReason] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"

    @property
    def blocked(self) -> bool:
        return self.verdict == "block"

    @property
    def challenged(self) -> bool:
        return self.verdict == "challenge"

    @classmethod
    def from_api(cls, data: Dict[str, Any]) -> "Verdict":
        from ._errors import APIError

        value = data.get("verdict")
        if value not in ("allow", "challenge", "block"):
            raise APIError("Ogbon's answer had no verdict.", code="bad_response")
        signals = data.get("signals")
        return cls(
            verdict=value,
            session_id=data.get("session_id"),
            device_id=data.get("device_id"),
            who=data.get("who"),
            action=data.get("action"),
            platform=data.get("platform"),
            trust_tier=data.get("trust_tier"),
            rule=data.get("rule"),
            signals=list(signals) if isinstance(signals, list) else [],
            email_domain=data.get("email_domain"),
            challenge=data.get("challenge"),
            uv_verified=data.get("uv_verified"),
            provenance=data.get("provenance"),
            hardware_key_id=data.get("hardware_key_id"),
            intent_receipt=data.get("intent_receipt"),
            intent_chain=data.get("intent_chain"),
            quota_exceeded=data.get("quota_exceeded"),
            raw=dict(data),
        )

    @classmethod
    def fallback_to_challenge(cls, reason: FallbackReason) -> "Verdict":
        return cls(verdict="challenge", fallback=reason)


@dataclass(frozen=True)
class OutcomeResult:
    ok: bool
    session_id: str
    outcome: str


@dataclass(frozen=True)
class EventResult:
    ok: bool
    event: str
