from __future__ import annotations

import hashlib
import hmac
import os
import re
from typing import Any, Dict, Mapping, Optional
from urllib.parse import quote

import httpx

from . import webhooks as _webhooks
from ._errors import (
    APIConnectionError,
    APIError,
    APITimeoutError,
    AuthenticationError,
    InvalidRequestError,
    NotFoundError,
    OgbonError,
    RateLimitError,
)
from ._types import EventName, EventResult, FallbackReason, OutcomeResult, OutcomeStatus, Verdict
from ._version import VERSION

DEFAULT_BASE_URL = "https://api.ogbon.com/v1"
DEFAULT_TIMEOUT = 2.0
TOKEN_HEADER = "X-Ogbon-Token"


def _clean(data: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None and v != ""}


def _secret_key(secret_key: Optional[str]) -> str:
    key = (secret_key if secret_key is not None else os.environ.get("OGBON_SECRET_KEY", "")).strip()
    if not key:
        raise OgbonError("Pass secret_key or set OGBON_SECRET_KEY.", code="missing_secret_key")
    if key.startswith("ogb_pub_"):
        raise OgbonError(
            "That's your public key. The server SDK needs your secret key, which starts with ogb_sec_.",
            code="invalid_secret_key",
        )
    return key


def _reason_for(error: Exception) -> FallbackReason:
    if isinstance(error, APITimeoutError):
        return "timeout"
    if isinstance(error, APIConnectionError):
        return "network_error"
    if isinstance(error, AuthenticationError):
        return "invalid_secret_key"
    if isinstance(error, RateLimitError):
        return "rate_limited"
    if isinstance(error, (InvalidRequestError, NotFoundError)):
        return "invalid_request"
    if isinstance(error, OgbonError) and error.code == "bad_response":
        return "bad_response"
    return "server_error"


def _raise_for(response: httpx.Response) -> Dict[str, Any]:
    try:
        data = response.json()
    except ValueError:
        data = None
    if response.is_success:
        if not isinstance(data, dict):
            raise APIError("Ogbon's answer was not JSON.", code="bad_response", status=response.status_code)
        return data

    err = data.get("error", {}) if isinstance(data, dict) else {}
    err = err if isinstance(err, dict) else {}
    status = response.status_code
    code = str(err.get("code") or f"http_{status}")
    message = str(err.get("message") or f"Ogbon answered HTTP {status}.")
    if status in (401, 403):
        raise AuthenticationError(message, code=code, status=status)
    if status == 404:
        raise NotFoundError(message, code=code, status=status)
    if status == 429:
        raise RateLimitError(message, code=code, status=status)
    if 400 <= status < 500:
        raise InvalidRequestError(message, code=code, status=status)
    raise APIError(message, code=code, status=status)


def _tidy(name: str, value: Any) -> str:
    """The same value written two ways, such as ``ST-113`` and ``st-113 ``, should match."""
    text = "" if value is None else " ".join(str(value).lower().split())
    return re.sub(r"[\s().-]", "", text) if name.startswith("phone") and re.fullmatch(r"[+\d\s().-]+", text) else text


def _scramble_links(links: Optional[Mapping[str, Any]], secret_key: str) -> Optional[Dict[str, str]]:
    """Scrambles each value with the secret key, so it leaves your server as something Ogbon can match but not read."""
    given = {name: _tidy(name, value) for name, value in (links or {}).items()}
    out = {name: hmac.new(secret_key.encode(), value.encode(), hashlib.sha256).hexdigest() for name, value in given.items() if value}
    return out or None


def _verdict_body(
    token: Optional[str],
    action: Optional[str],
    email: Optional[str],
    ip: Optional[str],
    path: Optional[str],
    user_agent: Optional[str],
    params: Any,
    card_hash: Optional[str],
    links: Optional[Dict[str, str]],
) -> Dict[str, Any]:
    return _clean(
        {
            "token": token,
            "action": action,
            "email": email,
            "ip": ip,
            "path": path,
            "user_agent": user_agent,
            "params": params,
            "card_hash": card_hash,
            "links": links,
        }
    )


def _outcome_body(
    status: OutcomeStatus, kind: Optional[str], outcome: Optional[str], attempts: Optional[int], elapsed_ms: Optional[int]
) -> Dict[str, Any]:
    return _clean({"status": status, "kind": kind, "outcome": outcome, "attempts": attempts, "elapsed_ms": elapsed_ms})


def _outcome_path(session_id: str) -> str:
    if not session_id:
        raise InvalidRequestError("Pass the session_id from the verdict.", code="missing_session_id")
    return f"/protect/sessions/{quote(session_id, safe='')}/outcome"


class _Webhooks:
    @staticmethod
    def verify(payload: Any, signature: Optional[str], secret: str, *, tolerance: int = _webhooks.DEFAULT_TOLERANCE) -> Dict[str, Any]:
        return _webhooks.verify(payload, signature, secret, tolerance=tolerance)


class _Base:
    webhooks = _Webhooks()

    def __init__(self, secret_key: Optional[str], base_url: Optional[str], timeout: float) -> None:
        self._secret_key = _secret_key(secret_key)
        self.base_url = (base_url or os.environ.get("OGBON_API_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = timeout

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._secret_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"ogbon-python/{VERSION}",
            "X-Ogbon-SDK": f"python/{VERSION}",
        }


class Ogbon(_Base):
    """Ogbon's server client.

    ::

        ogbon = Ogbon()  # reads OGBON_SECRET_KEY
        verdict = ogbon.check(token=request.headers.get("X-Ogbon-Token"), action="signup", email=email, ip=ip)
        if not verdict.allowed:
            return 403
    """

    def __init__(
        self,
        secret_key: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        super().__init__(secret_key, base_url, timeout)
        self._client = http_client or httpx.Client(timeout=timeout)
        self._owns_client = http_client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "Ogbon":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        try:
            response = self._client.post(f"{self.base_url}{path}", json=body, headers=self._headers(), timeout=self.timeout)
        except httpx.TimeoutException as exc:
            raise APITimeoutError(f"Ogbon didn't answer within {self.timeout} seconds.", code="timeout") from exc
        except httpx.HTTPError as exc:
            raise APIConnectionError(f"Could not reach Ogbon: {exc}", code="network_error") from exc
        return _raise_for(response)

    def verdict(
        self,
        *,
        token: Optional[str] = None,
        action: Optional[str] = None,
        email: Optional[str] = None,
        ip: Optional[str] = None,
        path: Optional[str] = None,
        user_agent: Optional[str] = None,
        params: Any = None,
        card_hash: Optional[str] = None,
        links: Optional[Mapping[str, Any]] = None,
    ) -> Verdict:
        """Ask Ogbon for a verdict. Raises :class:`OgbonError` if Ogbon can't answer.

        ``links`` says who the request is about, such as ``{"phone": "+234 801 000 0001"}`` or ``{"student_number": "ST-113"}``.
        Up to five, with names you choose. Ogbon uses them to link the devices behind one attack. Each value is scrambled
        with your secret key before it is sent, so Ogbon can match values but never sees them.
        """
        body = _verdict_body(token, action, email, ip, path, user_agent, params, card_hash, _scramble_links(links, self._secret_key))
        return Verdict.from_api(self._post("/protect/verdicts", body))

    def check(
        self,
        *,
        token: Optional[str] = None,
        action: Optional[str] = None,
        email: Optional[str] = None,
        ip: Optional[str] = None,
        path: Optional[str] = None,
        user_agent: Optional[str] = None,
        params: Any = None,
        card_hash: Optional[str] = None,
        require_token: bool = True,
        links: Optional[Mapping[str, Any]] = None,
    ) -> Verdict:
        """Ask Ogbon for a verdict without ever raising.

        With no token (unless ``require_token=False``), or when Ogbon doesn't answer within the timeout, the verdict
        is ``challenge`` and ``fallback`` says why.
        """
        if require_token and not token:
            return Verdict.fallback_to_challenge("missing_token")
        try:
            return self.verdict(
                token=token, action=action, email=email, ip=ip, path=path, user_agent=user_agent, params=params, card_hash=card_hash, links=links
            )
        except OgbonError as exc:
            return Verdict.fallback_to_challenge(_reason_for(exc))

    def report_outcome(
        self,
        session_id: str,
        *,
        status: OutcomeStatus,
        kind: Optional[str] = None,
        outcome: Optional[str] = None,
        attempts: Optional[int] = None,
        elapsed_ms: Optional[int] = None,
    ) -> OutcomeResult:
        """Tell Ogbon how a challenge ended: ``passed``, ``failed`` or ``abandoned``."""
        data = self._post(_outcome_path(session_id), _outcome_body(status, kind, outcome, attempts, elapsed_ms))
        return OutcomeResult(ok=bool(data.get("ok")), session_id=str(data.get("session_id", session_id)), outcome=str(data.get("outcome", "")))

    def report_event(
        self,
        event: EventName,
        *,
        session_id: Optional[str] = None,
        device_id: Optional[str] = None,
        ip: Optional[str] = None,
        email: Optional[str] = None,
        action: Optional[str] = None,
        card_hash: Optional[str] = None,
    ) -> EventResult:
        """Tell Ogbon what happened after you allowed a request, such as a wrong password or a declined card."""
        body = _clean(
            {"event": event, "session_id": session_id, "device_id": device_id, "ip": ip, "email": email, "action": action, "card_hash": card_hash}
        )
        data = self._post("/protect/events", body)
        return EventResult(ok=bool(data.get("ok")), event=str(data.get("event", event)))


class AsyncOgbon(_Base):
    """The async version of :class:`Ogbon`, for FastAPI, Starlette and other asyncio apps."""

    def __init__(
        self,
        secret_key: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        super().__init__(secret_key, base_url, timeout)
        self._client = http_client or httpx.AsyncClient(timeout=timeout)
        self._owns_client = http_client is None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> "AsyncOgbon":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def _post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        try:
            response = await self._client.post(f"{self.base_url}{path}", json=body, headers=self._headers(), timeout=self.timeout)
        except httpx.TimeoutException as exc:
            raise APITimeoutError(f"Ogbon didn't answer within {self.timeout} seconds.", code="timeout") from exc
        except httpx.HTTPError as exc:
            raise APIConnectionError(f"Could not reach Ogbon: {exc}", code="network_error") from exc
        return _raise_for(response)

    async def verdict(
        self,
        *,
        token: Optional[str] = None,
        action: Optional[str] = None,
        email: Optional[str] = None,
        ip: Optional[str] = None,
        path: Optional[str] = None,
        user_agent: Optional[str] = None,
        params: Any = None,
        card_hash: Optional[str] = None,
        links: Optional[Mapping[str, Any]] = None,
    ) -> Verdict:
        body = _verdict_body(token, action, email, ip, path, user_agent, params, card_hash, _scramble_links(links, self._secret_key))
        return Verdict.from_api(await self._post("/protect/verdicts", body))

    async def check(
        self,
        *,
        token: Optional[str] = None,
        action: Optional[str] = None,
        email: Optional[str] = None,
        ip: Optional[str] = None,
        path: Optional[str] = None,
        user_agent: Optional[str] = None,
        params: Any = None,
        card_hash: Optional[str] = None,
        require_token: bool = True,
        links: Optional[Mapping[str, Any]] = None,
    ) -> Verdict:
        if require_token and not token:
            return Verdict.fallback_to_challenge("missing_token")
        try:
            return await self.verdict(
                token=token, action=action, email=email, ip=ip, path=path, user_agent=user_agent, params=params, card_hash=card_hash, links=links
            )
        except OgbonError as exc:
            return Verdict.fallback_to_challenge(_reason_for(exc))

    async def report_outcome(
        self,
        session_id: str,
        *,
        status: OutcomeStatus,
        kind: Optional[str] = None,
        outcome: Optional[str] = None,
        attempts: Optional[int] = None,
        elapsed_ms: Optional[int] = None,
    ) -> OutcomeResult:
        data = await self._post(_outcome_path(session_id), _outcome_body(status, kind, outcome, attempts, elapsed_ms))
        return OutcomeResult(ok=bool(data.get("ok")), session_id=str(data.get("session_id", session_id)), outcome=str(data.get("outcome", "")))

    async def report_event(
        self,
        event: EventName,
        *,
        session_id: Optional[str] = None,
        device_id: Optional[str] = None,
        ip: Optional[str] = None,
        email: Optional[str] = None,
        action: Optional[str] = None,
        card_hash: Optional[str] = None,
    ) -> EventResult:
        body = _clean(
            {"event": event, "session_id": session_id, "device_id": device_id, "ip": ip, "email": email, "action": action, "card_hash": card_hash}
        )
        data = await self._post("/protect/events", body)
        return EventResult(ok=bool(data.get("ok")), event=str(data.get("event", event)))
