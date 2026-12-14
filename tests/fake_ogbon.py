"""A stand-in for api.ogbon.com that answers like the real endpoints, including test-key mode."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

import httpx

SECRET = "ogb_sec_test_abcdefghijklmnopqrstuvwx"
BASE = "https://api.ogbon.test/v1"


class FakeOgbon:
    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        self.fail_with: int | None = None
        self.raise_exc: Exception | None = None
        self.used: set[str] = set()

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        self.requests.append({"path": request.url.path, "headers": dict(request.headers), "body": body})
        if self.raise_exc:
            raise self.raise_exc
        if self.fail_with:
            return httpx.Response(self.fail_with, json={"error": {"code": "internal", "message": "Something went wrong."}})
        if request.headers.get("authorization") != f"Bearer {SECRET}":
            return httpx.Response(401, json={"error": {"code": "invalid_secret_key", "message": "Invalid, revoked, or expired secret key."}})

        path = request.url.path
        if path == "/v1/protect/verdicts":
            email = str(body.get("email") or "")
            if "+block@" in email:
                return httpx.Response(200, json={"verdict": "block", "session_id": "ses_test_b", "who": "bot", "rule": None, "signals": [{"key": "throwaway", "level": "high"}]})
            if "+challenge@" in email:
                return httpx.Response(200, json={"verdict": "challenge", "session_id": "ses_test_c", "who": "person", "rule": None, "signals": [{"key": "new_device", "level": "medium"}]})
            return httpx.Response(
                200,
                json={"verdict": "allow", "session_id": "ses_test_a", "device_id": "dev_test_a", "who": "person", "action": body.get("action", "request"), "platform": "web", "trust_tier": "wasm-verified", "rule": None, "signals": []},
            )
        m = re.fullmatch(r"/v1/protect/sessions/([^/]+)/outcome", path)
        if m:
            if body.get("status") not in ("passed", "abandoned", "failed"):
                return httpx.Response(400, json={"error": {"code": "invalid_status", "message": "Bad status."}})
            if m.group(1) == "ses_missing":
                return httpx.Response(404, json={"error": {"code": "not_found", "message": "Session not found."}})
            return httpx.Response(200, json={"ok": True, "session_id": m.group(1), "outcome": "Passed with an email code"})
        if path == "/v1/protect/events":
            if body.get("event") not in ("login_failed", "code_wrong", "card_tried", "card_declined", "signup_completed"):
                return httpx.Response(400, json={"error": {"code": "invalid_event", "message": "Unknown event."}})
            return httpx.Response(200, json={"ok": True, "event": body["event"]})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "Not an endpoint."}})
