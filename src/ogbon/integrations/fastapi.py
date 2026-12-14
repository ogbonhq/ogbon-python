"""Protect FastAPI routes with Ogbon.

::

    from fastapi import Depends, FastAPI
    from ogbon import AsyncOgbon, Verdict
    from ogbon.integrations.fastapi import OgbonProtect

    ogbon = AsyncOgbon()
    app = FastAPI()

    @app.post("/signup")
    async def signup(body: SignupBody, verdict: Verdict = Depends(OgbonProtect(ogbon, action="signup"))):
        ...

Behind a proxy, run Uvicorn with ``--proxy-headers`` so ``request.client.host`` is the end user's IP.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from starlette.requests import Request

from .._client import TOKEN_HEADER, AsyncOgbon
from .._types import Verdict
from ._common import DEFAULT_REJECT_MESSAGE, DEFAULT_REJECT_STATUS, TOKEN_FIELD, field_from, parse_json


class OgbonProtect:
    """A FastAPI dependency that returns the :class:`Verdict` and raises HTTP 403 unless Ogbon allows the request.

    Set ``allow_challenge=True`` to get ``challenge`` verdicts in the route, so it can ask for a one-time code.
    """

    def __init__(
        self,
        client: AsyncOgbon,
        action: str,
        *,
        email: Optional[Callable[[Any, Any], Optional[str]]] = None,
        require_token: bool = True,
        allow_challenge: bool = False,
        reject_status: int = DEFAULT_REJECT_STATUS,
        reject_message: str = DEFAULT_REJECT_MESSAGE,
    ) -> None:
        self.client = client
        self.action = action
        self.email = email
        self.require_token = require_token
        self.allow_challenge = allow_challenge
        self.reject_status = reject_status
        self.reject_message = reject_message

    async def __call__(self, request: Request) -> Verdict:
        from fastapi import HTTPException

        body = None
        content_type = request.headers.get("content-type", "")
        form = None
        if "application/json" in content_type:
            body = parse_json(await request.body())
        elif "form" in content_type:
            form = await request.form()

        token = request.headers.get(TOKEN_HEADER) or field_from(form, body, TOKEN_FIELD)
        verdict = await self.client.check(
            token=token,
            action=self.action,
            email=self.email(request, body) if self.email else field_from(form, body, "email"),
            ip=request.client.host if request.client else None,
            path=request.url.path,
            require_token=self.require_token,
        )
        request.state.ogbon = verdict
        if verdict.allowed or (verdict.challenged and self.allow_challenge):
            return verdict
        raise HTTPException(status_code=self.reject_status, detail=self.reject_message)

