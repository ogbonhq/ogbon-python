"""Protect Django views with Ogbon.

Set ``OGBON_SECRET_KEY`` in your settings or environment, then::

    from ogbon.integrations.django import ogbon_protect

    @ogbon_protect(action="signup")
    def signup(request):
        verdict = request.ogbon
        ...

For class-based views, use ``method_decorator(ogbon_protect(action="signup"), name="post")``. Behind a proxy, make
sure ``REMOTE_ADDR`` is the end user's IP, or pass ``ip=lambda request: ...``.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Optional, TypeVar, Union

from .._client import TOKEN_HEADER, Ogbon
from .._types import Verdict
from ._common import DEFAULT_REJECT_MESSAGE, DEFAULT_REJECT_STATUS, TOKEN_FIELD, field_from, parse_json, reject_body

F = TypeVar("F", bound=Callable[..., Any])
_default_client: Optional[Ogbon] = None


def get_client() -> Ogbon:
    """The client the decorator uses when you don't pass one, built from settings.OGBON_SECRET_KEY."""
    global _default_client
    if _default_client is None:
        from django.conf import settings

        _default_client = Ogbon(
            secret_key=getattr(settings, "OGBON_SECRET_KEY", None),
            base_url=getattr(settings, "OGBON_API_URL", None),
        )
    return _default_client


def ogbon_protect(
    action: str,
    *,
    client: Optional[Ogbon] = None,
    email: Optional[Callable[[Any], Optional[str]]] = None,
    ip: Optional[Callable[[Any], Optional[str]]] = None,
    require_token: bool = True,
    on_challenge: Union[str, Callable[[Any, Verdict], Any]] = "reject",
    reject_status: int = DEFAULT_REJECT_STATUS,
    reject_message: str = DEFAULT_REJECT_MESSAGE,
) -> Callable[[F], F]:
    """Only run the view when Ogbon allows the request. The verdict is on ``request.ogbon``."""

    def decorator(view: F) -> F:
        @functools.wraps(view)
        def wrapped(request: Any, *args: Any, **kwargs: Any) -> Any:
            from django.http import JsonResponse

            body = parse_json(request.body) if "json" in (request.content_type or "") else None
            form = request.POST if request.method == "POST" and body is None else None
            token = request.headers.get(TOKEN_HEADER) or field_from(form, body, TOKEN_FIELD)
            verdict = (client or get_client()).check(
                token=token,
                action=action,
                email=email(request) if email else field_from(form, body, "email"),
                ip=ip(request) if ip else request.META.get("REMOTE_ADDR"),
                path=request.path,
                require_token=require_token,
            )
            request.ogbon = verdict
            if verdict.allowed:
                return view(request, *args, **kwargs)
            if verdict.challenged:
                if on_challenge == "next":
                    return view(request, *args, **kwargs)
                if callable(on_challenge):
                    return on_challenge(request, verdict)
            return JsonResponse(reject_body(reject_message), status=reject_status)

        return wrapped  # type: ignore[return-value]

    return decorator
