"""Protect Flask views with Ogbon.

::

    from ogbon import Ogbon
    from ogbon.integrations.flask import protect

    ogbon = Ogbon()

    @app.post("/signup")
    @protect(ogbon, action="signup")
    def signup():
        verdict = g.ogbon  # the Verdict
        ...

Behind a proxy or load balancer, use Werkzeug's ``ProxyFix`` so ``request.remote_addr`` is the end user's IP.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Optional, TypeVar, Union

from .._client import TOKEN_HEADER, Ogbon
from .._types import Verdict
from ._common import DEFAULT_REJECT_MESSAGE, DEFAULT_REJECT_STATUS, TOKEN_FIELD, field_from, reject_body

F = TypeVar("F", bound=Callable[..., Any])


def protect(
    client: Ogbon,
    action: str,
    *,
    email: Optional[Callable[[Any], Optional[str]]] = None,
    ip: Optional[Callable[[Any], Optional[str]]] = None,
    require_token: bool = True,
    on_challenge: Union[str, Callable[[Verdict], Any]] = "reject",
    on_verdict: Optional[Callable[[Verdict], None]] = None,
    reject_status: int = DEFAULT_REJECT_STATUS,
    reject_message: str = DEFAULT_REJECT_MESSAGE,
) -> Callable[[F], F]:
    """Only run the view when Ogbon allows the request. The verdict is on ``flask.g.ogbon``.

    ``on_challenge="next"`` runs the view on ``challenge`` too, so it can ask for a one-time code itself. A callable
    is called with the verdict and its return value becomes the response.
    """

    def decorator(view: F) -> F:
        @functools.wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            from flask import g, jsonify, request

            body = request.get_json(silent=True)
            token = request.headers.get(TOKEN_HEADER) or field_from(request.form, body, TOKEN_FIELD)
            verdict = client.check(
                token=token,
                action=action,
                email=email(request) if email else field_from(request.form, body, "email"),
                ip=ip(request) if ip else request.remote_addr,
                path=request.path,
                require_token=require_token,
            )
            g.ogbon = verdict
            if on_verdict:
                try:
                    on_verdict(verdict)
                except Exception:
                    pass
            if verdict.allowed:
                return view(*args, **kwargs)
            if verdict.challenged:
                if on_challenge == "next":
                    return view(*args, **kwargs)
                if callable(on_challenge):
                    return on_challenge(verdict)
            return jsonify(reject_body(reject_message)), reject_status

        return wrapped  # type: ignore[return-value]

    return decorator
