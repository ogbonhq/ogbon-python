from __future__ import annotations

from typing import Optional


class OgbonError(Exception):
    """Base class for every error the SDK raises."""

    def __init__(self, message: str, *, code: str = "error", status: Optional[int] = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code!r}, status={self.status!r}, message={self.message!r})"


class AuthenticationError(OgbonError):
    """The secret key is missing, revoked or wrong (HTTP 401)."""


class InvalidRequestError(OgbonError):
    """The request was not valid (HTTP 400)."""


class NotFoundError(OgbonError):
    """The thing asked for doesn't exist, such as an unknown session (HTTP 404)."""


class RateLimitError(OgbonError):
    """Too many requests (HTTP 429)."""


class APIError(OgbonError):
    """Ogbon had a problem (HTTP 5xx) or sent something that wasn't JSON."""


class APIConnectionError(OgbonError):
    """Ogbon could not be reached."""


class APITimeoutError(APIConnectionError):
    """Ogbon didn't answer in time."""


class SignatureVerificationError(OgbonError):
    """A webhook's signature didn't match, or it was too old."""
