from __future__ import annotations

import json
from typing import Any, Dict, Mapping, Optional

DEFAULT_REJECT_STATUS = 403
DEFAULT_REJECT_MESSAGE = "Request could not be completed"
TOKEN_FIELD = "ogbonToken"


def reject_body(message: str) -> Dict[str, Any]:
    return {"error": {"code": "request_rejected", "message": message}}


def field_from(form: Optional[Mapping[str, Any]], json_body: Any, name: str) -> Optional[str]:
    if form is not None:
        value = form.get(name)
        if isinstance(value, str) and value:
            return value
    if isinstance(json_body, dict):
        value = json_body.get(name)
        if isinstance(value, str) and value:
            return value
    return None


def parse_json(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
