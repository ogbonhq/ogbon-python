import hashlib
import hmac
import json
import time

import pytest

from ogbon import Ogbon, SignatureVerificationError, webhooks

SECRET = "whsec_testsecret"
BODY = json.dumps({"id": "evt_1", "type": "session.blocked", "created_at": "2026-12-14T10:00:00Z", "data": {"session_id": "ses_1"}}, separators=(",", ":"))


def sign(t: int, body: str = BODY, secret: str = SECRET) -> str:
    return f"t={t},v1=" + hmac.new(secret.encode(), f"{t}.".encode() + body.encode(), hashlib.sha256).hexdigest()


def test_accepts_a_real_signature():
    t = int(time.time())
    event = webhooks.verify(BODY, sign(t), SECRET)
    assert event["type"] == "session.blocked" and event["data"]["session_id"] == "ses_1"
    assert webhooks.verify(BODY.encode(), sign(t), SECRET)["id"] == "evt_1"
    assert Ogbon.webhooks.verify(BODY, sign(t), SECRET)["id"] == "evt_1"


@pytest.mark.parametrize(
    "body,header,secret,code",
    [
        (BODY + " ", None, SECRET, "invalid_signature"),
        (BODY, None, "whsec_other", "invalid_signature"),
        (BODY, "garbage", SECRET, "malformed_signature"),
        (BODY, "", SECRET, "missing_signature"),
    ],
)
def test_refuses_bad_webhooks(body, header, secret, code):
    t = int(time.time())
    with pytest.raises(SignatureVerificationError) as info:
        webhooks.verify(body, sign(t) if header is None else header, secret)
    assert info.value.code == code


def test_refuses_old_webhooks_unless_tolerance_is_zero():
    t = int(time.time()) - 301
    with pytest.raises(SignatureVerificationError) as info:
        webhooks.verify(BODY, sign(t), SECRET)
    assert info.value.code == "timestamp_out_of_range"
    assert webhooks.verify(BODY, sign(t), SECRET, tolerance=0)["id"] == "evt_1"
