import httpx
import pytest

from ogbon import (
    APIConnectionError,
    AsyncOgbon,
    AuthenticationError,
    InvalidRequestError,
    NotFoundError,
    Ogbon,
    OgbonError,
)

from fake_ogbon import BASE, SECRET, FakeOgbon


def test_needs_a_secret_key(monkeypatch):
    monkeypatch.delenv("OGBON_SECRET_KEY", raising=False)
    with pytest.raises(OgbonError, match="OGBON_SECRET_KEY"):
        Ogbon()
    with pytest.raises(OgbonError, match="public key"):
        Ogbon("ogb_pub_live_x")
    monkeypatch.setenv("OGBON_SECRET_KEY", SECRET)
    assert Ogbon().base_url == "https://api.ogbon.com/v1"


def test_verdict_sends_the_request_and_maps_the_answer(client, fake):
    v = client.verdict(token="otk_1", action="signup", email="ada@example.com", ip="102.89.23.4", card_hash="")
    assert v.verdict == "allow" and v.allowed
    assert (v.session_id, v.device_id, v.who, v.action, v.trust_tier) == ("ses_test_a", "dev_test_a", "person", "signup", "wasm-verified")
    assert v.raw["session_id"] == "ses_test_a"
    req = fake.requests[0]
    assert req["path"] == "/v1/protect/verdicts"
    assert req["headers"]["authorization"] == f"Bearer {SECRET}"
    assert req["headers"]["user-agent"].startswith("ogbon-python/")
    assert req["body"] == {"token": "otk_1", "action": "signup", "email": "ada@example.com", "ip": "102.89.23.4"}


def test_links_are_scrambled_before_they_leave_the_server(client, fake):
    client.verdict(token="otk_1", links={"phone": "+234 (801) 000-0001", "student_number": " ST-113  É ", "promo_code": "", "company": None})
    assert fake.requests[0]["body"] == {"token": "otk_1", "links": {"phone": "ab9fbad1473659f0e8dd42c06cd67ce0a32e160a118f26df2d626f57824de9e2", "student_number": "dbfc7e51662cb7ec22debbc33179a40ca5213dc9bd9ee3715712b1014fd39bc5"}}
    client.check(token="otk_1", links={"phone": None})
    assert fake.requests[1]["body"] == {"token": "otk_1"}


def test_test_emails_give_block_and_challenge(client):
    assert client.verdict(token="t", email="a+block@example.com").blocked
    assert client.verdict(token="t", email="a+challenge@example.com").challenged


def test_verdict_raises_typed_errors(fake):
    bad = Ogbon("ogb_sec_test_wrong", base_url=BASE, http_client=httpx.Client(transport=httpx.MockTransport(fake.handler)))
    with pytest.raises(AuthenticationError) as info:
        bad.verdict(token="t")
    assert info.value.code == "invalid_secret_key" and info.value.status == 401


def test_check_never_raises(client, fake):
    v = client.check(action="login")
    assert (v.verdict, v.fallback) == ("challenge", "missing_token")
    assert fake.requests == []

    assert client.check(action="api", ip="1.2.3.4", require_token=False).allowed
    assert fake.requests[-1]["body"] == {"action": "api", "ip": "1.2.3.4"}

    fake.fail_with = 503
    assert client.check(token="t").fallback == "server_error"
    fake.fail_with = None

    fake.raise_exc = httpx.ReadTimeout("slow")
    assert client.check(token="t").fallback == "timeout"
    fake.raise_exc = httpx.ConnectError("down")
    assert client.check(token="t").fallback == "network_error"
    fake.raise_exc = None

    bad = Ogbon("ogb_sec_test_wrong", base_url=BASE, http_client=httpx.Client(transport=httpx.MockTransport(fake.handler)))
    assert bad.check(token="t").fallback == "invalid_secret_key"

    weird = Ogbon(SECRET, http_client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"hi": 1}))))
    assert weird.check(token="t").fallback == "bad_response"


def test_real_timeout_is_two_seconds_by_default(client):
    assert client.timeout == 2.0


def test_report_outcome_and_event(client, fake):
    res = client.report_outcome("ses_test_c", status="passed", kind="email_otp", attempts=2, elapsed_ms=8400)
    assert (res.ok, res.session_id, res.outcome) == (True, "ses_test_c", "Passed with an email code")
    assert fake.requests[0]["path"] == "/v1/protect/sessions/ses_test_c/outcome"
    assert fake.requests[0]["body"] == {"status": "passed", "kind": "email_otp", "attempts": 2, "elapsed_ms": 8400}

    with pytest.raises(NotFoundError):
        client.report_outcome("ses_missing", status="failed")
    with pytest.raises(InvalidRequestError):
        client.report_outcome("ses_1", status="maybe")  # type: ignore[arg-type]
    with pytest.raises(InvalidRequestError):
        client.report_outcome("", status="passed")

    ev = client.report_event("login_failed", session_id="ses_1", email="ada@example.com")
    assert (ev.ok, ev.event) == (True, "login_failed")
    assert fake.requests[-1]["body"] == {"event": "login_failed", "session_id": "ses_1", "email": "ada@example.com"}
    with pytest.raises(InvalidRequestError):
        client.report_event("nope")  # type: ignore[arg-type]


async def test_async_client(aclient, fake):
    v = await aclient.check(token="otk_a", action="payment", email="x+block@example.com")
    assert v.blocked and v.who == "bot"
    assert (await aclient.check(action="login")).fallback == "missing_token"
    res = await aclient.report_outcome("ses_1", status="abandoned")
    assert res.ok
    ev = await aclient.report_event("card_declined", card_hash="411111")
    assert ev.event == "card_declined"
    fake.raise_exc = httpx.ConnectError("down")
    with pytest.raises(APIConnectionError):
        await aclient.verdict(token="t")
    assert (await aclient.check(token="t")).fallback == "network_error"
    await aclient.aclose()


async def test_async_context_manager():
    async with AsyncOgbon(SECRET) as o:
        assert o.timeout == 2.0
