import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from flask import Flask, g, jsonify

from ogbon import AsyncOgbon, Ogbon, Verdict
from ogbon.integrations.fastapi import OgbonProtect
from ogbon.integrations.flask import protect

from fake_ogbon import BASE, SECRET, FakeOgbon

REJECTED = {"error": {"code": "request_rejected", "message": "Request could not be completed"}}


def sync_client(fake: FakeOgbon) -> Ogbon:
    return Ogbon(SECRET, base_url=BASE, http_client=httpx.Client(transport=httpx.MockTransport(fake.handler)))


# Flask

def flask_app(fake: FakeOgbon, **options) -> Flask:
    app = Flask(__name__)
    ogbon = sync_client(fake)

    @app.post("/signup")
    @protect(ogbon, action="signup", **options)
    def signup():
        return jsonify(created=True, verdict=g.ogbon.verdict)

    return app


def test_flask_allows_and_rejects():
    fake = FakeOgbon()
    c = flask_app(fake).test_client()
    ok = c.post("/signup", json={"email": "ada@example.com"}, headers={"X-Ogbon-Token": "otk_1"})
    assert ok.status_code == 200 and ok.json == {"created": True, "verdict": "allow"}
    sent = fake.requests[0]["body"]
    assert sent["token"] == "otk_1" and sent["action"] == "signup" and sent["email"] == "ada@example.com" and sent["path"] == "/signup"

    for body, headers in [
        ({"email": "a+block@example.com"}, {"X-Ogbon-Token": "t"}),
        ({"email": "a+challenge@example.com"}, {"X-Ogbon-Token": "t"}),
        ({"email": "ada@example.com"}, {}),
    ]:
        res = c.post("/signup", json=body, headers=headers)
        assert res.status_code == 403 and res.json == REJECTED


def test_flask_challenge_next_and_form_token():
    fake = FakeOgbon()
    c = flask_app(fake, on_challenge="next").test_client()
    res = c.post("/signup", data={"email": "a+challenge@example.com", "ogbonToken": "otk_form"})
    assert res.status_code == 200 and res.json["verdict"] == "challenge"
    assert fake.requests[0]["body"]["token"] == "otk_form"


# FastAPI

def fastapi_app(fake: FakeOgbon, **options) -> FastAPI:
    ogbon = AsyncOgbon(SECRET, base_url=BASE, http_client=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)))
    app = FastAPI()

    @app.post("/signup")
    async def signup(verdict: Verdict = Depends(OgbonProtect(ogbon, action="signup", **options))):
        return {"created": True, "verdict": verdict.verdict}

    return app


def test_fastapi_allows_and_rejects():
    fake = FakeOgbon()
    c = TestClient(fastapi_app(fake))
    ok = c.post("/signup", json={"email": "ada@example.com"}, headers={"X-Ogbon-Token": "otk_1"})
    assert ok.status_code == 200 and ok.json() == {"created": True, "verdict": "allow"}
    assert fake.requests[0]["body"]["email"] == "ada@example.com"

    blocked = c.post("/signup", json={"email": "a+block@example.com"}, headers={"X-Ogbon-Token": "t"})
    assert blocked.status_code == 403 and blocked.json() == {"detail": "Request could not be completed"}
    assert c.post("/signup", json={"email": "ada@example.com"}).status_code == 403


def test_fastapi_allow_challenge():
    fake = FakeOgbon()
    c = TestClient(fastapi_app(fake, allow_challenge=True))
    res = c.post("/signup", json={"email": "a+challenge@example.com"}, headers={"X-Ogbon-Token": "t"})
    assert res.status_code == 200 and res.json()["verdict"] == "challenge"


# Django

@pytest.fixture(scope="module")
def django_setup():
    import django
    from django.conf import settings

    if not settings.configured:
        settings.configure(DEBUG=True, SECRET_KEY="test", ROOT_URLCONF=__name__, ALLOWED_HOSTS=["*"], OGBON_SECRET_KEY=SECRET)
        django.setup()


def test_django_decorator(django_setup):
    from django.http import JsonResponse
    from django.test import RequestFactory

    from ogbon.integrations.django import ogbon_protect

    fake = FakeOgbon()

    @ogbon_protect(action="signup", client=sync_client(fake))
    def signup(request):
        return JsonResponse({"created": True, "verdict": request.ogbon.verdict})

    rf = RequestFactory()
    ok = signup(rf.post("/signup", data={"email": "ada@example.com"}, headers={"X-Ogbon-Token": "otk_1"}, REMOTE_ADDR="102.89.23.4"))
    assert ok.status_code == 200
    assert fake.requests[0]["body"] == {"token": "otk_1", "action": "signup", "email": "ada@example.com", "ip": "102.89.23.4", "path": "/signup"}

    blocked = signup(rf.post("/signup", data='{"email": "a+block@example.com"}', content_type="application/json", headers={"X-Ogbon-Token": "t"}))
    assert blocked.status_code == 403
    missing = signup(rf.post("/signup", data={"email": "ada@example.com"}))
    assert missing.status_code == 403


def test_django_default_client_reads_settings(django_setup):
    from ogbon.integrations import django as integration

    integration._default_client = None
    assert integration.get_client().base_url == "https://api.ogbon.com/v1"


urlpatterns: list = []
