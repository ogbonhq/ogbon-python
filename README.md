# ogbon

Ogbon's server SDK for Python. It checks the tokens Ogbon's browser and mobile SDKs make, so your server only creates
the account, logs the person in or takes the payment when Ogbon allows it.

- Docs: https://docs.ogbon.com/sdks/python
- Python 3.10 and later. Sync and async clients. Helpers for Flask, Django and FastAPI.

## Install

```bash
pip install ogbon
```

## Check a request

```python
from ogbon import Ogbon

ogbon = Ogbon()  # reads OGBON_SECRET_KEY

verdict = ogbon.check(
    token=request.headers.get("X-Ogbon-Token"),
    action="signup",
    email=email,
    ip=client_ip,  # the end user's IP, not your server's
)

if verdict.blocked:
    return {"error": "Sign up could not be completed"}, 403
if verdict.challenged:
    return ask_for_one_time_code(verdict.session_id)
# verdict.allowed: go ahead
```

`check()` never raises. If the token is missing, or Ogbon doesn't answer within two seconds, you get `challenge`
and `verdict.fallback` says why. Use `verdict()` if you want exceptions instead. `AsyncOgbon` has the same methods
for asyncio.

## Frameworks

```python
# Flask
from ogbon.integrations.flask import protect

@app.post("/signup")
@protect(ogbon, action="signup")
def signup():
    verdict = g.ogbon

# Django (reads settings.OGBON_SECRET_KEY)
from ogbon.integrations.django import ogbon_protect

@ogbon_protect(action="signup")
def signup(request):
    verdict = request.ogbon

# FastAPI
from ogbon import AsyncOgbon, Verdict
from ogbon.integrations.fastapi import OgbonProtect

ogbon = AsyncOgbon()

@app.post("/signup")
async def signup(verdict: Verdict = Depends(OgbonProtect(ogbon, action="signup"))):
    ...
```

Each helper answers blocked requests, challenges and requests without a token with HTTP 403, unless you let
challenges through (`on_challenge="next"` or `allow_challenge=True`).

## Challenges, events and webhooks

```python
ogbon.report_outcome(verdict.session_id, status="passed", kind="email_otp", attempts=1)
ogbon.report_event("login_failed", session_id=verdict.session_id, email=email)

from ogbon import webhooks
event = webhooks.verify(request.body, request.headers["Ogbon-Signature"], os.environ["OGBON_WEBHOOK_SECRET"])
```

## Link the devices behind one attack

Pass `links` with a number that says who someone is, such as a phone, student or application number. Ogbon uses it to find
the other devices in the same attack. The value is scrambled with your secret key before it leaves your server, so Ogbon
can match it but not read it. [Read the guide](https://ogbon.com/docs/guides/linking).

```python
ogbon.check(token=token, action="signup", email=email, ip=ip, links={"phone": phone})
```

## Testing

With a test secret key (`ogb_sec_test_...`), emails containing `+block@` get `block` and emails containing
`+challenge@` get `challenge`. Everything else gets `allow`.

## Licence

MIT
