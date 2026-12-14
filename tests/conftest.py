import httpx
import pytest

from ogbon import AsyncOgbon, Ogbon

from fake_ogbon import BASE, SECRET, FakeOgbon


@pytest.fixture
def fake() -> FakeOgbon:
    return FakeOgbon()


@pytest.fixture
def client(fake: FakeOgbon) -> Ogbon:
    return Ogbon(SECRET, base_url=BASE, http_client=httpx.Client(transport=httpx.MockTransport(fake.handler)))


@pytest.fixture
def aclient(fake: FakeOgbon) -> AsyncOgbon:
    return AsyncOgbon(SECRET, base_url=BASE, http_client=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)))
