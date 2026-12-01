from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.ai.health import probe_openai_compatible
from app.core.config import settings
from app.main import app


async def test_readiness_queries_database(client):
    response = await client.get("/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert response.json()["database"] == "available"
    assert set(response.json()["tools"]) == {"docker", "forge", "solc"}


@pytest.mark.parametrize(
    "failure", [OperationalError("private-dsn", {}, Exception()), TimeoutError()]
)
def test_unavailable_database_is_safe_to_display(failure):
    from app.database import get_db

    async def broken_db():
        yield AsyncMock(execute=AsyncMock(side_effect=failure))

    app.dependency_overrides[get_db] = broken_db
    try:
        with TestClient(app) as client:
            response = client.get("/ready")
        assert response.status_code == 503
        assert response.json()["status"] == response.json()["database"] == "unavailable"
        assert "private-dsn" not in response.text
    finally:
        app.dependency_overrides.pop(get_db)


async def test_real_provider_probe_requires_operator(client, monkeypatch, caplog):
    monkeypatch.setattr(settings, "ai_provider", "local")
    private_error = "test-only-diagnostic-marker"
    with patch("app.ai.factory.create_provider", side_effect=ValueError(private_error)) as create:
        denied = await client.post("/api/v1/ai/test", json={"prompt": "hello"})
        assert denied.status_code == 401
        create.assert_not_called()
        response = await client.post(
            "/api/v1/ai/test",
            headers={"X-BugForge-Operator-Token": "test-operator-token"},
            json={"prompt": "hello"},
        )
    assert response.status_code == 200
    assert response.json()["error"]
    assert private_error not in response.text and private_error not in caplog.text


@pytest.mark.parametrize(
    ("entries", "expected"),
    [([{}], None), ([{"id": "model-other"}], False), ([{"id": "model:latest"}], True)],
)
async def test_model_probe_checks_real_identifiers(entries, expected):
    import httpx

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"data": entries}))
    async with httpx.AsyncClient(transport=transport) as fake:
        with patch("app.ai.health.httpx.AsyncClient") as client:
            client.return_value.__aenter__.return_value = fake
            status = await probe_openai_compatible(
                provider="local",
                model="model",
                base_url="http://mock.test",
                api_key="",
                is_local=True,
                configured=True,
            )
    assert status.model_available is expected


def test_operator_rejects_non_ascii_input_as_unauthorized():
    from fastapi import HTTPException

    from app.security_testing.operator_auth import OperatorAuthenticator

    with pytest.raises(HTTPException) as denied:
        OperatorAuthenticator("fixture-token", "audit reviewer").authenticate("invalid-π")
    assert denied.value.status_code == 401
