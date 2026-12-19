import pytest

from passguard import create_app


@pytest.fixture()
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_pages_load_with_security_headers(client):
    for path in ("/", "/learn"):
        response = client.get(path)
        assert response.status_code == 200
        assert "default-src 'self'" in response.headers["Content-Security-Policy"]
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_analyze_api(client):
    response = client.post("/api/analyze", json={"password": "password123"})
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.get_json()["label"] == "Very weak"


def test_analyze_rejects_bad_input(client):
    assert client.post("/api/analyze", json={"password": 123}).status_code == 400
    assert client.post("/api/analyze", json={"password": "x" * 200}).status_code == 400
    assert client.post("/api/analyze", data="not json").status_code == 400
    assert client.post("/api/analyze", data="x" * 10000, content_type="application/json").status_code == 413


def test_generate_api(client):
    data = client.post("/api/generate", json={"length": 20}).get_json()
    assert len(data["password"]) == 20
    assert data["label"] == "Very strong"
    assert client.post("/api/generate", json={"length": 3}).status_code == 400
    assert client.post("/api/generate", json={"length": "20"}).status_code == 400


def test_passphrase_api(client):
    data = client.post("/api/passphrase", json={"words": 5, "separator": "space"}).get_json()
    assert data["entropy_bits"] > 60
    assert " " in data["password"]
