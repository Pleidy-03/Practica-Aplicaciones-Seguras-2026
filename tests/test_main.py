from fastapi.testclient import TestClient

from app.main import app
from app.muestras import codigo_de_demostracion, huella_de_ficha_ficticia

client = TestClient(app)


def test_list_modules():
    response = client.get("/modulos")
    assert response.status_code == 200
    assert [module["id"] for module in response.json()] == [1, 2]


def test_get_module_matches_catalog():
    response = client.get("/modulos/1")
    assert response.status_code == 200
    assert response.json() == client.get("/modulos").json()[0]


def test_missing_module():
    assert client.get("/modulos/99").status_code == 404


def test_invalid_module_id():
    assert client.get("/modulos/abc").status_code == 422


def test_offline_samples():
    assert len(huella_de_ficha_ficticia()) == 32
    assert 100000 <= codigo_de_demostracion() <= 999999


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_security_headers():
    response = client.get("/health")
    assert response.status_code == 200

    assert response.headers["Content-Security-Policy"] == "default-src 'self'"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_login_fallido_no_registra_password(caplog):
    response = client.post("/login", json={"usuario": "ana", "password": "dato-de-prueba"})
    assert response.status_code == 401
    assert "login_fallido" in caplog.text
    assert "dato-de-prueba" not in caplog.text
