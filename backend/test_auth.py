from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.main import app
from app.database.database import get_db
from app.core.dependencies import get_current_user


client = TestClient(app)


def override_db():
    db = MagicMock()
    yield db


def test_health():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_users_me_requires_authentication():
    app.dependency_overrides[get_db] = override_db

    try:
        response = client.get("/users/me")

        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_users_me_authenticated():
    mock_user = MagicMock()
    mock_user.id = 1
    mock_user.full_name = "Test User"
    mock_user.email = "test@example.com"
    mock_user.is_active = True
    mock_user.is_admin = False

    app.dependency_overrides[get_current_user] = lambda: mock_user

    try:
        response = client.get("/users/me")

        assert response.status_code == 200
        assert response.json()["email"] == "test@example.com"
        assert response.json()["is_active"] is True
        assert response.json()["is_admin"] is False
    finally:
        app.dependency_overrides.clear()


@patch("app.api.auth.authenticate_user")
@patch("app.api.auth.create_access_token")
def test_login_returns_token(mock_create_token, mock_authenticate):
    mock_user = MagicMock()
    mock_user.email = "test@example.com"

    mock_authenticate.return_value = mock_user
    mock_create_token.return_value = "test-token"

    response = client.post(
        "/auth/login",
        data={
            "username": "test@example.com",
            "password": "test-password",
        },
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "test-token"
    assert response.json()["token_type"] == "bearer"


@patch("app.api.auth.authenticate_user")
def test_login_rejects_invalid_user(mock_authenticate):
    mock_authenticate.return_value = None

    response = client.post(
        "/auth/login",
        data={
            "username": "wrong@example.com",
            "password": "wrong-password",
        },
    )

    assert response.status_code == 401