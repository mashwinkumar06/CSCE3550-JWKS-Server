
"""Automated tests for JWKS Server Project 3."""

import os
import tempfile
import time
import uuid

import jwt
import pytest

# Create an isolated database for testing.
test_directory = tempfile.TemporaryDirectory()

os.environ["JWKS_DB_PATH"] = os.path.join(
    test_directory.name, "test.db"
)
os.environ["NOT_MY_KEY"] = uuid.uuid4().hex

from app import (
    app,
    encrypt_key,
    decrypt_key,
    connect_db,
    password_hasher,
    request_history,
    is_rate_limited,
    read_key,
    initialize_db,
)


@pytest.fixture
def client():
    app.config["TESTING"] = True
    request_history.clear()

    with connect_db() as connection:
        connection.execute("DELETE FROM auth_logs")
        connection.execute("DELETE FROM users")

    with app.test_client() as client:
        yield client

    request_history.clear()


def test_database_tables():
    with connect_db() as connection:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()

    names = [table[0] for table in tables]

    assert "keys" in names
    assert "users" in names
    assert "auth_logs" in names


def test_jwks(client):
    response = client.get("/.well-known/jwks.json")

    assert response.status_code == 200
    assert len(response.json["keys"]) > 0

    key = response.json["keys"][0]

    assert key["kty"] == "RSA"
    assert key["alg"] == "RS256"
    assert "n" in key
    assert "e" in key
    assert "d" not in key


def test_auth(client):
    response = client.post("/auth")

    assert response.status_code == 200

    token = response.get_data(as_text=True)
    key = read_key()

    payload = jwt.decode(
        token,
        key["private_key"].public_key(),
        algorithms=["RS256"],
    )

    assert "exp" in payload


def test_expired_auth(client):
    response = client.post("/auth?expired=true")

    assert response.status_code == 200

    payload = jwt.decode(
        response.get_data(as_text=True),
        options={"verify_signature": False},
    )

    assert payload["exp"] < time.time()


def test_registration(client):
    response = client.post(
        "/register",
        json={
            "username": "student",
            "email": "student@example.com",
        },
    )

    assert response.status_code == 201

    password = response.json["password"]

    assert uuid.UUID(password).version == 4

    with connect_db() as connection:
        row = connection.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            ("student",),
        ).fetchone()

    assert row is not None
    assert row[0].startswith("$argon2id$")
    assert row[0] != password
    assert password_hasher.verify(row[0], password)


def test_duplicate_registration(client):
    data = {
        "username": "student",
        "email": "student@example.com",
    }

    assert client.post(
        "/register", json=data
    ).status_code == 201

    assert client.post(
        "/register", json=data
    ).status_code == 409


def test_invalid_registration(client):
    response = client.post(
        "/register",
        json={"username": "student"},
    )

    assert response.status_code == 400


def test_invalid_json(client):
    response = client.post("/register")

    assert response.status_code == 400


def test_aes_encryption():
    plaintext = b"Test private key data"

    ciphertext = encrypt_key(plaintext)

    assert ciphertext != plaintext
    assert decrypt_key(ciphertext) == plaintext
    assert encrypt_key(plaintext) != ciphertext


def test_encrypted_database_keys():
    with connect_db() as connection:
        rows = connection.execute(
            "SELECT key FROM keys"
        ).fetchall()

    assert len(rows) > 0

    for (encrypted_key,) in rows:
        assert not encrypted_key.startswith(b"-----BEGIN")
        assert decrypt_key(encrypted_key).startswith(
            b"-----BEGIN"
        )


def test_auth_logging(client):
    client.post(
        "/register",
        json={
            "username": "loguser",
            "email": "log@example.com",
        },
    )

    response = client.post(
        "/auth",
        json={"username": "loguser"},
    )

    assert response.status_code == 200

    with connect_db() as connection:
        row = connection.execute("""
            SELECT auth_logs.request_ip,
                   auth_logs.request_timestamp,
                   users.username,
                   users.last_login
            FROM auth_logs
            JOIN users ON auth_logs.user_id = users.id
        """).fetchone()

    assert row is not None
    assert row[0] == "127.0.0.1"
    assert row[1] is not None
    assert row[2] == "loguser"
    assert row[3] is not None


def test_anonymous_auth_logging(client):
    assert client.post("/auth").status_code == 200

    with connect_db() as connection:
        row = connection.execute(
            "SELECT user_id FROM auth_logs"
        ).fetchone()

    assert row[0] is None


def test_rate_limiter():
    request_history.clear()

    for _ in range(10):
        assert is_rate_limited("test-ip") is False

    assert is_rate_limited("test-ip") is True
    assert is_rate_limited("different-ip") is False

    request_history.clear()


def test_rate_limit_endpoint(client, monkeypatch):
    monkeypatch.setattr(
        "app.time.monotonic", lambda: 100.0
    )

    for _ in range(10):
        assert client.post("/auth").status_code == 200

    response = client.post("/auth")

    assert response.status_code == 429

    with connect_db() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM auth_logs"
        ).fetchone()[0]

    assert count == 10


def test_rate_limit_reset(monkeypatch):
    request_history.clear()

    monkeypatch.setattr(
        "app.time.monotonic", lambda: 100.0
    )

    for _ in range(10):
        assert is_rate_limited("reset-ip") is False

    assert is_rate_limited("reset-ip") is True

    monkeypatch.setattr(
        "app.time.monotonic", lambda: 102.0
    )

    assert is_rate_limited("reset-ip") is False

    request_history.clear()


def test_unsupported_methods(client):
    assert client.get("/auth").status_code == 405
    assert client.get("/register").status_code == 405
    assert client.post(
        "/.well-known/jwks.json"
    ).status_code == 405


def test_initialize_existing_database():
    initialize_db()

    assert read_key() is not None
    assert read_key(expired=True) is not None
