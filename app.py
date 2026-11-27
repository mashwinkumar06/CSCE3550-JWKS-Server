"""JWKS Server - CSCE 3550 Project 3."""

import base64
import hashlib
import os
import sqlite3
import time
import uuid

from collections import defaultdict, deque
from contextlib import contextmanager
from functools import lru_cache
from threading import Lock

import jwt
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request


app = Flask(__name__)

app.config["DATABASE"] = os.environ.get(
    "JWKS_DB_PATH", "totally_not_my_privateKeys.db"
)

# Read the encryption secret from the environment.
secret = os.environ.get("NOT_MY_KEY")

if not secret:
    raise RuntimeError("NOT_MY_KEY environment variable is required")

aes_key = hashlib.sha256(secret.encode()).digest()
aes = AESGCM(aes_key)

# Argon2 password hashing configuration.
password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

# Rate limiter configuration.
RATE_LIMIT = 10
TIME_WINDOW = 1.0
AUTH_RATE_BUCKET = "all-auth-requests"

request_history = defaultdict(deque)
rate_lock = Lock()


@contextmanager
def connect_db():
    """Commit or roll back each transaction, then close its connection."""
    connection = sqlite3.connect(app.config["DATABASE"])

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA secure_delete = ON")
        connection.execute("PRAGMA synchronous = NORMAL")
        with connection:
            yield connection
    finally:
        connection.close()


def encrypt_key(pem):
    """Encrypt a private key using AES-256-GCM."""
    nonce = os.urandom(12)
    encrypted = aes.encrypt(nonce, pem, None)
    return nonce + encrypted


def decrypt_key(encrypted):
    """Decrypt a private key using its stored nonce."""
    nonce = encrypted[:12]
    ciphertext = encrypted[12:]
    return aes.decrypt(nonce, ciphertext, None)


def generate_key(exp):
    """Generate an RSA signing key and store only its AES-GCM ciphertext."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    encrypted_key = encrypt_key(pem)

    with connect_db() as connection:
        cursor = connection.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (encrypted_key, exp),
        )

        return cursor.lastrowid


def initialize_db():
    """Create all required database tables."""

    with connect_db() as connection:
        # WAL reduces per-request write contention and disk sync overhead.
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS keys (
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                email TEXT UNIQUE,
                date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS auth_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_ip TEXT NOT NULL,
                request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                user_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        # Encrypt existing plaintext Project 2 keys.
        rows = connection.execute(
            "SELECT kid, key FROM keys"
        ).fetchall()

        for kid, key in rows:
            if key.startswith(b"-----BEGIN"):
                connection.execute(
                    "UPDATE keys SET key = ? WHERE kid = ?",
                    (encrypt_key(key), kid),
                )
            else:
                # Verify the configured secret before serving requests.
                decrypt_key(key)

        now = int(time.time())

        valid = connection.execute(
            "SELECT COUNT(*) FROM keys WHERE exp > ?",
            (now,),
        ).fetchone()[0]

        expired = connection.execute(
            "SELECT COUNT(*) FROM keys WHERE exp <= ?",
            (now,),
        ).fetchone()[0]

    if not valid:
        generate_key(now + 7200)

    if not expired:
        generate_key(now - 3600)


@lru_cache(maxsize=32)
def load_private_key(encrypted):
    """Reuse parsed RSA keys in memory; SQLite stores ciphertext only."""
    return serialization.load_pem_private_key(
        decrypt_key(encrypted), password=None
    )


def read_key(expired=False):
    """Find the newest matching signing key and decrypt it in memory."""
    now = int(time.time())
    operator = "<=" if expired else ">"

    with connect_db() as connection:
        row = connection.execute(
            f"""
            SELECT kid, key, exp FROM keys
            WHERE exp {operator} ?
            ORDER BY exp DESC LIMIT 1
            """,
            (now,),
        ).fetchone()

    if row is None:
        return None

    return {
        "kid": str(row[0]),
        "private_key": load_private_key(row[1]),
        "exp": row[2],
    }


def to_base64(number):
    """Encode an unsigned RSA integer as base64url without padding."""
    data = number.to_bytes(
        (number.bit_length() + 7) // 8, "big"
    )

    return base64.urlsafe_b64encode(
        data
    ).rstrip(b"=").decode("ascii")


def make_jwk(key):
    """Export only the public components of an RSA signing key."""
    numbers = key["private_key"].public_key().public_numbers()

    return {
        "kty": "RSA",
        "kid": key["kid"],
        "use": "sig",
        "alg": "RS256",
        "n": to_base64(numbers.n),
        "e": to_base64(numbers.e),
    }


def is_rate_limited(ip):
    """Allow at most 10 requests per rolling second for a bucket."""

    with rate_lock:
        now = time.monotonic()
        history = request_history[ip]

        while history and now - history[0] >= TIME_WINDOW:
            history.popleft()

        if len(history) >= RATE_LIMIT:
            return True

        history.append(now)
        return False


@app.get("/.well-known/jwks.json")
def get_jwks():
    """Return the public keys for currently unexpired signing keys."""
    now = int(time.time())

    with connect_db() as connection:
        rows = connection.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ?",
            (now,),
        ).fetchall()

    keys = []

    for kid, encrypted_key, _ in rows:
        private_key = load_private_key(encrypted_key)

        keys.append(
            make_jwk({
                "kid": str(kid),
                "private_key": private_key,
            })
        )

    return jsonify({"keys": keys})


@app.post("/register")
def register():
    """Register a user and generate a UUIDv4 password."""

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    username = data.get("username")
    email = data.get("email")

    if (
        not isinstance(username, str)
        or not username.strip()
        or not isinstance(email, str)
        or not email.strip()
    ):
        return jsonify({
            "error": "Username and email are required"
        }), 400

    username = username.strip()
    email = email.strip()

    password = str(uuid.uuid4())
    password_hash = password_hasher.hash(password)

    try:
        with connect_db() as connection:
            connection.execute(
                """
                INSERT INTO users (username, password_hash, email)
                VALUES (?, ?, ?)
                """,
                (username, password_hash, email),
            )

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "Username or email already exists"
        }), 409

    return jsonify({"password": password}), 201


def request_username():
    """Read the course client's username from JSON, Basic auth, form or query."""
    # Accept JSON even if a client omits the Content-Type header.
    data = request.get_json(silent=True, force=True)
    if not isinstance(data, dict):
        data = {}

    authorization = request.authorization
    candidates = (
        data.get("username"),
        authorization.username if authorization else None,
        request.form.get("username"),
        request.args.get("username"),
    )
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def log_authentication(ip, username):
    """Record a successful token request and its matching registered user."""
    with connect_db() as connection:
        user_id = None
        if username:
            user = connection.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if user is not None:
                user_id = user[0]
                connection.execute(
                    "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
                    (user_id,),
                )
        connection.execute(
            "INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)",
            (ip, user_id),
        )


@app.post("/auth")
def auth():
    """Issue a course-compatible JWT and log only successful requests."""
    ip = request.remote_addr or "unknown"
    # The assignment specifies a server-wide limit for POST /auth.
    if is_rate_limited(AUTH_RATE_BUCKET):
        return jsonify({"error": "Too Many Requests"}), 429, {"Retry-After": "1"}

    username = request_username()
    expired = "expired" in request.args
    key = read_key(expired=expired)
    if key is None:
        return jsonify({"error": "No matching signing key available"}), 503

    now = int(time.time())
    expiration = min(key["exp"], now - 1 if expired else now + 3600)
    token = jwt.encode(
        {"sub": username or "user", "iat": now, "exp": expiration},
        key["private_key"],
        algorithm="RS256",
        headers={"kid": key["kid"]},
    )
    log_authentication(ip, username)
    return token, 200


initialize_db()

if __name__ == "__main__":
    import logging

    logging.basicConfig(
        filename="server_errors.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    # Parse the RSA keys before accepting requests.
    read_key()
    read_key(expired=True)

    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "8080")),
    )