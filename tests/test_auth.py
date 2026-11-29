"""Pruebas de usuarios y autenticación: auth/auth.py.

Con pytest:
    python -m pytest tests/test_auth.py -v

La fixture db_path (base de datos temporal) viene de conftest.py.
Las pruebas de database/database.py están en tests/test_database.py.
"""

from __future__ import annotations

import sqlite3

import pytest
from argon2.exceptions import InvalidHashError, VerifyMismatchError

import auth.auth as auth
from database.database import get_user_by_id


# ===========================================================================
# Registro, autenticación y desbloqueo de la clave privada (auth/auth.py)
# ===========================================================================


class FakePasswordHasher:
    """Hasher ligero para probar el flujo de auth sin repetir Argon2 en cada test.

    La derivación criptográfica real ya se prueba en test_cripto.py. Aquí se
    comprueban las reglas y la integración de auth.py con la base de datos.
    """

    def hash(self, password: str) -> str:
        return f"test-hash::{password}"

    def verify(self, encoded: str, password: str) -> bool:
        if not isinstance(encoded, str) or not encoded.startswith("test-hash::"):
            raise InvalidHashError("hash de prueba no válido")
        if encoded != self.hash(password):
            raise VerifyMismatchError("contraseña incorrecta")
        return True


@pytest.fixture
def fake_auth_crypto(monkeypatch):
    monkeypatch.setattr(auth, "_PASSWORD_HASHER", FakePasswordHasher())
    monkeypatch.setattr(
        auth,
        "generate_ed25519_key_pair",
        lambda: (b"K" * 32, b"P" * 32),
    )
    monkeypatch.setattr(
        auth,
        "encrypt_private_key",
        lambda private_key, password: {
            "encrypted_private_key": b"ciphertext-test",
            "private_key_salt": b"S" * 16,
            "private_key_nonce": b"N" * 12,
            "kdf_parameters": {
                "algorithm": "Argon2id",
                "time_cost": 3,
            },
        },
    )
    auth._get_dummy_hash.cache_clear()
    yield
    auth._get_dummy_hash.cache_clear()


def test_register_user_persists_hash_and_protected_key(db_path, fake_auth_crypto):
    user_id = auth.register_user("alice_dev", "UnaClaveSegura-2026", db_path)

    user = get_user_by_id(user_id, db_path)
    assert user is not None
    assert user["username"] == "alice_dev"
    assert user["password_hash"] == "test-hash::UnaClaveSegura-2026"
    assert user["password_hash"] != "UnaClaveSegura-2026"
    assert user["public_key"] == b"P" * 32
    assert user["encrypted_private_key"] == b"ciphertext-test"
    assert user["private_key_salt"] == b"S" * 16
    assert user["private_key_nonce"] == b"N" * 12


def test_register_user_rejects_duplicate_username_case_insensitively(
    db_path, fake_auth_crypto
):
    auth.register_user("Alice", "UnaClaveSegura-2026", db_path)

    with pytest.raises(ValueError, match="registrado"):
        auth.register_user("ALICE", "OtraClaveSegura-2026", db_path)


@pytest.mark.parametrize(
    "username",
    ["ab", "a" * 33, "nombre con espacios", "nombre/incorrecto", "ñandú"],
)
def test_register_user_rejects_invalid_usernames(db_path, fake_auth_crypto, username):
    with pytest.raises(ValueError):
        auth.register_user(username, "UnaClaveSegura-2026", db_path)


@pytest.mark.parametrize(
    "password",
    [
        "corta",
        "x" * 129,
        "password1234",
        "Alice-mi-clave-2026",  # contiene el nombre de usuario (alice)
    ],
)
def test_register_user_rejects_weak_passwords(db_path, fake_auth_crypto, password):
    with pytest.raises(ValueError):
        auth.register_user("alice", password, db_path)


def test_register_user_rejects_non_text_arguments(db_path, fake_auth_crypto):
    with pytest.raises(TypeError):
        auth.register_user(None, "UnaClaveSegura-2026", db_path)
    with pytest.raises(TypeError):
        auth.register_user("alice", None, db_path)


@pytest.mark.parametrize("length", [12, 128])
def test_password_policy_accepts_exact_length_boundaries(length):
    password = "x" * length
    auth._validate_password_strength(password, "alice")


@pytest.mark.parametrize("length", [11, 129])
def test_password_policy_rejects_values_outside_length_boundaries(length):
    password = "x" * length
    with pytest.raises(ValueError):
        auth._validate_password_strength(password, "alice")


def test_authenticate_user_returns_only_public_identity_data(
    db_path, fake_auth_crypto
):
    user_id = auth.register_user("alice_dev", "UnaClaveSegura-2026", db_path)

    result = auth.authenticate_user("ALICE_DEV", "UnaClaveSegura-2026", db_path)

    assert result == {
        "id": user_id,
        "username": "alice_dev",
        "public_key": b"P" * 32,
    }
    assert "password_hash" not in result
    assert "encrypted_private_key" not in result


def test_unknown_user_and_wrong_password_have_same_error(db_path, fake_auth_crypto):
    auth.register_user("alice_dev", "UnaClaveSegura-2026", db_path)

    with pytest.raises(auth.AuthenticationError) as wrong_password:
        auth.authenticate_user("alice_dev", "OtraClaveSegura-2026", db_path)
    with pytest.raises(auth.AuthenticationError) as unknown_user:
        auth.authenticate_user("nobody", "UnaClaveSegura-2026", db_path)

    assert str(wrong_password.value) == str(unknown_user.value)
    assert str(wrong_password.value) == "Usuario o contraseña incorrectos."


@pytest.mark.parametrize("username,password", [("x", "valid-password"), ("alice", "")])
def test_authenticate_user_rejects_invalid_credentials_format(
    db_path, fake_auth_crypto, username, password
):
    with pytest.raises(auth.AuthenticationError):
        auth.authenticate_user(username, password, db_path)


def test_authenticate_user_rejects_non_text_arguments(db_path):
    with pytest.raises(TypeError):
        auth.authenticate_user(None, "password", db_path)
    with pytest.raises(TypeError):
        auth.authenticate_user("alice", None, db_path)


def test_authenticate_user_rejects_corrupted_stored_password_hash(
    db_path, fake_auth_crypto
):
    user_id = auth.register_user("alice_dev", "UnaClaveSegura-2026", db_path)
    connection = sqlite3.connect(db_path)
    try:
        connection.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            ("not-a-valid-test-hash", user_id),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(auth.AuthenticationError):
        auth.authenticate_user("alice_dev", "UnaClaveSegura-2026", db_path)


def test_unlock_private_key_returns_decrypted_key(db_path, fake_auth_crypto, monkeypatch):
    user_id = auth.register_user("alice_dev", "UnaClaveSegura-2026", db_path)
    calls = {}

    def fake_decrypt(ciphertext, password, salt, nonce, parameters):
        calls["args"] = (ciphertext, password, salt, nonce, parameters)
        return b"K" * 32

    monkeypatch.setattr(auth, "decrypt_private_key", fake_decrypt)

    private_key = auth.unlock_private_key(user_id, "UnaClaveSegura-2026", db_path)

    assert private_key == b"K" * 32
    assert calls["args"][0:4] == (
        b"ciphertext-test",
        "UnaClaveSegura-2026",
        b"S" * 16,
        b"N" * 12,
    )


def test_unlock_private_key_converts_decryption_error_to_authentication_error(
    db_path, fake_auth_crypto, monkeypatch
):
    user_id = auth.register_user("alice_dev", "UnaClaveSegura-2026", db_path)

    def fail_decrypt(*args, **kwargs):
        raise ValueError("datos alterados")

    monkeypatch.setattr(auth, "decrypt_private_key", fail_decrypt)

    with pytest.raises(auth.AuthenticationError, match="contraseña incorrecta"):
        auth.unlock_private_key(user_id, "incorrecta", db_path)


def test_unlock_private_key_rejects_missing_user(db_path):
    with pytest.raises(auth.AuthenticationError):
        auth.unlock_private_key(999, "UnaClaveSegura-2026", db_path)


@pytest.mark.parametrize("user_id", [0, -1])
def test_unlock_private_key_rejects_non_positive_id(db_path, user_id):
    with pytest.raises(ValueError):
        auth.unlock_private_key(user_id, "UnaClaveSegura-2026", db_path)


def test_unlock_private_key_rejects_boolean_id(db_path):
    with pytest.raises(TypeError):
        auth.unlock_private_key(True, "UnaClaveSegura-2026", db_path)