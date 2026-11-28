"""Pruebas de usuarios y almacenamiento: auth/auth.py y database/database.py.

Con pytest:
    python -m pytest tests/test_auth_database.py -v

La fixture db_path (base de datos temporal) viene de conftest.py.
"""

from __future__ import annotations

import sqlite3

from contextlib import closing

import pytest
from argon2.exceptions import InvalidHashError, VerifyMismatchError

import auth.auth as auth
from database.database import (
    create_user,
    find_releases,
    get_connection,
    get_release_by_id,
    get_user_by_id,
    get_user_by_username,
    init_db,
    save_release,
)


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


# ===========================================================================
# Base de datos SQLite (database/database.py)
# ===========================================================================


def make_user(db_path, username="author_one"):
    return create_user(
        username=username,
        password_hash="test-password-hash",
        public_key=b"P" * 32,
        encrypted_private_key=b"encrypted-private-key",
        private_key_salt=b"S" * 16,
        private_key_nonce=b"N" * 12,
        kdf_parameters={"algorithm": "Argon2id"},
        db_path=db_path,
    )


def make_release(db_path, author_id, program="Demo", version="1.0", sha="a" * 64):
    return save_release(
        author_id=author_id,
        program_name=program,
        version=version,
        filename="demo.exe",
        sha256=sha,
        manifest=b"test-manifest",
        signature=b"test-signature",
        db_path=db_path,
    )


def test_init_db_is_idempotent_and_creates_parent_directories(tmp_path):
    path = tmp_path / "nested" / "folder" / "db.sqlite"

    init_db(path)
    init_db(path)

    assert path.is_file()
    with closing(get_connection(path)) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert {"users", "releases"}.issubset(tables)


def test_get_connection_enables_foreign_keys_and_busy_timeout(db_path):
    with closing(get_connection(db_path)) as connection:
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_user_lookup_by_username_is_case_insensitive(db_path):
    user_id = make_user(db_path, "Developer_One")

    by_original = get_user_by_username("Developer_One", db_path)
    by_different_case = get_user_by_username("DEVELOPER_ONE", db_path)

    assert by_original["id"] == user_id
    assert by_different_case["id"] == user_id
    assert get_user_by_id(user_id, db_path)["username"] == "Developer_One"
    assert get_user_by_id(999, db_path) is None
    assert get_user_by_username("unknown", db_path) is None


def test_create_user_rejects_duplicate_username_case_insensitively(db_path):
    make_user(db_path, "Author")

    with pytest.raises(ValueError, match="registrado"):
        make_user(db_path, "AUTHOR")


@pytest.mark.parametrize(
    "field,value",
    [
        ("public_key", b"P" * 31),
        ("private_key_salt", b"S" * 15),
        ("private_key_nonce", b"N" * 11),
        ("encrypted_private_key", b""),
    ],
)
def test_create_user_rejects_invalid_key_material(db_path, field, value):
    values = {
        "username": "author_one",
        "password_hash": "test-password-hash",
        "public_key": b"P" * 32,
        "encrypted_private_key": b"encrypted-private-key",
        "private_key_salt": b"S" * 16,
        "private_key_nonce": b"N" * 12,
        "kdf_parameters": {"algorithm": "Argon2id"},
        "db_path": db_path,
    }
    values[field] = value

    with pytest.raises((TypeError, ValueError)):
        create_user(**values)


def test_create_user_rejects_non_dictionary_kdf_parameters(db_path):
    with pytest.raises(TypeError):
        create_user(
            "author_one", "hash", b"P" * 32, b"cipher", b"S" * 16,
            b"N" * 12, "not-a-dict", db_path,
        )


def test_release_lookup_and_search_filters(db_path):
    author_one = make_user(db_path, "author_one")
    author_two = make_user(db_path, "author_two")
    release_a = make_release(db_path, author_one, "CodeSeal", "1.0", "a" * 64)
    release_b = make_release(db_path, author_one, "CodeSeal", "2.0", "b" * 64)
    make_release(db_path, author_two, "OtherApp", "1.0", "c" * 64)

    assert get_release_by_id(release_a, db_path)["id"] == release_a
    assert get_release_by_id(999, db_path) is None
    assert len(find_releases(db_path=db_path)) == 3
    assert [r["id"] for r in find_releases(program_name="codeseal", db_path=db_path)] == [
        release_b, release_a
    ]
    version_one_ids = {
        r["id"] for r in find_releases(version="1.0", db_path=db_path)
    }
    other_app_ids = {
        r["id"] for r in find_releases(program_name="OtherApp", db_path=db_path)
    }
    assert version_one_ids == {release_a, *other_app_ids}
    assert [r["id"] for r in find_releases(author_id=author_one, db_path=db_path)] == [
        release_b, release_a
    ]
    assert find_releases(program_name="missing", db_path=db_path) == []


def test_ultima_version_is_computed_and_latest_id_wins_same_timestamp(db_path):
    author_id = make_user(db_path)
    old_id = make_release(db_path, author_id, "Demo", "1.0")
    new_id = make_release(db_path, author_id, "demo", "2.0", "b" * 64)

    old_release = get_release_by_id(old_id, db_path)
    new_release = get_release_by_id(new_id, db_path)

    assert old_release["ultima_version"] == 0
    assert new_release["ultima_version"] == 1
    assert "ultima_version" not in old_release["manifest"].decode("utf-8")


def test_save_release_rejects_duplicate_author_program_version(db_path):
    author_id = make_user(db_path)
    make_release(db_path, author_id, "Demo", "1.0")

    with pytest.raises(ValueError, match="esa versión"):
        make_release(db_path, author_id, "Demo", "1.0", "b" * 64)


def test_save_release_rejects_missing_author_through_foreign_key(db_path):
    with pytest.raises(ValueError, match="autor indicado no existe"):
        make_release(db_path, 999, "Demo", "1.0")


def test_save_release_validates_sha256_and_required_fields(db_path):
    author_id = make_user(db_path)

    with pytest.raises(ValueError):
        save_release(author_id, "Demo", "1.0", "demo.exe", "bad-hash", b"m", b"s", db_path)
    with pytest.raises(ValueError):
        save_release(author_id, "  ", "1.0", "demo.exe", "a" * 64, b"m", b"s", db_path)
    with pytest.raises(TypeError):
        save_release(author_id, "Demo", "1.0", "demo.exe", "a" * 64, "not-bytes", b"s", db_path)


def test_database_prevents_deleting_user_with_releases(db_path):
    author_id = make_user(db_path)
    make_release(db_path, author_id)

    with closing(get_connection(db_path)) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM users WHERE id = ?", (author_id,))