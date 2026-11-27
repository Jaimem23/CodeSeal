"""Pruebas adicionales de casos límite para CodeSeal.

Estas pruebas complementan test_auth_extra.py, test_database_extra.py y
 test_code_seal_extra.py. No reemplazan los tests existentes.
"""

from __future__ import annotations

import hashlib

import pytest

import auth.auth as auth
import core.code_seal as code_seal
from cripto.cifrado import (
    DEFAULT_KDF_PARAMETERS,
    decrypt_private_key,
    encrypt_private_key,
)
from cripto.integridad import (
    calculate_sha256,
    generate_ed25519_key_pair,
    sign_manifest,
    verify_manifest_signature,
)
from database.database import create_user, save_release, init_db


# ---------------------------------------------------------------------------
# Cifrado: validación estricta de los datos usados para descifrar
# ---------------------------------------------------------------------------


def _encrypted_key_fixture():
    private_key = b"K" * 32
    password = "Una contraseña fuerte 2026"
    encrypted = encrypt_private_key(private_key, password)
    return private_key, password, encrypted


@pytest.mark.parametrize(
    "parameters, expected_exception",
    [
        (None, TypeError),
        ([], TypeError),
        ({}, ValueError),
        ({**DEFAULT_KDF_PARAMETERS, "algorithm": "Argon2d"}, ValueError),
        ({**DEFAULT_KDF_PARAMETERS, "time_cost": 0}, ValueError),
        # Un valor desmesurado debe rechazarse antes de ejecutar Argon2id.
        ({**DEFAULT_KDF_PARAMETERS, "memory_cost": 2**31}, ValueError),
        ({**DEFAULT_KDF_PARAMETERS, "unexpected": "value"}, ValueError),
    ],
)
def test_decrypt_rejects_invalid_or_unsupported_kdf_parameters(
    parameters, expected_exception
):
    _, password, encrypted = _encrypted_key_fixture()

    with pytest.raises(expected_exception):
        decrypt_private_key(
            encrypted["encrypted_private_key"],
            password,
            encrypted["private_key_salt"],
            encrypted["private_key_nonce"],
            parameters,
        )


@pytest.mark.parametrize(
    "field, value, expected_exception",
    [
        ("salt", "not-bytes", TypeError),
        ("salt", b"S" * 15, ValueError),
        ("nonce", "not-bytes", TypeError),
        ("nonce", b"N" * 11, ValueError),
        ("encrypted_private_key", b"too-short", ValueError),
        ("encrypted_private_key", bytearray(b"X" * 64), TypeError),
    ],
)
def test_decrypt_rejects_invalid_salt_nonce_or_ciphertext(
    field, value, expected_exception
):
    _, password, encrypted = _encrypted_key_fixture()
    arguments = {
        "encrypted_private_key": encrypted["encrypted_private_key"],
        "salt": encrypted["private_key_salt"],
        "nonce": encrypted["private_key_nonce"],
    }
    arguments[field] = value

    with pytest.raises(expected_exception):
        decrypt_private_key(
            arguments["encrypted_private_key"],
            password,
            arguments["salt"],
            arguments["nonce"],
            encrypted["kdf_parameters"],
        )


# ---------------------------------------------------------------------------
# Autenticación: límites exactos de la política de contraseñas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("length", [12, 128])
def test_password_policy_accepts_exact_length_boundaries(length):
    password = "x" * length
    auth._validate_password_strength(password, "alice")


@pytest.mark.parametrize("length", [11, 129])
def test_password_policy_rejects_values_outside_length_boundaries(length):
    password = "x" * length
    with pytest.raises(ValueError):
        auth._validate_password_strength(password, "alice")


# ---------------------------------------------------------------------------
# SHA-256 y Ed25519: casos límite de entradas y longitudes
# ---------------------------------------------------------------------------


def test_generate_ed25519_keys_have_expected_lengths_and_match():
    private_key, public_key = generate_ed25519_key_pair()

    assert len(private_key) == 32
    assert len(public_key) == 32

    message = b"CodeSeal key-pair self-check"
    signature = sign_manifest(message, private_key)
    assert len(signature) == 64
    assert verify_manifest_signature(message, signature, public_key) is True


@pytest.mark.parametrize("chunk_size", [0, -1, True, 1.5])
def test_sha256_rejects_invalid_chunk_sizes(tmp_path, chunk_size):
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"data")

    with pytest.raises(ValueError):
        calculate_sha256(file_path, chunk_size)


def test_sha256_handles_empty_file_and_rejects_missing_path_or_directory(tmp_path):
    empty_file = tmp_path / "empty.bin"
    empty_file.write_bytes(b"")
    assert calculate_sha256(empty_file) == hashlib.sha256(b"").hexdigest()

    with pytest.raises(FileNotFoundError):
        calculate_sha256(tmp_path / "does-not-exist.bin")

    with pytest.raises(IsADirectoryError):
        calculate_sha256(tmp_path)


@pytest.mark.parametrize(
    "signature, public_key",
    [
        (b"S" * 63, b"P" * 32),
        (b"S" * 64, b"P" * 31),
    ],
)
def test_signature_verification_returns_false_for_wrong_key_or_signature_length(
    signature, public_key
):
    assert verify_manifest_signature(b"manifest", signature, public_key) is False


# ---------------------------------------------------------------------------
# Integración de publicación/verificación: ramas de error aún no cubiertas
# ---------------------------------------------------------------------------


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "edge-case-tests" / "codeseal.db"
    init_db(path)
    return path


def make_author(db_path, username="edge_author"):
    private_key, public_key = generate_ed25519_key_pair()
    author_id = create_user(
        username=username,
        password_hash="test-password-hash",
        public_key=public_key,
        encrypted_private_key=b"test-ciphertext",
        private_key_salt=b"S" * 16,
        private_key_nonce=b"N" * 12,
        kdf_parameters={"algorithm": "Argon2id"},
        db_path=db_path,
    )
    return author_id, private_key, public_key


def publish_test_release(db_path, tmp_path):
    author_id, private_key, public_key = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"content to verify")
    published = code_seal.publish_program(
        program, author_id, "Demo", "1.0", private_key, db_path
    )
    return author_id, private_key, public_key, program, published


def test_verify_program_reports_invalid_manifest_even_with_valid_signature(
    db_path, tmp_path
):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "malformed.exe"
    program.write_bytes(b"content")

    malformed_manifest = b"{}"
    signature = sign_manifest(malformed_manifest, private_key)
    release_id = save_release(
        author_id=author_id,
        program_name="BrokenManifest",
        version="1.0",
        filename=program.name,
        sha256=hashlib.sha256(program.read_bytes()).hexdigest(),
        manifest=malformed_manifest,
        signature=signature,
        db_path=db_path,
    )

    result = code_seal.verify_program(program, release_id, db_path)

    assert result["valid"] is False
    assert result["status"] == "invalid_manifest"


def test_verify_program_reports_file_error_when_hashing_raises_oserror(
    db_path, tmp_path, monkeypatch
):
    _, _, _, program, published = publish_test_release(db_path, tmp_path)

    def fail_to_read(_file_path):
        raise PermissionError("simulated read permission error")

    monkeypatch.setattr(code_seal, "calculate_sha256", fail_to_read)

    result = code_seal.verify_program(program, published["release_id"], db_path)

    assert result["valid"] is False
    assert result["status"] == "file_error"


def test_verify_program_detects_file_changed_during_hash_calculation(
    db_path, tmp_path, monkeypatch
):
    _, _, _, program, published = publish_test_release(db_path, tmp_path)

    def change_file_while_hashing(file_path):
        file_path.write_bytes(b"content changed during verification, different size")
        return hashlib.sha256(file_path.read_bytes()).hexdigest()

    monkeypatch.setattr(code_seal, "calculate_sha256", change_file_while_hashing)

    result = code_seal.verify_program(program, published["release_id"], db_path)

    assert result["valid"] is False
    assert result["status"] == "file_changed_during_check"


def test_different_authors_can_publish_same_program_and_version_independently(
    db_path, tmp_path
):
    author_one, private_one, _ = make_author(db_path, "author_one")
    author_two, private_two, _ = make_author(db_path, "author_two")
    program = tmp_path / "shared-demo.exe"
    program.write_bytes(b"same test content")

    release_one = code_seal.publish_program(
        program, author_one, "SharedDemo", "1.0", private_one, db_path
    )
    release_two = code_seal.publish_program(
        program, author_two, "SharedDemo", "1.0", private_two, db_path
    )

    assert release_one["release_id"] != release_two["release_id"]
    assert release_one["ultima_version"] == 1
    assert release_two["ultima_version"] == 1
    assert code_seal.verify_program(
        program, release_one["release_id"], db_path
    )["valid"] is True
    assert code_seal.verify_program(
        program, release_two["release_id"], db_path
    )["valid"] is True
