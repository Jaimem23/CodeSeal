"""Pruebas de la lógica principal de CodeSeal (core/code_seal.py).

Con pytest:
    python -m pytest tests/test_core.py -v

Secciones:
1. Utilidades internas y manifiestos (unitarias, sin base de datos).
2. Registro y claves del autor.
3. Publicación y verificación con dobles de prueba (ramas de error).
4. Publicación y verificación con una base de datos temporal real.
5. Flujos completos con registro real (Argon2id + AES-GCM + Ed25519).

La fixture db_path (base de datos temporal) viene de conftest.py. Ningún test
modifica database/database.db.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from pathlib import Path

import pytest

import core.code_seal as code_seal
from cripto.integridad import generate_ed25519_key_pair, sign_manifest
from database.database import create_user, get_release_by_id, save_release


TEST_PASSWORD = "CodeSeal-Prueba-2026!"


# ---------------------------------------------------------------------------
# Utilidades de los tests
# ---------------------------------------------------------------------------


def valid_manifest():
    return {
        "manifest_version": 2,
        "hash_algorithm": "SHA-256",
        "author_id": 1,
        "username": "alice",
        "program_name": "demo",
        "version": "1.0",
        "filename": "demo.bin",
        "sha256": "a" * 64,
        "file_size_bytes": 10,
    }


def prepare_publish(monkeypatch, file_path):
    """Sustituye base de datos y firma por dobles para probar publish_program."""
    author = {
        "id": 1,
        "username": "alice",
        "public_key": b"P" * 32,
    }

    monkeypatch.setattr(code_seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(code_seal, "get_user_by_id", lambda *args, **kwargs: author)
    monkeypatch.setattr(
        code_seal, "sign_manifest", lambda *args: b"S" * 64
    )
    monkeypatch.setattr(
        code_seal, "verify_manifest_signature", lambda *args: True
    )
    monkeypatch.setattr(code_seal, "save_release", lambda **kwargs: 12)
    monkeypatch.setattr(
        code_seal,
        "get_release_by_id",
        lambda *args, **kwargs: {"ultima_version": 1},
    )


def prepare_verify(monkeypatch, file_path, manifest=None):
    """Sustituye base de datos y verificación por dobles para probar verify_program."""
    content = file_path.read_bytes()
    digest = code_seal.calculate_sha256(file_path)

    if manifest is None:
        manifest = code_seal.create_manifest(
            author_id=1,
            username="alice",
            program_name="demo",
            version="1.0",
            filename=file_path.name,
            sha256=digest,
            file_size_bytes=len(content),
        )

    release = {
        "id": 12,
        "author_id": 1,
        "author_username": "alice",
        "program_name": "demo",
        "version": "1.0",
        "filename": file_path.name,
        "sha256": digest,
        "manifest": manifest,
        "signature": b"S" * 64,
        "ultima_version": 1,
    }

    monkeypatch.setattr(code_seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        code_seal, "get_release_by_id", lambda *args, **kwargs: release
    )
    monkeypatch.setattr(
        code_seal, "get_trusted_public_key",
        lambda *args, **kwargs: b"P" * 32,
    )
    monkeypatch.setattr(
        code_seal, "verify_manifest_signature", lambda *args: True
    )

    return release


def make_author(db_path, username="author_one"):
    """Crea un autor real con un par de claves Ed25519 y devuelve (id, privada, pública)."""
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


# ===========================================================================
# 1. Utilidades internas y manifiestos
# ===========================================================================


def test_required_text_rejects_non_string():
    with pytest.raises(TypeError):
        code_seal._required_text(123, "campo")


def test_canonical_json_rejects_non_serializable_data():
    with pytest.raises(ValueError, match="serializar"):
        code_seal._canonical_json_bytes({"dato": object()})


@pytest.mark.parametrize(
    "value",
    [
        123,
        None,
        [1, 2, 3],
    ],
)
def test_decode_manifest_rejects_invalid_input_type(value):
    with pytest.raises(TypeError):
        code_seal._decode_manifest(value)


def test_decode_manifest_rejects_invalid_utf8():
    with pytest.raises(ValueError, match="UTF-8"):
        code_seal._decode_manifest(b"\xff\xfe")


def test_decode_manifest_rejects_invalid_json():
    with pytest.raises(ValueError, match="JSON válido"):
        code_seal._decode_manifest(b"{esto no es json}")


def test_decode_manifest_rejects_json_array():
    with pytest.raises(ValueError, match="objeto JSON"):
        code_seal._decode_manifest(b"[1, 2, 3]")


def test_create_manifest_has_canonical_json_and_required_fields():
    manifest = code_seal.create_manifest(
        7, "alice", "Demo", "1.0", "demo.exe", "A" * 64, 123
    )
    data = json.loads(manifest)

    assert manifest == json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    assert data == {
        "manifest_version": 2,
        "hash_algorithm": "SHA-256",
        "author_id": 7,
        "username": "alice",
        "program_name": "Demo",
        "version": "1.0",
        "filename": "demo.exe",
        "sha256": "a" * 64,
        "file_size_bytes": 123,
    }
    assert "ultima_version" not in data


@pytest.mark.parametrize(
    "args,exception",
    [
        ((True, "alice", "Demo", "1.0", "demo.exe", "a" * 64, 1), TypeError),
        ((0, "alice", "Demo", "1.0", "demo.exe", "a" * 64, 1), ValueError),
        ((1, " ", "Demo", "1.0", "demo.exe", "a" * 64, 1), ValueError),
        ((1, "alice", "Demo", "1.0", "demo.exe", "bad-hash", 1), ValueError),
        ((1, "alice", "Demo", "1.0", "demo.exe", "a" * 64, -1), ValueError),
        ((1, "alice", "Demo", "1.0", "demo.exe", "a" * 64, True), TypeError),
    ],
)
def test_create_manifest_rejects_invalid_fields(args, exception):
    with pytest.raises(exception):
        code_seal.create_manifest(*args)


def test_validate_manifest_rejects_unknown_version():
    data = valid_manifest()
    data["manifest_version"] = 99

    with pytest.raises(ValueError, match="Versión de manifiesto"):
        code_seal.validate_manifest(data)


def test_validate_manifest_rejects_boolean_version():
    data = valid_manifest()
    data["manifest_version"] = True

    with pytest.raises(ValueError, match="Versión de manifiesto"):
        code_seal.validate_manifest(data)


def test_validate_manifest_rejects_wrong_hash_algorithm():
    data = valid_manifest()
    data["hash_algorithm"] = "MD5"

    with pytest.raises(ValueError, match="SHA-256"):
        code_seal.validate_manifest(data)


@pytest.mark.parametrize("digest", ["xyz", "a" * 63, "a" * 65, None])
def test_validate_manifest_rejects_invalid_hash(digest):
    data = valid_manifest()
    data["sha256"] = digest

    with pytest.raises(ValueError, match="SHA-256"):
        code_seal.validate_manifest(data)


@pytest.mark.parametrize("size", [-1, True, "10", None])
def test_validate_manifest_rejects_invalid_file_size(size):
    data = valid_manifest()
    data["file_size_bytes"] = size

    with pytest.raises(ValueError, match="tamaño"):
        code_seal.validate_manifest(data)


def test_validate_manifest_accepts_v1_and_ignores_legacy_latest_flag():
    data = json.loads(
        code_seal.create_manifest(3, "alice", "Demo", "1.0", "demo.exe", "a" * 64, 5)
    )
    data["manifest_version"] = 1
    data["ultima_version"] = 0

    result = code_seal.validate_manifest(json.dumps(data))

    assert result["manifest_version"] == 1
    assert "ultima_version" not in result


def test_validate_manifest_supports_legacy_author_username_field():
    data = json.loads(
        code_seal.create_manifest(3, "alice", "Demo", "1.0", "demo.exe", "a" * 64, 5)
    )
    data["author_username"] = data.pop("username")

    result = code_seal.validate_manifest(data)

    assert result["username"] == "alice"


@pytest.mark.parametrize(
    "manifest",
    [
        b"{not-json}",
        b"[]",
        b"\xff",
        b"{}",
    ],
)
def test_validate_manifest_rejects_malformed_or_unsupported_data(manifest):
    with pytest.raises((TypeError, ValueError)):
        code_seal.validate_manifest(manifest)


def test_validate_manifest_rejects_mismatch_with_database_release():
    manifest = code_seal.create_manifest(
        3, "alice", "Demo", "1.0", "demo.exe", "a" * 64, 5
    )
    expected_release = {
        "author_id": 3,
        "author_username": "alice",
        "program_name": "Demo",
        "version": "2.0",
        "filename": "demo.exe",
        "sha256": "a" * 64,
    }

    with pytest.raises(ValueError, match="no coincide"):
        code_seal.validate_manifest(manifest, expected_release)


# ===========================================================================
# 2. Registro y claves del autor
# ===========================================================================


def test_register_user_rejects_non_text_password(monkeypatch, tmp_path):
    with pytest.raises(TypeError, match="texto"):
        code_seal.register_user("alice", None, None, db_path=tmp_path / "db.sqlite")


def test_register_user_rejects_password_mismatch(monkeypatch, tmp_path):
    with pytest.raises(ValueError, match="no coinciden"):
        code_seal.register_user(
            "alice", "password-A", "password-B",
            db_path=tmp_path / "db.sqlite",
        )


def test_register_user_rejects_duplicate_username(monkeypatch, tmp_path):
    monkeypatch.setattr(code_seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        code_seal, "get_user_by_username", lambda *args, **kwargs: {"id": 1}
    )

    with pytest.raises(ValueError, match="registrado"):
        code_seal.register_user(
            "alice", "password-A", "password-A",
            db_path=tmp_path / "db.sqlite",
        )


@pytest.mark.parametrize("author_id", [0, -1, True, "1", None])
def test_get_author_private_key_rejects_invalid_author_id(author_id):
    with pytest.raises((TypeError, ValueError)):
        code_seal.get_author_private_key(author_id, "password")


def test_get_trusted_public_key_rejects_missing_public_key(monkeypatch):
    monkeypatch.setattr(
        code_seal, "get_user_by_id",
        lambda *args, **kwargs: {"public_key": None},
    )

    with pytest.raises(ValueError, match="clave pública"):
        code_seal.get_trusted_public_key(1)


def test_get_trusted_public_key_returns_registered_key_and_rejects_missing_author(db_path):
    author_id, _, public_key = make_author(db_path)

    assert code_seal.get_trusted_public_key(author_id, db_path) == public_key
    with pytest.raises(ValueError, match="No se ha encontrado"):
        code_seal.get_trusted_public_key(999, db_path)


# ===========================================================================
# 3. Publicación y verificación con dobles de prueba (ramas de error)
# ===========================================================================


def test_publish_program_rejects_invalid_private_key_type(tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")

    with pytest.raises(TypeError, match="bytes"):
        code_seal.publish_program(
            file_path, 1, "demo", "1.0", "no-es-una-clave"
        )


def test_publish_program_rejects_invalid_public_key(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")

    monkeypatch.setattr(code_seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        code_seal, "get_user_by_id",
        lambda *args, **kwargs: {
            "username": "alice",
            "public_key": b"P" * 31,
        },
    )

    with pytest.raises(ValueError, match="clave pública"):
        code_seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32
        )


def test_publish_program_detects_file_changed_during_hash(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"inicial")
    prepare_publish(monkeypatch, file_path)

    def change_file_during_hash(path):
        path.write_bytes(b"contenido modificado")
        return "a" * 64

    monkeypatch.setattr(code_seal, "calculate_sha256", change_file_during_hash)

    with pytest.raises(RuntimeError, match="ha cambiado"):
        code_seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32
        )


def test_publish_program_wraps_signing_error(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_publish(monkeypatch, file_path)

    def signing_error(*args):
        raise RuntimeError("error simulado")

    monkeypatch.setattr(code_seal, "sign_manifest", signing_error)

    with pytest.raises(ValueError, match="clave privada"):
        code_seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32,
            db_path=tmp_path / "db.sqlite",
        )


def test_publish_program_rejects_signature_that_fails_self_check(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_publish(monkeypatch, file_path)

    answers = iter([True, False])
    monkeypatch.setattr(
        code_seal,
        "verify_manifest_signature",
        lambda *args: next(answers),
    )

    with pytest.raises(ValueError, match="propia verificación"):
        code_seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32,
            db_path=tmp_path / "db.sqlite",
        )


def test_publish_program_success(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_publish(monkeypatch, file_path)

    result = code_seal.publish_program(
        file_path, 1, "demo", "1.0", b"K" * 32,
        db_path=tmp_path / "db.sqlite",
    )

    assert result["release_id"] == 12
    assert result["ultima_version"] == 1
    assert result["sha256"] == code_seal.calculate_sha256(file_path)
    assert result["file_size_bytes"] == len(b"contenido")


def test_verify_program_handles_signature_exception(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    def signature_error(*args):
        raise RuntimeError("firma corrupta")

    monkeypatch.setattr(
        code_seal, "verify_manifest_signature", signature_error
    )

    result = code_seal.verify_program(file_path, 12)

    assert result["status"] == "invalid_signature"
    assert result["valid"] is False


def test_verify_program_reports_invalid_manifest(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path, manifest=b"no es JSON")

    result = code_seal.verify_program(file_path, 12)

    assert result["status"] == "invalid_manifest"
    assert result["valid"] is False


def test_verify_program_success(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    result = code_seal.verify_program(file_path, 12)

    assert result["status"] == "verified"
    assert result["valid"] is True
    assert result["username"] == "alice"
    assert result["ultima_version"] == 1


# ===========================================================================
# 4. Publicación y verificación con una base de datos temporal real
# ===========================================================================


def test_publish_program_and_verify_original_file(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"contenido de prueba del programa")

    published = code_seal.publish_program(
        program, author_id, "Demo", "1.0", private_key, db_path
    )
    result = code_seal.verify_program(program, published["release_id"], db_path)

    assert published["release_id"] > 0
    assert published["file_size_bytes"] == program.stat().st_size
    assert published["ultima_version"] == 1
    assert result["valid"] is True
    assert result["status"] == "verified"
    assert result["version"] == "1.0"


def test_publish_program_rejects_unknown_author(db_path, tmp_path):
    program = tmp_path / "demo.exe"
    program.write_bytes(b"test")
    private_key, _ = generate_ed25519_key_pair()

    with pytest.raises(ValueError, match="No existe el autor"):
        code_seal.publish_program(program, 999, "Demo", "1.0", private_key, db_path)


def test_publish_program_rejects_private_key_of_another_author(db_path, tmp_path):
    author_id, _, _ = make_author(db_path)
    other_private_key, _ = generate_ed25519_key_pair()
    program = tmp_path / "demo.exe"
    program.write_bytes(b"test")

    with pytest.raises(ValueError, match="no corresponde"):
        code_seal.publish_program(
            program, author_id, "Demo", "1.0", other_private_key, db_path
        )


def test_publish_program_rejects_invalid_private_key_length(db_path, tmp_path):
    author_id, _, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"test")

    with pytest.raises(ValueError, match="32 bytes"):
        code_seal.publish_program(program, author_id, "Demo", "1.0", b"short", db_path)


def test_publish_program_rejects_missing_path_and_directory(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)

    with pytest.raises(FileNotFoundError):
        code_seal.publish_program(
            tmp_path / "missing.exe", author_id, "Demo", "1.0", private_key, db_path
        )
    with pytest.raises(ValueError, match="no corresponde a un archivo"):
        code_seal.publish_program(
            tmp_path, author_id, "Demo", "1.0", private_key, db_path
        )


def test_publish_program_rejects_duplicate_release_version(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"test")
    code_seal.publish_program(program, author_id, "Demo", "1.0", private_key, db_path)

    with pytest.raises(ValueError, match="esa versión"):
        code_seal.publish_program(program, author_id, "Demo", "1.0", private_key, db_path)


def test_new_release_changes_latest_flag_without_resigning_old_release(
    db_path, tmp_path
):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"version uno")
    first = code_seal.publish_program(
        program, author_id, "Demo", "1.0", private_key, db_path
    )
    first_manifest = get_release_by_id(first["release_id"], db_path)["manifest"]
    first_signature = get_release_by_id(first["release_id"], db_path)["signature"]

    program.write_bytes(b"version dos")
    second = code_seal.publish_program(
        program, author_id, "Demo", "2.0", private_key, db_path
    )

    old_release = get_release_by_id(first["release_id"], db_path)
    new_release = get_release_by_id(second["release_id"], db_path)
    assert old_release["ultima_version"] == 0
    assert new_release["ultima_version"] == 1
    assert old_release["manifest"] == first_manifest
    assert old_release["signature"] == first_signature
    assert "ultima_version" not in json.loads(first_manifest)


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


def test_find_published_programs_filters_and_decodes_manifest(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"test")
    code_seal.publish_program(program, author_id, "Demo", "1.0", private_key, db_path)
    code_seal.publish_program(program, author_id, "Demo", "2.0", private_key, db_path)

    results = code_seal.find_published_programs(
        program_name="demo", version="2.0", author_id=author_id, db_path=db_path
    )

    assert len(results) == 1
    assert results[0]["manifest_data"]["version"] == "2.0"
    assert results[0]["ultima_version"] == 1
    assert code_seal.find_programs(program_name="absent", db_path=db_path) == []


def test_find_published_programs_marks_invalid_manifest_as_none(db_path):
    author_id, _, _ = make_author(db_path)

    save_release(
        author_id, "Broken", "1.0", "broken.exe", "a" * 64,
        b"not-json", b"signature", db_path,
    )

    result = code_seal.find_published_programs(program_name="Broken", db_path=db_path)
    assert len(result) == 1
    assert result[0]["manifest_data"] is None
    assert result[0]["ultima_version"] is None


def test_verify_program_rejects_modified_file(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)
    original = tmp_path / "demo.exe"
    original.write_bytes(b"original")
    published = code_seal.publish_program(
        original, author_id, "Demo", "1.0", private_key, db_path
    )
    original.write_bytes(b"modified")

    result = code_seal.verify_program(original, published["release_id"], db_path)

    assert result["valid"] is False
    assert result["status"] == "hash_mismatch"
    assert result["expected_sha256"] != result["actual_sha256"]


def test_verify_program_reports_missing_file_and_directory(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"original")
    published = code_seal.publish_program(
        program, author_id, "Demo", "1.0", private_key, db_path
    )

    missing = code_seal.verify_program(
        tmp_path / "missing.exe", published["release_id"], db_path
    )
    directory = code_seal.verify_program(tmp_path, published["release_id"], db_path)

    assert missing["status"] == "file_not_found"
    assert directory["status"] == "not_a_file"


def test_verify_program_reports_unknown_release(db_path, tmp_path):
    result = code_seal.verify_program(tmp_path / "anything.exe", 999, db_path)
    assert result["valid"] is False
    assert result["status"] == "release_not_found"


@pytest.mark.parametrize("release_id,exception", [(0, ValueError), (-1, ValueError), (True, TypeError)])
def test_verify_program_rejects_invalid_release_id(db_path, tmp_path, release_id, exception):
    with pytest.raises(exception):
        code_seal.verify_program(tmp_path / "anything.exe", release_id, db_path)


def test_verify_program_rejects_tampered_signature(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"original")
    published = code_seal.publish_program(
        program, author_id, "Demo", "1.0", private_key, db_path
    )
    connection = sqlite3.connect(db_path)
    try:
        connection.execute(
            "UPDATE releases SET signature = ? WHERE id = ?",
            (b"X" * 64, published["release_id"]),
        )
        connection.commit()
    finally:
        connection.close()

    result = code_seal.verify_program(program, published["release_id"], db_path)
    assert result["valid"] is False
    assert result["status"] == "invalid_signature"


def test_verify_program_rejects_public_key_replacement_in_database(db_path, tmp_path):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"original")
    published = code_seal.publish_program(
        program, author_id, "Demo", "1.0", private_key, db_path
    )
    connection = sqlite3.connect(db_path)
    try:
        connection.execute(
            "UPDATE users SET public_key = ? WHERE id = ?",
            (b"Q" * 32, author_id),
        )
        connection.commit()
    finally:
        connection.close()

    result = code_seal.verify_program(program, published["release_id"], db_path)
    assert result["status"] == "invalid_signature"


def test_verify_program_rejects_database_metadata_not_matching_signed_manifest(
    db_path, tmp_path
):
    author_id, private_key, _ = make_author(db_path)
    program = tmp_path / "demo.exe"
    program.write_bytes(b"original")
    published = code_seal.publish_program(
        program, author_id, "Demo", "1.0", private_key, db_path
    )
    connection = sqlite3.connect(db_path)
    try:
        connection.execute(
            "UPDATE releases SET version = ? WHERE id = ?",
            ("9.9", published["release_id"]),
        )
        connection.commit()
    finally:
        connection.close()

    result = code_seal.verify_program(program, published["release_id"], db_path)
    assert result["valid"] is False
    assert result["status"] == "invalid_manifest"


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


# ===========================================================================
# 5. Flujos completos con registro real (Argon2id + AES-GCM + Ed25519)
# ===========================================================================


def test_e2e_crear_usuario_y_publicar_programa(db_path: Path, tmp_path: Path) -> None:
    """Registra un autor, desbloquea su clave y publica un archivo de prueba."""
    # Cada ejecución utiliza un nombre diferente para evitar colisiones.
    username = f"testpub_{uuid.uuid4().hex[:12]}"
    author_id = code_seal.register_user(
        username=username,
        password=TEST_PASSWORD,
        password_confirmation=TEST_PASSWORD,
        db_path=db_path,
    )

    assert isinstance(author_id, int)
    assert author_id > 0

    # La clave privada se recupera descifrándola con la contraseña de prueba.
    private_key = code_seal.get_author_private_key(
        author_id=author_id,
        password=TEST_PASSWORD,
        db_path=db_path,
    )
    assert isinstance(private_key, bytes)
    assert len(private_key) == 32  # Ed25519 raw

    # Archivo ficticio: solo necesitamos bytes para probar SHA-256 y la firma.
    program_path = tmp_path / "ProgramaDemo.bin"
    program_path.write_bytes(
        b"CodeSeal test program\n"
        b"Contenido de prueba; no es un ejecutable real.\n"
    )

    publication = code_seal.publish_program(
        file_path=program_path,
        author_id=author_id,
        program_name="ProgramaDemo",
        version="1.0.0-test",
        private_key_bytes=private_key,
        db_path=db_path,
    )

    # Comprobamos que publish_program devuelve los datos esperados.
    assert publication["release_id"] > 0
    assert publication["author_id"] == author_id
    assert publication["username"] == username
    assert publication["program_name"] == "ProgramaDemo"
    assert publication["version"] == "1.0.0-test"
    assert publication["filename"] == program_path.name
    assert len(publication["sha256"]) == 64
    assert publication["file_size_bytes"] == program_path.stat().st_size
    assert publication["ultima_version"] == 1

    # Comprobamos que la publicación realmente se guardó en SQLite.
    stored_release = get_release_by_id(publication["release_id"], db_path=db_path)
    assert stored_release is not None
    assert stored_release["author_id"] == author_id
    assert stored_release["sha256"] == publication["sha256"]
    assert bytes(stored_release["signature"]) == publication["signature"]

    # ultima_version es información calculada por SQLite, no parte del manifiesto.
    manifest_data = json.loads(bytes(stored_release["manifest"]).decode("utf-8"))
    assert "ultima_version" not in manifest_data


def test_e2e_verificar_programa_original_y_rechazar_modificado(
    db_path: Path, tmp_path: Path
) -> None:
    """Acepta el archivo intacto y rechaza el mismo archivo después de alterarlo."""
    username = f"testver_{uuid.uuid4().hex[:12]}"
    author_id = code_seal.register_user(
        username=username,
        password=TEST_PASSWORD,
        password_confirmation=TEST_PASSWORD,
        db_path=db_path,
    )
    private_key = code_seal.get_author_private_key(
        author_id=author_id,
        password=TEST_PASSWORD,
        db_path=db_path,
    )

    program_path = tmp_path / "ProgramaParaVerificar.bin"
    original_content = (
        b"CodeSeal verification test\n"
        b"Este contenido debe coincidir con la publicacion.\n"
    )
    program_path.write_bytes(original_content)

    publication = code_seal.publish_program(
        file_path=program_path,
        author_id=author_id,
        program_name="ProgramaParaVerificar",
        version="1.0.0-test",
        private_key_bytes=private_key,
        db_path=db_path,
    )

    # Caso positivo: el contenido no ha cambiado.
    valid_result = code_seal.verify_program(
        file_path=program_path,
        release_id=publication["release_id"],
        db_path=db_path,
    )
    assert valid_result["valid"] is True
    assert valid_result["status"] == "verified"
    assert valid_result["sha256"] == publication["sha256"]
    assert valid_result["ultima_version"] == 1

    # Caso negativo: añadimos bytes para alterar el archivo publicado.
    program_path.write_bytes(original_content + b"MODIFICADO")
    modified_result = code_seal.verify_program(
        file_path=program_path,
        release_id=publication["release_id"],
        db_path=db_path,
    )
    assert modified_result["valid"] is False
    assert modified_result["status"] == "hash_mismatch"