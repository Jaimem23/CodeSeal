"""Pruebas adicionales de manifiestos, publicación y verificación."""

from __future__ import annotations

import json
import sqlite3

import pytest

import core.code_seal as code_seal
from cripto.integridad import generate_ed25519_key_pair
from database.database import create_user, get_release_by_id, init_db


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "code-seal-tests" / "codeseal.db"
    init_db(path)
    return path


def make_author(db_path, username="author_one"):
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
    from database.database import save_release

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


def test_get_trusted_public_key_returns_registered_key_and_rejects_missing_author(db_path):
    author_id, _, public_key = make_author(db_path)

    assert code_seal.get_trusted_public_key(author_id, db_path) == public_key
    with pytest.raises(ValueError, match="No se ha encontrado"):
        code_seal.get_trusted_public_key(999, db_path)


